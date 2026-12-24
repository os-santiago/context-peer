"""Work queue for the agent factory: signed tasks, shared pull consumers and a dead-letter stream.

Hub layout (created by the operator with ``cpeer admin provision --queue PROJECT``):

* stream ``CPEER_TASKS`` (retention ``workqueue``) on ``cpeer.tasks.<project>.<role>``, listed
  explicitly for the provisioned projects (no wildcard, so nothing can be stored on other task
  subjects); a task is removed once a worker acks it;
* one durable pull consumer ``tasks-<project>-<role>`` per project and role, shared by every worker
  of that role, so each task is delivered to one worker at a time; explicit ack, ``ack_wait`` kept
  alive by in-progress heartbeats, ``max_deliver`` = TASK_MAX_DELIVERIES + 1 (the extra delivery
  only dead-letters);
* stream ``CPEER_TASKS_DLQ`` (limits) on ``cpeer.tasks.dlq.<project>.<role>`` for signed
  dead-letter records written by workers, plus the server's max-deliveries advisories of the
  provisioned consumers as a backstop when no worker could write one;
* bucket ``CPEER_DONE`` (records.py): write-once per-task outcome and run records.

Storage limits. Reply-subject reflection lets any connected user, observers included, make the hub
store bytes on a provisioned task subject. Every subject therefore has its own cap
(``max_msgs_per_subject``, small messages), and each stream's byte limit is the sum of its subjects'
caps, so one subject can never use another's room:

* ``CPEER_TASKS`` refuses new messages on a full subject (``discard: new`` per subject). A flood
  never evicts a queued task, and it blocks submissions for that one project and role only, until
  workers of that role dead-letter the junk or it ages out (4 days).
* ``CPEER_TASKS_DLQ`` drops a full subject's own oldest records (``discard: old``), so a flood never
  stops dead-lettering or touches another subject. Dead-letter records are a supervision aid only
  (final outcomes live in ``CPEER_DONE``).

Replication (for leaf nodes or mirrors): these properties hold only on the stream that enforces
them. ``CPEER_DONE`` must stay write-once (one message per subject, discard new per subject), and
``CPEER_TASKS`` a work queue with per-subject discard-new caps, on the copy the workers read; a
naive source or mirror into a stream without them would accept replays and evictions. Leaf
nodes therefore never replicate them (``leaf.NOT_REPLICATED``): behind a leaf, the work-queue
commands refuse and issue claims are only announced.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import re
import uuid
from datetime import UTC, datetime
from typing import Any

import nats.errors
import nats.js.errors as js_errors
from nats.js import api

from . import envelope, leaf, secret_guard, textsafe, work
from .errors import ConfigError, CpeerError, ValidationError

TASKS_STREAM = "CPEER_TASKS"
DLQ_STREAM = "CPEER_TASKS_DLQ"
TASK_PREFIX = "cpeer.tasks"
DLQ_PREFIX = f"{TASK_PREFIX}.dlq"
ROLES = ("developer", "reviewer", "auditor")
RESERVED_PROJECTS = ("dlq",)
TASK_ACK_WAIT = 60  # seconds without a heartbeat before a task is redelivered
TASK_MAX_ATTEMPTS = 5  # runs of a task (counted by signed run records, not by deliveries)
# Deliveries per task: runs plus deferrals while someone else holds the issue (60 s doubling to
# 15 min, so about 5 hours of deferral). The consumer's max_deliver is one more: that delivery only
# dead-letters.
TASK_MAX_DELIVERIES = 24
TASK_MAX_AGE_SECONDS = 3 * 24 * 3600  # workers dead-letter older tasks (the stream keeps 4 days)
TASKS_STREAM_MAX_AGE = 4 * 24 * 3600  # a day past the acceptance window: bounds junk on a subject
DLQ_MAX_AGE = 30 * 24 * 3600
QUEUE_MSG_MAX = 16 * 1024  # a signed task or dead-letter record is a few KiB at most
TASKS_PER_SUBJECT = 256  # queued tasks per project and role
DLQ_PER_SUBJECT = 500  # dead-letter records kept per project and role (and advisories per consumer)
DLQ_SCAN_MAX = 5000  # newest dead-letter stream entries read by ``task dlq`` (bounds a flood)
TASK_NOTE_MAX = 2000
PREVIEW_MAX = 300
MAX_ACK_PENDING = 256
ADVISORY_PREFIX = "$JS.EVENT.ADVISORY.CONSUMER.MAX_DELIVERIES"
ADVISORY_TYPE = "io.nats.jetstream.advisory.v1.max_deliver"

_TASK_KEYS = {"id", "project", "role", "issue", "note"}
_DLQ_KEYS = {"task_subject", "task_seq", "reason", "attempts", "task", "task_from", "preview", "sha256"}
CONSUMER_RE = re.compile(rf"tasks-({envelope.TOKEN_RE.pattern})-({'|'.join(ROLES)})")


def check_role(role: str) -> str:
    if role not in ROLES:
        raise ValidationError(f"invalid role; use one of {', '.join(ROLES)}")
    return role


def check_project(project: str) -> str:
    envelope.check_token(project, "project")
    if project in RESERVED_PROJECTS:
        raise ValidationError(f"'{project}' is reserved and cannot be a work-queue project")
    return project


def task_subject(project: str, role: str) -> str:
    return f"{TASK_PREFIX}.{check_project(project)}.{check_role(role)}"


def dlq_subject(project: str, role: str) -> str:
    return f"{DLQ_PREFIX}.{check_project(project)}.{check_role(role)}"


def consumer_name(project: str, role: str) -> str:
    """Durable name of the shared pull consumer. Roles hold no '-', so the name parses from the
    right and two (project, role) pairs never share a name."""
    return f"tasks-{check_project(project)}-{check_role(role)}"


def parse_subject(subject: str) -> tuple[str, str] | None:
    parts = subject.split(".")
    if len(parts) != 4 or ".".join(parts[:2]) != TASK_PREFIX:
        return None
    project, role = parts[2], parts[3]
    if not envelope.TOKEN_RE.fullmatch(project) or project in RESERVED_PROJECTS or role not in ROLES:
        return None
    return project, role


def _parse_ts(ts: str) -> datetime:
    head, _, frac = ts.rstrip("Z").partition(".")
    return datetime.fromisoformat(f"{head}.{(frac or '0')[:6]:0<6}+00:00")


def signed_epoch(ts: str) -> float:
    """A verified signed timestamp as Unix time."""
    return _parse_ts(ts).timestamp()


# -- provisioning (operator) ------------------------------------------------------------------


def advisory_subject(project: str, role: str) -> str:
    return f"{ADVISORY_PREFIX}.{TASKS_STREAM}.{consumer_name(project, role)}"


def _subjects(projects: list[str]) -> tuple[list[str], list[str]]:
    """(task subjects, dead-letter subjects) of the given projects, every role."""
    pairs = [(p, r) for p in projects for r in ROLES]
    return (
        [task_subject(p, r) for p, r in pairs],
        [dlq_subject(p, r) for p, r in pairs] + [advisory_subject(p, r) for p, r in pairs],
    )


def _limits(subjects: int, per_subject: int) -> dict[str, Any]:
    """Per-subject caps that keep one subject from using another's room. The stream's byte limit
    is the sum of its subjects' caps (with overhead), so it is never reached before a subject cap."""
    return {
        "max_msg_size": QUEUE_MSG_MAX,
        "max_msgs_per_subject": per_subject,
        "max_bytes": max(1, subjects) * per_subject * (QUEUE_MSG_MAX + 1024),
    }


def _stream_configs(
    projects: list[str], extra: tuple[list[str], list[str]] = ([], [])
) -> list[api.StreamConfig]:
    task_subjects, dlq_subjects = _subjects(projects)
    task_subjects = list(dict.fromkeys([*extra[0], *task_subjects]))
    dlq_subjects = list(dict.fromkeys([*extra[1], *dlq_subjects]))
    common = {
        "storage": api.StorageType.FILE,
        "duplicate_window": 120,
        "allow_direct": True,
        "allow_rollup_hdrs": False,
        "deny_delete": True,
        "deny_purge": True,
    }
    return [
        api.StreamConfig(
            name=TASKS_STREAM,
            description="context-peer work queue: signed tasks per project and role",
            subjects=task_subjects,
            retention=api.RetentionPolicy.WORK_QUEUE,
            max_age=TASKS_STREAM_MAX_AGE,
            # A full subject refuses new messages: a flood never evicts a queued task, and fills
            # only its own subject (module docstring).
            discard=api.DiscardPolicy.NEW,
            discard_new_per_subject=True,
            **_limits(len(task_subjects), TASKS_PER_SUBJECT),
            **common,
        ),
        api.StreamConfig(
            name=DLQ_STREAM,
            description="context-peer dead-lettered tasks (signed records and max-delivery advisories)",
            subjects=dlq_subjects,
            retention=api.RetentionPolicy.LIMITS,
            max_age=DLQ_MAX_AGE,
            # A full subject drops its own oldest records: a flood never blocks dead-lettering and
            # never pushes out another subject's records (module docstring).
            discard=api.DiscardPolicy.OLD,
            **_limits(len(dlq_subjects), DLQ_PER_SUBJECT),
            **common,
        ),
    ]


_COMPARED = (
    "subjects",
    "discard",
    "discard_new_per_subject",
    "max_msgs_per_subject",
    "max_bytes",
    "max_msg_size",
    "max_age",
)


async def _existing_projects(peer: Any) -> set[str]:
    """Projects the queue already serves: from the task stream's explicit subjects and from the
    consumers' names, so provisioning one project never drops another (earlier builds used a
    wildcard subject, which named no project)."""
    found: set[str] = set()
    try:
        info = await peer.js.stream_info(TASKS_STREAM)
    except js_errors.NotFoundError:
        return found
    found |= {w[0] for s in info.config.subjects or [] if (w := parse_subject(s))}
    offset = 0
    while True:
        page = await peer._admin(peer.js.consumers_info(TASKS_STREAM, offset=offset), TASKS_STREAM)
        if not page:
            break
        offset += len(page)
        found |= {m.group(1) for c in page if (m := CONSUMER_RE.fullmatch(c.name))}
    return found


async def provision_queue(peer: Any, projects: list[str], ack_wait: float = TASK_ACK_WAIT) -> dict[str, str]:
    """Create the task streams, the done bucket and one consumer per (project, role). Idempotent.
    Projects the queue already serves are kept (see _existing_projects); an existing stream gets
    the subjects and limits of this version (the wildcard of earlier builds is replaced). Consumers
    are never changed except an outdated delivery budget."""
    from .records import DONE_BUCKET, DONE_MAX_AGE_SECONDS

    result: dict[str, str] = {}
    for project in projects:
        check_project(project)
    known = sorted(await _existing_projects(peer) - set(projects))
    all_projects = [*projects, *known]
    for config in _stream_configs(all_projects):
        try:
            info = await peer.js.stream_info(config.name)
        except js_errors.NotFoundError:
            await peer._admin(peer.js.add_stream(config), config.name)
            result[config.name] = "created"
            continue
        current = info.config
        keep = [s for s in current.subjects or [] if "*" not in s and ">" not in s]
        subjects = list(dict.fromkeys([*keep, *config.subjects]))
        task_like = config.name == TASKS_STREAM
        wanted = _stream_configs(all_projects, (subjects, []) if task_like else ([], subjects))[
            0 if task_like else 1
        ]
        if all(getattr(current, f) == getattr(wanted, f) for f in _COMPARED):
            result[config.name] = "exists"
            continue
        for f in _COMPARED:
            setattr(current, f, getattr(wanted, f))
        await peer._admin(peer.js.update_stream(current), config.name)
        result[config.name] = "updated"
    try:
        await peer.js.stream_info(f"KV_{DONE_BUCKET}")
        result[DONE_BUCKET] = "exists"
    except js_errors.NotFoundError:
        desc = "context-peer work-queue task records (write-once outcome and run records)"
        await peer._admin(peer._add_kv(DONE_BUCKET, 1, DONE_MAX_AGE_SECONDS, True, desc), DONE_BUCKET)
        result[DONE_BUCKET] = "created"
    for project in projects:
        for role in ROLES:
            name = consumer_name(project, role)
            try:
                info = await peer._admin(peer.js.consumer_info(TASKS_STREAM, name), name)
            except js_errors.NotFoundError:
                info = None
            if info is not None:
                if info.config.max_deliver == TASK_MAX_DELIVERIES + 1:
                    result[name] = "exists"
                    continue
                # Made by an earlier build with a smaller delivery budget: update it in place (the
                # consumer keeps its position and pending deliveries).
                current = info.config
                current.max_deliver, current.name = TASK_MAX_DELIVERIES + 1, None
                await peer._admin(peer.js.add_consumer(TASKS_STREAM, current), name)
                result[name] = "updated"
                continue
            config = api.ConsumerConfig(
                durable_name=name,
                description=f"{role} tasks of {project}, shared by every {role} worker",
                deliver_policy=api.DeliverPolicy.ALL,
                ack_policy=api.AckPolicy.EXPLICIT,
                ack_wait=ack_wait,
                max_deliver=TASK_MAX_DELIVERIES + 1,
                max_ack_pending=MAX_ACK_PENDING,
                filter_subject=task_subject(project, role),
                metadata={"cpeer_project": project, "cpeer_role": role},
            )
            await peer._admin(peer.js.add_consumer(TASKS_STREAM, config), name)
            result[name] = "created"
    return result


# -- tasks ------------------------------------------------------------------------------------


def _check_note(note: str) -> str:
    note = (note or "").replace("\r\n", "\n").strip()
    if len(note) > TASK_NOTE_MAX:
        raise ValidationError(f"task note is longer than {TASK_NOTE_MAX} characters")
    textsafe.check(note, "task note", multiline=True)
    secret_guard.ensure_clean(note, "task note")
    return note


async def submit(
    peer: Any, *, project: str, role: str, issue: str, note: str = "", repo: str | None = None
) -> dict[str, Any]:
    """Sign and queue a task for an issue of the project's pinned repository."""
    leaf.refuse_behind_leaf(peer.cfg, "cpeer task submit")
    peer._require_writer("submit tasks")
    signer = peer._require_signer()
    subject = task_subject(project, role)
    pinned = work.resolve_repo(peer.cfg.issue_repos, project, repo)
    work.issue_in_repo(issue, pinned)
    content = {
        "id": str(uuid.uuid4()),
        "project": project,
        "role": role,
        "issue": issue.strip(),
        "note": _check_note(note),
    }
    data = peer._sign_doc(TASKS_STREAM, subject, content)
    try:
        ack = await peer.js.publish(
            subject, data, stream=TASKS_STREAM, headers={"Nats-Msg-Id": content["id"]}
        )
    except js_errors.APIError as exc:
        raise CpeerError(f"task submit failed: {exc.description or exc}") from None
    except nats.errors.NoRespondersError:
        raise ConfigError(
            f"stream {TASKS_STREAM} does not exist on the hub. The operator must create the work queue: "
            f"cpeer admin provision --queue {project}"
        ) from None
    except nats.errors.TimeoutError:
        raise CpeerError(
            f"task submit was not acknowledged; the hub may have denied it ({signer.identity} is not an "
            f"allowed submitter for {project}: gen-auth.sh --submitter) or the hub is unreachable"
        ) from None
    return {**content, "from": signer.identity, "subject": subject, "seq": ack.seq}


def verify_task(
    peer: Any,
    data: bytes | None,
    subject: str,
    *,
    submitters: set[str],
    pinned: str | None,
    max_age: float = TASK_MAX_AGE_SECONDS,
) -> tuple[dict[str, Any] | None, str]:
    """(verified task, "") or (None, reason). Never raises on hostile input (local faults such as
    a missing trust store still propagate)."""
    from .client import CLOCK_SKEW_SECONDS

    where = parse_subject(subject)
    if where is None:
        return None, "unexpected subject"
    project, role = where
    doc = peer._open_doc(TASKS_STREAM, subject, data, None)
    if doc is None:
        return None, "unsigned, untrusted or malformed task"

    def content_problem() -> str:
        c = doc["content"]
        if not isinstance(c, dict) or set(c) != _TASK_KEYS:
            return "malformed task"
        if not isinstance(c["id"], str) or not envelope.UUID_RE.fullmatch(c["id"]):
            return "malformed task"
        if c["project"] != project or c["role"] != role:
            return "task does not match its subject"
        if not isinstance(c["note"], str) or len(c["note"]) > TASK_NOTE_MAX:
            return "malformed task"
        textsafe.check(c["note"], "task note", multiline=True)
        if not isinstance(c["issue"], str):
            return "malformed task"
        try:
            work.issue_in_repo(c["issue"], pinned)
        except CpeerError:
            return "issue is not in the repository pinned for this project"
        if doc["author"] not in submitters:
            return f"signer {doc['author']} is not an allowed submitter"
        age = (datetime.now(UTC) - _parse_ts(doc["ts"])).total_seconds()
        if age < -CLOCK_SKEW_SECONDS:
            return "task signed in the future"
        if age > max_age:
            return "task too old"
        return ""

    problem = peer._guard(content_problem)
    if problem is None:
        return None, "unprocessable task"
    if problem:
        peer._reject("not an allowed submitter" if problem.startswith("signer") else problem)
        return None, problem
    c = doc["content"]
    _, _, number = work.parse_issue(c["issue"])
    return {
        **c,
        "issue_number": number,
        "thread": work.thread_for(project, c["issue"], pinned),
        "from": doc["author"],
        "ts": doc["ts"],
    }, ""


def preview(data: bytes | None) -> str:
    text = bytes(data or b"")[:PREVIEW_MAX].decode("utf-8", errors="replace")
    return textsafe.neutralize(text, multiline=False)


async def dead_letter(
    peer: Any,
    *,
    project: str,
    role: str,
    msg_subject: str,
    seq: int,
    data: bytes | None,
    reason: str,
    attempts: int,
    task: dict[str, Any] | None,
) -> int:
    """Publish a signed dead-letter record for a task delivery. Returns the DLQ sequence."""
    subject = dlq_subject(project, role)
    raw = bytes(data or b"")
    content = {
        "task_subject": msg_subject,
        "task_seq": int(seq),
        "reason": textsafe.neutralize(reason, multiline=False)[:200],
        "attempts": int(attempts),
        "task": {k: task[k] for k in sorted(_TASK_KEYS)} if task else None,
        "task_from": task["from"] if task else None,
        "preview": None if task else preview(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
    }
    record = peer._sign_doc(DLQ_STREAM, subject, content)
    msg_id = base64.urlsafe_b64encode(hashlib.sha256(f"{msg_subject}:{seq}".encode()).digest()[:18]).decode()
    try:
        ack = await peer.js.publish(
            subject, record, stream=DLQ_STREAM, headers={"Nats-Msg-Id": f"dlq-{msg_id}"}
        )
    except nats.errors.NoRespondersError:
        raise ConfigError(
            f"stream {DLQ_STREAM} does not exist on the hub (cpeer admin provision --queue)"
        ) from None
    except nats.errors.TimeoutError:
        raise CpeerError("dead-letter publish was not acknowledged (denied by the hub?)") from None
    except js_errors.APIError as exc:
        raise CpeerError(f"dead-letter publish failed: {exc.description or exc}") from None
    return int(ack.seq)


# -- supervision (read-only: observers included) ---------------------------------------------


def _valid_dlq(c: Any) -> bool:
    if not isinstance(c, dict) or set(c) != _DLQ_KEYS:
        return False
    if parse_subject(c["task_subject"] if isinstance(c["task_subject"], str) else "") is None:
        return False
    ints = all(
        isinstance(c[k], int) and not isinstance(c[k], bool) and c[k] >= 0 for k in ("task_seq", "attempts")
    )
    texts = isinstance(c["reason"], str) and not textsafe.UNSAFE_LINE.search(c["reason"])
    sha = isinstance(c["sha256"], str) and bool(re.fullmatch(r"[0-9a-f]{64}", c["sha256"]))
    task = c["task"] is None or (isinstance(c["task"], dict) and set(c["task"]) == _TASK_KEYS)
    prev = c["preview"] is None or (isinstance(c["preview"], str) and len(c["preview"]) <= 4 * PREVIEW_MAX)
    return ints and texts and sha and task and prev


async def dlq_entries(
    peer: Any, project: str | None = None, limit: int = 100, submitters: set[str] | None = None
) -> list[dict[str, Any]]:
    """Verified dead-letter records (newest last). Worker records must be signed by a trusted
    identity; a max-deliveries advisory (which anyone can reflect onto its subject) counts only if
    the task it names still verifies, signed by one of ``submitters`` when given, and only once per
    task. Only the newest DLQ_SCAN_MAX stream entries are read, so a flood cannot make this
    unbounded."""
    leaf.refuse_behind_leaf(peer.cfg, "cpeer task dlq")
    if limit < 1:
        raise ValidationError("limit must be at least 1")
    # A project's records, plus every advisory (its consumer, checked below, names the project).
    filters = (
        [f"{DLQ_PREFIX}.{check_project(project)}.*", f"{ADVISORY_PREFIX}.{TASKS_STREAM}.*"]
        if project
        else [None]
    )
    try:
        last = int((await peer.js.stream_info(DLQ_STREAM)).state.last_seq)
    except js_errors.NotFoundError:
        raise ConfigError(
            f"stream {DLQ_STREAM} does not exist on the hub (cpeer admin provision --queue)"
        ) from None
    first = max(1, last - DLQ_SCAN_MAX + 1)
    out: list[dict[str, Any]] = []
    advised: set[int] = set()
    for filt in filters:
        seq = first
        while seq <= last:
            try:
                raw = await peer.js.get_msg(
                    DLQ_STREAM, seq=seq, next=True, **({"subject": filt} if filt else {})
                )
            except js_errors.NotFoundError:
                break
            seq = int(raw.seq) + 1
            if raw.subject.startswith(f"{DLQ_PREFIX}."):
                entry = peer._guard(_dlq_record, peer, raw)
            elif raw.subject.startswith(f"{ADVISORY_PREFIX}.{TASKS_STREAM}."):
                entry = await _advisory_entry(peer, raw, project, submitters)
                if entry is not None and entry["task_seq"] in advised:
                    entry = None  # the same task's advisory again (or a reflected copy)
                elif entry is not None:
                    advised.add(entry["task_seq"])
            else:
                peer._reject("foreign dead-letter entry")
                entry = None
            if entry is not None:
                out.append(entry)
    out.sort(key=lambda e: e["seq"])
    return out[-limit:]


def _dlq_record(peer: Any, raw: Any) -> dict[str, Any] | None:
    doc = peer._open_doc(DLQ_STREAM, raw.subject, raw.data, None)
    if doc is None:
        return None
    if not _valid_dlq(doc["content"]):
        peer._reject("malformed dead-letter record")
        return None
    project, role = raw.subject.split(".")[3:5]
    return {
        "seq": int(raw.seq),
        "source": "worker",
        "by": doc["author"],
        "ts": doc["ts"],
        "project": project,
        "role": role,
        **doc["content"],
    }


async def _advisory_entry(
    peer: Any, raw: Any, project: str | None, submitters: set[str] | None
) -> dict[str, Any] | None:
    def parse() -> tuple[int, int, str] | None:
        adv = envelope.loads_strict(raw.data or b"")
        if (
            not isinstance(adv, dict)
            or adv.get("type") != ADVISORY_TYPE
            or adv.get("stream") != TASKS_STREAM
            or not isinstance(adv.get("consumer"), str)
            or not isinstance(adv.get("stream_seq"), int)
            or not isinstance(adv.get("deliveries"), int)
        ):
            return None
        return adv["stream_seq"], adv["deliveries"], adv["consumer"]

    parsed = peer._guard(parse)
    if parsed is None:
        peer._reject("malformed advisory")
        return None
    task_seq, deliveries, consumer = parsed
    try:
        msg = await peer.js.get_msg(TASKS_STREAM, seq=task_seq)
    except js_errors.NotFoundError:
        peer._reject("advisory for a task that is gone")
        return None
    where = parse_subject(msg.subject)
    if where is None or (project and where[0] != project) or consumer != consumer_name(*where):
        if where is None:
            peer._reject("advisory for a task that is gone")
        return None
    doc = peer._open_doc(TASKS_STREAM, msg.subject, msg.data, None)
    if doc is None or not isinstance(doc["content"], dict) or set(doc["content"]) != _TASK_KEYS:
        return None
    if submitters is not None and doc["author"] not in submitters:
        peer._reject("advisory for a task from a signer that is not an allowed submitter")
        return None
    return {
        "seq": int(raw.seq),
        "source": "advisory",
        "by": "unsigned advisory",  # anyone can publish one on its subject: not a hub-attested fact
        "ts": None,
        "project": where[0],
        "role": where[1],
        "task_subject": msg.subject,
        "task_seq": task_seq,
        "reason": "unverified: an unsigned max-deliveries advisory names this (verified) task",
        "attempts": deliveries,
        "task": doc["content"],
        "task_from": doc["author"],
        "preview": None,
        "sha256": hashlib.sha256(bytes(msg.data or b"")).hexdigest(),
    }


async def status(peer: Any, project: str | None = None) -> dict[str, Any]:
    """Queue depth, in-flight deliveries and dead letters per (project, role), plus live verified
    claims holding a task. The counts are the server's stream and consumer state: they count
    messages, not verified tasks, so anything reflected onto a task or dead-letter subject (junk
    included) is counted until a worker dead-letters it or it ages out. ``task dlq`` lists only
    verified records."""
    leaf.refuse_behind_leaf(peer.cfg, "cpeer task status")
    from .claims import Claims

    if project:
        check_project(project)
    try:
        tasks_info = await peer.js.stream_info(TASKS_STREAM, subjects_filter=f"{TASK_PREFIX}.*.*")
        dlq_info = await peer.js.stream_info(DLQ_STREAM, subjects_filter=">")
    except js_errors.NotFoundError:
        raise ConfigError(
            f"the work queue does not exist on the hub; the operator creates it with "
            f"cpeer admin provision --queue {project or 'PROJECT'}"
        ) from None
    queues: dict[tuple[str, str], dict[str, Any]] = {}

    def row(p: str, r: str) -> dict[str, Any]:
        return queues.setdefault(
            (p, r),
            {
                "project": p,
                "role": r,
                "stored": 0,
                "pending": None,
                "in_flight": None,
                "redelivered": None,
                "waiting_workers": None,
                "dead_letters": 0,
            },
        )

    for subj, count in (tasks_info.state.subjects or {}).items():
        if (where := parse_subject(subj)) and (not project or where[0] == project):
            row(*where)["stored"] = count
    for subj, count in (dlq_info.state.subjects or {}).items():
        parts = subj.split(".")
        if len(parts) == 5 and parts[4] in ROLES and (not project or parts[3] == project):
            row(parts[3], parts[4])["dead_letters"] = count
    offset = 0
    while True:
        try:
            page = await peer.js.consumers_info(TASKS_STREAM, offset=offset)
        except nats.errors.TimeoutError:
            raise CpeerError("could not list the work-queue consumers (denied or hub unavailable)") from None
        if not page:
            break
        offset += len(page)
        for info in page:
            m = CONSUMER_RE.fullmatch(info.name)
            if not m or (project and m.group(1) != project):
                continue
            r = row(m.group(1), m.group(2))
            r.update(
                pending=info.num_pending,
                in_flight=info.num_ack_pending,
                redelivered=info.num_redelivered,
                waiting_workers=info.num_waiting,
            )
    claims: list[dict[str, Any]] = []
    reader = Claims(peer)
    with contextlib.suppress(ConfigError):  # no claims bucket yet
        claims = [c for c in await reader.list_live(project) if c["task"]]

    def advised(subject: str) -> bool:
        if not subject.startswith(f"{ADVISORY_PREFIX}.{TASKS_STREAM}."):
            return False
        m = CONSUMER_RE.fullmatch(subject.rsplit(".", 1)[-1])
        return bool(m) and (not project or m.group(1) == project)

    return {
        "queues": [queues[k] for k in sorted(queues)],
        "advisories": sum(1 for s in (dlq_info.state.subjects or {}) if advised(s)),
        "working": claims,
        "working_unread_keys": reader.truncated,  # claim keys not read (flood): working may be partial
    }


NEXT_SCAN_MAX = TASKS_PER_SUBJECT + 64  # stored entries read per (project, role); bounds a flood
NEXT_LIST_MAX = 10


async def next_tasks(
    peer: Any, project: str, role: str, submitters: set[str] | None = None
) -> dict[str, Any]:
    """The queued tasks of one project and role that verify and whose issue has no live claim,
    oldest first (queue order), without taking any: ``next`` is the one a worker of the role would
    get first. Claiming stays explicit and atomic (``cpeer worker`` pulls; ``cpeer issue claim``).

    Read-only (observers too): stored tasks are read by sequence, never pulled. Each one is
    verified like a worker does (signature by 'human' or one of ``submitters``, subject, issue in
    the project's pinned repository, age); anything else is counted as rejected."""
    from .claims import Claims
    from .client import HUMAN

    leaf.refuse_behind_leaf(peer.cfg, "cpeer task next")
    subject = task_subject(project, role)
    pinned = (peer.cfg.issue_repos or {}).get(project)
    allowed = {HUMAN, *(submitters or ())}
    try:
        info = await peer.js.stream_info(TASKS_STREAM)
    except js_errors.NotFoundError:
        raise ConfigError(
            f"the work queue does not exist on the hub; the operator creates it with "
            f"cpeer admin provision --queue {project}"
        ) from None
    seq, last = int(info.state.first_seq or 1), int(info.state.last_seq or 0)
    verified: list[dict[str, Any]] = []
    unverified = reads = 0
    exhausted = False
    while seq <= last and reads < NEXT_SCAN_MAX:
        try:
            raw = await peer.js.get_msg(TASKS_STREAM, seq=seq, next=True, subject=subject)
        except js_errors.NotFoundError:
            exhausted = True  # nothing more on this subject: the scan is complete
            break
        reads += 1
        seq = int(raw.seq) + 1
        if raw.subject != subject:
            peer._reject("foreign task entry")
            unverified += 1
            continue
        task, _why = verify_task(peer, raw.data, raw.subject, submitters=allowed, pinned=pinned)
        if task is None:
            unverified += 1
            continue
        verified.append({**task, "seq": int(raw.seq)})
    claims = Claims(peer)
    open_tasks, claimed = [], 0
    for task in verified:
        try:
            held = await claims.get(project, task["issue_number"])
        except ConfigError:  # no claims bucket yet: nothing is claimed
            held = None
        if held is None:
            open_tasks.append(task)
        else:
            claimed += 1
    return {
        "project": project,
        "role": role,
        "next": open_tasks[0] if open_tasks else None,
        "open": open_tasks[:NEXT_LIST_MAX],
        "open_count": len(open_tasks),
        "claimed": claimed,
        "unverified": unverified,
        "pinned_repo": pinned,
        "truncated": not exhausted and seq <= last,
        "take_with": f"cpeer worker --role {role} --project {project}"
        + "".join(f" --submitter {s}" for s in sorted(allowed - {HUMAN}))
        + " --exec CMD",
    }


def to_json(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, indent=2)
