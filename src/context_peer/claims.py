"""Atomic issue claims in the ``CPEER_CLAIMS`` bucket.

One key per issue of a project's pinned repository: ``<project>.<issue number>``. Every value is a
signed document (``signing.doc_payload`` binds the bucket and the key), either a claim or a
release. Writes are compare-and-set against the key's latest entry of any kind (the
``Nats-Expected-Last-Subject-Sequence`` header), so of two agents that read the same state and
claim at once exactly one write is stored and the other fails.

The state of a key is the verified document with the newest signed timestamp among the retained
history (ties by stream sequence). Choosing by signed time means a replayed older document (a
direct get reflected onto the key) never wins, and unsigned junk on top (reflected API responses)
neither counts nor locks the key: the next writer compares against the junk's sequence. A claim is
live until its signed timestamp plus its TTL; holders renew it by writing a new claim.

What this cannot do: hub permissions cannot bind a key to its claimant (any agent may write any
issue key, and the reply-subject reflection reaches every subject), so the compare-and-set is
cooperative between honest clients. Every claim is attributable to its signer, and a reader never
accepts an unsigned or replayed one. Flooding a key with junk can push its verified history out of
the bucket's per-key history: see "Claims" in the README.

Each worker process names an ``instance``. A claim is renewed only by the same identity and
instance; a second process of the same identity is a different claimant. A redelivered task may
take over a live claim held for that same task id (its previous worker stopped heartbeating).
"""

from __future__ import annotations

import re
import secrets
import socket
from datetime import UTC, datetime
from typing import Any

import nats.errors
import nats.js.errors as js_errors

from . import envelope, secret_guard, textsafe
from .errors import ConfigError, ConflictError, CpeerError, ValidationError

CLAIMS_BUCKET = "CPEER_CLAIMS"
CLAIMS_HISTORY = 32  # per key: claims, renewals and releases
CLAIMS_MAX_AGE_SECONDS = 7 * 24 * 3600  # garbage collection only; liveness comes from the signed TTL
CLAIM_TTL_DEFAULT = 3600  # cpeer issue claim (renew by claiming again)
CLAIM_TTL_MAX = 24 * 3600
CLAIM_NOTE_MAX = 200
INSTANCE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,99}")
ISSUE_NUMBER_MAX = 999_999_999

_CLAIM_KEYS = {"op", "since", "ttl", "task", "instance", "note", "stolen_from"}
_RELEASE_KEYS = {"op", "task", "instance", "note"}
_MARKER_KEYS = {"op", "task", "outcome"}
_RUN_KEYS = {"op", "task", "instance"}
MARKER_OUTCOMES = ("completed", "dead-lettered")


class ClaimsUnavailable(ConfigError):
    """The hub has no claims bucket yet (provisioned before claims existed)."""


class ClaimConflictError(ConflictError):
    """The issue is claimed by someone else. Carries the live claim."""

    def __init__(self, message: str, claim: dict[str, Any]):
        super().__init__(message)
        self.claim = claim


def new_instance() -> str:
    """A worker process name: host, pid-free random suffix (no secret, only uniqueness)."""
    host = re.sub(r"[^A-Za-z0-9._-]", "-", socket.gethostname() or "host")[:60].strip("-.") or "host"
    if not host[0].isalnum():
        host = "h" + host
    return f"{host}:{secrets.token_hex(4)}"


def claim_key(project: str, number: int) -> str:
    if not isinstance(number, int) or isinstance(number, bool) or not 1 <= number <= ISSUE_NUMBER_MAX:
        raise ValidationError("invalid issue number")
    return f"{envelope.check_token(project, 'project')}.{number}"


def marker_key(project: str, task_id: str) -> str:
    """Write-once record that a task reached a final outcome (completed or dead-lettered)."""
    if not envelope.UUID_RE.fullmatch(task_id or ""):
        raise ValidationError("invalid task id")
    return f"{envelope.check_token(project, 'project')}.task.{task_id}"


def _parse_ts(ts: str) -> datetime:
    head, _, frac = ts.rstrip("Z").partition(".")
    return datetime.fromisoformat(f"{head}.{(frac or '0')[:6]:0<6}+00:00")


def _valid_ts(value: Any) -> bool:
    if not isinstance(value, str) or not envelope.TS_RE.fullmatch(value):
        return False
    try:
        _parse_ts(value)
    except ValueError:
        return False
    return True


def _valid_note(value: Any) -> bool:
    return isinstance(value, str) and len(value) <= CLAIM_NOTE_MAX and not textsafe.UNSAFE_LINE.search(value)


def valid_content(doc: dict[str, Any]) -> bool:
    """Strict shape of a claim or release document's content (any author)."""
    c = doc["content"]
    if not isinstance(c, dict):
        return False
    task_ok = c.get("task") is None or (
        isinstance(c.get("task"), str) and bool(envelope.UUID_RE.fullmatch(c["task"]))
    )
    inst_ok = c.get("instance") is None or (
        isinstance(c.get("instance"), str) and bool(INSTANCE_RE.fullmatch(c["instance"]))
    )
    if c.get("op") == "release":
        return set(c) == _RELEASE_KEYS and task_ok and inst_ok and _valid_note(c["note"])
    if c.get("op") != "claim" or set(c) != _CLAIM_KEYS:
        return False
    ttl = c["ttl"]
    stolen = c["stolen_from"]
    return (
        task_ok
        and inst_ok
        and _valid_note(c["note"])
        and _valid_ts(c["since"])
        and isinstance(ttl, int)
        and not isinstance(ttl, bool)
        and 1 <= ttl <= CLAIM_TTL_MAX
        and (stolen is None or (isinstance(stolen, str) and bool(envelope.AGENT_RE.fullmatch(stolen))))
        # Only the operator steals: the field never means anything from anyone else.
        and (stolen is None or doc["author"] == "human")
        and _parse_ts(c["since"]) <= _parse_ts(doc["ts"])
    )


def _one_line(note: str | None) -> str:
    """A claim note: whitespace folded to single spaces (a multi-line message body becomes one
    line), at most CLAIM_NOTE_MAX characters, no control characters."""
    text = " ".join((note or "").split())
    if len(text) > CLAIM_NOTE_MAX:
        text = text[: CLAIM_NOTE_MAX - 1] + "…"
    textsafe.check(text, "claim note", multiline=False)
    secret_guard.ensure_clean(text, "claim note")  # claims are stored and shown like any document
    return text


def describe(doc: dict[str, Any], now: datetime) -> dict[str, Any]:
    """A live claim as shown to users: holder, age since the first claim, time left."""
    c = doc["content"]
    signed = _parse_ts(doc["ts"])
    since = _parse_ts(c["since"])
    return {
        "holder": doc["author"],
        "instance": c["instance"],
        "task": c["task"],
        "note": c["note"],
        "since": c["since"],
        "renewed": doc["ts"],
        "age_seconds": max(0, int((now - since).total_seconds())),
        "expires_in_seconds": max(0, int((signed - now).total_seconds()) + c["ttl"]),
        "stolen_from": c["stolen_from"],
    }


def age_text(seconds: int) -> str:
    if seconds < 120:
        return f"{seconds}s"
    if seconds < 7200:
        return f"{seconds // 60}m"
    return f"{seconds // 3600}h{(seconds % 3600) // 60:02d}m"


def current(docs: list[tuple[int, dict[str, Any]]], now: datetime, skew: float) -> dict[str, Any] | None:
    """The verified document that decides a key's state: newest signed ts, then sequence. Documents
    signed further in the future than the clock skew are ignored (they would win forever)."""
    best: tuple[datetime, int, dict[str, Any]] | None = None
    for seq, doc in docs:
        signed = _parse_ts(doc["ts"])
        if (signed - now).total_seconds() > skew:
            continue
        if best is None or (signed, seq) > (best[0], best[1]):
            best = (signed, seq, doc)
    return best[2] if best else None


def live(doc: dict[str, Any] | None, now: datetime) -> bool:
    if doc is None or doc["content"]["op"] != "claim":
        return False
    return (now - _parse_ts(doc["ts"])).total_seconds() < doc["content"]["ttl"]


class Claims:
    """Claim operations for one connected Peer (uses its signer, trust store and rejections)."""

    def __init__(self, peer: Any, instance: str | None = None):
        if instance is not None and not INSTANCE_RE.fullmatch(instance):
            raise ValidationError("invalid worker instance name")
        self.peer = peer
        self.instance = instance

    async def _kv(self) -> Any:
        try:
            return await self.peer.js.key_value(CLAIMS_BUCKET)
        except js_errors.BucketNotFoundError:
            raise ClaimsUnavailable(
                f"bucket {CLAIMS_BUCKET} does not exist on the hub; the operator creates it with "
                "'cpeer admin provision' (after rerunning gen-auth.sh, see the README)"
            ) from None

    def _skew(self) -> float:
        from .client import CLOCK_SKEW_SECONDS

        return CLOCK_SKEW_SECONDS

    def _verified(self, key: str, data: bytes) -> dict[str, Any] | None:
        doc = self.peer._open_doc(CLAIMS_BUCKET, key, data, None)
        if doc is None:
            return None
        if not self.peer._guard(valid_content, doc):
            self.peer._reject("malformed claim")
            return None
        return doc

    async def state(self, key: str) -> tuple[dict[str, Any] | None, int]:
        """(deciding verified document or None, latest sequence of any kind on the key)."""
        await self._kv()
        values, latest = await self.peer._history(CLAIMS_BUCKET, key)
        docs = []
        for seq, data in values:
            doc = self._verified(key, data)
            if doc is not None:
                docs.append((seq, doc))
        return current(docs, datetime.now(UTC), self._skew()), latest

    async def get(self, project: str, number: int) -> dict[str, Any] | None:
        """The live claim on an issue, described, or None."""
        doc, _ = await self.state(claim_key(project, number))
        now = datetime.now(UTC)
        return describe(doc, now) if live(doc, now) else None

    def _mine(self, doc: dict[str, Any]) -> bool:
        return doc["author"] == self.peer.cfg.agent and doc["content"]["instance"] == self.instance

    async def _write(
        self, key: str, content: dict[str, Any], prev: dict[str, Any] | None, latest: int
    ) -> int:
        data = self.peer._sign_doc(CLAIMS_BUCKET, key, content)
        if prev is not None:
            import json

            mine = _parse_ts(json.loads(data)["ts"])
            if mine <= _parse_ts(prev["ts"]):
                raise ConflictError(
                    f"{key}: the current claim is signed later than your clock says it is now; "
                    "check this machine's clock (NTP) and retry"
                )
        kv = await self._kv()
        try:
            # CAS against the latest entry of any kind: concurrent writers race on the same
            # sequence and exactly one wins; unverifiable junk on top never locks the key.
            return int(await kv.update(key, data, last=latest))
        except js_errors.KeyWrongLastSequenceError:
            raise _Raced() from None
        except nats.errors.TimeoutError:
            raise CpeerError(f"claim write to {key} was not acknowledged (denied by the hub?)") from None

    async def claim(
        self,
        project: str,
        number: int,
        *,
        ttl: int = CLAIM_TTL_DEFAULT,
        task: str | None = None,
        note: str = "",
        steal: bool = False,
        takeover_task: str | None = None,
        takeover_after: float = 0.0,
    ) -> dict[str, Any]:
        """Claim (or renew) an issue. Raises ClaimConflictError naming the holder and the claim's
        age if someone else holds a live claim, unless ``steal`` (the operator only) or the live
        claim is for ``takeover_task`` and has not been renewed for ``takeover_after`` seconds (a
        redelivered task whose previous worker stopped heartbeating; a worker that is still
        running renews well within that time, so a replayed copy never runs beside it)."""
        self.peer._require_writer("claim issues")
        me = self.peer.cfg.require_agent()
        self.peer._require_signer()
        if steal and me != "human":
            raise ValidationError("only the operator ('human') may steal a claim")
        if not isinstance(ttl, int) or not 1 <= ttl <= CLAIM_TTL_MAX:
            raise ValidationError(f"claim TTL must be between 1 and {CLAIM_TTL_MAX} seconds")
        note = _one_line(note)
        if task is not None and not envelope.UUID_RE.fullmatch(task):
            raise ValidationError("invalid task id")
        key = claim_key(project, number)
        for _ in range(3):
            prev, latest = await self.state(key)
            now = datetime.now(UTC)
            since, stolen_from = envelope.utc_now(), None
            if live(prev, now):
                assert prev is not None
                held = describe(prev, now)
                stale = (now - _parse_ts(prev["ts"])).total_seconds() >= takeover_after
                if self._mine(prev) and (task is None or prev["content"]["task"] in (None, task)):
                    since = prev["content"]["since"]  # a renewal keeps the claim's age
                    stolen_from = prev["content"]["stolen_from"]  # and the record of a steal
                elif takeover_task is not None and prev["content"]["task"] == takeover_task and stale:
                    pass
                elif steal:
                    stolen_from = prev["author"]
                else:
                    raise ClaimConflictError(self._conflict_text(key, held), held)
            content = {
                "op": "claim",
                "since": since,
                "ttl": ttl,
                "task": task,
                "instance": self.instance,
                "note": note,
                "stolen_from": stolen_from,
            }
            try:
                await self._write(key, content, prev, latest)
            except _Raced:
                continue  # someone wrote first: re-read, and report them if they now hold it
            return {"key": key, **describe({"author": me, "ts": envelope.utc_now(), "content": content}, now)}
        raise ConflictError(f"{key} changed concurrently several times; retry")

    @staticmethod
    def _conflict_text(key: str, held: dict[str, Any]) -> str:
        who = held["holder"] + (f" ({held['instance']})" if held["instance"] else "")
        task = f", task {held['task']}" if held["task"] else ""
        return (
            f"{key} is already claimed by {who} for {age_text(held['age_seconds'])}{task}; "
            f"the claim expires in {age_text(held['expires_in_seconds'])} unless renewed"
        )

    async def release(self, project: str, number: int, *, task: str | None = None, note: str = "") -> bool:
        """Release this claimant's live claim. False if there was none to release; ConflictError if
        someone else holds it."""
        self.peer._require_writer("release claims")
        key = claim_key(project, number)
        note = _one_line(note)
        for _ in range(3):
            prev, latest = await self.state(key)
            now = datetime.now(UTC)
            if not live(prev, now):
                return False
            assert prev is not None
            if not self._mine(prev) or (task is not None and prev["content"]["task"] not in (None, task)):
                held = describe(prev, now)
                raise ClaimConflictError(self._conflict_text(key, held), held)
            content = {
                "op": "release",
                "task": prev["content"]["task"],
                "instance": self.instance,
                "note": note,
            }
            try:
                await self._write(key, content, prev, latest)
            except _Raced:
                continue
            return True
        raise ConflictError(f"{key} changed concurrently several times; retry")

    async def list_live(self, project: str | None = None) -> list[dict[str, Any]]:
        """Live verified claims, of one project or of all."""
        from .client import kv_keys

        await self._kv()
        pattern = f"{envelope.check_token(project, 'project')}.*" if project else "*.*"
        now = datetime.now(UTC)
        out = []
        for key in await kv_keys(self.peer.js, CLAIMS_BUCKET, pattern):
            proj, _, num = key.partition(".")
            if not envelope.TOKEN_RE.fullmatch(proj) or not re.fullmatch(r"[1-9][0-9]{0,8}", num):
                self.peer._reject("malformed key")
                continue
            doc, _ = await self.state(key)
            if live(doc, now):
                assert doc is not None
                out.append({"project": proj, "issue": int(num), **describe(doc, now)})
        return sorted(out, key=lambda c: (c["project"], c["issue"]))

    # -- task markers ---------------------------------------------------------------

    async def _task_history(self, key: str, task_id: str) -> tuple[dict[str, Any] | None, int, int]:
        """(verified final marker or None, distinct verified run records, latest sequence)."""
        await self._kv()
        values, latest = await self.peer._history(CLAIMS_BUCKET, key)
        marker, runs = None, set()
        for _, data in values:
            doc = self.peer._open_doc(CLAIMS_BUCKET, key, data, None)
            if doc is None:
                continue
            c = doc["content"]
            if not isinstance(c, dict) or c.get("task") != task_id:
                self.peer._reject("malformed task record")
            elif c.get("op") == "done" and set(c) == _MARKER_KEYS and c["outcome"] in MARKER_OUTCOMES:
                marker = marker or {"author": doc["author"], "ts": doc["ts"], "outcome": c["outcome"]}
            elif c.get("op") == "run" and set(c) == _RUN_KEYS:
                runs.add(doc["sig"])  # a replayed copy of the same record counts once
            else:
                self.peer._reject("malformed task record")
        return marker, len(runs), latest

    async def task_marker(self, project: str, task_id: str) -> dict[str, Any] | None:
        """The verified final-outcome marker of a task, or None. Junk under the key is ignored."""
        marker, _, _ = await self._task_history(marker_key(project, task_id), task_id)
        return marker

    async def record_run(self, project: str, task_id: str) -> int:
        """Record that this worker starts a run of a task; returns the task's run number (verified
        run records, this one included). Runs are counted apart from deliveries, so deferrals
        for a claimed issue never use up a task's attempts."""
        key = marker_key(project, task_id)
        data = self.peer._sign_doc(
            CLAIMS_BUCKET, key, {"op": "run", "task": task_id, "instance": self.instance}
        )
        kv = await self._kv()
        try:
            await kv.put(key, data)
        except nats.errors.TimeoutError:
            raise CpeerError(f"run record write to {key} was not acknowledged (denied by the hub?)") from None
        _, runs, _ = await self._task_history(key, task_id)
        return max(runs, 1)

    async def mark_task(self, project: str, task_id: str, outcome: str) -> bool:
        """Record that a task reached a final outcome. False if a verified marker already exists
        (another worker finished it first). Compare-and-set against the latest entry of any kind,
        so unsigned junk under the key never prevents the verified marker."""
        if outcome not in MARKER_OUTCOMES:
            raise ValidationError("invalid task outcome")
        key = marker_key(project, task_id)
        data = self.peer._sign_doc(CLAIMS_BUCKET, key, {"op": "done", "task": task_id, "outcome": outcome})
        kv = await self._kv()
        for _ in range(5):
            marker, _, latest = await self._task_history(key, task_id)
            if marker is not None:
                return False
            try:
                await kv.update(key, data, last=latest)
                return True
            except js_errors.KeyWrongLastSequenceError:
                continue  # something landed meanwhile: re-read
            except nats.errors.TimeoutError:
                raise CpeerError(
                    f"task marker write to {key} was not acknowledged (denied by the hub?)"
                ) from None
        raise ConflictError(f"{key} changed concurrently several times; retry")


class _Raced(Exception):
    """The compare-and-set lost: another write landed on the key first."""
