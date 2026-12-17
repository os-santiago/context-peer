"""Message envelope construction and JSON Schema validation."""

from __future__ import annotations

import json
import re
import uuid
from datetime import UTC, datetime
from functools import lru_cache
from importlib import resources
from typing import Any

from jsonschema import Draft202012Validator

from . import textsafe
from .errors import ValidationError

MESSAGE_TYPES = (
    "claim",
    "release",
    "handoff-ready",
    "review-request",
    "review-result",
    "question",
    "answer",
    "blocked",
    "ack",
    "note",
)
# Structured outcome of a review-result (optional, advisory: GitHub reviews stay the source of truth).
VERDICTS = ("approve", "changes-requested", "comment")

AGENT_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
TOKEN_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}")
UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
SIG_RE = re.compile(r"[A-Za-z0-9+/]{86}==")
TS_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z")
SUBJECT_PREFIX = "cpeer.msg"
# Recipient token of a broadcast (to = '*'). Not a valid agent id (ids start with [a-z0-9]), so it
# can never collide with an agent's own subjects.
BROADCAST_TOKEN = "_all"  # noqa: S105 - a subject token, not a secret


@lru_cache(maxsize=1)
def schema() -> dict[str, Any]:
    text = resources.files("context_peer").joinpath("schemas/envelope.schema.json").read_text("utf-8")
    return json.loads(text)


@lru_cache(maxsize=1)
def _validator() -> Draft202012Validator:
    s = schema()
    Draft202012Validator.check_schema(s)
    return Draft202012Validator(s)


def validate(envelope: Any) -> dict[str, Any]:
    """Validate an envelope against the schema; raise ValidationError listing every problem."""
    errors = sorted(_validator().iter_errors(envelope), key=lambda e: list(e.absolute_path))
    if errors:
        problems = "; ".join(
            # The rule name only: jsonschema messages embed repr(value), which could carry a secret.
            # 'required' names a missing property of the schema, never a value.
            f"{'/'.join(map(str, e.absolute_path)) or '<root>'}: "
            + (e.message if e.validator == "required" else f"violates '{e.validator}'")
            for e in errors
        )
        raise ValidationError(f"invalid message envelope: {problems}")
    _strict(envelope)
    return envelope


def _strict(env: dict[str, Any]) -> None:
    """Full-match checks. Python's re.search lets '$' match before a trailing newline, so the schema
    patterns alone would accept values such as 'claude\\n'."""
    checks = [
        ("id", UUID_RE, env["id"]),
        ("ts", TS_RE, env["ts"]),
        ("from", AGENT_RE, env["from"]),
        ("project", TOKEN_RE, env["project"]),
        ("thread", TOKEN_RE, env["thread"]),
    ]
    if env["to"] != "*":
        checks.append(("to", AGENT_RE, env["to"]))
    if env["reply_to"] is not None:
        checks.append(("reply_to", UUID_RE, env["reply_to"]))
    if "sig" in env:
        checks.append(("sig", SIG_RE, env["sig"]))
    for name, regex, value in checks:
        if not regex.fullmatch(value):
            raise ValidationError(f"invalid message envelope: {name} is not valid")
    try:  # the pattern checks the shape only; 2026-02-30 must fail here, not later in a reader
        datetime.fromisoformat(env["ts"][:19] + "+00:00")
    except ValueError:
        raise ValidationError("invalid message envelope: ts is not a valid calendar time") from None
    textsafe.check(env["body"], "body", multiline=True)
    for ref in env["refs"]:
        textsafe.check(ref, "ref", multiline=False)


def check_agent(agent: str, what: str = "agent id") -> str:
    if not isinstance(agent, str) or not AGENT_RE.fullmatch(agent):
        raise ValidationError(f"invalid {what}: use lowercase letters, digits, '-' or '_' (max 64)")
    return agent


def check_token(value: str, what: str) -> str:
    if not isinstance(value, str) or not TOKEN_RE.fullmatch(value):
        raise ValidationError(f"invalid {what}: use letters, digits, '-' or '_' (no dots, max 128)")
    return value


def utc_now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def thread_filter(project: str, thread: str) -> str:
    """Wildcard subject matching every message of a thread, whoever sent it, in either subject
    format (``...<thread>.<from>`` and ``...<thread>.<from>.<to>``)."""
    return f"{SUBJECT_PREFIX}.{check_token(project, 'project')}.{check_token(thread, 'thread')}.>"


def recipient_token(to: str) -> str:
    """Last subject token for a recipient: its agent id, or BROADCAST_TOKEN for '*'."""
    return BROADCAST_TOKEN if to == "*" else check_agent(to, "recipient")


def subject(project: str, thread: str, sender: str, to: str) -> str:
    """Publish subject ``cpeer.msg.<project>.<thread>.<from>.<to>``. Hub permissions bind <from> to
    the publishing user; inbox consumers filter on <to>, so a message reaches only its recipient's
    inbox (or every inbox for a broadcast)."""
    return f"{legacy_subject(project, thread, sender)}.{recipient_token(to)}"


def legacy_subject(project: str, thread: str, sender: str) -> str:
    """Subject format 1 (``cpeer.msg.<project>.<thread>.<from>``), sent by clients before the hub
    moved to per-recipient subjects, and still read."""
    return (
        f"{SUBJECT_PREFIX}.{check_token(project, 'project')}.{check_token(thread, 'thread')}."
        f"{check_agent(sender, 'sender')}"
    )


def inbox_filters(agent: str) -> list[str]:
    """Subjects an agent's inbox consumer delivers in subject format 2: its own and broadcasts."""
    return [f"{SUBJECT_PREFIX}.*.*.*.{check_agent(agent)}", f"{SUBJECT_PREFIX}.*.*.*.{BROADCAST_TOKEN}"]


def legacy_filter() -> str:
    """Every format-1 message (5 tokens) and none of format 2 (6 tokens): the filters may coexist."""
    return f"{SUBJECT_PREFIX}.*.*.*"


def build(
    *,
    sender: str,
    to: str,
    project: str,
    thread: str,
    type: str,  # noqa: A002 - mirrors the envelope field
    body: str,
    refs: list[str] | None = None,
    reply_to: str | None = None,
    verdict: str | None = None,
) -> dict[str, Any]:
    """Build and validate a new envelope. ``verdict`` (review-result only) is left out when None,
    so envelopes without one stay readable by clients that predate the field."""
    env = {
        "id": str(uuid.uuid4()),
        "ts": utc_now(),
        "from": sender,
        "to": to,
        "project": project,
        "thread": thread,
        "type": type,
        "body": body,
        "refs": list(refs or []),
        "reply_to": reply_to,
    }
    if verdict is not None:
        if verdict not in VERDICTS:
            raise ValidationError(f"invalid verdict: use one of {', '.join(VERDICTS)}")
        if type != "review-result":
            raise ValidationError("invalid message envelope: verdict is only allowed on review-result")
        env["verdict"] = verdict
    return validate(env)


def encode(envelope: dict[str, Any]) -> bytes:
    return json.dumps(envelope, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def loads_strict(data: bytes) -> Any:
    """JSON from strict UTF-8, refusing lone surrogates (``\\ud800`` escapes are valid JSON but not
    encodable text: they would crash canonical re-encoding later)."""
    try:
        obj = json.loads(bytes(data).decode("utf-8"))
        json.dumps(obj, ensure_ascii=False).encode("utf-8")
    except (UnicodeError, ValueError, RecursionError, TypeError) as exc:
        raise ValidationError(f"received data is not valid UTF-8 JSON ({type(exc).__name__})") from None
    return obj


def decode(data: bytes, subject_name: str | None = None) -> dict[str, Any]:
    """Parse and validate a received envelope.

    When the subject is given it must equal ``cpeer.msg.<project>.<thread>.<from>.<to>`` (or the
    format-1 ``cpeer.msg.<project>.<thread>.<from>``). The hub only lets a user publish on subjects
    whose <from> token is its own id, so this check is what makes ``from`` trustworthy; <to> must
    name the envelope's recipient, so a message cannot sit in one inbox while addressed to another.
    """
    env = loads_strict(data)
    validate(env)
    if subject_name is not None:
        base = f"{SUBJECT_PREFIX}.{env['project']}.{env['thread']}.{env['from']}"
        if subject_name not in (base, f"{base}.{recipient_token(env['to'])}"):
            raise ValidationError(
                "envelope does not match its subject (sender, recipient, project or thread differ; "
                "possible impersonation)"
            )
    return env
