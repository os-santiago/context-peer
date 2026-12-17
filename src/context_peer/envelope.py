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

AGENT_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$")
SUBJECT_PREFIX = "cpeer.msg"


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
            f"{'/'.join(map(str, e.absolute_path)) or '<root>'}: {e.message}" for e in errors
        )
        raise ValidationError(f"invalid message envelope: {problems}")
    return envelope


def check_agent(agent: str, what: str = "agent id") -> str:
    if not isinstance(agent, str) or not AGENT_RE.match(agent):
        raise ValidationError(f"invalid {what} {agent!r}: use lowercase letters, digits, '-' or '_'")
    return agent


def check_token(value: str, what: str) -> str:
    if not isinstance(value, str) or not TOKEN_RE.match(value):
        raise ValidationError(f"invalid {what} {value!r}: use letters, digits, '-' or '_' (no dots)")
    return value


def utc_now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def subject(project: str, thread: str) -> str:
    return f"{SUBJECT_PREFIX}.{check_token(project, 'project')}.{check_token(thread, 'thread')}"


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
) -> dict[str, Any]:
    """Build and validate a new envelope."""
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
    return validate(env)


def encode(envelope: dict[str, Any]) -> bytes:
    return json.dumps(envelope, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def decode(data: bytes, subject_name: str | None = None) -> dict[str, Any]:
    """Parse and validate a received envelope. The subject must match project and thread."""
    try:
        env = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValidationError(f"received message is not valid JSON: {exc}") from None
    validate(env)
    if subject_name is not None and subject_name != f"{SUBJECT_PREFIX}.{env['project']}.{env['thread']}":
        raise ValidationError(f"envelope project/thread does not match subject {subject_name!r}")
    return env
