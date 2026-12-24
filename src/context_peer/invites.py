"""One-time invite tokens and the enrollment ledger of the onboarding gateway (docs/onboarding.md).

The operator issues an invite on the hub host (``cpeer admin invite``); the agent redeems it once
against ``POST /enrollments`` of ``cpeer gateway``. Everything lives in ``HUB_DIR/onboarding/``
(mode 700):

* ``invites.json`` (mode 600): one record per invite. Only the SHA-256 of the token's secret part is
  stored, never the token. A redemption is a compare-and-set under an exclusive file lock: the
  record must be ``active``, unexpired and match the token, and it becomes ``used`` in the same
  critical section, so a replay or a concurrent second use is refused.
* ``enrollments.jsonl`` (mode 600): the append-only local audit of enrollments and revocations.

Token format (printed once, never logged)::

    cpinv1.<invite id>.<agent>.<role>.<project>.<CA fingerprint>.<secret>

The agent id, role, project and the hub CA's SHA-256 fingerprint are not secret: they let
``cpeer onboard`` work from the token alone and pin the gateway's CA without trust on first use.
The gateway checks every one of them against the stored record. Only the 256-bit secret
authorizes.
"""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .envelope import AGENT_RE, TOKEN_RE, check_agent, check_token
from .errors import ConfigError

TOKEN_PREFIX = "cpinv1"  # noqa: S105 - a format prefix, not a credential
# Invite role -> the work-queue role it is granted (gen-auth.sh --worker NAME:PROJECT:ROLE), or None.
ROLES: dict[str, str | None] = {"worker": "developer", "auditor": "auditor", "observer": None}
TTL_MAX_SECONDS = 24 * 3600
TTL_DEFAULT = "1h"
STORE_DIR = "onboarding"
INVITES_FILE = "invites.json"
LEDGER_FILE = "enrollments.jsonl"
LOCK_FILE = ".lock"
RESERVED_IDS = ("human",)
# Agent-id prefixes an invite never names: leaf users, and the gateway's short-lived reload canaries
# (gateway.CANARY_PREFIX), which must never collide with or be mistaken for an enrolled agent.
CANARY_PREFIX = "reload-canary-"
RESERVED_PREFIXES = ("leaf-", CANARY_PREFIX)
_ID_RE = re.compile(r"[0-9a-f]{16}")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_REPO_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,38}/[A-Za-z0-9._-]{1,100}")
TOKEN_RE_FULL = re.compile(
    rf"{TOKEN_PREFIX}\.([0-9a-f]{{16}})\.({AGENT_RE.pattern})\.({'|'.join(ROLES)})\."
    rf"({TOKEN_RE.pattern})\.([0-9a-f]{{64}})\.([0-9a-f]{{64}})"
)
_THREAD_LOCK = threading.Lock()


class Refused(Exception):
    """An enrollment refusal. ``reason`` is for the local audit only; clients get a fixed message."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class Token:
    invite_id: str
    agent: str
    role: str
    project: str
    ca_fingerprint: str  # 64 lowercase hex digits, no separators
    secret: str = ""

    def __repr__(self) -> str:  # never show the secret
        return f"Token({self.invite_id}, {self.agent}, {self.role}, {self.project})"

    def encode(self) -> str:
        return ".".join(
            (
                TOKEN_PREFIX,
                self.invite_id,
                self.agent,
                self.role,
                self.project,
                self.ca_fingerprint,
                self.secret,
            )
        )

    @classmethod
    def parse(cls, text: str) -> Token:
        """Strict parse; the error never echoes the input (it may be a real token)."""
        m = TOKEN_RE_FULL.fullmatch(text.strip()) if isinstance(text, str) else None
        if not m:
            raise ConfigError(
                "not a context-peer invite token (cpinv1.ID.AGENT.ROLE.PROJECT.FINGERPRINT.SECRET)"
            )
        return cls(*m.groups())

    @property
    def secret_sha256(self) -> str:
        return hashlib.sha256(self.secret.encode()).hexdigest()


def is_reserved(agent: str) -> bool:
    """Whether an invite may never name AGENT (RESERVED_IDS, RESERVED_PREFIXES)."""
    return agent in RESERVED_IDS or agent.startswith(RESERVED_PREFIXES)


def normalize_fingerprint(value: str) -> str:
    """SHA-256 fingerprint as 64 lowercase hex digits, from 'AB:CD:..', 'abcd..' or 'SHA256:..'."""
    text = value.strip()
    if text.lower().startswith("sha256:"):
        text = text[7:]
    text = text.replace(":", "").lower()
    if not _HEX64.fullmatch(text):
        raise ConfigError("a CA fingerprint is the SHA-256 of the CA certificate: 64 hex digits")
    return text


def parse_ttl(value: str) -> int:
    """'90s', '30m', '1h', '1d' (or plain seconds) -> seconds, 60 s to 24 h."""
    m = re.fullmatch(r"([1-9][0-9]{0,5})([smhd]?)", value.strip())
    if not m:
        raise ConfigError("--ttl must look like 30m, 1h or 24h")
    seconds = int(m.group(1)) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]
    if not 60 <= seconds <= TTL_MAX_SECONDS:
        raise ConfigError("--ttl must be between 1 minute and 24 hours")
    return seconds


def check_repo(value: str) -> str:
    if not _REPO_RE.fullmatch(value) or value.split("/", 1)[1] in (".", ".."):
        raise ConfigError("--repo must be OWNER/REPO")
    return value


def match_dir_owner(fd: int, directory: Path) -> None:
    """Run as root (an operator's ``sudo cpeer admin ...``), give a new file the owner of its
    directory, so the unprivileged gateway user owning that directory can still use it."""
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        return
    st = os.stat(directory)
    if st.st_uid != 0:
        os.fchown(fd, st.st_uid, st.st_gid)


def _write_atomic(path: Path, data: str) -> None:
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(6)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        match_dir_owner(fd, path.parent)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise


class InviteStore:
    """Invites and the enrollment ledger of one hub directory. Every read-modify-write runs under
    ``locked()``: an exclusive flock (other processes, such as ``cpeer admin``) plus a thread lock
    (the gateway's request threads)."""

    def __init__(self, hub_dir: Path):
        self.hub_dir = Path(hub_dir).expanduser().absolute()
        self.dir = self.hub_dir / STORE_DIR

    def _prepare(self) -> None:
        self.dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        st = os.lstat(self.dir)
        if not os.path.isdir(self.dir) or os.path.islink(self.dir):
            raise ConfigError(f"{self.dir} must be a real directory")
        if st.st_mode & 0o077:
            raise ConfigError(f"{self.dir} is accessible by group/others; run: chmod 700 {self.dir}")

    @contextlib.contextmanager
    def locked(self) -> Iterator[None]:
        self._prepare()
        with _THREAD_LOCK:
            fd = os.open(self.dir / LOCK_FILE, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
            try:
                match_dir_owner(fd, self.dir)
                fcntl.flock(fd, fcntl.LOCK_EX)
                yield
            finally:
                os.close(fd)  # releases the flock

    # -- invites -----------------------------------------------------------------------------

    def _load(self) -> dict[str, dict[str, Any]]:
        path = self.dir / INVITES_FILE
        try:
            raw = path.read_text("utf-8")
        except FileNotFoundError:
            return {}
        try:
            data = json.loads(raw)
        except ValueError:
            raise ConfigError(f"{path} is not valid JSON; restore it from a backup") from None
        if not isinstance(data, dict) or not isinstance(data.get("invites"), dict):
            raise ConfigError(f"{path} is not an invite store")
        return data["invites"]

    def _save(self, invites: dict[str, dict[str, Any]]) -> None:
        _write_atomic(
            self.dir / INVITES_FILE, json.dumps({"invites": invites}, indent=2, sort_keys=True) + "\n"
        )

    def create(
        self,
        agent: str,
        role: str,
        project: str,
        ttl_seconds: int,
        ca_fingerprint: str,
        taken: set[str],
        repo: str | None = None,
        now: float | None = None,
    ) -> tuple[Token, dict[str, Any]]:
        """New invite; returns (token, record). ``taken``: identities that already exist."""
        check_agent(agent)
        check_token(project, "project")
        if project == "dlq":
            raise ConfigError("'dlq' is reserved and cannot be a project")
        if role not in ROLES:
            raise ConfigError(f"--role must be one of {', '.join(ROLES)}")
        if is_reserved(agent):
            raise ConfigError(f"'{agent}' is reserved")
        if not 60 <= ttl_seconds <= TTL_MAX_SECONDS:
            raise ConfigError("an invite lives between 1 minute and 24 hours")
        if repo is not None:
            check_repo(repo)
        fingerprint = normalize_fingerprint(ca_fingerprint)
        now = time.time() if now is None else now
        with self.locked():
            if agent in taken:
                raise ConfigError(f"'{agent}' already exists on this hub; choose another agent id")
            invites = self._load()
            for rec in invites.values():
                if rec["agent"] == agent and rec["status"] == "active" and rec["expires"] > now:
                    raise ConfigError(
                        f"'{agent}' already has an active invite ({rec['id']}); revoke it first"
                    )
            invite_id = secrets.token_hex(8)
            token = Token(invite_id, agent, role, project, fingerprint, secrets.token_hex(32))
            record = {
                "id": invite_id,
                "agent": agent,
                "role": role,
                "project": project,
                "repo": repo,
                "created": int(now),
                "expires": int(now) + ttl_seconds,
                "secret_sha256": token.secret_sha256,
                "status": "active",
            }
            invites[invite_id] = record
            self._save(invites)
        return token, record

    def list(self, now: float | None = None) -> list[dict[str, Any]]:
        """Records without the secret hash, with an effective status ('expired' when past due)."""
        now = time.time() if now is None else now
        with self.locked():
            invites = self._load()
        out = []
        for rec in sorted(invites.values(), key=lambda r: r["created"]):
            shown = {k: v for k, v in rec.items() if k != "secret_sha256"}
            if rec["status"] == "active" and rec["expires"] <= now:
                shown["status"] = "expired"
            out.append(shown)
        return out

    def revoke(self, invite_id: str, now: float | None = None) -> dict[str, Any]:
        if not _ID_RE.fullmatch(invite_id or ""):
            raise ConfigError("an invite id is 16 hex digits (see cpeer admin invites list)")
        now = time.time() if now is None else now
        with self.locked():
            invites = self._load()
            rec = invites.get(invite_id)
            if rec is None:
                raise ConfigError(f"no invite {invite_id}")
            if rec["status"] != "active":
                raise ConfigError(f"invite {invite_id} is already {rec['status']}")
            rec["status"], rec["revoked_at"] = "revoked", int(now)
            self._save(invites)
            return {k: v for k, v in rec.items() if k != "secret_sha256"}

    def consume(self, token: Token, now: float | None = None) -> dict[str, Any]:
        """Atomically redeem an invite (compare-and-set: active -> used). Call with locked() held.
        Raises Refused, whose reason is never shown to the client."""
        now = time.time() if now is None else now
        invites = self._load()
        rec = invites.get(token.invite_id)
        if rec is None:
            raise Refused("unknown invite")
        if not hmac.compare_digest(rec["secret_sha256"], token.secret_sha256):
            raise Refused("wrong secret")
        if rec["status"] != "active":
            raise Refused(f"invite {rec['status']}")
        if rec["expires"] <= now:
            raise Refused("invite expired")
        if (rec["agent"], rec["role"], rec["project"]) != (token.agent, token.role, token.project):
            raise Refused("token scope does not match the invite")
        rec["status"], rec["used_at"] = "used", int(now)
        self._save(invites)
        return dict(rec)

    def peek(self, token: Token, now: float | None = None) -> dict[str, Any]:
        """The checks of consume() without consuming (call with locked() held)."""
        now = time.time() if now is None else now
        rec = self._load().get(token.invite_id)
        if rec is None or not hmac.compare_digest(rec["secret_sha256"], token.secret_sha256):
            raise Refused("unknown invite or wrong secret")
        if rec["status"] != "active" or rec["expires"] <= now:
            raise Refused("invite not active")
        if (rec["agent"], rec["role"], rec["project"]) != (token.agent, token.role, token.project):
            raise Refused("token scope does not match the invite")
        return dict(rec)

    def mark(self, invite_id: str, status: str) -> None:
        """Set a redeemed invite's final status (e.g. 'failed'). Call with locked() held."""
        invites = self._load()
        if invite_id in invites:
            invites[invite_id]["status"] = status
            self._save(invites)

    # -- ledger --------------------------------------------------------------------------------

    def record(self, entry: dict[str, Any]) -> None:
        """Append one audit entry (call with locked() held). Never holds secret material."""
        path = self.dir / LEDGER_FILE
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0), 0o600)
        match_dir_owner(fd, self.dir)
        with os.fdopen(fd, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, sort_keys=True) + "\n")
            fh.flush()
            os.fsync(fh.fileno())

    def ledger(self) -> list[dict[str, Any]]:
        path = self.dir / LEDGER_FILE
        with self.locked():
            try:
                lines = path.read_text("utf-8").splitlines()
            except FileNotFoundError:
                return []
        out = []
        for line in lines:
            with contextlib.suppress(ValueError):
                entry = json.loads(line)
                if isinstance(entry, dict):
                    out.append(entry)
        return out
