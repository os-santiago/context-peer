"""Hub-side identity changes of the onboarding gateway: certificates, hub users and pinned keys.

An enrolled identity is the same as one made by gen-auth.sh and gen-tls.sh, except that its private
material never existed on the hub:

* ``enrolled/NAME.toml`` (mode 600) holds the bcrypt hash of the password the agent chose and, for
  a signing agent, its public Ed25519 key. gen-auth.sh reads these files, so a later operator run
  keeps every enrolled identity (it never needs a plaintext password or a seed for them).
* ``pki/enrolled/NAME-cert.pem`` is the client certificate signed from the agent's CSR. It is kept
  apart from ``pki/clients/``, where gen-tls.sh would reissue a certificate whose key it lacks.
* the user block in ``auth.conf`` mirrors gen-auth.sh's for that role (a test compares them), and
  the public key is added to ``trusted_keys.toml``. For a worker or auditor, the work-queue grant
  is added to ``roles.conf``.

The gateway changes ``auth.conf``, ``roles.conf`` and ``trusted_keys.toml`` in place (the hub and
the gateway container mount these files themselves, so a rename would not reach them), then asks the
hub to reload. Before each ``auth.conf`` rewrite it keeps the previous text in
``onboarding/auth.conf.prev``, the new text in ``onboarding/auth.conf.next`` and, last, an intent
record ``onboarding/auth.intent`` with the SHA-256 of both; the record is removed once the new text
reads back. At startup the previous text is restored only when that record exists, both copies
match it and ``auth.conf`` is a torn mix of exactly those two texts (``repair_auth``): anything else,
for example an ``auth.conf`` the operator changed with gen-auth.sh since, is never overwritten.
gen-auth.sh deletes the three files while it holds the gateway's lock. The gateway never runs
gen-auth.sh: that would need the operator's own credential.

``enrolled/NAME.toml`` is the commit record and is written last, only after the hub loaded the new
user and the audit entry exists (``commit``). gen-auth.sh rebuilds identities from these files, so
an enrollment that failed or crashed half-way never becomes a working identity on a later run; the
gateway also removes such leftovers at startup (``uncommitted``).
"""

from __future__ import annotations

import contextlib
import datetime as dt
import hashlib
import json
import os
import re
import secrets
import stat
import tomllib
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from . import invites, leaf
from .envelope import check_agent
from .errors import ConfigError

ENROLLED_DIR = "enrolled"
ENROLLED_CERTS = ("pki", "enrolled")
CA_CERT = ("tls", "ca.pem")
CA_KEY = ("pki", "ca-key.pem")
AUTH_BACKUP = ("onboarding", "auth.conf.prev")
AUTH_NEXT = ("onboarding", "auth.conf.next")
AUTH_INTENT = ("onboarding", "auth.intent")
INTENT_FORMAT = "cpeer-auth-intent"
CERT_DAYS_DEFAULT = 30
CERT_DAYS_MAX = 365
MAX_CSR_BYTES = 8 * 1024
_HASH_RE = re.compile(r"\$2[aby]\$[0-9]{2}\$[./A-Za-z0-9]{53}")
_PUBKEY_RE = re.compile(r"ed25519:[A-Za-z0-9+/]{43}=")
_USER_RE = re.compile(r'(?m)^\s*user:\s*"([^"\\]+)"')
_TRUSTED_LINE_RE = re.compile(r"(?m)^([a-z0-9][a-z0-9_-]{0,63})\s*=")


@dataclass(frozen=True)
class Identity:
    """An enrolled identity as stored in enrolled/NAME.toml (nothing secret but the hash)."""

    name: str
    kind: str  # "agent" or "observer"
    password_hash: str
    public_key: str | None  # "ed25519:..." for an agent, None for an observer
    project: str
    task_role: str | None  # developer or auditor (work-queue grant), None for none

    def toml(self) -> str:
        lines = [
            "# Enrolled by cpeer gateway (docs/onboarding.md). A bcrypt hash and a public key only.",
            f'user = "{self.name}"',
            f'kind = "{self.kind}"',
            f'password_hash = "{self.password_hash}"',
        ]
        if self.public_key:
            lines.append(f'public_key = "{self.public_key}"')
        lines.append(f'project = "{self.project}"')
        if self.task_role:
            lines.append(f'task_role = "{self.task_role}"')
        return "\n".join(lines) + "\n"


def _path(hub_dir: Path, parts: tuple[str, ...]) -> Path:
    return hub_dir.joinpath(*parts)


def existing_identities(hub_dir: Path) -> set[str]:
    """Every identity name this hub already knows, from any source (credential files, enrolled
    files, auth.conf users, pinned keys, leaves), plus the reserved operator name."""
    names = {"human"}
    for sub in ("secrets", "observers", ENROLLED_DIR):
        names |= {p.stem for p in (hub_dir / sub).glob("*.toml")}
    names |= {p.stem for p in (hub_dir / "leaves").glob("*.toml")}
    names |= {p.name[: -len("-cert.pem")] for p in (hub_dir / "pki" / "clients").glob("*-cert.pem")}
    names |= {p.name[: -len("-cert.pem")] for p in _path(hub_dir, ENROLLED_CERTS).glob("*-cert.pem")}
    with contextlib.suppress(FileNotFoundError):
        names |= set(_USER_RE.findall((hub_dir / "auth.conf").read_text("utf-8")))
    with contextlib.suppress(FileNotFoundError):
        names |= set(_TRUSTED_LINE_RE.findall((hub_dir / "trusted_keys.toml").read_text("utf-8")))
    return names


# -- certificates -------------------------------------------------------------------------------


def check_ca_key(hub_dir: Path) -> Path:
    """The CA key must be a regular file, owned by this user, mode 600 (no group/other bits)."""
    path = _path(hub_dir, CA_KEY)
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        raise ConfigError(f"the CA key {path} is missing: the gateway issues certificates with it") from None
    if not stat.S_ISREG(st.st_mode):
        raise ConfigError(f"the CA key {path} is not a regular file")
    if st.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise ConfigError(
            f"refusing the CA key {path}: it is accessible by group/others; run: chmod 600 {path}"
        )
    if hasattr(os, "geteuid") and os.geteuid() != 0 and st.st_uid != os.geteuid():
        raise ConfigError(f"the CA key {path} is not owned by the user running the gateway")
    return path


def ca_certificate(hub_dir: Path) -> bytes:
    path = _path(hub_dir, CA_CERT)
    try:
        return path.read_bytes()
    except FileNotFoundError:
        raise ConfigError(f"{path} not found: run gen-tls.sh first") from None


def check_csr(csr_pem: str) -> x509.CertificateSigningRequest:
    """A PEM CSR with a valid self-signature and an EC P-256 key (as gen-tls.sh issues)."""
    if not isinstance(csr_pem, str) or len(csr_pem) > MAX_CSR_BYTES:
        raise ValueError("invalid CSR")
    try:
        csr = x509.load_pem_x509_csr(csr_pem.encode("ascii"))
    except (ValueError, UnicodeEncodeError):
        raise ValueError("invalid CSR") from None
    if not csr.is_signature_valid:
        raise ValueError("invalid CSR signature")
    key = csr.public_key()
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise ValueError("the CSR key must be EC P-256")
    return csr


def issue_certificate(
    hub_dir: Path, agent: str, csr: x509.CertificateSigningRequest, days: int = CERT_DAYS_DEFAULT
) -> tuple[bytes, str]:
    """Sign a client certificate for AGENT from the CSR's public key only: the subject, extensions
    and any attributes the CSR asks for are ignored. Same profile as gen-tls.sh's client.ext.
    Returns (PEM, serial as hex)."""
    check_agent(agent)
    if not 1 <= days <= CERT_DAYS_MAX:
        raise ConfigError(f"certificate lifetime must be 1 to {CERT_DAYS_MAX} days")
    key_path = check_ca_key(hub_dir)
    ca = x509.load_pem_x509_certificate(ca_certificate(hub_dir))
    ca_key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
    pub = serialization.PublicFormat.SubjectPublicKeyInfo
    if ca_key.public_key().public_bytes(serialization.Encoding.DER, pub) != ca.public_key().public_bytes(
        serialization.Encoding.DER, pub
    ):
        raise ConfigError("the CA key does not match tls/ca.pem")
    now = dt.datetime.now(dt.UTC)
    not_after = min(now + dt.timedelta(days=days), ca.not_valid_after_utc)
    if not_after <= now + dt.timedelta(hours=1):
        raise ConfigError("the CA expires within the hour: renew it (gen-tls.sh --force) first")
    try:
        ca_ski = ca.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
        aki = x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski)
    except x509.ExtensionNotFound:
        aki = x509.AuthorityKeyIdentifier.from_issuer_public_key(ca.public_key())
    serial = x509.random_serial_number()
    cert = (
        x509.CertificateBuilder()
        .subject_name(
            x509.Name(
                [
                    x509.NameAttribute(NameOID.ORGANIZATION_NAME, "context-peer"),
                    x509.NameAttribute(NameOID.COMMON_NAME, agent),
                ]
            )
        )
        .issuer_name(ca.subject)
        .public_key(csr.public_key())
        .serial_number(serial)
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(csr.public_key()), critical=False)
        .add_extension(aki, critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    try:
        cert.verify_directly_issued_by(ca)
    except (InvalidSignature, ValueError, TypeError) as exc:  # pragma: no cover - defensive
        raise ConfigError("the issued certificate does not verify against the CA") from exc
    return cert.public_bytes(serialization.Encoding.PEM), format(serial, "x")


# -- hub permissions (mirrors deploy/gen-auth.sh; tests/test_gateway_auth.py compares them) -------


def agent_permissions(
    agent: str, task_role: str | None, project: str, legacy_subjects: bool
) -> tuple[list[str], list[str]]:
    u = check_agent(agent)
    publish = [f"cpeer.msg.*.*.{u}.*"]
    if legacy_subjects:
        publish.append(f"cpeer.msg.*.*.{u}")
    publish += [
        "$JS.API.INFO",
        "$JS.API.STREAM.INFO.*",
        "$JS.API.STREAM.MSG.GET.*",
        "$JS.API.DIRECT.GET.>",
        f"$JS.API.CONSUMER.INFO.CPEER_MSG.inbox-{u}",
        f"$JS.API.CONSUMER.MSG.NEXT.CPEER_MSG.inbox-{u}",
        f"$JS.ACK.CPEER_MSG.inbox-{u}.>",
        f"$KV.CPEER_PRESENCE.{u}",
        "$KV.CPEER_CTX.*.environment",
        f"$KV.CPEER_CTXV.*.environment.{u}",
        f"$KV.CPEER_LOG.*.handoff.*.{u}",
        f"$KV.CPEER_LOG.*.decision.*.*.{u}",
        "$KV.CPEER_CLAIMS.*.*",
        "$JS.API.CONSUMER.LIST.CPEER_TASKS",
    ]
    if task_role:
        c = f"tasks-{project}-{task_role}"
        publish += [
            f"$JS.API.CONSUMER.INFO.CPEER_TASKS.{c}",
            f"$JS.API.CONSUMER.MSG.NEXT.CPEER_TASKS.{c}",
            f"$JS.ACK.CPEER_TASKS.{c}.>",
            f"cpeer.tasks.dlq.{project}.{task_role}",
            f"$KV.CPEER_DONE.{project}.{task_role}.>",
        ]
    return publish, [f"_INBOX_{u}.>"]


def observer_permissions(observer: str, inbox_identities: list[str]) -> tuple[list[str], list[str]]:
    o = check_agent(observer)
    publish = [
        "$JS.API.STREAM.INFO.CPEER_MSG",
        "$JS.API.STREAM.INFO.KV_CPEER_PRESENCE",
        "$JS.API.STREAM.INFO.KV_CPEER_LOG",
        "$JS.API.STREAM.INFO.KV_CPEER_CTX",
        "$JS.API.STREAM.INFO.KV_CPEER_CTXV",
        "$JS.API.DIRECT.GET.CPEER_MSG",
        "$JS.API.DIRECT.GET.CPEER_MSG.>",
        "$JS.API.DIRECT.GET.KV_CPEER_PRESENCE",
        "$JS.API.DIRECT.GET.KV_CPEER_PRESENCE.>",
        "$JS.API.DIRECT.GET.KV_CPEER_LOG",
        "$JS.API.DIRECT.GET.KV_CPEER_LOG.>",
        "$JS.API.DIRECT.GET.KV_CPEER_CTX",
        "$JS.API.DIRECT.GET.KV_CPEER_CTX.>",
        "$JS.API.DIRECT.GET.KV_CPEER_CTXV",
        "$JS.API.DIRECT.GET.KV_CPEER_CTXV.>",
        "$JS.API.STREAM.MSG.GET.CPEER_MSG",
        "$JS.API.STREAM.MSG.GET.KV_CPEER_PRESENCE",
        "$JS.API.STREAM.MSG.GET.KV_CPEER_LOG",
        "$JS.API.STREAM.MSG.GET.KV_CPEER_CTX",
        "$JS.API.STREAM.MSG.GET.KV_CPEER_CTXV",
        "$JS.API.STREAM.INFO.CPEER_TASKS",
        "$JS.API.STREAM.INFO.CPEER_TASKS_DLQ",
        "$JS.API.STREAM.INFO.KV_CPEER_CLAIMS",
        "$JS.API.DIRECT.GET.CPEER_TASKS",
        "$JS.API.DIRECT.GET.CPEER_TASKS.>",
        "$JS.API.DIRECT.GET.CPEER_TASKS_DLQ",
        "$JS.API.DIRECT.GET.CPEER_TASKS_DLQ.>",
        "$JS.API.DIRECT.GET.KV_CPEER_CLAIMS",
        "$JS.API.DIRECT.GET.KV_CPEER_CLAIMS.>",
        "$JS.API.STREAM.MSG.GET.CPEER_TASKS",
        "$JS.API.STREAM.MSG.GET.CPEER_TASKS_DLQ",
        "$JS.API.STREAM.MSG.GET.KV_CPEER_CLAIMS",
        "$JS.API.CONSUMER.LIST.CPEER_TASKS",
    ]
    publish += [f"$JS.API.CONSUMER.INFO.CPEER_MSG.inbox-{check_agent(i)}" for i in inbox_identities]
    return publish, [f"_INBOX_{o}.>"]


def _marker(name: str) -> str:
    return f"    # enrolled by cpeer gateway: {name}\n"


def render_block(identity: Identity, auth_text: str) -> str:
    """The auth.conf user block of an enrolled identity, for the hub as it is now generated."""
    blocks = leaf.parse_auth(auth_text)
    if identity.kind == "agent":
        legacy = "--no-legacy-subjects" not in leaf.gen_auth_flags(blocks)
        publish, subscribe = agent_permissions(identity.name, identity.task_role, identity.project, legacy)
    else:
        inboxes = ["human", *(n for n, b in blocks.items() if n != "human" and b.has_inbox)]
        publish, subscribe = observer_permissions(identity.name, inboxes)
    return _marker(identity.name) + leaf.render_block(
        identity.name,
        identity.password_hash,
        publish,
        subscribe,
        '      allowed_connection_types: ["STANDARD"]\n',
    )


# The only subject a reload canary may use: nothing publishes or subscribes to it.
CANARY_SUBJECT = "_CPEER_RELOAD_CANARY"


def render_canary(name: str, password_hash: str) -> str:
    """The user block of a gateway reload canary (Gateway._confirm_reload): gateway-marked, so a
    crash leaves it to uncommitted(), and allowed only CANARY_SUBJECT."""
    check_agent(name)
    if not _HASH_RE.fullmatch(password_hash):
        raise ConfigError("not a bcrypt hash")
    return _marker(name) + leaf.render_block(
        name,
        password_hash,
        [CANARY_SUBJECT],
        [CANARY_SUBJECT],
        '      allowed_connection_types: ["STANDARD"]\n',
    )


_CLOSING = "  ]\n}\n"


def splice_in(auth_text: str, block: str) -> str:
    if not auth_text.endswith(_CLOSING) or "authorization {" not in auth_text:
        raise ConfigError("auth.conf is not as gen-auth.sh writes it; rerun gen-auth.sh (this version) first")
    return auth_text[: -len(_CLOSING)] + block + _CLOSING


def splice_out(auth_text: str, name: str) -> str:
    """auth.conf without NAME's user block (and its gateway marker). Unchanged if absent."""
    check_agent(name)
    pattern = re.compile(
        rf"(?:{re.escape(_marker(name))})?    \{{\n      user: \"{re.escape(name)}\"\n.*?\n    \}}\n",
        re.DOTALL,
    )
    return pattern.sub("", auth_text, count=1)


# -- file changes ---------------------------------------------------------------------------------


def _write_atomic(path: Path, data: str, mode: int) -> None:
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(6)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        invites.match_dir_owner(fd, path.parent)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            os.fchmod(fh.fileno(), mode)
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise


def check_not_replaced(path: Path) -> None:
    """Refuse a file that was replaced on the host under a single-file bind mount: the mount then
    shows the old, unlinked inode (no links left), and changes to it would never reach the hub."""
    try:
        st = os.stat(path)
    except FileNotFoundError:
        return
    if st.st_nlink == 0:
        raise ConfigError(
            f"{path} was replaced on the host (gen-auth.sh?) after this process opened its mount: "
            "recreate the gateway and hub containers"
        )


def _write_all(fd: int, data: bytes) -> None:
    """pwrite every byte from offset 0 (os.pwrite may write less than asked)."""
    view = memoryview(data)
    offset = 0
    while offset < len(view):
        n = os.pwrite(fd, view[offset:], offset)
        if n <= 0:
            raise OSError(f"short write at byte {offset}")
        offset += n


def _read_all(fd: int, size: int) -> bytes:
    chunks: list[bytes] = []
    offset = 0
    while offset < size:
        chunk = os.pread(fd, size - offset, offset)
        if not chunk:
            break
        chunks.append(chunk)
        offset += len(chunk)
    return b"".join(chunks)


def _rewrite_in_place(path: Path, data: str) -> None:
    """Overwrite a file keeping its inode (a single-file bind mount follows the inode).

    Never torn at the logical level: the new text is first written padded with newlines to at least
    the old length (blank lines are valid in every file rewritten here) and synced, then truncated
    to its own length and read back. A crash before the truncate leaves the new text plus
    blank lines; a short or failed write restores the previous bytes."""
    check_not_replaced(path)
    raw = data.encode("utf-8")
    fd = os.open(path, os.O_RDWR | getattr(os, "O_NOFOLLOW", 0))
    try:
        old_size = os.fstat(fd).st_size
        old = _read_all(fd, old_size)
        padded = raw + b"\n" * max(0, old_size - len(raw))
        try:
            _write_all(fd, padded)
            os.fsync(fd)
            os.ftruncate(fd, len(raw))
            os.fsync(fd)
            if os.fstat(fd).st_size != len(raw) or _read_all(fd, len(raw)) != raw:
                raise OSError(f"{path}: the written bytes do not read back")
        except BaseException:
            with contextlib.suppress(OSError):
                _write_all(fd, old + b"\n" * max(0, len(padded) - old_size))
                os.ftruncate(fd, old_size)
                os.fsync(fd)
            raise
    finally:
        os.close(fd)


def _replace(path: Path, data: str, mode: int) -> None:
    """In place when the file exists (it may be a bind mount), else created atomically."""
    if path.exists():
        _rewrite_in_place(path, data)
    else:
        _write_atomic(path, data, mode)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _fsync_dir(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _clear_intent(hub_dir: Path) -> None:
    """The intent record first (it is what makes the copies count), then the candidate copy."""
    for parts in (AUTH_INTENT, AUTH_NEXT):
        with contextlib.suppress(FileNotFoundError):
            _path(hub_dir, parts).unlink()
    with contextlib.suppress(OSError):
        _fsync_dir(_path(hub_dir, AUTH_INTENT).parent)


def rewrite_auth(hub_dir: Path, data: str) -> None:
    """auth.conf in place, under a durable intent record (see repair_auth).

    The previous text goes to AUTH_BACKUP and the new text to AUTH_NEXT, both synced, then the
    intent record with the SHA-256 of each is written and synced last, so its presence implies both
    copies are complete. It is removed once the new text reads back, or once a failed write has put
    the previous bytes back. Refuses while an earlier record is left: that write must be resolved at
    startup first, never stacked on (its pre-image would be lost)."""
    auth = hub_dir / "auth.conf"
    check_not_replaced(auth)
    intent = _path(hub_dir, AUTH_INTENT)
    if intent.exists() or intent.is_symlink():
        raise ConfigError(
            f"{intent} records an unfinished auth.conf write: restart the gateway to resolve it"
        )
    pre = auth.read_bytes()
    new = data.encode("utf-8")
    intent.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    _write_atomic(_path(hub_dir, AUTH_BACKUP), pre.decode("utf-8"), 0o600)
    _write_atomic(_path(hub_dir, AUTH_NEXT), data, 0o600)
    record = {"format": INTENT_FORMAT, "pre": _sha256(pre), "candidate": _sha256(new)}
    _write_atomic(intent, json.dumps(record, sort_keys=True) + "\n", 0o600)
    _fsync_dir(intent.parent)
    try:
        _rewrite_in_place(auth, data)
    except BaseException:
        # _rewrite_in_place put the previous bytes back unless that failed too; keep the record
        # (and so refuse further writes until a restart repairs) unless they are really back.
        with contextlib.suppress(OSError):
            if auth.read_bytes() == pre:
                _clear_intent(hub_dir)
        raise
    _clear_intent(hub_dir)


def _set_trusted(hub_dir: Path, name: str, public_key: str | None) -> None:
    path = hub_dir / "trusted_keys.toml"
    text = path.read_text("utf-8") if path.exists() else "# context-peer trusted keys (public).\n"
    lines = [ln for ln in text.splitlines() if not re.match(rf"{re.escape(name)}\s*=", ln)]
    if public_key:
        lines.append(f'{name} = "{public_key}"')
    new = "\n".join(lines) + "\n"
    tomllib.loads(new)  # never write a file the clients could not parse
    _replace(path, new, 0o644)


def _set_grant(hub_dir: Path, name: str, project: str | None, task_role: str | None) -> None:
    path = hub_dir / "roles.conf"
    header = [
        "# Work-queue grants for gen-auth.sh (not secret). One per line:",
        "#   worker NAME PROJECT ROLE | submitter NAME PROJECT | gateway NAME",
    ]
    lines = path.read_text("utf-8").splitlines() if path.exists() else header
    kept = [ln for ln in lines if ln.startswith("#") or not ln.split() or ln.split()[1:2] != [name]]
    if task_role and project:
        kept.append(f"worker {name} {project} {task_role}")
    if kept != lines or not path.exists():
        _replace(path, "\n".join(kept) + "\n", 0o644)


def read_identity(hub_dir: Path, name: str) -> Identity | None:
    path = hub_dir / ENROLLED_DIR / f"{check_agent(name)}.toml"
    try:
        data = tomllib.loads(path.read_text("utf-8"))
    except FileNotFoundError:
        return None
    return Identity(
        data["user"],
        data["kind"],
        data["password_hash"],
        data.get("public_key"),
        data["project"],
        data.get("task_role"),
    )


def check_identity(identity: Identity) -> Identity:
    check_agent(identity.name)
    if identity.kind not in ("agent", "observer"):
        raise ConfigError("an enrolled identity is an agent or an observer")
    if not _HASH_RE.fullmatch(identity.password_hash):
        raise ConfigError("not a bcrypt hash")
    if identity.kind == "agent" and not _PUBKEY_RE.fullmatch(identity.public_key or ""):
        raise ConfigError("an enrolled agent needs an ed25519 public key")
    if identity.kind == "observer" and (identity.public_key or identity.task_role):
        raise ConfigError("an observer has no signing key and no work-queue role")
    return identity


def read_auth(hub_dir: Path) -> str:
    """auth.conf, without the blank lines an interrupted in-place rewrite may leave at its end."""
    return (hub_dir / "auth.conf").read_text("utf-8").rstrip("\n") + "\n"


def _complete(text: str) -> bool:
    try:
        leaf.parse_auth(text)
        splice_in(text, "")
    except ConfigError:
        return False
    return True


def _only_newlines(data: bytes) -> bool:
    return data.strip(b"\n") == b""


def _same_text(current: bytes, text: bytes) -> bool:
    """CURRENT is TEXT, or TEXT plus the blank lines an interrupted in-place write leaves."""
    return current.startswith(text) and _only_newlines(current[len(text) :])


def _torn_between(current: bytes, pre: bytes, new: bytes) -> bool:
    """Whether CURRENT is a state an interrupted _rewrite_in_place of PRE into NEW (or its restore of
    PRE) can leave: every byte is PRE's or the padded NEW's at that offset, or, past PRE's end (a
    region the write extended), a blank line or a zero byte; and the length is between the two
    truncation points and the longest write."""
    padded = new + b"\n" * max(0, len(pre) - len(new))
    if not min(len(new), len(pre)) <= len(current) <= max(len(padded), len(pre)):
        return False
    for i, byte in enumerate(current):
        if i < len(pre) and byte == pre[i]:
            continue
        if i < len(padded) and byte == padded[i]:
            continue
        if i >= len(pre) and byte in (0x0A, 0x00):
            continue
        return False
    return True


def _refuse_repair(why: str) -> ConfigError:
    return ConfigError(
        f"{why}. The gateway restores nothing it cannot prove it left torn itself. Check auth.conf, then "
        "rerun gen-auth.sh as root (sudo ./gen-auth.sh ... with your usual options: it rewrites auth.conf "
        "and clears the gateway's write record in onboarding/), recreate the hub container and start the "
        "gateway again"
    )


def _read_intent(hub_dir: Path) -> tuple[dict[str, str], bytes, bytes] | None:
    """The intent record and the two copies it vouches for; None without a record. Raises when the
    record or a copy is not exactly what rewrite_auth wrote."""
    intent = _path(hub_dir, AUTH_INTENT)
    try:
        raw = intent.read_bytes()
    except FileNotFoundError:
        if intent.is_symlink():
            raise _refuse_repair(f"{intent} is a dangling symlink") from None
        return None
    try:
        record = json.loads(raw)
        ok = (
            isinstance(record, dict)
            and record.get("format") == INTENT_FORMAT
            and all(isinstance(record.get(k), str) and len(record[k]) == 64 for k in ("pre", "candidate"))
        )
    except ValueError:
        ok = False
    if not ok:
        raise _refuse_repair(f"{intent} is not a gateway write record")
    try:
        pre = _path(hub_dir, AUTH_BACKUP).read_bytes()
        new = _path(hub_dir, AUTH_NEXT).read_bytes()
    except FileNotFoundError:
        raise _refuse_repair(f"{intent} exists but a copy it vouches for is missing") from None
    if _sha256(pre) != record["pre"] or _sha256(new) != record["candidate"]:
        raise _refuse_repair(f"onboarding/auth.conf.prev or .next no longer match {intent}")
    return record, pre, new


def repair_auth(hub_dir: Path) -> bool:
    """Resolve an auth.conf write a crash interrupted; returns whether the previous text was put back.

    Only with an intent record whose two copies still match it (rewrite_auth):

    * auth.conf is the new text (possibly with trailing blank lines) or still the previous text: the
      write finished or never started; the record is cleared and nothing is changed (an interrupted
      enrollment's other files are then removed by uncommitted()/remove());
    * auth.conf is a torn mix of exactly those two texts: the previous text is written back in place
      (the hub was never reloaded with the torn file) and the record cleared;
    * anything else, or an incomplete auth.conf without a record: ConfigError. Someone else changed
      auth.conf (gen-auth.sh, which also clears the record, or an edit), and restoring an old copy
      could bring back users or grants the operator removed."""
    auth = hub_dir / "auth.conf"
    check_not_replaced(auth)
    found = _read_intent(hub_dir)
    if found is None:
        if _complete(read_auth(hub_dir)):
            return False
        raise _refuse_repair(
            "auth.conf is not as gen-auth.sh writes it, and no unfinished gateway write explains it"
        )
    _, pre, new = found
    current = auth.read_bytes()
    if _same_text(current, new) or _same_text(current, pre):
        _clear_intent(hub_dir)
        return False
    if not _torn_between(current, pre, new):
        raise _refuse_repair(
            "auth.conf changed after the gateway's interrupted write: it is neither the text before "
            "nor after that write, nor a mix of the two"
        )
    _rewrite_in_place(auth, pre.decode("utf-8"))
    _clear_intent(hub_dir)
    return True


def candidate_auth(hub_dir: Path, identity: Identity) -> str:
    """auth.conf as it will be with IDENTITY's user block (validated as gen-auth.sh output)."""
    check_identity(identity)
    text = read_auth(hub_dir)
    new_text = splice_in(splice_out(text, identity.name), render_block(identity, text))
    leaf.parse_auth(new_text)  # the result must still parse as gen-auth.sh output
    return new_text


def add(hub_dir: Path, identity: Identity, cert_pem: bytes, auth_text: str | None = None) -> None:
    """Stage every hub-side file of a new identity but its commit record: the certificate, the
    work-queue grant, the pinned key and the auth.conf user block. The caller reloads the hub,
    checks the user can log in, then calls commit(); on any failure it calls remove(identity=...)."""
    new_text = auth_text if auth_text is not None else candidate_auth(hub_dir, identity)
    for name in ("auth.conf", "roles.conf", "trusted_keys.toml"):
        check_not_replaced(hub_dir / name)
    _path(hub_dir, ENROLLED_CERTS).mkdir(mode=0o755, parents=True, exist_ok=True)
    _write_atomic(_path(hub_dir, ENROLLED_CERTS) / f"{identity.name}-cert.pem", cert_pem.decode(), 0o644)
    if identity.task_role:
        _set_grant(hub_dir, identity.name, identity.project, identity.task_role)
    if identity.public_key:
        _set_trusted(hub_dir, identity.name, identity.public_key)
    rewrite_auth(hub_dir, new_text)


def commit(hub_dir: Path, identity: Identity) -> None:
    """The commit record: from now on gen-auth.sh keeps this identity on every run."""
    check_identity(identity)
    (hub_dir / ENROLLED_DIR).mkdir(mode=0o700, parents=True, exist_ok=True)
    _write_atomic(hub_dir / ENROLLED_DIR / f"{identity.name}.toml", identity.toml(), 0o600)


def uncommitted(hub_dir: Path) -> list[str]:
    """Enrollments interrupted between add() and commit() (a crash): a gateway user block in
    auth.conf, or an issued certificate (the first file add() writes), without a commit record.
    They must be removed before the gateway serves again."""
    try:
        text = read_auth(hub_dir)
    except FileNotFoundError:
        text = ""
    names = re.findall(r"(?m)^    # enrolled by cpeer gateway: ([a-z0-9][a-z0-9_-]{0,63})$", text)
    certs = sorted(_path(hub_dir, ENROLLED_CERTS).glob("*-cert.pem"))
    names += [c.name[: -len("-cert.pem")] for c in certs]
    found = dict.fromkeys(n for n in names if not (hub_dir / ENROLLED_DIR / f"{n}.toml").exists())
    return list(found)


def remove(hub_dir: Path, name: str, identity: Identity | None = None) -> bool:
    """Undo add() and commit() (also used to revoke an enrollment). Returns whether anything was
    enrolled. The caller reloads the hub afterwards. The certificate stays valid for TLS until it
    expires (NATS has no revocation list), but without its hub user it logs in as nobody.

    With IDENTITY (the rollback of a failed enrollment) every file add() may have written is
    removed even without a commit record or an auth.conf block. Every step is tried; the first
    error is raised at the end."""
    check_agent(name)
    found = False
    errors: list[BaseException] = []
    text = read_auth(hub_dir)
    record = hub_dir / ENROLLED_DIR / f"{name}.toml"
    stored = read_identity(hub_dir, name)
    if stored is None and identity is None and _marker(name) not in text:
        return False  # not enrolled: identities of gen-auth.sh are never touched here
    known = stored or identity
    new_text = splice_out(text, name)
    if new_text != text:
        found = True
        try:
            rewrite_auth(hub_dir, new_text)
        except BaseException as exc:  # noqa: BLE001 - keep cleaning, re-raised below
            errors.append(exc)
    steps: list[tuple[bool, Callable[[], None]]] = [
        (bool(known and known.public_key), lambda: _set_trusted(hub_dir, name, None)),
        (bool(known and known.task_role), lambda: _set_grant(hub_dir, name, None, None)),
        (record.exists(), record.unlink),
    ]
    for wanted, step in steps:
        if not wanted:
            continue
        found = True
        try:
            step()
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)
    cert = _path(hub_dir, ENROLLED_CERTS) / f"{name}-cert.pem"
    if cert.exists():
        found = True
        try:
            if stored is None:
                cert.unlink()  # never committed: nothing to keep for the audit
            else:
                cert.rename(cert.with_name(f"{name}-cert.pem.revoked"))
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)
    if errors:
        raise errors[0]
    return found
