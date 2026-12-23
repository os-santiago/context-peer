"""Agent side of the onboarding gateway: ``cpeer onboard URL --invite TOKEN`` (docs/onboarding.md).

Deterministic, standard library HTTP only. The flow:

1. Fetch ``/ca.pem`` without trusting anything yet, and pin it only if its SHA-256 equals the
   fingerprint in the invite (or ``--ca-fingerprint``): no trust on first use. Every later request,
   and the invite itself, goes over TLS verified against that CA and the URL's host name.
2. Read the descriptor (hub URL, protocol version).
3. Generate the Ed25519 signing key, an EC P-256 TLS key with its CSR, and a hub password, here.
   Only the public key, the CSR and the password (stored by the hub as a bcrypt hash) are sent.
   They are kept (mode 600) in ``STATE_DIR/onboarding/INVITE_ID.json`` before the request, and the
   install document after it, so a failed local install is retried by running the same command
   again (the invite is single use). The file is deleted once the install succeeded.
4. Enroll, check the install document exactly like an onboarding bundle (bundle.from_files), and
   install it with the same code as ``cpeer init --bundle``.
5. Connect (the hub applies the new user within seconds), publish presence, read the project's
   context and environment, and list the open tasks and live claims for the role.
"""

from __future__ import annotations

import asyncio
import contextlib
import http.client
import json
import os
import secrets
import ssl
import string
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from jsonschema import Draft202012Validator

from . import bundle, invites, signing
from .config import OBSERVER, Config, load, write
from .envelope import loads_strict
from .errors import ConfigError, CpeerError, NotFoundError, ValidationError
from .state import default_state_dir

MAX_RESPONSE_BYTES = 512 * 1024
HTTP_TIMEOUT = 30.0
ENROLL_TIMEOUT = 120.0  # POST /enrollments: the gateway reloads the hub and confirms the login first
# Settings an onboarding sets itself: inherited from the environment, they would change or break the
# installed connection (e.g. CPEER_ROLE=observer on a worker, CPEER_HUB_DOMAIN on a direct hub).
REFUSED_ENV = (
    "CPEER_SERVER",
    "CPEER_AGENT",
    "CPEER_CREDENTIALS",
    "CPEER_TLS_CA",
    "CPEER_TLS_CERT",
    "CPEER_TLS_KEY",
    "CPEER_ROLE",
    "CPEER_HUB_DOMAIN",
    "CPEER_TASK_ROLE",
)


def check_environment() -> None:
    """Refuse before the invite is spent when the environment would alter the installed config."""
    for var in REFUSED_ENV:
        if os.environ.get(var):
            raise CpeerError(f"onboarding sets the connection: unset {var} in this environment first")


CONNECT_ATTEMPTS = 12
_PASSWORD_ALPHABET = string.ascii_letters + string.digits


@dataclass(frozen=True)
class Target:
    host: str
    port: int

    @property
    def url(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"https://{host}:{self.port}"


def parse_url(url: str) -> Target:
    parts = urlsplit(url.strip())
    bad = ConfigError("the onboarding URL must look like https://HOST:4223 (no path, query or credentials)")
    if parts.scheme != "https" or not parts.hostname or "@" in parts.netloc:
        raise bad
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        raise bad
    try:
        port = parts.port or 443
    except ValueError:
        raise bad from None
    return Target(parts.hostname, port)


def _request(
    target: Target, ctx: ssl.SSLContext, method: str, path: str, body: dict[str, Any] | None = None
) -> tuple[int, bytes]:
    """One request, no redirects followed, the response size bounded."""
    timeout = ENROLL_TIMEOUT if method == "POST" else HTTP_TIMEOUT
    conn = http.client.HTTPSConnection(target.host, target.port, context=ctx, timeout=timeout)
    try:
        data = json.dumps(body).encode() if body is not None else None
        headers = {"Accept": "application/json", "User-Agent": "context-peer-onboard"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        conn.request(method, path, body=data, headers=headers)
        resp = conn.getresponse()
        raw = resp.read(MAX_RESPONSE_BYTES + 1)
        if len(raw) > MAX_RESPONSE_BYTES:
            raise CpeerError(f"the gateway's answer to {path} is too large")
        return resp.status, raw
    except ssl.SSLCertVerificationError as exc:
        raise CpeerError(
            f"the gateway's certificate does not verify against the pinned CA for {target.host} "
            f"({exc.verify_message}); refusing to continue"
        ) from None
    except (OSError, http.client.HTTPException) as exc:
        raise CpeerError(f"cannot reach the gateway at {target.url}: {type(exc).__name__}") from None
    finally:
        conn.close()


def fetch_pinned_ca(target: Target, fingerprint_hex: str) -> bytes:
    """The gateway's CA, accepted only if its SHA-256 matches the pin. This one request is made
    without verification on purpose (the fingerprint check is what authenticates the answer), and
    nothing secret is sent in it."""
    insecure = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    insecure.check_hostname = False
    insecure.verify_mode = ssl.CERT_NONE
    status, raw = _request(target, insecure, "GET", "/ca.pem")
    if status != 200:
        raise CpeerError(f"the gateway did not serve its CA (HTTP {status})")
    try:
        cert = x509.load_pem_x509_certificate(raw)
    except ValueError:
        raise CpeerError("the gateway's /ca.pem is not a PEM certificate") from None
    if cert.fingerprint(hashes.SHA256()).hex() != fingerprint_hex:
        raise CpeerError(
            "the gateway's CA does not match the fingerprint in the invite: refusing to send the invite. "
            "Check the URL, and the fingerprint with the operator"
        )
    pem = cert.public_bytes(serialization.Encoding.PEM)
    return pem


def verified_context(ca_pem: bytes) -> ssl.SSLContext:
    ctx = ssl.create_default_context(cadata=ca_pem.decode())
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def _json(status: int, raw: bytes, what: str) -> dict[str, Any]:
    try:
        doc = loads_strict(raw)
    except ValidationError:
        raise CpeerError(f"the gateway's {what} is not JSON") from None
    if not isinstance(doc, dict):
        raise CpeerError(f"the gateway's {what} is not a JSON object")
    return doc


@dataclass
class Keys:
    """Private material generated here. repr() never shows it."""

    seed: str | None
    public_key: str | None
    tls_key_pem: bytes
    csr_pem: str
    password: str

    def __repr__(self) -> str:
        return "Keys(<private>)"


def generate_keys(agent: str, observer: bool) -> Keys:
    seed = public = None
    if not observer:
        signer, seed = signing.Signer.generate(agent)
        public = signer.public_key_line()
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, agent)]))
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    password = "".join(secrets.choice(_PASSWORD_ALPHABET) for _ in range(48))
    return Keys(seed, public, key_pem, csr.public_bytes(serialization.Encoding.PEM).decode(), password)


# -- pending enrollments (retry without losing a spent invite) ---------------------------------------


def pending_path(invite_id: str, state_dir: Path | None = None) -> Path:
    if not invites._ID_RE.fullmatch(invite_id):  # noqa: SLF001 - same check as the token parser
        raise ConfigError("malformed invite id")
    return (state_dir or default_state_dir()) / "onboarding" / f"{invite_id}.json"


def _save_pending(path: Path, record: dict[str, Any]) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(6)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(record, fh)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise


def _load_pending(
    path: Path, token: invites.Token
) -> tuple[Keys, dict[str, Any] | None, dict[str, Any] | None, bool]:
    try:
        record = loads_strict(path.read_bytes())
        if not isinstance(record, dict) or record.get("agent") != token.agent:
            raise ValueError
        keys = Keys(**record["keys"])
        keys.tls_key_pem = (
            keys.tls_key_pem.encode() if isinstance(keys.tls_key_pem, str) else keys.tls_key_pem
        )
        return keys, record.get("document"), record.get("descriptor"), bool(record.get("posted"))
    except (OSError, ValueError, KeyError, TypeError, ValidationError):
        raise CpeerError(f"{path} (a pending enrollment) is unreadable; move it away to start over") from None


def _pending_record(
    token: invites.Token, keys: Keys, document: Any = None, desc: Any = None, posted: bool = False
) -> dict[str, Any]:
    raw = asdict(keys)
    raw["tls_key_pem"] = keys.tls_key_pem.decode()
    return {"agent": token.agent, "keys": raw, "document": document, "descriptor": desc, "posted": posted}


def _credentials_toml(agent: str, keys: Keys) -> bytes:
    text = f'user = "{agent}"\npassword = "{keys.password}"\n'
    if keys.seed:
        text += f'signing_key = "{keys.seed}"\n'
    return text.encode()


@dataclass
class Enrolled:
    bundle: bundle.Bundle
    task_role: str | None
    repo: str | None
    descriptor: dict[str, Any]
    pending: Path | None = None


def enroll(
    url: str, invite: str, ca_fingerprint: str | None = None, state_dir: Path | None = None
) -> Enrolled:
    """Steps 1-4 up to a verified Bundle. Writes only the pending enrollment (keys, then the
    install document); a retry with the same invite resumes from it."""
    from .gateway import PROTOCOL_VERSION

    target = parse_url(url)
    token = invites.Token.parse(invite)
    pin = token.ca_fingerprint
    if ca_fingerprint is not None and invites.normalize_fingerprint(ca_fingerprint) != pin:
        raise CpeerError("--ca-fingerprint does not match the fingerprint in the invite")
    pending = pending_path(token.invite_id, state_dir)
    keys = doc = desc = None
    posted = False
    if pending.exists():
        keys, doc, desc, posted = _load_pending(pending, token)
    if doc is not None and desc is not None:  # enrolled before: install from what was kept
        return _enrolled(token, keys, doc, desc, pending)  # type: ignore[arg-type]
    ca_pem = fetch_pinned_ca(target, pin)
    ctx = verified_context(ca_pem)
    status, raw = _request(target, ctx, "GET", "/.well-known/context-peer")
    if status != 200:
        raise CpeerError(f"the gateway did not serve its descriptor (HTTP {status})")
    desc = _json(status, raw, "descriptor")
    if desc.get("service") != "context-peer" or desc.get("protocol_version") != PROTOCOL_VERSION:
        raise CpeerError("the gateway speaks another protocol version; upgrade cpeer")
    observer = token.role == "observer"
    if keys is None:
        keys = generate_keys(token.agent, observer)
    # Before the invite is spent. "posted": from now on the outcome may be unknown to us.
    _save_pending(pending, _pending_record(token, keys, posted=True))
    request = {
        "invite": invite.strip(),
        "agent": token.agent,
        "role": token.role,
        "project": token.project,
        "csr": keys.csr_pem,
        "password": keys.password,
    }
    if keys.public_key:
        request["signing_key"] = keys.public_key
    status, raw = _request(target, ctx, "POST", "/enrollments", request)
    if status == 403 and posted:
        # An earlier attempt with these keys got no answer: the gateway may have enrolled them and
        # the refusal may only mean the invite is spent. Keep the keys for the operator.
        raise CpeerError(
            f"enrollment refused (HTTP 403) after an earlier attempt got no answer: the gateway may have "
            f"enrolled '{token.agent}' without this machine receiving its certificate. Ask the operator "
            f"to check 'cpeer admin enrollments list', revoke it if needed and issue a new invite. "
            f"The keys of that attempt are kept in {pending}"
        )
    definitive = status == 500 or (status < 500 and status not in (201, 429))
    if definitive:
        # Refused, or failed and rolled back (the invite is spent either way): the keys are useless.
        with contextlib.suppress(OSError):
            pending.unlink()
    if status != 201:
        reason = {
            403: "the invite was refused (used, expired, revoked or not for this agent)",
            429: "rate limited",
        }
        detail = reason.get(status, "")
        raise CpeerError(f"enrollment failed (HTTP {status}{': ' + detail if detail else ''})")
    doc = _json(status, raw, "install document")
    enrolled = _enrolled(token, keys, doc, desc, pending)
    _save_pending(pending, _pending_record(token, keys, doc, desc))  # install can now be retried
    return enrolled


def _enrolled(
    token: invites.Token, keys: Keys, doc: dict[str, Any], desc: dict[str, Any], pending: Path | None
) -> Enrolled:
    """Check an install document like an onboarding bundle."""
    from .gateway import INSTALL_DOCUMENT, INSTALL_FORMAT, INSTALL_VERSION

    pin = token.ca_fingerprint
    observer = token.role == "observer"
    if not isinstance(doc, dict) or any(
        True for _ in Draft202012Validator(INSTALL_DOCUMENT).iter_errors(doc)
    ):
        raise CpeerError("the gateway's install document is malformed")
    if doc["format"] != INSTALL_FORMAT or doc["version"] != INSTALL_VERSION:
        raise CpeerError("unknown install document version; upgrade cpeer")
    if (doc["agent"], doc["role"], doc["project"]) != (token.agent, token.role, token.project):
        raise CpeerError("the install document is not for this invite")
    try:
        doc_ca = x509.load_pem_x509_certificate(doc["files"][bundle.CA].encode())
    except ValueError:
        raise CpeerError("the install document's CA is not a PEM certificate") from None
    if doc_ca.fingerprint(hashes.SHA256()).hex() != pin:
        raise CpeerError("the install document carries another CA than the pinned one")
    if doc["repo"] is not None:
        invites.check_repo(doc["repo"])
    files = {
        bundle.CREDENTIALS: _credentials_toml(token.agent, keys),
        bundle.TRUSTED: doc["files"][bundle.TRUSTED].encode(),
        bundle.CA: doc_ca.public_bytes(serialization.Encoding.PEM),
        bundle.CERT: doc["files"][bundle.CERT].encode(),
        bundle.KEY: keys.tls_key_pem,
    }
    found = bundle.from_files(
        token.agent, doc["server"], token.project, files, role=OBSERVER if observer else None
    )
    return Enrolled(found, doc["task_role"], doc["repo"], desc, pending)


def install(enrolled: Enrolled, config_path: Path, force: bool = False) -> tuple[Config, list[str]]:
    """Install like ``cpeer init --bundle`` and write the config. Returns (config, notes)."""
    found = enrolled.bundle
    settings: dict[str, Any] = dict(bundle.settings_for(found, config_path.parent))
    if enrolled.task_role:
        settings["task_role"] = enrolled.task_role
    if enrolled.repo:
        settings["issue_repos"] = {found.project: enrolled.repo}
    cfg = load(config_path, settings, drop_from_file=(*bundle.CONNECTION_SETTINGS, "hub_domain", "task_role"))
    notes: list[str] = []
    bundle.install(found, config_path.parent, force=force, report=notes)
    write(cfg, config_path)
    if not found.observer:
        # The local floor of a new identity starts now (near its enrollment), not at its first
        # connection: messages sent to it meanwhile stay acceptable. An existing floor is kept.
        from .client import CLOCK_SKEW_SECONDS
        from .state import LocalState

        retention = cfg.max_message_age_days * 86400 + 2 * CLOCK_SKEW_SECONDS
        LocalState(cfg.require_agent(), retention_seconds=retention, skew_seconds=CLOCK_SKEW_SECONDS).close()
    if enrolled.pending is not None:  # installed: the keys live in the installed files now
        with contextlib.suppress(OSError):
            enrolled.pending.unlink()
    return cfg, notes


async def after_install(cfg: Config, attempts: int = CONNECT_ATTEMPTS) -> dict[str, Any]:
    """Connect (retrying while the hub applies the reload), publish presence, read the project's
    context and environment, and list the role's open tasks and the live claims."""
    from . import tasks
    from .claims import Claims
    from .client import Peer
    from .textsafe import neutralize_obj

    project = cfg.resolve_project(None)
    delay = 0.5
    for attempt in range(attempts):
        peer = Peer(cfg)
        try:
            await peer.connect()
            break
        except CpeerError:
            await peer.close()
            if attempt + 1 == attempts:
                raise
            await asyncio.sleep(delay)
            delay = min(delay * 2, 3.0)
    try:
        summary: dict[str, Any] = {"agent": cfg.agent, "project": project, "server": cfg.server}
        if not cfg.observer:
            await peer.presence_set("idle", "onboarded", project)
            summary["presence"] = "idle"
            summary["inbox"] = await peer.inbox_status()
        for key in ("context", "environment"):
            try:
                value, rev = await peer.ctx_get(project, key)
                summary[key] = {"revision": rev, "value": value}
            except NotFoundError:
                summary[key] = None
        if cfg.task_role:
            try:
                summary["tasks"] = await tasks.next_tasks(peer, project, cfg.task_role)
            except ConfigError as exc:  # no work queue for the project (yet)
                summary["tasks"] = None
                summary["tasks_note"] = str(exc)
        try:
            summary["claims"] = await Claims(peer).list_live(project)
        except ConfigError:
            summary["claims"] = []
        summary["rejected"] = peer.rejected_summary()
        return neutralize_obj(summary)
    finally:
        await peer.close()
