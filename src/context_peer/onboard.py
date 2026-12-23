"""Agent side of the onboarding gateway: ``cpeer onboard URL --invite TOKEN`` (docs/onboarding.md).

Deterministic, standard library HTTP only. The flow:

1. Fetch ``/ca.pem`` without trusting anything yet, and pin it only if its SHA-256 equals the
   fingerprint in the invite (or ``--ca-fingerprint``): no trust on first use. Every later request,
   and the invite itself, goes over TLS verified against that CA and the URL's host name.
2. Read the descriptor (hub URL, protocol version).
3. Generate the Ed25519 signing key, an EC P-256 TLS key with its CSR, and a hub password, here.
   Only the public key, the CSR and the password (stored by the hub as a bcrypt hash) are sent.
4. Enroll, check the install document exactly like an onboarding bundle (bundle.from_files), and
   install it with the same code as ``cpeer init --bundle``.
5. Connect (the hub applies the new user within seconds), publish presence, read the project's
   context and environment, and list the open tasks and live claims for the role.
"""

from __future__ import annotations

import asyncio
import http.client
import json
import secrets
import ssl
import string
from dataclasses import dataclass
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

MAX_RESPONSE_BYTES = 512 * 1024
HTTP_TIMEOUT = 30.0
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
    conn = http.client.HTTPSConnection(target.host, target.port, context=ctx, timeout=HTTP_TIMEOUT)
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


def enroll(url: str, invite: str, ca_fingerprint: str | None = None) -> Enrolled:
    """Steps 1-4 up to a verified Bundle (nothing written yet)."""
    from .gateway import INSTALL_DOCUMENT, INSTALL_FORMAT, INSTALL_VERSION, PROTOCOL_VERSION

    target = parse_url(url)
    token = invites.Token.parse(invite)
    pin = token.ca_fingerprint
    if ca_fingerprint is not None and invites.normalize_fingerprint(ca_fingerprint) != pin:
        raise CpeerError("--ca-fingerprint does not match the fingerprint in the invite")
    ca_pem = fetch_pinned_ca(target, pin)
    ctx = verified_context(ca_pem)
    status, raw = _request(target, ctx, "GET", "/.well-known/context-peer")
    if status != 200:
        raise CpeerError(f"the gateway did not serve its descriptor (HTTP {status})")
    desc = _json(status, raw, "descriptor")
    if desc.get("service") != "context-peer" or desc.get("protocol_version") != PROTOCOL_VERSION:
        raise CpeerError("the gateway speaks another protocol version; upgrade cpeer")
    observer = token.role == "observer"
    keys = generate_keys(token.agent, observer)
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
    if status != 201:
        reason = {
            403: "the invite was refused (used, expired, revoked or not for this agent)",
            429: "rate limited",
        }
        detail = reason.get(status, "")
        raise CpeerError(f"enrollment failed (HTTP {status}{': ' + detail if detail else ''})")
    doc = _json(status, raw, "install document")
    if any(True for _ in Draft202012Validator(INSTALL_DOCUMENT).iter_errors(doc)):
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
        bundle.CA: ca_pem,
        bundle.CERT: doc["files"][bundle.CERT].encode(),
        bundle.KEY: keys.tls_key_pem,
    }
    found = bundle.from_files(
        token.agent, doc["server"], token.project, files, role=OBSERVER if observer else None
    )
    return Enrolled(found, doc["task_role"], doc["repo"], desc)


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
