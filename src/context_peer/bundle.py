"""Onboarding bundles: one file per agent with everything its client needs.

The operator runs ``cpeer admin bundle AGENT`` in the hub directory (after gen-auth.sh and
gen-tls.sh) and moves the single mode-600 tarball to the agent's machine over a secure channel. The
agent runs ``cpeer init --bundle FILE``, which checks the bundle and installs each file with the
right mode next to its config.

Nothing here prints secret material. Installation never extracts paths from the archive: only a
fixed set of member names is accepted, each read into memory with a size limit, checked against the
manifest digests, and written under names chosen by the client.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import secrets
import stat
import tarfile
import time
import tomllib
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization

from . import signing, tlsinfo
from .config import OBSERVER, load_credentials
from .envelope import check_agent, check_token
from .errors import ConfigError

FORMAT = "context-peer-bundle"
VERSION = 1
MAX_MEMBER_BYTES = 256 * 1024
MAX_MEMBERS = 16
MAX_BUNDLE_BYTES = 1024 * 1024
CREDENTIALS = "credentials.toml"
TRUSTED = "trusted_keys.toml"
CA, CERT, KEY = "ca.pem", "client-cert.pem", "client-key.pem"
MANIFEST, README = "manifest.json", "README.txt"
TLS_FILES = (CA, CERT, KEY)
SECRET_FILES = (CREDENTIALS, KEY)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _read(path: Path, what: str) -> bytes:
    try:
        return path.read_bytes()
    except FileNotFoundError:
        raise ConfigError(f"{what} not found: {path}") from None
    except OSError as exc:
        raise ConfigError(f"{what} {path} cannot be read ({exc.strerror})") from None


def _check_server(server: str, tls: bool) -> str:
    if "@" in server or any(c.isspace() for c in server):
        raise ConfigError("the server URL must be plain, e.g. tls://192.168.1.10:4222")
    scheme = server.split("://", 1)[0] if "://" in server else ""
    if tls and scheme != "tls":
        raise ConfigError(f"a bundle with TLS files needs a tls:// server URL (got {server})")
    if not tls and scheme not in ("nats", "tls"):
        raise ConfigError(f"the server URL must start with nats:// or tls:// (got {server})")
    return server


def _check_consistency(agent: str, files: dict[str, bytes], where: str, observer: bool = False) -> None:
    """The pieces must belong together: credentials for this agent, its public key pinned in the
    trusted keys, and a client certificate for this agent issued by the bundled CA. An observer
    has no signing key and must not be pinned (it never signs; the trusted keys are there to verify
    what the agents signed)."""
    try:
        creds = tomllib.loads(files[CREDENTIALS].decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError):
        raise ConfigError(f"{where}: the credentials file is not valid TOML") from None
    if creds.get("user") != agent:
        raise ConfigError(f"{where}: the credentials file is not for '{agent}'")
    seed = creds.get("signing_key")
    try:
        trusted = tomllib.loads(files[TRUSTED].decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError):
        raise ConfigError(f"{where}: trusted_keys.toml is not valid TOML") from None
    if observer:
        if seed is not None:
            raise ConfigError(f"{where}: an observer's credentials must not hold a signing_key")
        if agent in trusted:
            raise ConfigError(f"{where}: trusted_keys.toml pins a key for observer '{agent}'")
    elif not isinstance(seed, str) or not seed:
        raise ConfigError(f"{where}: the credentials file has no signing_key (re-run gen-auth.sh)")
    elif trusted.get(agent) != signing.Signer.from_seed(agent, seed).public_key_line():
        raise ConfigError(
            f"{where}: trusted_keys.toml does not pin the signing key of '{agent}' "
            "(stale file? re-run gen-auth.sh)"
        )
    if CA not in files:
        return
    try:
        ca = x509.load_pem_x509_certificate(files[CA])
        cert = x509.load_pem_x509_certificate(files[CERT])
        key = serialization.load_pem_private_key(files[KEY], password=None)
    except (ValueError, TypeError):
        raise ConfigError(f"{where}: the CA, client certificate or key is not valid PEM") from None
    try:
        cert.verify_directly_issued_by(ca)
    except (InvalidSignature, ValueError, TypeError) as exc:
        raise ConfigError(f"{where}: the client certificate was not issued by the bundled CA") from exc
    pub = serialization.PublicFormat.SubjectPublicKeyInfo
    enc = serialization.Encoding.DER
    if key.public_key().public_bytes(enc, pub) != cert.public_key().public_bytes(enc, pub):
        raise ConfigError(f"{where}: the client key does not match the client certificate")
    names = [a.value for a in cert.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)]
    if names != [agent]:
        raise ConfigError(f"{where}: the client certificate is not for '{agent}'")


def _readme(
    agent: str, server: str, project: str | None, tls: bool, filename: str, observer: bool = False
) -> str:
    line = f"cpeer init --bundle {filename}"
    who = f"observer '{agent}' (read-only)" if observer else f"agent '{agent}'"
    secrets = "hub password" if observer else "hub password, its signing key"
    return (
        f"context-peer onboarding bundle for {who}\n"
        f"Hub: {server}\n\n"
        f"This file contains the {secrets}"
        f"{' and its TLS client key' if tls else ''}.\n"
        "Keep it private (mode 600) and delete it once installed.\n\n"
        "Install (Python 3.11+ client, e.g. pipx install context-peer):\n\n"
        f"    {line}\n\n"
        "It installs the files next to the client config (~/.config/context-peer by default), with\n"
        "private files mode 600, writes the config and checks the connection. Options:\n"
        "--config PATH for another config file, --no-connect to skip the check, --project P for the\n"
        "default project, --force to replace different files installed earlier.\n\n"
        "Keep the files in a POSIX filesystem (on WSL2: under ~, never /mnt/c).\n"
    )


@dataclass(frozen=True)
class Created:
    """A written bundle and the values to confirm out of band, computed from the bytes written."""

    path: Path
    sha256: str
    ca_fingerprint: str | None


def create(*args, **kwargs) -> Path:
    """Write a bundle; returns its path (see create_bundle for the out-of-band values)."""
    return create_bundle(*args, **kwargs).path


def create_bundle(
    agent: str,
    server: str,
    hub_dir: Path,
    output: Path | None = None,
    project: str | None = None,
    credentials: Path | None = None,
    tls: bool = True,
    observer: bool = False,
) -> Created:
    """Write AGENT.cpeer-bundle.tar (mode 600, never overwriting). ``observer`` bundles a read-only
    identity from observers/AGENT.toml (gen-auth.sh --observer): no signing key."""
    check_agent(agent)
    if project:
        check_token(project, "project")
    _check_server(server, tls)
    cred_path = credentials or hub_dir / ("observers" if observer else "secrets") / f"{agent}.toml"
    load_credentials(str(cred_path))  # exists, mode 600, parses
    files = {
        CREDENTIALS: _read(cred_path, "credentials file"),
        TRUSTED: _read(hub_dir / TRUSTED, "trusted keys"),
    }
    if tls:
        cert_path = hub_dir / "pki" / "clients" / f"{agent}-cert.pem"
        key_path = hub_dir / "pki" / "clients" / f"{agent}-key.pem"
        tlsinfo.check_private_key(str(key_path))
        files[CA] = _read(hub_dir / "tls" / CA, "CA certificate (run gen-tls.sh)")
        files[CERT] = _read(cert_path, f"client certificate (run gen-tls.sh {agent})")
        files[KEY] = _read(key_path, "client key")
        for name, what in ((CA, "CA certificate"), (CERT, "client certificate")):
            info = tlsinfo.read_cert(str(hub_dir / "tls" / CA if name == CA else cert_path), what)
            if problem := info.problem():
                raise ConfigError(f"the {what} {problem}; run gen-tls.sh to renew it")
    _check_consistency(agent, files, "bundle", observer)
    output = output or Path(f"{agent}.cpeer-bundle.tar")
    manifest = {
        "format": FORMAT,
        "version": VERSION,
        "agent": agent,
        "server": server,
        "project": project,
        "files": {name: _sha256(data) for name, data in files.items()},
    }
    if observer:
        # Only observer bundles carry a role. A client without observer support refuses them (no
        # signing key), rather than configuring an identity that can neither sign nor publish.
        manifest["role"] = OBSERVER
    members = {
        MANIFEST: json.dumps(manifest, indent=2, sort_keys=True).encode() + b"\n",
        README: _readme(agent, server, project, tls, output.name, observer).encode(),
        **files,
    }
    # Build the archive in memory, so the digest printed for out-of-band comparison is the digest of
    # exactly the bytes written, never of a later re-read of the file.
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mtime = int(time.time())
            info.mode = 0o600 if name in SECRET_FILES else 0o644
            tar.addfile(info, io.BytesIO(data))
    raw = buf.getvalue()
    try:
        fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        raise ConfigError(f"{output} already exists; move it away first") from None
    with os.fdopen(fd, "wb") as fh:
        fh.write(raw)
        fh.flush()
        os.fsync(fh.fileno())
    return Created(output, _sha256(raw), ca_fingerprint(files[CA]) if CA in files else None)


@dataclass(frozen=True)
class Bundle:
    agent: str
    server: str
    project: str | None
    files: dict[str, bytes]
    sha256: str  # of the exact bytes that were parsed (and will be installed)
    role: str | None = None  # None (signing agent) or "observer"

    @property
    def observer(self) -> bool:
        return self.role == OBSERVER

    @property
    def tls(self) -> bool:
        return CA in self.files

    @property
    def pinned(self) -> list[str]:
        """Identities whose keys the bundled trusted_keys.toml pins (shown before installing)."""
        return sorted(tomllib.loads(self.files[TRUSTED].decode("utf-8")))


def read(path: Path) -> tuple[Bundle, list[str]]:
    """Parse and verify a bundle. Returns (bundle, warnings)."""
    warnings = []
    # Read the whole (small) file into memory first and parse it from there: tarfile sizes its reads
    # by the lengths declared in headers (a PAX header can claim gigabytes), and reads from a
    # BytesIO never allocate more than the bytes that are really there.
    try:
        with path.open("rb") as fh:
            st = os.fstat(fh.fileno())
            mode = st.st_mode
            # Size first, then read exactly that (plus one byte to notice growth), so the buffer
            # matches the file rather than the cap.
            raw = fh.read(st.st_size + 1) if st.st_size <= MAX_BUNDLE_BYTES else None
    except OSError as exc:
        raise ConfigError(f"bundle {path} cannot be read ({exc.strerror})") from None
    if raw is None or len(raw) > MAX_BUNDLE_BYTES:
        raise ConfigError(f"bundle {path} is larger than {MAX_BUNDLE_BYTES} bytes; not a bundle")
    if mode & (stat.S_IRWXG | stat.S_IRWXO):
        warnings.append(f"bundle {path} is readable by group/others; delete it after installing")
    allowed = {MANIFEST, README, CREDENTIALS, TRUSTED, *TLS_FILES}
    members: dict[str, bytes] = {}
    try:
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as tar:
            for count, info in enumerate(tar, start=1):
                if count > MAX_MEMBERS:
                    raise ConfigError(f"bundle {path} has too many entries")
                if info.name not in allowed or info.name in members:
                    raise ConfigError(f"bundle {path} has an unexpected entry: {info.name!r}")
                if not info.isreg() or info.size > MAX_MEMBER_BYTES:
                    raise ConfigError(f"bundle {path}: {info.name} is not a small regular file")
                fh = tar.extractfile(info)
                members[info.name] = fh.read(MAX_MEMBER_BYTES + 1) if fh else b""
    except (tarfile.TarError, OSError) as exc:
        raise ConfigError(f"bundle {path} is not a readable tar file ({exc})") from None
    try:
        manifest = json.loads(members.get(MANIFEST, b"").decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ConfigError(f"bundle {path} has no valid manifest") from None
    if (
        not isinstance(manifest, dict)
        or manifest.get("format") != FORMAT
        or manifest.get("version") != VERSION
    ):
        raise ConfigError(f"bundle {path} is not a context-peer bundle of version {VERSION}")
    agent, server, project = manifest.get("agent"), manifest.get("server"), manifest.get("project")
    listed = manifest.get("files")
    if not isinstance(agent, str) or not isinstance(server, str) or not isinstance(listed, dict):
        raise ConfigError(f"bundle {path} has an incomplete manifest")
    check_agent(agent)
    role = manifest.get("role")
    if role not in (None, OBSERVER):
        raise ConfigError(f"bundle {path}: unknown role {role!r}")
    if project is not None:
        if not isinstance(project, str):
            raise ConfigError(f"bundle {path}: invalid project")
        check_token(project, "project")
    files = {name: data for name, data in members.items() if name not in (MANIFEST, README)}
    if set(listed) != set(files):
        raise ConfigError(f"bundle {path}: the files do not match the manifest")
    for name, data in files.items():
        if listed[name] != _sha256(data):
            raise ConfigError(f"bundle {path}: {name} does not match its digest in the manifest")
    if not {CREDENTIALS, TRUSTED} <= set(files):
        raise ConfigError(f"bundle {path} lacks the credentials or the trusted keys")
    return from_files(agent, server, project, files, role, f"bundle {path}", _sha256(raw)), warnings


def from_files(
    agent: str,
    server: str,
    project: str | None,
    files: dict[str, bytes],
    role: str | None = None,
    where: str = "enrollment",
    sha256: str | None = None,
) -> Bundle:
    """A verified Bundle from its pieces: the checks of read() after the archive is parsed. Also
    used by ``cpeer onboard``, which assembles the same files from the gateway's install document
    and the keys it generated locally."""
    check_agent(agent)
    if role not in (None, OBSERVER):
        raise ConfigError(f"{where}: unknown role {role!r}")
    if project is not None:
        check_token(project, "project")
    if not {CREDENTIALS, TRUSTED} <= set(files):
        raise ConfigError(f"{where} lacks the credentials or the trusted keys")
    if set(files) - {CREDENTIALS, TRUSTED, *TLS_FILES}:
        raise ConfigError(f"{where} has unexpected files")
    present = [n for n in TLS_FILES if n in files]
    if present and len(present) != len(TLS_FILES):
        raise ConfigError(f"{where} has only part of the TLS files")
    _check_server(server, tls=bool(present))
    _check_consistency(agent, files, where, observer=role == OBSERVER)
    digest = sha256 or _sha256(b"".join(_sha256(files[n]).encode() for n in sorted(files)))
    return Bundle(agent, server, project, files, digest, role)


CONNECTION_SETTINGS = (
    "server",
    "agent",
    "role",
    "credentials",
    "trusted_keys",
    "tls_ca",
    "tls_cert",
    "tls_key",
)


def _targets(bundle: Bundle) -> dict[str, tuple[str, int]]:
    a = bundle.agent
    targets = {CREDENTIALS: (f"{a}-credentials.toml", 0o600), TRUSTED: ("trusted_keys.toml", 0o644)}
    if bundle.tls:
        targets.update({CA: ("ca.pem", 0o644), CERT: (f"{a}-cert.pem", 0o644), KEY: (f"{a}-key.pem", 0o600)})
    return targets


def settings_for(bundle: Bundle, directory: Path) -> dict[str, str]:
    """Config settings pointing at where install() puts the files, as absolute paths. A bundle
    defines the whole connection: every key in CONNECTION_SETTINGS comes from it, so settings of
    an earlier config (for example TLS paths when the new bundle has none) must not be kept."""
    directory = directory.expanduser().absolute()
    targets = _targets(bundle)
    settings = {
        "agent": bundle.agent,
        "server": bundle.server,
        "credentials": str(directory / targets[CREDENTIALS][0]),
        "trusted_keys": str(directory / targets[TRUSTED][0]),
    }
    if bundle.project:
        settings["project"] = bundle.project
    if bundle.observer:
        settings["role"] = OBSERVER
    if bundle.tls:
        settings.update(
            {
                k: str(directory / targets[n][0])
                for k, n in (("tls_ca", CA), ("tls_cert", CERT), ("tls_key", KEY))
            }
        )
    return settings


def _write_private(dest: Path, data: bytes, mode: int) -> None:
    """Write via a fresh, randomly named temp file opened with O_EXCL|O_NOFOLLOW, set its mode on the
    descriptor, then rename it over the destination (rename replaces a symlink, never follows it)."""
    tmp = dest.with_name(f".{dest.name}.{secrets.token_hex(8)}.tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(tmp, flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            os.fchmod(fh.fileno(), mode)
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())  # the content is on disk before the rename makes it visible
        os.replace(tmp, dest)
        _fsync_dir(dest.parent)  # and the rename itself survives a crash
    except BaseException:
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise


def _fsync_dir(directory: Path) -> None:
    fd = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _prepare_directory(directory: Path) -> list[str]:
    """Create the directory mode 700, or check an existing one: it must be a real directory owned by
    the current user and not accessible by group or others. Only a directory created here is
    chmod-ed; an existing one (it could be $HOME or the current directory) is never changed."""
    notes = []
    created = not os.path.lexists(directory)
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    st = os.lstat(directory)
    if not stat.S_ISDIR(st.st_mode):
        raise ConfigError(f"{directory} is not a directory (a symlink?); use a real directory")
    if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
        raise ConfigError(f"{directory} is not owned by you; install into a directory you own")
    if created:
        if st.st_mode & 0o077:  # umask or a parent ACL widened it
            os.chmod(directory, 0o700)
        notes.append(f"created {directory} (mode 700)")
    elif st.st_mode & 0o077:
        raise ConfigError(
            f"{directory} is accessible by group/others. Use a private directory for the config, for "
            f"example --config ~/.config/context-peer/config.toml, or run: chmod 700 {directory}"
        )
    return notes


def install(
    bundle: Bundle, directory: Path, force: bool = False, report: list[str] | None = None
) -> dict[str, str]:
    """Write the bundle's files into ``directory`` (mode 700, owned by the user). Returns
    settings_for(). Refuses to replace a different existing file unless ``force``; nothing is
    written then. File system errors are reported as ConfigError. Notes (such as a tightened
    directory mode) are appended to ``report``."""
    directory = directory.expanduser().absolute()
    try:
        notes = _prepare_directory(directory)
        plan = []
        for name, (filename, mode) in _targets(bundle).items():
            dest = directory / filename
            data = bundle.files[name]
            if dest.is_symlink() or (dest.exists() and not dest.is_file()):
                raise ConfigError(f"{dest} exists and is not a regular file; move it away")
            if dest.exists() and not force and dest.read_bytes() != data:
                raise ConfigError(f"{dest} exists with different content; use --force to replace it")
            plan.append((dest, data, mode))
        for dest, data, mode in plan:
            _write_private(dest, data, mode)
    except OSError as exc:
        raise ConfigError(f"cannot install the bundle in {directory}: {exc.strerror or exc}") from None
    if report is not None:
        report.extend(notes)
    return settings_for(bundle, directory)


def ca_fingerprint(pem: bytes) -> str:
    """SHA-256 fingerprint of a CA certificate, colon-separated, as openssl prints it."""
    cert = x509.load_pem_x509_certificate(pem)
    digest = cert.fingerprint(hashes.SHA256()).hex().upper()
    return ":".join(digest[i : i + 2] for i in range(0, len(digest), 2))
