"""Facts about configured TLS certificates, read locally: subject, expiry and file safety.

Used to fail early with a clear message (an expired client certificate otherwise surfaces only as a
TLS alert from the hub) and by ``cpeer config``. Certificates are public; private keys are only
checked for permissions, never read here.
"""

from __future__ import annotations

import stat
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from cryptography import x509
from cryptography.x509.oid import NameOID

from .errors import ConfigError


@dataclass(frozen=True)
class CertInfo:
    path: str
    subject_cn: str
    not_before: datetime
    not_after: datetime

    def problem(self, now: datetime | None = None) -> str | None:
        now = now or datetime.now(UTC)
        if now >= self.not_after:
            return f"expired on {_fmt(self.not_after)}"
        if now < self.not_before:
            return f"not valid before {_fmt(self.not_before)} (check this machine's clock)"
        return None

    def describe(self, now: datetime | None = None) -> str:
        now = now or datetime.now(UTC)
        status = self.problem(now)
        if status is None:
            status = f"expires {_fmt(self.not_after)} (in {(self.not_after - now).days} days)"
        return f"CN={self.subject_cn}, {status.upper() if status.startswith('expired') else status}"


def _fmt(when: datetime) -> str:
    return when.strftime("%Y-%m-%dT%H:%M:%SZ")


def read_certs(path: str, what: str) -> list[CertInfo]:
    """Every certificate in a PEM file (a CA file may hold several)."""
    p = Path(path)
    try:
        data = p.read_bytes()
    except OSError as exc:
        raise ConfigError(f"{what} {p} cannot be read ({exc.strerror})") from None
    try:
        certs = x509.load_pem_x509_certificates(data)
    except ValueError:
        raise ConfigError(f"{what} {p} is not a PEM certificate") from None
    out = []
    for cert in certs:
        names = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        cn = str(names[0].value) if names else "-"
        out.append(CertInfo(str(p), cn, cert.not_valid_before_utc, cert.not_valid_after_utc))
    return out


def read_cert(path: str, what: str) -> CertInfo:
    """The first certificate of a PEM file (the leaf, for a client certificate)."""
    return read_certs(path, what)[0]


def check_private_key(path: str) -> None:
    p = Path(path)
    try:
        mode = p.stat().st_mode
    except OSError as exc:
        raise ConfigError(f"TLS key {p} cannot be read ({exc.strerror})") from None
    if mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise ConfigError(f"refusing TLS key {p}: it is accessible by group/others; run: chmod 600 {p}")


def check_client_material(tls_ca: str | None, tls_cert: str | None, tls_key: str | None) -> None:
    """Fail before connecting if this client's own certificate cannot work. The CA file is left to
    TLS verification: it may hold several CAs, and only the one that signed the hub matters."""
    if tls_cert:
        cert = read_cert(tls_cert, "client certificate (tls_cert)")
        if problem := cert.problem():
            raise ConfigError(
                f"the client certificate {tls_cert} (CN={cert.subject_cn}) {problem}; "
                "ask the operator to renew it (gen-tls.sh --renew AGENT, then cpeer admin bundle AGENT)"
            )
    if tls_key:
        check_private_key(tls_key)
