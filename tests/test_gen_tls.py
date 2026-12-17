"""deploy/gen-tls.sh: a private CA that strict verifiers accept, a hub certificate, client
certificates, safe modes and idempotent re-runs. Runs on a throwaway copy in a temp directory."""

import datetime as dt
import hashlib
import shutil
import ssl
import subprocess
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

SCRIPT = Path(__file__).resolve().parent.parent / "deploy" / "gen-tls.sh"

pytestmark = pytest.mark.skipif(shutil.which("openssl") is None, reason="gen-tls.sh needs openssl")


def run(d: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run([str(d / "gen-tls.sh"), *args], capture_output=True, text=True, timeout=120)


def digest(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def load(p: Path) -> x509.Certificate:
    return x509.load_pem_x509_certificate(p.read_bytes())


@pytest.fixture
def pki(tmp_path):
    d = tmp_path / "hub"
    d.mkdir()
    shutil.copy(SCRIPT, d / "gen-tls.sh")
    result = run(d, "--ip", "127.0.0.1", "--dns", "localhost", "claude", "codex")
    assert result.returncode == 0, result.stderr
    return d


def test_ca_and_leaves_have_the_extensions_strict_verifiers_need(pki):
    ca = load(pki / "tls" / "ca.pem")
    bc = ca.extensions.get_extension_for_class(x509.BasicConstraints)
    ku = ca.extensions.get_extension_for_class(x509.KeyUsage)
    assert bc.critical and bc.value.ca and ku.critical and ku.value.key_cert_sign
    days = (ca.not_valid_after_utc - ca.not_valid_before_utc).days
    assert 364 <= days <= 366
    server = load(pki / "tls" / "server-cert.pem")
    san = server.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert [str(i) for i in san.get_values_for_type(x509.IPAddress)] == ["127.0.0.1"]
    assert san.get_values_for_type(x509.DNSName) == ["localhost"]
    assert (
        ExtendedKeyUsageOID.SERVER_AUTH
        in server.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    )
    for name in ("claude", "codex"):
        cert = load(pki / "pki" / "clients" / f"{name}-cert.pem")
        assert cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == name
        assert (
            ExtendedKeyUsageOID.CLIENT_AUTH
            in cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        )
        assert cert.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier)
        assert 89 <= (cert.not_valid_after_utc - cert.not_valid_before_utc).days <= 91
        cert.verify_directly_issued_by(ca)


def test_private_keys_are_mode_600_and_the_ca_key_is_not_mounted(pki):
    keys = [
        pki / "pki" / "ca-key.pem",
        pki / "tls" / "server-key.pem",
        *sorted((pki / "pki" / "clients").glob("*-key.pem")),
    ]
    assert len(keys) == 4
    for k in keys:
        assert k.stat().st_mode & 0o777 == 0o600, k
    assert not (pki / "tls" / "ca-key.pem").exists()  # tls/ is what the hub mounts


def _handshake(server_ctx: ssl.SSLContext, client_ctx: ssl.SSLContext, hostname: str) -> None:
    """A full TLS handshake in memory, no sockets."""
    c_in, c_out, s_in, s_out = ssl.MemoryBIO(), ssl.MemoryBIO(), ssl.MemoryBIO(), ssl.MemoryBIO()
    c = client_ctx.wrap_bio(c_in, c_out, server_hostname=hostname)
    s = server_ctx.wrap_bio(s_in, s_out, server_side=True)
    done = {"c": False, "s": False}
    for _ in range(20):
        for side, obj, out, peer_in in (("c", c, c_out, s_in), ("s", s, s_out, c_in)):
            if not done[side]:
                try:
                    obj.do_handshake()
                    done[side] = True
                except ssl.SSLWantReadError:
                    pass
            if data := out.read():
                peer_in.write(data)
        if all(done.values()):
            # TLS 1.3: the server checks the client certificate after the client finishes; exchange once more.
            c.write(b"ping")
            s_in.write(c_out.read())
            assert s.read(4) == b"ping"
            return
    raise AssertionError("handshake did not finish")


def _contexts(d: Path, client_dir: Path, agent: str):
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(d / "tls" / "server-cert.pem", d / "tls" / "server-key.pem")
    server.load_verify_locations(d / "tls" / "ca.pem")
    server.verify_mode = ssl.CERT_REQUIRED  # nats verify: true
    client = ssl.create_default_context(cafile=str(d / "tls" / "ca.pem"))
    client.verify_flags |= ssl.VERIFY_X509_STRICT  # the Python 3.13+ default, enforced on every version
    client.load_cert_chain(
        client_dir / "pki" / "clients" / f"{agent}-cert.pem",
        client_dir / "pki" / "clients" / f"{agent}-key.pem",
    )
    return server, client


def test_mutual_tls_handshake_with_strict_verification(pki):
    server, client = _contexts(pki, pki, "codex")
    _handshake(server, client, "127.0.0.1")
    _handshake(server, client, "localhost")


def test_a_client_certificate_from_another_ca_is_refused(pki, tmp_path):
    other = tmp_path / "other"
    other.mkdir()
    shutil.copy(SCRIPT, other / "gen-tls.sh")
    assert run(other, "--ip", "127.0.0.1", "codex").returncode == 0
    server, client = _contexts(pki, other, "codex")
    client.load_verify_locations(pki / "tls" / "ca.pem")
    with pytest.raises(ssl.SSLError):
        _handshake(server, client, "127.0.0.1")


def test_rerun_keeps_everything_and_the_ca_needs_force(pki):
    files = sorted(p for p in pki.rglob("*.pem"))
    before = {p: digest(p) for p in files}
    result = run(pki, "codex")
    assert result.returncode == 0 and "keeping the existing CA" in result.stderr
    assert {p: digest(p) for p in files} == before
    result = run(pki, "--force")
    assert result.returncode == 0
    assert digest(pki / "tls" / "ca.pem") != before[pki / "tls" / "ca.pem"]
    ca = load(pki / "tls" / "ca.pem")
    for p in [pki / "tls" / "server-cert.pem", *(pki / "pki" / "clients").glob("*-cert.pem")]:
        load(p).verify_directly_issued_by(ca)  # every leaf reissued under the new CA


def test_new_sans_reissue_only_the_hub_certificate(pki):
    client = pki / "pki" / "clients" / "codex-cert.pem"
    before = digest(client)
    assert run(pki, "--ip", "192.0.2.7").returncode == 0
    san = load(pki / "tls" / "server-cert.pem").extensions.get_extension_for_class(
        x509.SubjectAlternativeName
    )
    assert [str(i) for i in san.value.get_values_for_type(x509.IPAddress)] == ["192.0.2.7"]
    assert digest(client) == before


def test_lifetimes_are_configurable_and_input_is_validated(tmp_path):
    d = tmp_path / "x"
    d.mkdir()
    shutil.copy(SCRIPT, d / "gen-tls.sh")
    assert run(d, "--ca-days", "30", "--days", "7", "--ip", "127.0.0.1", "codex").returncode == 0
    cert = load(d / "pki" / "clients" / "codex-cert.pem")
    assert (cert.not_valid_after_utc - dt.datetime.now(dt.UTC)).days in (6, 7)
    bad_inputs = (
        ["--ip", "1.2.3.4;rm"],
        ["--ip", "256.1.1.1"],
        ["--ip", "1.2.3"],
        ["--ip", "1..2.3"],
        ["--ip", "fe80:::1"],
        ["--dns", "a b"],
        ["--dns", "-hub.lan"],
        ["--dns", "hub..lan"],
        ["--ip", "127.0.0.1\n10.0.0.1"],
        ["--dns", "hub.lan\nevil.example"],
        ["--dns", "hub.lan\r"],
        ["--days", "0"],
        ["Bad-Name"],
        ["--bogus"],
    )
    for bad in bad_inputs:
        assert run(d, *bad).returncode == 2, bad
    fresh = tmp_path / "fresh"
    fresh.mkdir()
    shutil.copy(SCRIPT, fresh / "gen-tls.sh")
    result = run(fresh, "codex")
    assert result.returncode == 2 and "--ip or --dns" in result.stderr
    assert not (fresh / "tls").exists()  # nothing created


def test_an_offline_ca_key_never_leads_to_a_new_ca(pki, tmp_path):
    """The README suggests keeping pki/ca-key.pem offline: a re-run then must not create another CA."""
    offline = tmp_path / "offline-ca-key.pem"
    shutil.move(pki / "pki" / "ca-key.pem", offline)
    files = sorted(pki.rglob("*.pem"))
    before = {p: digest(p) for p in files}
    result = run(pki, "codex")  # nothing to issue: only checks
    assert result.returncode == 0 and "only checked" in result.stderr
    result = run(pki, "newagent")  # needs the key
    assert result.returncode == 1 and "CA key pki/ca-key.pem is missing" in result.stderr
    assert {p: digest(p) for p in files} == before
    assert not (pki / "pki" / "clients" / "newagent-cert.pem").exists()
    shutil.move(offline, pki / "pki" / "ca-key.pem")
    assert run(pki, "newagent").returncode == 0


def test_a_certificate_that_does_not_match_its_key_is_reissued(pki):
    """An interrupted run can leave a new key next to the old certificate."""
    cert, key = pki / "pki" / "clients" / "codex-cert.pem", pki / "pki" / "clients" / "codex-key.pem"
    shutil.copy(pki / "pki" / "clients" / "claude-key.pem", key)
    result = run(pki, "codex")
    assert result.returncode == 0 and "issued pki/clients/codex-cert.pem" in result.stderr
    pub = subprocess.run(
        [shutil.which("openssl"), "x509", "-in", str(cert), "-noout", "-pubkey"],
        capture_output=True,
        text=True,
    )
    priv = subprocess.run(
        [shutil.which("openssl"), "pkey", "-in", str(key), "-pubout"], capture_output=True, text=True
    )
    assert pub.stdout == priv.stdout
    unchanged = digest(pki / "pki" / "clients" / "claude-cert.pem")
    assert run(pki).returncode == 0
    assert digest(pki / "pki" / "clients" / "claude-cert.pem") == unchanged  # matching pairs are kept


def test_renew_reissues_only_what_was_asked(pki):
    server, codex, claude = (
        pki / "tls" / "server-cert.pem",
        pki / "pki" / "clients" / "codex-cert.pem",
        pki / "pki" / "clients" / "claude-cert.pem",
    )
    before = {p: digest(p) for p in (server, codex, claude)}
    assert run(pki, "--renew", "codex").returncode == 0
    assert digest(codex) != before[codex]
    assert digest(server) == before[server] and digest(claude) == before[claude]  # no hub restart needed
    assert run(pki, "--renew-hub").returncode == 0
    assert digest(server) != before[server] and digest(claude) == before[claude]


def test_keys_without_a_ca_are_never_overwritten_silently(tmp_path):
    d = tmp_path / "hub"
    (d / "tls").mkdir(parents=True)
    shutil.copy(SCRIPT, d / "gen-tls.sh")
    (d / "tls" / "server-key.pem").write_text("an old key from elsewhere\n")
    result = run(d, "--ip", "127.0.0.1")
    assert result.returncode == 1 and "there is no CA" in result.stderr
    assert (d / "tls" / "server-key.pem").read_text() == "an old key from elsewhere\n"
    assert not (d / "tls" / "ca.pem").exists()
    assert run(d, "--ip", "127.0.0.1", "--force").returncode == 0


def test_openssl_errors_are_shown(pki):
    (pki / "pki" / "ca-key.pem").write_text("not a key\n")
    result = run(pki, "newagent")
    assert result.returncode == 1 and "openssl x509 failed:" in result.stderr
