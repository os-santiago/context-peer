"""cpeer onboard against a simulated (possibly hostile) gateway, offline: the client must refuse
every answer that does not belong to its invite, its pinned CA or its own keys."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

from context_peer import bundle, enrollment, gateway, invites, onboard, signing
from context_peer.errors import CpeerError

from .pki import CA, write


@pytest.fixture
def hub(tmp_path) -> tuple[Path, CA]:
    ca = CA("context-peer CA")
    hub = tmp_path / "hub"
    (hub / "tls").mkdir(parents=True)
    (hub / "pki").mkdir()
    write(hub / "tls" / "ca.pem", ca.pem)
    key = ca.key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    write(hub / "pki" / "ca-key.pem", key, 0o600)
    return hub, ca


def token_for(ca: CA, agent="newbie", role="worker", project="proj") -> invites.Token:
    fp = ca.cert.fingerprint(hashes.SHA256()).hex()
    return invites.Token("0123456789abcdef", agent, role, project, fp, "5" * 64)


class FakeGateway:
    """Answers like the real gateway; ``tamper`` edits the install document before it is sent."""

    def __init__(self, hub: Path, ca: CA, tamper=None, descriptor=None):
        self.hub, self.ca, self.tamper = hub, ca, tamper
        self.descriptor = descriptor or {
            "service": "context-peer",
            "protocol_version": gateway.PROTOCOL_VERSION,
        }
        self.posts: list[dict] = []

    def request(self, target, ctx, method, path, body=None):
        if path == "/.well-known/context-peer":
            return 200, json.dumps(self.descriptor).encode()
        assert (method, path) == ("POST", "/enrollments")
        self.posts.append(body)
        csr = enrollment.check_csr(body["csr"])
        cert, _ = enrollment.issue_certificate(self.hub, body["agent"], csr)
        pinned = {} if body["role"] == "observer" else {body["agent"]: body["signing_key"]}
        trusted = "".join(f'{k} = "{v}"\n' for k, v in pinned.items())
        doc = {
            "format": gateway.INSTALL_FORMAT,
            "version": gateway.INSTALL_VERSION,
            "agent": body["agent"],
            "role": body["role"],
            "task_role": invites.ROLES[body["role"]],
            "project": body["project"],
            "repo": None,
            "server": "tls://127.0.0.1:4222",
            "ca_fingerprint": bundle.ca_fingerprint(self.ca.pem),
            "files": {bundle.CA: self.ca.pem.decode(), bundle.CERT: cert.decode(), bundle.TRUSTED: trusted},
        }
        if self.tamper:
            self.tamper(doc)
        return 201, json.dumps(doc).encode()


@pytest.fixture
def fake(hub, monkeypatch):
    hub_dir, ca = hub

    def install(**kwargs) -> FakeGateway:
        gw = FakeGateway(hub_dir, ca, **kwargs)
        monkeypatch.setattr(onboard, "_request", gw.request)
        monkeypatch.setattr(onboard, "fetch_pinned_ca", lambda target, fp: ca.pem)
        return gw

    return install


URL = "https://127.0.0.1:4223"


def test_a_well_behaved_gateway_yields_a_verified_bundle(hub, fake, tmp_path):
    gw = fake()
    token = token_for(hub[1])
    enrolled = onboard.enroll(URL, token.encode())
    assert enrolled.bundle.agent == "newbie" and enrolled.task_role == "developer"
    (body,) = gw.posts
    assert set(body) == {"invite", "agent", "role", "project", "csr", "password", "signing_key"}
    assert "PRIVATE" not in json.dumps(body)
    seed = enrolled.bundle.files[bundle.CREDENTIALS].decode().split('signing_key = "')[1].split('"')[0]
    assert seed not in json.dumps(body)
    assert signing.Signer.from_seed("newbie", seed).public_key_line() == body["signing_key"]
    cfg, _ = onboard.install(enrolled, tmp_path / "fresh" / "config.toml")
    assert cfg.agent == "newbie" and cfg.task_role == "developer"


def test_an_observer_sends_no_signing_key(hub, fake):
    gw = fake()
    enrolled = onboard.enroll(URL, token_for(hub[1], "dash", "observer").encode())
    assert "signing_key" not in gw.posts[0] and enrolled.bundle.observer


@pytest.mark.parametrize(
    "tamper, message",
    [
        (lambda d: d.update(agent="someone"), "not for this invite"),
        (lambda d: d.update(role="auditor"), "not for this invite"),
        (lambda d: d.update(project="other"), "not for this invite"),
        (lambda d: d["files"].update({bundle.CA: CA("rogue").pem.decode()}), "another CA"),
        (lambda d: d.update(format="x"), "malformed"),
        (lambda d: d.update(extra=1), "malformed"),
        (lambda d: d.update(server="nats://127.0.0.1:4222"), "malformed"),
        (lambda d: d.update(repo="../x"), "OWNER/REPO"),
        (lambda d: d["files"].update({bundle.TRUSTED: 'newbie = "ed25519:' + "A" * 43 + '="\n'}), "pin"),
    ],
)
def test_a_tampered_install_document_is_refused(hub, fake, tamper, message):
    fake(tamper=tamper)
    with pytest.raises(CpeerError, match=message):
        onboard.enroll(URL, token_for(hub[1]).encode())


def test_a_certificate_for_another_key_or_agent_is_refused(hub, fake):
    other_cert, _ = hub[1].issue("newbie")

    def swap(doc):
        doc["files"][bundle.CERT] = other_cert.decode()

    fake(tamper=swap)
    with pytest.raises(CpeerError, match="does not match"):
        onboard.enroll(URL, token_for(hub[1]).encode())


def test_a_gateway_of_another_protocol_is_refused_before_enrolling(hub, fake):
    gw = fake(descriptor={"service": "context-peer", "protocol_version": 99})
    with pytest.raises(CpeerError, match="protocol"):
        onboard.enroll(URL, token_for(hub[1]).encode())
    assert gw.posts == []


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1:4223",
        "https://u:p@127.0.0.1:4223",
        "https://127.0.0.1:4223/x",
        "https://h:4223?q=1",
        "ftp://h",
    ],
)
def test_onboarding_urls_must_be_plain_https(url):
    with pytest.raises(CpeerError, match="https://HOST:4223"):
        onboard.parse_url(url)


def test_the_issued_certificate_ignores_what_the_csr_asks_for(hub):
    hub_dir, ca = hub
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "human")]))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    pem, _ = enrollment.issue_certificate(hub_dir, "newbie", csr)
    cert = x509.load_pem_x509_certificate(pem)
    assert cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == "newbie"
    assert not cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    cert.verify_directly_issued_by(ca.cert)


def test_csr_checks(hub):
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP384R1())
    p384 = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([]))
        .sign(key, hashes.SHA256())
        .public_bytes(serialization.Encoding.PEM)
        .decode()
    )
    good = onboard.generate_keys("a", True).csr_pem
    der = bytearray(x509.load_pem_x509_csr(good.encode()).public_bytes(serialization.Encoding.DER))
    der[-1] ^= 1  # a broken self-signature
    import base64

    broken = "-----BEGIN CERTIFICATE REQUEST-----\n" + base64.encodebytes(bytes(der)).decode()
    broken += "-----END CERTIFICATE REQUEST-----\n"
    for bad in (p384, "not a csr", broken, good * 30):
        with pytest.raises(ValueError):
            enrollment.check_csr(bad)
    enrollment.check_csr(good)


def test_stored_identities_are_checked_before_any_file_is_written():
    ok_hash = "$2y$11$" + "a" * 53
    key = "ed25519:" + "A" * 43 + "="
    good = enrollment.Identity("a1", "agent", ok_hash, key, "proj", "developer")
    enrollment.check_identity(good)
    for bad in (
        enrollment.Identity("a1", "observer", ok_hash, key, "proj", None),  # an observer never signs
        enrollment.Identity("a1", "observer", ok_hash, None, "proj", "developer"),  # nor takes tasks
        enrollment.Identity("a1", "agent", ok_hash, None, "proj", "developer"),
        enrollment.Identity("a1", "agent", "plaintext", key, "proj", "developer"),
        enrollment.Identity("a1", "admin", ok_hash, key, "proj", None),
    ):
        with pytest.raises(CpeerError):
            enrollment.check_identity(bad)


def test_keys_are_kept_before_the_invite_is_spent_and_a_failed_install_is_retried(
    hub, fake, tmp_path, monkeypatch
):
    import os
    import stat

    gw = fake()
    token = token_for(hub[1])
    pending = onboard.pending_path(token.invite_id)
    seen: list[dict] = []
    post = gw.request

    def request(target, ctx, method, path, body=None):
        if method == "POST":  # the keys are on disk, private, before the invite is spent
            mode = stat.S_IMODE(os.stat(pending).st_mode)
            assert mode == 0o600 and stat.S_IMODE(os.stat(pending.parent).st_mode) == 0o700
            seen.append(json.loads(pending.read_text()))
        return post(target, ctx, method, path, body)

    monkeypatch.setattr(onboard, "_request", request)
    enrolled = onboard.enroll(URL, token.encode())
    assert seen[0]["keys"]["password"] == gw.posts[0]["password"] and seen[0]["document"] is None
    real_install = bundle.install

    def broken(*args, **kwargs):
        raise CpeerError("disk full")

    monkeypatch.setattr(bundle, "install", broken)
    config = tmp_path / "fresh" / "config.toml"
    with pytest.raises(CpeerError, match="disk full"):
        onboard.install(enrolled, config)
    assert pending.exists()
    monkeypatch.setattr(bundle, "install", real_install)
    monkeypatch.setattr(onboard, "fetch_pinned_ca", lambda *a: pytest.fail("no network on a retry"))
    again = onboard.enroll(URL, token.encode())  # the same command again: no second request
    assert len(gw.posts) == 1
    assert again.bundle.files == enrolled.bundle.files
    cfg, _ = onboard.install(again, config)
    assert cfg.agent == "newbie" and not pending.exists()  # installed: the copy is gone


@pytest.mark.parametrize("status, kept", [(403, False), (500, False), (400, False), (429, True), (503, True)])
def test_pending_keys_are_dropped_only_when_the_invite_is_settled(hub, fake, monkeypatch, status, kept):
    gw = fake()
    token = token_for(hub[1])
    post = gw.request

    def request(target, ctx, method, path, body=None):
        if method == "POST":
            return status, b'{"error": "x"}'
        return post(target, ctx, method, path, body)

    monkeypatch.setattr(onboard, "_request", request)
    with pytest.raises(CpeerError, match=f"HTTP {status}"):
        onboard.enroll(URL, token.encode())
    assert onboard.pending_path(token.invite_id).exists() is kept


def test_a_retry_after_a_lost_answer_sends_the_same_keys(hub, fake, monkeypatch):
    gw = fake()
    token = token_for(hub[1])
    post = gw.request
    calls = []

    def request(target, ctx, method, path, body=None):
        if method == "POST" and not calls:
            calls.append(body)
            raise CpeerError("cannot reach the gateway")
        return post(target, ctx, method, path, body)

    monkeypatch.setattr(onboard, "_request", request)
    with pytest.raises(CpeerError, match="cannot reach"):
        onboard.enroll(URL, token.encode())
    onboard.enroll(URL, token.encode())
    assert gw.posts[0]["password"] == calls[0]["password"] and gw.posts[0]["csr"] == calls[0]["csr"]


def test_a_refusal_after_a_lost_answer_keeps_the_keys(hub, fake, monkeypatch):
    gw = fake()
    token = token_for(hub[1])
    post = gw.request
    calls = []

    def request(target, ctx, method, path, body=None):
        if method == "POST":
            calls.append(body)
            if len(calls) == 1:
                post(target, ctx, method, path, body)  # enrolled on the gateway ...
                raise CpeerError("cannot reach the gateway")  # ... but the answer was lost
            return 403, b'{"error": "enrollment refused"}'  # the invite is spent now
        return post(target, ctx, method, path, body)

    monkeypatch.setattr(onboard, "_request", request)
    with pytest.raises(CpeerError, match="cannot reach"):
        onboard.enroll(URL, token.encode())
    with pytest.raises(CpeerError, match="may have enrolled") as caught:
        onboard.enroll(URL, token.encode())
    assert onboard.pending_path(token.invite_id).exists()
    assert "password" not in str(caught.value) and calls[0]["password"] not in str(caught.value)


@pytest.mark.parametrize("var", onboard.REFUSED_ENV)
def test_inherited_connection_settings_are_refused_before_the_invite_is_spent(var, monkeypatch):
    monkeypatch.setenv(var, "x")
    with pytest.raises(CpeerError, match=f"unset {var}"):
        onboard.check_environment()


def test_install_starts_the_local_floor_of_a_new_identity(hub, fake, tmp_path):
    import os

    fake()
    enrolled = onboard.enroll(URL, token_for(hub[1]).encode())
    onboard.install(enrolled, tmp_path / "fresh" / "config.toml")
    assert (Path(os.environ["CPEER_STATE_DIR"]) / "newbie.sqlite3").exists()
