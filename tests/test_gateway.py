"""Onboarding gateway, offline: real HTTPS, real certificate issuance, real hub files; the NATS
steps (inbox consumer, audit entry) and the hub reload are recorded instead of run. The live test
with a real hub is tests/test_gateway_live.py."""

from __future__ import annotations

import http.client
import json
import logging
import os
import re
import shutil
import ssl
import subprocess
import time
import tomllib
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from jsonschema import Draft202012Validator

from context_peer import bundle, cli, enrollment, gateway, invites, leaf, onboard, secret_guard
from context_peer.errors import ConfigError, CpeerError

from .gatewayhub import build_hub, fake_bcrypt, invite, needs_scripts, running

pytestmark = needs_scripts

# The official OpenAPI 3.1 schema (2022-10-07), vendored from spec.openapis.org (Apache-2.0), so the
# document is validated in CI without a network fetch or a new dependency.
OAS_SCHEMA = json.loads((Path(__file__).parent / "data" / "openapi-3.1.schema.json").read_text())


@pytest.fixture(scope="module")
def template(tmp_path_factory) -> Path:
    return build_hub(tmp_path_factory.mktemp("gateway-template"))


@pytest.fixture
def hub(template, tmp_path) -> Path:
    dest = tmp_path / "hub"
    shutil.copytree(template, dest, symlinks=True)
    return dest


class Recorder:
    def __init__(self, fail: bool = False):
        self.reloads = 0
        self.steps: list[tuple] = []
        self.tested: list[str] = []
        self.probes: list[tuple[str, str]] = []
        self.refusals: list[tuple[str, str]] = []
        self.fail = fail

    def reload(self) -> None:
        self.reloads += 1

    def config_test(self, text: str) -> None:
        leaf.parse_auth(text)  # stands in for nats-server -t
        self.tested.append(text)

    def probe(self, user: str, password: str) -> None:
        self.probes.append((user, password))

    def refused(self, user: str, password: str) -> None:
        self.refusals.append((user, password))

    def hub_steps(self, identity, record, audit) -> None:
        self.steps.append((identity, record, audit))
        if self.fail:
            raise RuntimeError("the hub is down")


def make_gateway(hub: Path, rec: Recorder | None = None, **limits) -> gateway.Gateway:
    rec = rec or Recorder()
    gw = gateway.Gateway(
        hub,
        "tls://127.0.0.1:4222",
        reload=rec.reload,
        hub_steps=rec.hub_steps,
        config_test=rec.config_test,
        probe=rec.probe,
        refused=rec.refused,
        hasher=fake_bcrypt,
        limits=gateway.Limits(**limits),
    )
    gw.recorder = rec  # type: ignore[attr-defined]
    return gw


def ctx_for(hub: Path) -> ssl.SSLContext:
    return onboard.verified_context(enrollment.ca_certificate(hub))


def raw_request(url: str, hub: Path, method: str, path: str, body: bytes | None = None, headers=None):
    target = onboard.parse_url(url)
    conn = http.client.HTTPSConnection(target.host, target.port, context=ctx_for(hub), timeout=10)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        return resp.status, resp.read()
    finally:
        conn.close()


def post_json(url: str, hub: Path, doc) -> tuple[int, bytes]:
    data = json.dumps(doc).encode()
    return raw_request(url, hub, "POST", "/enrollments", data, {"Content-Type": "application/json"})


def request_for(token: invites.Token, observer: bool = False) -> tuple[dict, onboard.Keys]:
    keys = onboard.generate_keys(token.agent, observer)
    req = {
        "invite": token.encode(),
        "agent": token.agent,
        "role": token.role,
        "project": token.project,
        "csr": keys.csr_pem,
        "password": keys.password,
    }
    if keys.public_key:
        req["signing_key"] = keys.public_key
    return req, keys


REFUSED = json.dumps({"error": "enrollment refused"}).encode()


def status_of(hub: Path, invite_id: str) -> str:
    return {r["id"]: r["status"] for r in invites.InviteStore(hub).list()}[invite_id]


# -- OpenAPI and discovery -------------------------------------------------------------------------


def documented_routes(doc: dict) -> set[tuple[str, str]]:
    return {(m.upper(), p) for p, item in doc["paths"].items() for m in item}


def test_openapi_is_a_valid_3_1_document_with_valid_schemas():
    doc = gateway.openapi_document()
    Draft202012Validator(OAS_SCHEMA).validate(doc)
    for schema in doc["components"]["schemas"].values():
        Draft202012Validator.check_schema(schema)


def test_every_route_is_documented_and_every_documented_route_exists():
    assert documented_routes(gateway.openapi_document()) == set(gateway.ROUTES)
    for name in gateway.ROUTES.values():
        assert callable(getattr(gateway.Gateway, name))


def test_an_undocumented_route_fails_the_sync_check(monkeypatch):
    monkeypatch.setitem(gateway.ROUTES, ("GET", "/debug"), "get_openapi")
    assert documented_routes(gateway.openapi_document()) != set(gateway.ROUTES)


def test_discovery_is_public_secret_free_and_matches_its_schema(hub):
    gw = make_gateway(hub)
    with running(gw) as url:
        status, raw = raw_request(url, hub, "GET", "/.well-known/context-peer")
        assert status == 200
        desc = json.loads(raw)
        Draft202012Validator(gateway.DESCRIPTOR_SCHEMA).validate(desc)
        status, openapi = raw_request(url, hub, "GET", "/openapi.json")
        assert status == 200 and json.loads(openapi) == gateway.openapi_document()
        status, ca = raw_request(url, hub, "GET", "/ca.pem")
        assert status == 200 and ca == enrollment.ca_certificate(hub)
    assert desc["hub"] == {"url": "tls://127.0.0.1:4222", "ca_fingerprint": bundle.ca_fingerprint(ca)}
    assert {t["name"] for t in desc["mcp_tools"]} >= {"msg_send", "cpeer_onboard", "cpeer_next_task"}
    commands = {c["command"] for c in desc["cli_commands"]}
    assert {"cpeer onboard", "cpeer task next", "cpeer admin invite", "cpeer gateway"} <= commands
    assert set(desc["roles"]) == set(invites.ROLES)
    assert desc["envelope"]["message_types"]
    text = json.dumps(desc) + openapi.decode()
    assert not secret_guard.scan(text)
    for secret_file in ("auth.conf", "pki/ca-key.pem", "secrets/claude.toml", "tls/server-key.pem"):
        body = (hub / secret_file).read_text()
        for line in body.splitlines():
            if "password" in line or "PRIVATE" in line or "signing_key" in line:
                assert line.strip() not in text


def test_unknown_paths_and_methods_get_fixed_json_errors(hub):
    with running(make_gateway(hub)) as url:
        assert raw_request(url, hub, "GET", "/nope") == (404, b'{"error": "not found"}')
        assert raw_request(url, hub, "DELETE", "/enrollments") == (405, b'{"error": "method not allowed"}')
        assert raw_request(url, hub, "GET", "/enrollments")[0] == 405


# -- the TLS issuance path, end to end on the client side ---------------------------------------------


def test_onboard_issues_a_certificate_from_the_csr_and_installs_from_an_empty_dir(hub, tmp_path, caplog):
    caplog.set_level(logging.DEBUG)
    rec = Recorder()
    gw = make_gateway(hub, rec)
    seen: list[bytes] = []
    real_enroll = gw.enroll

    def spy(body, source):
        seen.append(body)
        return real_enroll(body, source)

    gw.enroll = spy  # type: ignore[method-assign]
    token, record = invite(hub, "newbie", "worker", "proj", repo="acme/widgets")
    with running(gw) as url:
        enrolled = onboard.enroll(url, token.encode())
    config = tmp_path / "agent-home" / "cfg" / "config.toml"
    assert not config.parent.exists()  # an empty state: nothing installed yet
    cfg, _ = onboard.install(enrolled, config)

    # The certificate: issued by the hub CA, for this agent, client auth, for the key made locally.
    ca = x509.load_pem_x509_certificate(enrollment.ca_certificate(hub))
    cert = x509.load_pem_x509_certificate(Path(cfg.tls_cert).read_bytes())
    cert.verify_directly_issued_by(ca)
    assert cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == "newbie"
    eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    assert list(eku) == [ExtendedKeyUsageOID.CLIENT_AUTH]
    assert not cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    key = serialization.load_pem_private_key(Path(cfg.tls_key).read_bytes(), None)
    spki = serialization.PublicFormat.SubjectPublicKeyInfo
    assert key.public_key().public_bytes(serialization.Encoding.DER, spki) == cert.public_key().public_bytes(
        serialization.Encoding.DER, spki
    )
    # Installed like a bundle: modes, config, pins.
    assert oct(os.stat(cfg.tls_key).st_mode & 0o777) == "0o600"
    assert oct(os.stat(cfg.credentials).st_mode & 0o777) == "0o600"
    assert oct(os.stat(config.parent).st_mode & 0o777) == "0o700"
    assert cfg.agent == "newbie" and cfg.project == "proj" and cfg.task_role == "developer"
    assert cfg.server == "tls://127.0.0.1:4222" and cfg.issue_repos == {"proj": "acme/widgets"}
    creds = tomllib.loads(Path(cfg.credentials).read_text())
    trusted = tomllib.loads(Path(cfg.trusted_keys).read_text())
    assert set(creds) == {"user", "password", "signing_key"}
    # No private key, seed or TLS key ever left the agent.
    (body,) = seen
    assert b"PRIVATE KEY" not in body and creds["signing_key"].encode() not in body
    assert Path(cfg.tls_key).read_bytes() not in body
    # The hub side: a user block, the pinned key, the grant, a hash and no password.
    assert "newbie" in leaf.parse_auth((hub / "auth.conf").read_text())
    assert tomllib.loads((hub / "trusted_keys.toml").read_text())["newbie"] == trusted["newbie"]
    assert "worker newbie proj developer" in (hub / "roles.conf").read_text().splitlines()
    stored = (hub / "enrolled" / "newbie.toml").read_text()
    assert creds["password"] not in stored and "$2y$" in stored
    assert oct(os.stat(hub / "enrolled" / "newbie.toml").st_mode & 0o777) == "0o600"
    assert rec.reloads == 1 and len(rec.steps) == 1
    audit = rec.steps[0][2]
    assert audit["event"] == "enrollment" and audit["signing_key"] == trusted["newbie"]
    assert audit["cert_sha256"] == cert.fingerprint(hashes.SHA256()).hex()
    assert status_of(hub, record["id"]) == "used"
    (entry,) = [e for e in invites.InviteStore(hub).ledger() if e["event"] == "enrollment"]
    assert entry["agent"] == "newbie" and entry["source"] == "127.0.0.1"
    # The token is never logged nor stored; only its hash is.
    for where in (caplog.text, (hub / "onboarding" / "invites.json").read_text(), json.dumps(entry)):
        assert token.secret not in where and token.encode() not in where


def test_the_gateway_block_equals_what_gen_auth_sh_generates(hub, tmp_path):
    """The Python rendering mirrors gen-auth.sh: after an operator rerun the enrolled identities
    keep exactly the same permissions and pinned keys."""
    gw = make_gateway(hub)
    worker, _ = invite(hub, "wrk", "worker", "proj")
    auditor, _ = invite(hub, "aud", "auditor", "proj")
    observer, _ = invite(hub, "obs", "observer", "proj")
    with running(gw) as url:
        for token in (worker, auditor, observer):
            onboard.enroll(url, token.encode())
    before = leaf.parse_auth((hub / "auth.conf").read_text())
    trusted_before = tomllib.loads((hub / "trusted_keys.toml").read_text())
    from .gatewayhub import run_script

    run_script(hub, "gen-auth.sh", "claude")  # the operator's next run (human.toml is in human/)
    after = leaf.parse_auth((hub / "auth.conf").read_text())
    for name in ("wrk", "aud"):
        assert after[name].publish == before[name].publish
        assert after[name].password == before[name].password  # the stored hash, never rehashed
    # An observer enrolled earlier sees every agent's inbox after the rerun (a superset).
    assert set(before["obs"].publish) <= set(after["obs"].publish)
    assert after["obs"].password == before["obs"].password
    assert tomllib.loads((hub / "trusted_keys.toml").read_text()) == trusted_before


def test_an_observer_enrolls_without_a_signing_key(hub, tmp_path):
    gw = make_gateway(hub)
    token, _ = invite(hub, "dash", "observer", "proj")
    with running(gw) as url:
        enrolled = onboard.enroll(url, token.encode())
    cfg, _ = onboard.install(enrolled, tmp_path / "o" / "config.toml")
    assert cfg.observer and cfg.task_role is None
    assert "signing_key" not in tomllib.loads(Path(cfg.credentials).read_text())
    assert "dash" not in tomllib.loads((hub / "trusted_keys.toml").read_text())
    block = leaf.parse_auth((hub / "auth.conf").read_text())["dash"]
    assert not block.signs and "$JS.API.CONSUMER.INFO.CPEER_MSG.inbox-claude" in block.publish


# -- refusals ---------------------------------------------------------------------------------------


def test_a_replayed_invite_is_refused(hub, tmp_path):
    gw = make_gateway(hub)
    token, _ = invite(hub, "once")
    with running(gw) as url:
        onboard.enroll(url, token.encode())
        req, _ = request_for(token)
        assert post_json(url, hub, req) == (403, REFUSED)
        with pytest.raises(CpeerError, match="HTTP 403"):  # from another machine (state)
            onboard.enroll(url, token.encode(), state_dir=tmp_path / "elsewhere")
    assert gw.recorder.reloads == 1


def test_concurrent_redemptions_enroll_exactly_once(hub):
    import concurrent.futures

    gw = make_gateway(hub)
    token, _ = invite(hub, "racer")
    reqs = [request_for(token)[0] for _ in range(4)]
    with running(gw) as url, concurrent.futures.ThreadPoolExecutor(4) as pool:
        statuses = sorted(s for s, _ in pool.map(lambda r: post_json(url, hub, r), reqs))
    assert statuses == [201, 403, 403, 403]


def test_an_expired_invite_is_refused(hub):
    token, record = invite(hub, "late", ttl=60, now=time.time() - 120)
    with running(make_gateway(hub)) as url:
        assert post_json(url, hub, request_for(token)[0]) == (403, REFUSED)
    assert status_of(hub, record["id"]) == "expired"


def test_a_revoked_invite_is_refused(hub):
    token, record = invite(hub, "gone")
    assert cli.main(["admin", "invites", "revoke", record["id"], "--hub-dir", str(hub)]) == 0
    with running(make_gateway(hub)) as url:
        assert post_json(url, hub, request_for(token)[0]) == (403, REFUSED)
    assert status_of(hub, record["id"]) == "revoked"


@pytest.mark.parametrize(
    "change",
    [
        {"role": "auditor"},  # the request asks for another role than the invite
        {"project": "other"},
        {"agent": "someone"},
        {"token_role": "auditor"},  # the token itself is edited
        {"token_project": "other"},
        {"token_agent": "someone"},
    ],
)
def test_a_wrong_scope_is_refused_and_does_not_spend_the_invite(hub, change):
    token, record = invite(hub, "scoped", "worker", "proj")
    req, _ = request_for(token)
    for key, value in change.items():
        if key.startswith("token_"):
            field = key[len("token_") :]
            edited = invites.Token(**{**token.__dict__, field: value})
            req["invite"] = edited.encode()
            req[field] = value
        else:
            req[key] = value
    with running(make_gateway(hub)) as url:
        assert post_json(url, hub, req) == (403, REFUSED)
    assert status_of(hub, record["id"]) == "active"


def test_a_wrong_secret_an_unknown_invite_and_a_foreign_ca_get_the_same_answer(hub):
    token, record = invite(hub, "guess")
    bad = [
        invites.Token(**{**token.__dict__, "secret": "0" * 64}),
        invites.Token(**{**token.__dict__, "invite_id": "0" * 16}),
        invites.Token(**{**token.__dict__, "ca_fingerprint": "f" * 64}),
    ]
    with running(make_gateway(hub)) as url:
        for t in bad:
            req, _ = request_for(token)
            req["invite"] = t.encode()
            assert post_json(url, hub, req) == (403, REFUSED)
    assert status_of(hub, record["id"]) == "active"


def test_an_existing_agent_id_gets_the_same_answer_as_a_bad_invite(hub):
    token, record = invite(hub, "twin")
    (hub / "secrets" / "twin.toml").write_text('user = "twin"\n')  # created after the invite
    with running(make_gateway(hub)) as url:
        assert post_json(url, hub, request_for(token)[0]) == (403, REFUSED)
    assert status_of(hub, record["id"]) == "active"
    assert "twin" not in leaf.parse_auth((hub / "auth.conf").read_text())


def test_rate_limits_per_source_and_per_invite(hub):
    token, record = invite(hub, "spam")
    other, _ = invite(hub, "spam2")
    with running(make_gateway(hub, attempts_per_invite=2)) as url:
        guessed = invites.Token(**{**token.__dict__, "secret": "1" * 64}).encode()
        for _ in range(2):  # someone guessing this invite's secret
            assert post_json(url, hub, dict(request_for(token)[0], invite=guessed))[0] == 403
        status, body = post_json(url, hub, request_for(token)[0])
        assert (status, body) == (429, b'{"error": "too many requests"}')  # the invite is locked out
        assert status_of(hub, record["id"]) == "active"  # locked out for the window, not spent
        assert post_json(url, hub, request_for(other)[0])[0] == 201  # another invite is not
    with running(make_gateway(hub, requests_per_minute=3)) as url:
        codes = [raw_request(url, hub, "GET", "/ca.pem")[0] for _ in range(4)]
        assert codes == [200, 200, 200, 429]
    with running(make_gateway(hub, enrollments_per_source=1)) as url:
        assert post_json(url, hub, {"x": 1})[0] == 400
        assert post_json(url, hub, {"x": 1})[0] == 429


def test_a_post_refused_before_its_body_is_read_still_gets_its_answer(hub):
    """A refusal sent before the body was read (the per-source limit, an unknown route) closes the
    connection with unread data, which the client sees as a reset instead of the answer: the gateway
    drains such a body first (within DRAIN_MAX_BYTES and the read deadline)."""
    headers = {"Content-Type": "application/json"}
    body = b'{"pad": "' + b"x" * (gateway.MAX_BODY_BYTES - 16) + b'"}'
    with running(make_gateway(hub, requests_per_minute=1)) as url:
        assert raw_request(url, hub, "GET", "/ca.pem")[0] == 200
        for _ in range(5):
            assert raw_request(url, hub, "POST", "/enrollments", body, headers) == (
                429,
                b'{"error": "too many requests"}',
            )
    with running(make_gateway(hub)) as url:
        for _ in range(5):
            assert raw_request(url, hub, "POST", "/nowhere", body, headers)[0] == 404
        # Past int()'s digit limit (4300) and a digit that int() refuses: still the plain answer.
        padded = {**headers, "Content-Length": "0" * 5000 + "1"}
        assert raw_request(url, hub, "POST", "/nowhere", b"x", padded)[0] == 404
        assert raw_request(url, hub, "POST", "/enrollments", b"x", padded)[0] == 400  # one byte, not JSON
        # No body sent: one with an unusable length cannot be drained, so its bytes would reset.
        superscript = {**headers, "Content-Length": "\u00b2"}
        assert raw_request(url, hub, "POST", "/enrollments", b"", superscript)[0] == 400
        assert raw_request(url, hub, "POST", "/nowhere", b"", superscript)[0] == 404


@pytest.mark.parametrize(
    ("header", "length"),
    [
        (None, None),
        ("", None),
        ("12", 12),
        ("0" * 5000 + "7", 7),
        ("0", 0),
        ("9" * 5000, 10**18),  # capped, never converted
        ("\u00b2", None),  # a digit to str.isdigit, not to int
        ("1 2", None),
        ("-1", None),
        (["2", "2"], None),  # more than one Content-Length header, even equal ones
        (["2", "40"], None),
    ],
)
def test_content_length_is_parsed_without_ever_raising(header, length):
    handler = object.__new__(gateway._Handler)
    handler.headers = http.client.HTTPMessage()
    for value in [] if header is None else [header] if isinstance(header, str) else header:
        handler.headers["Content-Length"] = value  # Message.__setitem__ appends
    assert handler._content_length() == length


def _answer_without_a_body(url: str, hub: Path, path: str, headers: list[tuple[str, str]]) -> int:
    """Send only the headers of a POST and read the answer within 4 s: a gateway that waited for a
    body it must not drain would answer only after SOCKET_TIMEOUT (10 s)."""
    target = onboard.parse_url(url)
    conn = http.client.HTTPSConnection(target.host, target.port, context=ctx_for(hub), timeout=4)
    try:
        conn.putrequest("POST", path, skip_accept_encoding=True)
        for name, value in headers:
            conn.putheader(name, value)
        conn.endheaders()
        return conn.getresponse().status
    finally:
        conn.close()


def test_a_refusal_never_waits_for_a_body_it_must_not_drain(hub):
    """_drain reads only a plain Content-Length of at most DRAIN_MAX_BYTES: a larger one, a chunked
    request, two Content-Length headers or a client waiting for 100 Continue get the refusal at once
    (and a reset if they did send)."""
    json_ct = ("Content-Type", "application/json")
    with running(make_gateway(hub)) as url:
        for headers in (
            [json_ct, ("Content-Length", str(gateway.DRAIN_MAX_BYTES + 1))],
            [json_ct, ("Content-Length", "100"), ("Transfer-Encoding", "chunked")],
            [json_ct, ("Content-Length", "100"), ("Content-Length", "100")],
            [json_ct, ("Content-Length", "100"), ("Expect", "100-continue")],  # holds its body
        ):
            started = time.monotonic()
            assert _answer_without_a_body(url, hub, "/nowhere", headers) == 404, headers
            assert time.monotonic() - started < 4
        twice = [json_ct, ("Content-Length", "2"), ("Content-Length", "2")]
        assert _answer_without_a_body(url, hub, "/enrollments", twice) == 400


def test_a_valid_enrollment_with_transfer_encoding_is_refused(hub):
    """A valid JSON enrollment sent with Transfer-Encoding next to Content-Length is refused (a proxy
    in front could frame it differently), and its invite stays usable."""
    token, record = invite(hub, "framed")
    data = json.dumps(request_for(token)[0]).encode()
    headers = {
        "Content-Type": "application/json",
        "Transfer-Encoding": "chunked",
        "Content-Length": str(len(data)),
    }
    with running(make_gateway(hub)) as url:
        assert raw_request(url, hub, "POST", "/enrollments", data, headers)[0] == 400
        assert status_of(hub, record["id"]) == "active"
        assert post_json(url, hub, request_for(token)[0])[0] == 201  # the control: it was valid


def test_request_size_framing_and_strict_schema(hub):
    token, record = invite(hub, "strict")
    good, _ = request_for(token)
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rsa_csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "strict")]))
        .sign(rsa_key, hashes.SHA256())
        .public_bytes(serialization.Encoding.PEM)
        .decode()
    )
    tampered = good["csr"].replace("A", "B", 1) if "A" in good["csr"][40:] else good["csr"]
    cases = [
        dict(good, extra=1),
        {k: v for k, v in good.items() if k != "signing_key"},  # a worker must send its key
        dict(good, agent="strict\n"),
        dict(good, password="short"),
        dict(good, password=good["password"] + "\n"),  # '$' in the schema matches before a newline
        dict(good, signing_key="ed25519:" + "A" * 43 + "="[:0] + "B"),
        dict(good, csr=rsa_csr),
        dict(good, csr=tampered),
        dict(good, project="a.b"),
        [good],
    ]
    with running(make_gateway(hub, enrollments_per_source=100)) as url:
        for case in cases:
            assert post_json(url, hub, case)[0] == 400, case if isinstance(case, list) else sorted(case)
        headers = {"Content-Type": "application/json"}
        too_big = json.dumps(dict(good, pad="x" * gateway.MAX_BODY_BYTES)).encode()
        assert raw_request(url, hub, "POST", "/enrollments", too_big, headers)[0] == 413
        assert raw_request(url, hub, "POST", "/enrollments", b"{", headers)[0] == 400
        assert raw_request(url, hub, "POST", "/enrollments", json.dumps(good).encode(), {})[0] == 400
        smuggle = {"Content-Type": "application/json", "Transfer-Encoding": "chunked", "Content-Length": "5"}
        assert raw_request(url, hub, "POST", "/enrollments", b"0\r\n\r\n", smuggle)[0] == 400
    assert status_of(hub, record["id"]) == "active"


def test_an_observer_invite_refuses_a_signing_key(hub):
    token, record = invite(hub, "viewer", "observer")
    req, _ = request_for(token)
    req["signing_key"] = onboard.generate_keys("viewer", False).public_key
    with running(make_gateway(hub)) as url:
        assert post_json(url, hub, req)[0] == 400
    assert status_of(hub, record["id"]) == "active"


def test_a_failure_after_the_invite_is_spent_rolls_everything_back(hub):
    auth_before = (hub / "auth.conf").read_text()
    trusted_before = (hub / "trusted_keys.toml").read_text()
    rec = Recorder(fail=True)
    token, record = invite(hub, "unlucky")
    with running(make_gateway(hub, rec)) as url:
        assert post_json(url, hub, request_for(token)[0]) == (500, b'{"error": "enrollment failed"}')
    assert (hub / "auth.conf").read_text() == auth_before
    assert (hub / "trusted_keys.toml").read_text() == trusted_before
    assert not (hub / "enrolled" / "unlucky.toml").exists()
    assert "unlucky" not in (hub / "roles.conf").read_text()
    assert status_of(hub, record["id"]) == "failed"
    assert rec.reloads == 2  # once with the new user, once after removing it


def _boom(*args, **kwargs):
    raise OSError("injected failure")


def _snapshot(hub: Path) -> dict[str, str]:
    files = ["auth.conf", "trusted_keys.toml", "roles.conf"]
    return {f: (hub / f).read_text() for f in files}


# Every step of an enrollment after the invite is spent, in order. A failure at any of them leaves
# nothing that works now or after a later gen-auth.sh run.
FAILURE_POINTS = [
    ("config_test", None),
    ("certificate", (enrollment, "_write_atomic")),
    ("grant", (enrollment, "_set_grant")),
    ("pinned key", (enrollment, "_set_trusted")),
    ("auth.conf", (enrollment, "_rewrite_in_place")),
    ("reload", None),
    ("probe", None),
    ("hub_steps", None),
    ("audit record", (invites.InviteStore, "record")),
    ("install document", (gateway.Gateway, "_install_document")),
    ("commit", (enrollment, "commit")),
]


@needs_scripts
@pytest.mark.parametrize("point", [name for name, _ in FAILURE_POINTS])
def test_a_failure_at_any_step_leaves_nothing_even_after_gen_auth_reruns(hub, monkeypatch, point):
    from .gatewayhub import run_script

    before = _snapshot(hub)
    rec = Recorder()
    gw = make_gateway(hub, rec)
    target = dict(FAILURE_POINTS)[point]
    if target is not None:
        monkeypatch.setattr(*target, _boom)
    elif point == "reload":
        calls = iter([_boom, lambda: None])
        gw.reload = lambda: next(calls)()
    else:
        setattr(gw, point, _boom)
    token, record = invite(hub, "unlucky")
    req, _ = request_for(token)
    with pytest.raises(gateway.HttpError) as caught:
        gw.enroll(json.dumps(req).encode(), "127.0.0.1")
    monkeypatch.undo()
    assert caught.value.status == 500
    assert status_of(hub, record["id"]) == "failed"
    assert _snapshot(hub) == before
    assert not (hub / "enrolled" / "unlucky.toml").exists()
    assert not (hub / "pki" / "enrolled" / "unlucky-cert.pem").exists()
    assert "unlucky" not in enrollment.existing_identities(hub)
    # The operator reruns gen-auth.sh: nothing of the failed enrollment comes back.
    run_script(hub, "gen-auth.sh", "claude", "gw")
    assert "unlucky" not in leaf.parse_auth((hub / "auth.conf").read_text())
    assert "unlucky" not in tomllib.loads((hub / "trusted_keys.toml").read_text())
    assert "unlucky" not in (hub / "roles.conf").read_text()
    # The id is free again for a new invite.
    invite(hub, "unlucky")


@needs_scripts
@pytest.mark.parametrize("point", ["reload", "probe", "hub_steps"])
def test_a_crash_before_the_commit_leaves_nothing_gen_auth_keeps(hub, monkeypatch, point):
    """A crash (no rollback runs at all) after the files are written: without the commit record, a
    later gen-auth.sh run must not turn the leftovers into a working identity."""
    from .gatewayhub import run_script

    class Crash(BaseException):
        pass

    def crash(*args, **kwargs):
        raise Crash

    gw = make_gateway(hub)
    setattr(gw, point, crash)
    monkeypatch.setattr(enrollment, "remove", lambda *a, **k: None)  # the process is gone
    gw.reload = crash if point == "reload" else (lambda: None)
    token, _ = invite(hub, "crashed")
    req, _ = request_for(token)
    with pytest.raises(Crash):
        gw.enroll(json.dumps(req).encode(), "127.0.0.1")
    monkeypatch.undo()
    assert not (hub / "enrolled" / "crashed.toml").exists()  # no commit record
    # gen-auth.sh either refuses (a leftover grant names no identity) or drops the user: never a login.
    out = subprocess.run(
        [str(hub / "gen-auth.sh"), "claude", "gw"], cwd=hub, capture_output=True, text=True, timeout=600
    )
    assert out.returncode != 0 or "crashed" not in leaf.parse_auth((hub / "auth.conf").read_text())
    # The gateway's startup recovery removes the leftovers; then gen-auth.sh runs clean.
    assert make_gateway(hub).recover() == ["crashed"]
    run_script(hub, "gen-auth.sh", "claude", "gw")
    assert "crashed" not in leaf.parse_auth((hub / "auth.conf").read_text())
    assert "crashed" not in tomllib.loads((hub / "trusted_keys.toml").read_text())
    assert "crashed" not in (hub / "roles.conf").read_text()


@needs_scripts
def test_an_enrollment_interrupted_before_its_commit_is_removed_at_startup(hub):
    from .gatewayhub import run_script

    before = _snapshot(hub)
    token, _ = invite(hub, "crashed")
    req, _ = request_for(token)
    identity = enrollment.Identity(
        "crashed", "agent", fake_bcrypt("x"), req["signing_key"], "proj", "developer"
    )
    cert, _ = enrollment.issue_certificate(hub, "crashed", enrollment.check_csr(req["csr"]))
    enrollment.add(hub, identity, cert)  # the process dies here: no commit record
    assert enrollment.uncommitted(hub) == ["crashed"]
    rec = Recorder()
    gw = make_gateway(hub, rec)
    # One reload with a canary user that confirms it, one to drop the canary.
    assert gw.recover() == ["crashed"] and rec.reloads == 2
    assert [u for u, _ in rec.probes] and all(u.startswith(gateway.CANARY_PREFIX) for u, _ in rec.probes)
    assert _snapshot(hub) == before and enrollment.uncommitted(hub) == []
    assert gw.recover() == [] and rec.reloads == 2  # nothing left: no reload
    run_script(hub, "gen-auth.sh", "claude", "gw")
    assert "crashed" not in leaf.parse_auth((hub / "auth.conf").read_text())


def test_auth_conf_is_rewritten_with_every_byte_even_on_short_writes(hub, monkeypatch):
    real = os.pwrite
    monkeypatch.setattr(enrollment.os, "pwrite", lambda fd, data, off: real(fd, bytes(data[:7]), off))
    token, _ = invite(hub, "chunky")
    req, _ = request_for(token)
    gw = make_gateway(hub)
    gw.enroll(json.dumps(req).encode(), "127.0.0.1")
    assert "chunky" in leaf.parse_auth((hub / "auth.conf").read_text())
    monkeypatch.setattr(enrollment.os, "pwrite", lambda fd, data, off: 0)
    path = hub / "trusted_keys.toml"
    before = path.read_bytes()
    with pytest.raises(OSError, match="short write"):
        enrollment._rewrite_in_place(path, "x = 1\n")  # noqa: SLF001
    assert path.read_bytes() == before


def test_an_interrupted_rewrite_never_leaves_an_unparseable_auth_conf(hub, monkeypatch):
    auth = hub / "auth.conf"
    old = auth.read_text()
    new = enrollment.splice_out(old, "claude")  # shorter than the old text
    assert len(new) < len(old)
    seen: list[str] = []

    def crash(fd, length):
        seen.append(auth.read_text())  # what a crash right before the truncate leaves on disk
        raise SystemExit("power loss")

    monkeypatch.setattr(enrollment.os, "ftruncate", crash)
    with pytest.raises(SystemExit):
        enrollment.rewrite_auth(hub, new)
    assert seen[0].rstrip("\n") + "\n" == new  # the new text plus blank lines
    leaf.parse_auth(seen[0])
    assert enrollment.splice_in(enrollment.read_auth(hub), "") or True
    assert auth.read_text() == old  # an exception (not a crash) restores the old bytes


def test_a_read_back_mismatch_restores_the_previous_bytes(hub, monkeypatch):
    path = hub / "roles.conf"
    before = path.read_bytes()
    real = os.pread
    reads: list[int] = []

    def corrupt(fd, n, off):  # the first read (the old bytes) is real, the read-back is not
        reads.append(n)
        data = real(fd, n, off)
        return data if len(reads) == 1 else b"X" * len(data)

    monkeypatch.setattr(enrollment.os, "pread", corrupt)
    with pytest.raises(OSError, match="do not read back"):
        enrollment._rewrite_in_place(path, "# new\n")  # noqa: SLF001
    monkeypatch.undo()
    assert path.read_bytes() == before


def test_a_file_replaced_under_a_bind_mount_is_refused(hub, monkeypatch):
    real = os.stat

    def unlinked(path, *args, **kwargs):
        st = real(path, *args, **kwargs)
        if str(path).endswith("auth.conf"):
            fields = list(st)
            fields[3] = 0  # st_nlink: the host replaced the file, the mount shows the old inode
            return os.stat_result(fields)
        return st

    monkeypatch.setattr(enrollment.os, "stat", unlinked)
    token, record = invite(hub, "stale")
    req, _ = request_for(token)
    with pytest.raises(gateway.HttpError):
        make_gateway(hub).enroll(json.dumps(req).encode(), "127.0.0.1")
    with pytest.raises(ConfigError, match="replaced on the host"):
        enrollment.check_not_replaced(hub / "auth.conf")
    monkeypatch.undo()
    assert "stale" not in leaf.parse_auth((hub / "auth.conf").read_text())


def test_a_config_nats_server_refuses_is_never_written(hub):
    before = _snapshot(hub)
    rec = Recorder()
    gw = make_gateway(hub, rec)
    gw.config_test = _boom
    token, _ = invite(hub, "refused")
    req, _ = request_for(token)
    with pytest.raises(gateway.HttpError):
        gw.enroll(json.dumps(req).encode(), "127.0.0.1")
    assert _snapshot(hub) == before and rec.reloads == 0  # never loaded: nothing to unload


def test_the_new_user_must_log_in_before_201(hub):
    rec = Recorder()
    gw = make_gateway(hub, rec)
    token, _ = invite(hub, "prober")
    req, _ = request_for(token)
    gw.enroll(json.dumps(req).encode(), "127.0.0.1")
    assert rec.probes == [("prober", req["password"])]
    assert rec.tested and "prober" in leaf.parse_auth(rec.tested[-1])


def test_the_command_config_test_feeds_the_candidate_on_stdin(tmp_path):
    seen = tmp_path / "seen"
    ok = gateway.command_config_test(["sh", "-c", f"cat > {seen}"])
    ok("authorization {}\n")
    assert seen.read_text() == "authorization {}\n"
    with pytest.raises(CpeerError, match="refused"):
        gateway.command_config_test(["false"])("x")
    with pytest.raises(ConfigError, match="install nats-server"):
        gateway.command_config_test(["/nonexistent/nats-server"])("x")
    with pytest.raises(ConfigError, match="empty"):
        gateway.command_config_test([])


@needs_scripts
def test_the_gateway_identity_may_only_write_its_audit_entries(hub):
    block = leaf.parse_auth((hub / "auth.conf").read_text())["gw"]
    assert list(block.publish) == [
        "$JS.API.INFO",
        "$JS.API.STREAM.INFO.KV_CPEER_LOG",
        "$KV.CPEER_LOG.*.enrollment.*.*.gw",
    ]
    assert list(block.subscribe) == ["_INBOX_gw.>"]
    assert not block.has_inbox
    assert "inbox-gw" not in (hub / "auth.conf").read_text()  # observers list no gateway inbox


def test_the_client_refuses_a_gateway_whose_ca_does_not_match_the_invite(hub):
    gw = make_gateway(hub)
    calls: list[bytes] = []
    gw.enroll = lambda body, source: calls.append(body)  # type: ignore[method-assign]
    token, _ = invite(hub, "careful")
    forged = invites.Token(**{**token.__dict__, "ca_fingerprint": "a" * 64})
    with running(gw) as url:
        with pytest.raises(CpeerError, match="does not match the fingerprint"):
            onboard.enroll(url, forged.encode())
        with pytest.raises(CpeerError, match="--ca-fingerprint does not match"):
            onboard.enroll(url, token.encode(), ca_fingerprint="b" * 64)
    assert calls == []  # the invite was never sent


def test_the_client_refuses_a_gateway_certificate_for_another_host(hub, tmp_path):
    token, _ = invite(hub, "picky")
    with running(make_gateway(hub)) as url:
        other = url.replace("127.0.0.1", "localhost")  # not in the hub certificate's names
        with pytest.raises(CpeerError, match="does not verify|cannot reach"):
            onboard.enroll(other, token.encode())
    assert status_of(hub, invite(hub, "picky2")[1]["id"]) == "active"


# -- startup checks and operator commands -------------------------------------------------------------


def test_the_gateway_refuses_a_ca_key_readable_by_others(hub):
    os.chmod(hub / "pki" / "ca-key.pem", 0o640)
    with pytest.raises(ConfigError, match="accessible by group/others"):
        make_gateway(hub).check()
    os.chmod(hub / "pki" / "ca-key.pem", 0o600)
    make_gateway(hub).check()


def test_the_gateway_needs_its_grant_and_a_reload_command(hub):
    from context_peer.config import Config

    tested: list[str] = []
    ok = {"reload": lambda: None, "config_test": tested.append, "hub_ready": lambda: None}
    gw = gateway.Gateway(hub, "tls://127.0.0.1:4222", cfg=Config(agent="claude"), **ok)
    with pytest.raises(ConfigError, match="no gateway grant"):
        gw.check()
    gateway.Gateway(hub, "tls://127.0.0.1:4222", cfg=Config(agent="gw"), **ok).check()
    assert set(tested) == {(hub / "auth.conf").read_text()}  # the current file passes nats-server -t
    with pytest.raises(ConfigError, match="reload-command"):
        gateway.Gateway(
            hub, "tls://127.0.0.1:4222", cfg=Config(agent="gw"), config_test=tested.append
        ).check()
    with pytest.raises(ConfigError, match="nats-server"):
        gateway.Gateway(hub, "tls://127.0.0.1:4222", cfg=Config(agent="gw"), reload=lambda: None).check()
    with pytest.raises(ConfigError, match="confirm that reloads"):
        gateway.Gateway(hub, "tls://127.0.0.1:4222", **ok).check()  # no identity: no login probe


def test_admin_invite_prints_the_token_once_and_lists_never_show_it(hub, capsys, tmp_path):
    assert (
        cli.main(["admin", "invite", "fresh", "--role", "auditor", "--project", "p1", "--hub-dir", str(hub)])
        == 0
    )
    out, err = capsys.readouterr()
    token = invites.Token.parse(out.strip())
    assert (token.agent, token.role, token.project) == ("fresh", "auditor", "p1")
    assert token.ca_fingerprint == invites.normalize_fingerprint(
        bundle.ca_fingerprint(enrollment.ca_certificate(hub))
    )
    assert token.secret not in err
    assert cli.main(["admin", "invites", "list", "--hub-dir", str(hub), "--json"]) == 0
    listed = capsys.readouterr().out
    assert token.secret not in listed and token.secret_sha256 not in listed and '"active"' in listed
    out_file = tmp_path / "invite.txt"
    assert (
        cli.main(
            [
                "admin",
                "invite",
                "other",
                "--role",
                "worker",
                "--project",
                "p1",
                "--hub-dir",
                str(hub),
                "-o",
                str(out_file),
            ]
        )
        == 0
    )
    assert oct(os.stat(out_file).st_mode & 0o777) == "0o600" and not capsys.readouterr().out.strip()
    for bad in (
        ["fresh", "--role", "worker", "--project", "p1"],  # already has an active invite
        ["claude", "--role", "worker", "--project", "p1"],  # exists
        ["human", "--role", "worker", "--project", "p1"],
        ["x", "--role", "worker", "--project", "p1", "--ttl", "25h"],
        ["x", "--role", "worker", "--project", "dlq"],
    ):
        assert cli.main(["admin", "invite", *bad, "--hub-dir", str(hub)]) == 1
    assert "cpinv1" not in capsys.readouterr().err


def test_admin_enrollments_revoke_removes_only_enrolled_identities(hub, capsys):
    gw = make_gateway(hub)
    token, _ = invite(hub, "leaver")
    with running(gw) as url:
        onboard.enroll(url, token.encode())
    auth_with = (hub / "auth.conf").read_text()
    assert cli.main(["admin", "enrollments", "revoke", "claude", "--hub-dir", str(hub)]) == 1
    assert (hub / "auth.conf").read_text() == auth_with  # gen-auth.sh identities are never touched
    assert (
        cli.main(
            ["admin", "enrollments", "revoke", "leaver", "--hub-dir", str(hub), "--reload-command", "true"]
        )
        == 0
    )
    assert "leaver" not in leaf.parse_auth((hub / "auth.conf").read_text())
    assert "leaver" not in tomllib.loads((hub / "trusted_keys.toml").read_text())
    assert "leaver" not in (hub / "roles.conf").read_text()
    assert (hub / "pki" / "enrolled" / "leaver-cert.pem.revoked").exists()
    assert (hub / "onboarding" / "auth.conf.prev").read_text() == auth_with
    capsys.readouterr()
    assert cli.main(["admin", "enrollments", "list", "--hub-dir", str(hub), "--json"]) == 0
    events = [e["event"] for e in json.loads(capsys.readouterr().out)]
    assert events == ["enrollment", "revoked"]


def test_auth_conf_is_rewritten_in_place(hub):
    """The hub mounts auth.conf as a single file: a rename would not reach the container."""
    inode = os.stat(hub / "auth.conf").st_ino
    token, _ = invite(hub, "inplace")
    with running(make_gateway(hub)) as url:
        onboard.enroll(url, token.encode())
    assert os.stat(hub / "auth.conf").st_ino == inode


def test_the_secret_guard_refuses_an_invite(hub):
    token, _ = invite(hub, "leaky")
    findings = secret_guard.scan(f"here is my invite: {token.encode()}")
    assert [f.rule for f in findings] == ["context-peer-invite"]


def test_token_parsing_never_echoes_the_input():
    with pytest.raises(ConfigError) as err:
        invites.Token.parse("cpinv1.zzzz.secret-material")
    assert "secret-material" not in str(err.value)
    assert "secret" not in repr(invites.Token("0" * 16, "a", "worker", "p", "0" * 64, "s3cr3t"))


def test_gen_tls_ignores_enrolled_certificates(hub):
    """gen-tls.sh reissues pki/clients/* whose key is missing; enrolled certificates live apart."""
    token, _ = invite(hub, "kept")
    with running(make_gateway(hub)) as url:
        onboard.enroll(url, token.encode())
    cert = (hub / "pki" / "enrolled" / "kept-cert.pem").read_bytes()
    out = subprocess.run([str(hub / "gen-tls.sh")], cwd=hub, capture_output=True, text=True, timeout=300)
    assert out.returncode == 0, out.stderr
    assert (hub / "pki" / "enrolled" / "kept-cert.pem").read_bytes() == cert
    assert not (hub / "pki" / "clients" / "kept-cert.pem").exists()


# -- slow clients and logs ---------------------------------------------------------------------------


def test_query_strings_are_never_logged(hub, caplog):
    caplog.set_level(logging.DEBUG)
    with running(make_gateway(hub)) as url:
        status, _ = raw_request(url, hub, "GET", "/openapi.json?token=cpinv1.secretvalue#frag")
        assert status == 404  # no route takes a query string
        assert raw_request(url, hub, "GET", "/ca.pem")[0] == 200
    assert "secretvalue" not in caplog.text and "token=" not in caplog.text
    assert "GET /openapi.json 404" in caplog.text and "GET /ca.pem 200" in caplog.text


def _connect(url: str):
    import socket as socketlib

    target = onboard.parse_url(url)
    return socketlib.create_connection((target.host, target.port), timeout=5)


def _closed_by_server(sock, within: float) -> bool:
    sock.settimeout(within)
    try:
        return sock.recv(1) == b""
    except (ConnectionResetError, BrokenPipeError):
        return True
    except TimeoutError:
        return False


def test_one_source_cannot_hold_more_than_its_share_of_connections(hub):
    with running(make_gateway(hub)) as url:
        idle = [_connect(url) for _ in range(gateway.MAX_CONNECTIONS_PER_SOURCE)]
        try:
            time.sleep(0.3)
            extra = _connect(url)  # dropped on accept, before any TLS or header byte
            assert _closed_by_server(extra, 3)
            extra.close()
            assert not _closed_by_server(idle[0], 0.2)  # the earlier ones are still served
        finally:
            for s in idle:
                s.close()
        time.sleep(0.3)
        assert raw_request(url, hub, "GET", "/ca.pem")[0] == 200  # slots are given back


def test_a_client_trickling_its_headers_is_cut_off_at_the_deadline(hub, monkeypatch):
    monkeypatch.setattr(gateway, "REQUEST_DEADLINE", 1.5)
    with running(make_gateway(hub)) as url:
        target = onboard.parse_url(url)
        raw = _connect(url)
        conn = ctx_for(hub).wrap_socket(raw, server_hostname=target.host)
        start = time.monotonic()
        conn.sendall(b"GET /ca.pem HTTP/1.1\r\n")
        closed = False
        try:
            while time.monotonic() - start < 8:
                conn.sendall(b"X-Slow: 1\r\n")  # each byte resets the per-read timeout ...
                time.sleep(0.3)
        except (OSError, ssl.SSLError):
            closed = True  # ... but not the deadline of the whole exchange
        conn.close()
        assert closed and time.monotonic() - start < 5


def test_enrolled_certificates_last_30_days_by_default(hub):
    token, _ = invite(hub, "shortlived")
    req, _ = request_for(token)
    make_gateway(hub).enroll(json.dumps(req).encode(), "127.0.0.1")
    cert = x509.load_pem_x509_certificate((hub / "pki" / "enrolled" / "shortlived-cert.pem").read_bytes())
    lifetime = cert.not_valid_after_utc - cert.not_valid_before_utc
    assert lifetime.days <= 31 and gateway.Gateway.cert_days == 30  # type: ignore[attr-defined]


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() != 0, reason="needs root to give files away")
def test_files_written_by_root_keep_the_gateway_users_ownership(hub):
    uid = 54321
    store = hub / "onboarding"
    store.mkdir(mode=0o700, exist_ok=True)
    os.chown(store, uid, uid)
    for sub in ("enrolled", "pki/enrolled"):
        (hub / sub).mkdir(parents=True, exist_ok=True)
        os.chown(hub / sub, uid, uid)
    invite(hub, "owned")  # e.g. sudo cpeer admin invite
    with invites.InviteStore(hub).locked():
        invites.InviteStore(hub).record({"event": "test"})
    for name in ("invites.json", "enrollments.jsonl", ".lock"):
        assert os.stat(store / name).st_uid == uid, name
    token, _ = invite(hub, "owned2")
    req, _ = request_for(token)
    make_gateway(hub).enroll(json.dumps(req).encode(), "127.0.0.1")
    assert os.stat(hub / "enrolled" / "owned2.toml").st_uid == uid
    assert os.stat(hub / "pki" / "enrolled" / "owned2-cert.pem").st_uid == uid


# -- deployment hardening ----------------------------------------------------------------------------

DEPLOY_DIR = Path(__file__).resolve().parent.parent / "deploy"


def _gateway_service() -> str:
    text = (DEPLOY_DIR / "compose.yaml").read_text()
    start = text.index("\n  gateway:\n")
    end = text.index("\nvolumes:\n", start)
    return text[start:end]


def test_the_compose_gateway_runs_unprivileged_with_exactly_its_files():
    svc = _gateway_service()
    assert 'user: "${CPEER_GATEWAY_UID:-10001}' in svc
    assert "cap_drop: [ALL]" in svc and "cap_add: [KILL]" in svc
    assert 'security_opt: ["no-new-privileges:true"]' in svc and "read_only: true" in svc
    mounts = [ln.strip()[2:] for ln in svc.splitlines() if ln.strip().startswith("- ./")]
    sources = {m.split(":", 1)[0] for m in mounts}
    assert sources == {
        "./auth.conf",
        "./roles.conf",
        "./trusted_keys.toml",
        "./enrolled",
        "./pki/enrolled",
        "./onboarding",
        "./pki/ca-key.pem",
        "./tls/ca.pem",
        "./tls/server-cert.pem",
        "./tls/server-key.pem",
        "./secrets/${CPEER_GATEWAY_ID",
        "./pki/clients/${CPEER_GATEWAY_ID",
    }
    writable = {m.split(":", 1)[0] for m in mounts if not m.endswith(":ro,z")}
    assert writable == {
        "./auth.conf",
        "./roles.conf",
        "./trusted_keys.toml",
        "./enrolled",
        "./pki/enrolled",
        "./onboarding",
    }
    image = (DEPLOY_DIR / "gateway" / "Containerfile").read_text()
    assert "\nUSER 10001:10001\n" in image and "COPY --from=nats /nats-server" in image


def test_the_systemd_gateway_has_no_privilege_and_a_read_only_view():
    unit = (DEPLOY_DIR / "gateway" / "cpeer-gateway.service").read_text()
    lines = set(unit.splitlines())
    for line in (
        "User=cpeer-gateway",
        "NoNewPrivileges=yes",
        "CapabilityBoundingSet=",
        "AmbientCapabilities=",
        "ProtectSystem=strict",
        "ReadWritePaths=HUB_DIR/auth.conf HUB_DIR/roles.conf HUB_DIR/trusted_keys.toml",
        "ReadWritePaths=HUB_DIR/enrolled HUB_DIR/pki/enrolled HUB_DIR/onboarding",
        "TemporaryFileSystem=HUB_DIR/human:ro HUB_DIR/secrets:ro HUB_DIR/pki/clients:ro",
    ):
        assert line in lines, line
    assert '--reload-command "/usr/bin/touch HUB_DIR/onboarding/reload-request"' in unit
    path = (DEPLOY_DIR / "gateway" / "cpeer-hub-reload.path").read_text()
    assert "PathChanged=HUB_DIR/onboarding/reload-request" in path
    service = (DEPLOY_DIR / "gateway" / "cpeer-hub-reload.service").read_text()
    assert "ExecStart=/usr/bin/podman kill --signal HUP cpeer-hub" in service
    limits = dict(ln.split("=", 1) for ln in service.splitlines() if ln.startswith("StartLimit"))
    assert int(limits["StartLimitIntervalSec"]) > 0 and 0 < int(limits["StartLimitBurst"]) <= 60  # bounded


@needs_scripts
@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() != 0, reason="prepare-files.sh runs as root")
def test_prepare_files_gives_the_gateway_user_its_files_and_nothing_else(hub):
    shutil.copy(DEPLOY_DIR / "gateway" / "prepare-files.sh", hub / "prepare-files.sh")
    out = subprocess.run(
        [str(hub / "prepare-files.sh"), "--uid", "54321", "--gid", "54322", "--identity", "gw"],
        cwd=hub,
        capture_output=True,
        text=True,
    )
    assert out.returncode == 0, out.stderr
    owned = {str(p.relative_to(hub)) for p in hub.rglob("*") if p.stat().st_uid == 54321}
    assert owned >= {
        "auth.conf",
        "roles.conf",
        "trusted_keys.toml",
        "enrolled",
        "pki/enrolled",
        "onboarding",
        "pki/ca-key.pem",
        "tls/server-key.pem",
        "secrets/gw.toml",
        "pki/clients/gw-key.pem",
    }
    assert not any(
        o.startswith(("human", "secrets/claude", "pki/clients/claude", "pki/clients/human")) for o in owned
    )
    assert (hub / "auth.conf").stat().st_gid == 54322 and (hub / "pki").stat().st_gid == 54322
    refused = subprocess.run(
        [str(hub / "prepare-files.sh"), "--uid", "0"], cwd=hub, capture_output=True, text=True
    )
    assert refused.returncode != 0 and "never runs as root" in refused.stderr


def _compose_mounts(service: str) -> set[str]:
    """The bind mounts of a compose service, as SOURCE:TARGET:OPTIONS with ./ for the hub directory."""
    return {ln.strip()[2:] for ln in service.splitlines() if ln.strip().startswith("- ./")}


def _gateway_mounts_for(identity: str) -> set[str]:
    return {m.replace("${CPEER_GATEWAY_ID:-gateway}", identity) for m in _compose_mounts(_gateway_service())}


def _quadlet(name: str) -> list[str]:
    return (DEPLOY_DIR / "quadlet" / name).read_text().splitlines()


def test_every_hub_start_path_checks_the_data_volume():
    """No path starts the hub on a volume chosen by default: compose has no default name (it refuses
    without CPEER_DATA_VOLUME), and the documented podman run and the quadlet run the check first."""
    compose = (DEPLOY_DIR / "compose.yaml").read_text()
    volumes = compose.split("\nvolumes:\n", 1)[1]
    assert "  cpeer-data:\n" in volumes and "    name: ${CPEER_DATA_VOLUME:?" in volumes
    assert "      - cpeer-data:/data\n" in compose
    readme = (DEPLOY_DIR.parent / "README.md").read_text()
    assert "./check-data-volume.sh cpeer-data &&" in readme and "-v cpeer-data:/data" in readme
    doc = (DEPLOY_DIR.parent / "docs" / "onboarding.md").read_text()
    assert "./check-data-volume.sh cpeer-data &&\npodman run -d --name cpeer-hub" in doc
    hub = _quadlet("cpeer-hub.container")
    assert "Volume=cpeer-data:/data" in hub and "ExecStartPre=HUB_DIR/check-data-volume.sh cpeer-data" in hub
    assert (DEPLOY_DIR.parent / ".gitignore").read_text().count("deploy/.env\n") == 1


def _check_volume(tmp_path: Path, existing: list[str], *args: str) -> subprocess.CompletedProcess:
    engine = tmp_path / "engine"
    engine.write_text("#!/bin/sh\n" + "".join(f"echo {v}\n" for v in existing))
    engine.chmod(0o755)
    env = {k: v for k, v in os.environ.items() if k != "CPEER_DATA_VOLUME"}
    return subprocess.run(
        [str(DEPLOY_DIR / "check-data-volume.sh"), *args],
        capture_output=True,
        text=True,
        env={**env, "CPEER_ENGINE": str(engine)},
    )


MISSING, AMBIGUOUS = "does not exist, but these do", "exists, but so do these"


@pytest.mark.parametrize(
    ("existing", "args", "refusal"),
    [
        ([], [], None),  # a new hub
        (["cpeer-data"], [], None),
        (["other", "cpeer-data"], ["cpeer-data"], None),
        (["deploy_cpeer-data"], [], MISSING),  # an older compose hub: its streams are there
        (["deploy_cpeer-data"], ["cpeer-data"], MISSING),
        (["deploy_cpeer-data"], ["deploy_cpeer-data"], None),
        (["cpeer-data"], ["deploy_cpeer-data"], MISSING),  # a podman run hub, compose pointed elsewhere
        (["unrelated"], [], None),
        (["cpeer-data"], ["cpeer.data"], MISSING),  # a fixed string, not a pattern
        (["cpeerXdata"], ["cpeer.data"], None),  # not a data volume (no "cpeer-data" in its name)
        (["cpeer-data-old"], [], MISSING),  # a renamed copy is a data volume too
        (["cpeer-data", "deploy_cpeer-data"], [], AMBIGUOUS),  # an empty cpeer-data next to the real one
        (["deploy_cpeer-data", "cpeer-data"], ["deploy_cpeer-data"], AMBIGUOUS),
        (["cpeer-data", "cpeer-data-old"], [], AMBIGUOUS),
        (["cpeer-data", "cpeer-data-old"], ["--ignore", "cpeer-data-old"], None),  # a declared backup
        (["cpeer-data", "cpeer-data-old"], ["--ignore", "cpeer-data-old", "cpeer-data"], None),
        (["cpeer-data", "cpeer-data-old", "deploy_cpeer-data"], ["--ignore", "cpeer-data-old"], AMBIGUOUS),
        (["cpeer-data-old"], ["--ignore", "cpeer-data-old"], None),  # only a backup: a new hub
        (["cpeer-data.old"], ["--ignore", "cpeer-dataXold"], MISSING),  # --ignore is a fixed string too
    ],
)
def test_the_data_volume_check(tmp_path, existing, args, refusal):
    out = _check_volume(tmp_path, existing, *args)
    if refusal is None:
        assert out.returncode == 0, out.stderr
    else:
        assert out.returncode == 1 and refusal in out.stderr, out.stderr
        listed = [ln.strip() for ln in out.stderr.splitlines() if ln.startswith("  ")]
        ignored = args[args.index("--ignore") + 1] if "--ignore" in args else None
        volume = next((a for a in args if a != ignored and a != "--ignore"), "cpeer-data")
        assert listed == [v for v in existing if "cpeer-data" in v and v not in (volume, ignored)]


@pytest.mark.parametrize(
    "args",
    [
        ["--ignore", "bad name"],
        ["--ignore"],
        ["--ignore", "cpeer-data", "cpeer-data"],  # the volume itself
        ["cpeer-data", "deploy_cpeer-data"],
        ["--force"],
    ],
)
def test_the_data_volume_check_refuses_bad_arguments(tmp_path, args):
    assert _check_volume(tmp_path, ["cpeer-data"], *args).returncode == 2


def test_the_data_volume_check_fails_closed_when_the_engine_fails(tmp_path):
    engine = tmp_path / "engine"
    engine.write_text("#!/bin/sh\nexit 125\n")
    engine.chmod(0o755)
    env = {k: v for k, v in os.environ.items() if k != "CPEER_DATA_VOLUME"}
    out = subprocess.run(
        [str(DEPLOY_DIR / "check-data-volume.sh")],
        capture_output=True,
        text=True,
        env={**env, "CPEER_ENGINE": str(engine)},
    )
    assert out.returncode != 0


def test_the_data_volume_check_takes_the_compose_variable(tmp_path):
    engine = tmp_path / "engine"
    engine.write_text("#!/bin/sh\necho deploy_cpeer-data\n")
    engine.chmod(0o755)
    out = subprocess.run(
        [str(DEPLOY_DIR / "check-data-volume.sh")],
        capture_output=True,
        text=True,
        env={**os.environ, "CPEER_ENGINE": str(engine), "CPEER_DATA_VOLUME": "deploy_cpeer-data"},
    )
    assert out.returncode == 0, out.stderr
    assert _check_volume(tmp_path, ["x"], "bad name").returncode == 2


def test_the_gateway_refuses_to_start_on_a_hub_without_its_log(hub):
    gw = make_gateway(hub)

    def missing() -> None:
        raise ConfigError("the hub has no KV_CPEER_LOG stream")

    gw.hub_ready = missing
    with pytest.raises(ConfigError, match="KV_CPEER_LOG"):
        gw.check()
    ready: list[int] = []
    gw.hub_ready = lambda: ready.append(1)
    gw.check()
    assert ready == [1]


def test_a_503_for_a_valid_invite_uses_no_attempt(hub, monkeypatch):
    """While a reload is owed, the holder of a valid invite gets 503 as often as it retries, without
    using up its per-invite or per-source attempts; a forged token still does."""
    rec = Recorder(fail=True)
    gw = make_gateway(hub, rec, attempts_per_invite=2, enrollments_per_source=3)
    gw.refused = _boom
    token, _ = invite(hub, "sticky")
    with pytest.raises(gateway.HttpError):
        gw.post_enrollment(json.dumps(request_for(token)[0]).encode(), "10.0.0.9")  # owes a reload
    rec.fail = False
    gw.probe = _boom  # the reload stays unconfirmed
    monkeypatch.setattr(gateway, "RELOAD_RETRY", 0.0)
    valid, _ = invite(hub, "patient")
    body = json.dumps(request_for(valid)[0]).encode()
    for _ in range(6):
        with pytest.raises(gateway.HttpError) as caught:
            gw.post_enrollment(body, "10.0.0.1")
        assert caught.value.status == 503
    forged = invites.Token(
        valid.invite_id, valid.agent, valid.role, valid.project, valid.ca_fingerprint, "0" * 64
    )
    statuses = []
    for _ in range(3):
        with pytest.raises(gateway.HttpError) as caught:
            gw.post_enrollment(json.dumps(request_for(forged)[0]).encode(), "10.0.0.2")
        statuses.append(caught.value.status)
    assert statuses == [403, 403, 429]  # forged attempts count


def test_the_gateway_quadlet_starts_after_the_hub_with_the_compose_settings():
    hub, gw = _quadlet("cpeer-hub.container"), _quadlet("cpeer-gateway.container")
    assert "Requires=cpeer-hub.service" in gw and "After=cpeer-hub.service" in gw
    assert "ContainerName=cpeer-hub" in hub and "ContainerName=cpeer-gateway" in gw
    assert "PodmanArgs=--pid=container:cpeer-hub" in gw
    for line in ("User=10001", "Group=10001", "DropCapability=ALL", "AddCapability=KILL"):
        assert line in gw, line
    assert "NoNewPrivileges=true" in gw and "ReadOnly=true" in gw and "Pull=never" in gw
    assert sum(ln.startswith("AddCapability=") for ln in gw) == 1
    assert all("Restart=always" in unit for unit in (hub, gw))
    mounts = {ln.split("=", 1)[1].replace("HUB_DIR/", "./") for ln in gw if ln.startswith("Volume=")}
    assert mounts == _gateway_mounts_for("gateway")
    image = re.search(r"image: (docker\.io/library/nats:\S+)", (DEPLOY_DIR / "compose.yaml").read_text())
    assert f"Image={image.group(1)}" in hub
    hub_mounts = {
        ln.split("=", 1)[1].replace("HUB_DIR/", "./") for ln in hub if ln.startswith("Volume=HUB_DIR/")
    }
    compose = (DEPLOY_DIR / "compose.yaml").read_text()
    nats = compose[compose.index("\n  nats:\n") : compose.index("\n  gateway:\n")]
    assert hub_mounts <= _compose_mounts(nats) and "./auth.conf:/etc/nats/auth.conf:ro,z" in hub_mounts


def test_the_documented_podman_run_gateway_matches_compose():
    """docs/onboarding.md's podman run path for hosts without podman-compose: the same mounts and
    the same hardening as the compose service."""
    doc = (DEPLOY_DIR.parent / "docs" / "onboarding.md").read_text()
    section = doc.split("**Without podman-compose.**", 1)[1].split("**Boot order.**", 1)[0]
    run = section[section.index("podman run -d --name cpeer-gateway") :].split("```", 1)[0]
    mounts = {m.replace('"$PWD/', "./").rstrip('"') for m in re.findall(r'-v ("\$PWD/[^"]+")', run)}
    assert mounts == _gateway_mounts_for("gateway")
    for flag in (
        "--pid container:cpeer-hub",
        "--user 10001:10001",
        "--cap-drop ALL --cap-add KILL",
        "--security-opt no-new-privileges",
        "--read-only",
        "--tmpfs /tmp:size=16m,mode=1777",
        "--reload-pid=1",
    ):
        assert flag in run, flag
    assert run.count("--cap-add") == 1


def _shim(directory: Path, name: str, script: str) -> None:
    directory.mkdir(exist_ok=True)
    directory.chmod(0o755)
    (directory / name).write_text("#!/bin/sh\n" + script)
    (directory / name).chmod(0o755)


@pytest.fixture
def outside() -> Path:
    """A directory outside the hub that any uid can traverse (shims, call logs, victims)."""
    import tempfile

    path = Path(tempfile.mkdtemp(prefix="cpeer-outside-", dir="/var/tmp"))
    path.chmod(0o755)
    yield path
    shutil.rmtree(path)


def _prepare(
    hub: Path, *args: str, path: str | None = None, env: dict[str, str] | None = None
) -> subprocess.CompletedProcess:
    shutil.copy(DEPLOY_DIR / "gateway" / "prepare-files.sh", hub / "prepare-files.sh")
    env = {**os.environ, **(env or {})}
    if path is not None:
        env["PATH"] = f"{path}:{env['PATH']}"
    return subprocess.run(
        [str(hub / "prepare-files.sh"), "--uid", "54321", "--identity", "gw", *args],
        cwd=hub,
        capture_output=True,
        text=True,
        env=env,
    )


@needs_scripts
@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() != 0, reason="prepare-files.sh runs as root")
@pytest.mark.parametrize("selinux", [True, False])
def test_prepare_files_creates_the_reload_trigger_with_its_directorys_label(hub, outside, selinux):
    """The .path unit cannot watch a trigger with another SELinux label: prepare-files.sh creates it,
    as the gateway's user, and runs chcon --reference on it (onboarding/ itself) only when SELinux is
    enabled."""
    shim, calls = outside / "shim", outside / "chcon.calls"
    _shim(shim, "selinuxenabled", f"exit {0 if selinux else 1}\n")
    _shim(shim, "chcon", f'echo "$(id -u) $@" >> {calls}\n')
    calls.touch(mode=0o666)
    calls.chmod(0o666)
    out = _prepare(hub, path=str(shim))
    assert out.returncode == 0, out.stderr
    trigger = hub / "onboarding" / "reload-request"
    assert trigger.is_file() and not trigger.is_symlink()
    assert trigger.stat().st_uid == 54321 and trigger.stat().st_mode & 0o777 == 0o600
    assert calls.read_text().splitlines() == (["54321 --reference=. reload-request"] if selinux else [])


@needs_scripts
@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() != 0, reason="prepare-files.sh runs as root")
def test_prepare_files_refuses_a_reload_trigger_that_is_a_symlink(hub, tmp_path):
    (hub / "onboarding").mkdir(mode=0o700)
    (hub / "onboarding" / "reload-request").symlink_to(tmp_path / "elsewhere")
    out = _prepare(hub)
    assert out.returncode == 1 and "not a regular file" in out.stderr
    assert not (tmp_path / "elsewhere").exists()


def _state(path: Path) -> tuple:
    st = os.stat(path, follow_symlinks=False)
    try:
        label = os.getxattr(path, "security.selinux", follow_symlinks=False)
    except OSError:
        label = None
    return st.st_uid, st.st_gid, st.st_mode, label, path.read_bytes()


@needs_scripts
@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() != 0, reason="prepare-files.sh runs as root")
@pytest.mark.parametrize("trigger_link", [False, True])
def test_a_rerun_as_root_never_follows_links_the_gateway_planted(hub, outside, trigger_link):
    """The gateway's user owns enrolled/, pki/enrolled/ and onboarding/ and can plant symlinks (and,
    where the kernel allows it, hard links) there. Rerunning prepare-files.sh as root, as the docs
    ask after every gen-tls.sh run, must not change the owner, mode, label or content of any file
    outside the hub through them."""
    first = _prepare(hub)
    assert first.returncode == 0, first.stderr
    victims = {}
    for n in ("onboarding", "enrolled", "pki-enrolled", "hardlink", "trigger"):
        # A hard link needs the same file system as the hub: that victim sits next to the hub.
        v = (hub.parent if n == "hardlink" else outside) / f"victim-{n}"
        v.write_text("root's\n")
        v.chmod(0o644)
        victims[n] = v
    plants = {
        "onboarding": hub / "onboarding" / "evil",
        "enrolled": hub / "enrolled" / "evil.toml",
        "pki-enrolled": hub / "pki" / "enrolled" / "evil-cert.pem",
    }
    for n, link in plants.items():
        link.symlink_to(victims[n])
        os.lchown(link, 54321, 54321)
    os.link(victims["hardlink"], hub / "onboarding" / "hard")  # protected_hardlinks off, or same owner
    if trigger_link:
        (hub / "onboarding" / "reload-request").unlink()
        (hub / "onboarding" / "reload-request").symlink_to(victims["trigger"])
        os.lchown(hub / "onboarding" / "reload-request", 54321, 54321)
    before = {n: _state(v) for n, v in victims.items()}
    out = _prepare(hub)
    assert {n: _state(v) for n, v in victims.items()} == before
    if trigger_link:
        assert out.returncode == 1 and "not a regular file" in out.stderr
    else:
        assert out.returncode == 0, out.stderr
        assert "onboarding/hard" in out.stderr  # reported, not given away


@needs_scripts
@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() != 0, reason="prepare-files.sh runs as root")
def test_a_first_run_gives_away_what_root_put_in_its_own_directories(hub, outside):
    """Before the gateway ever owned them, the directories hold only what root wrote (e.g. sudo cpeer
    admin invite): those entries go to the gateway's user, without following links."""
    (hub / "onboarding").mkdir(mode=0o700)
    (hub / "onboarding" / "invites.json").write_text("{}")
    victim = outside / "victim"
    victim.write_text("root's\n")
    (hub / "onboarding" / "stray").symlink_to(victim)
    before = _state(victim)
    out = _prepare(hub)
    assert out.returncode == 0, out.stderr
    assert (hub / "onboarding" / "invites.json").stat().st_uid == 54321
    assert os.lstat(hub / "onboarding" / "stray").st_uid == 54321  # the link itself
    assert _state(victim) == before


@needs_scripts
@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() != 0, reason="prepare-files.sh runs as root")
def test_a_first_run_gives_the_entries_away_before_their_directory(hub, outside):
    """While root's chown -h walks a directory's entries, the directory is still root's: the
    gateway's user cannot add or swap an entry (a hard link to a root file) in the meantime."""
    real = shutil.which("chown")
    shim, calls = outside / "shim", outside / "chown.calls"
    _shim(
        shim,
        "chown",
        f'case " $* " in *" onboarding/invites.json "*) stat -c %u onboarding >> {calls} ;; esac\n'
        f'exec {real} "$@"\n',
    )
    (hub / "onboarding").mkdir(mode=0o700)
    (hub / "onboarding" / "invites.json").write_text("{}")
    out = _prepare(hub, path=str(shim))
    assert out.returncode == 0, out.stderr
    assert (hub / "onboarding" / "invites.json").stat().st_uid == 54321
    assert calls.read_text().splitlines() == [str(os.geteuid())]  # onboarding/ was still root's


@needs_scripts
@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() != 0, reason="prepare-files.sh runs as root")
@pytest.mark.parametrize("directory", ["enrolled", "pki/enrolled", "onboarding"])
@pytest.mark.parametrize("kind", ["symlink", "file"])
def test_prepare_files_refuses_a_gateway_directory_that_is_not_a_directory(hub, outside, directory, kind):
    """The three gateway directories must be real directories: through a symlink, root would hand the
    gateway (or rewrite) whatever it points to."""
    target = outside / "target"
    target.mkdir()
    (target / "keep").write_text("root's\n")
    path = hub / directory
    if path.exists() or path.is_symlink():
        shutil.rmtree(path) if path.is_dir() and not path.is_symlink() else path.unlink()
    if kind == "symlink":
        path.symlink_to(target, target_is_directory=True)
    else:
        path.write_text("not a directory\n")
    before = {p: _state(p) for p in (target / "keep",)}, os.stat(target)
    out = _prepare(hub)
    assert out.returncode != 0
    if kind == "symlink":
        assert out.returncode == 1 and f"{directory} is not a directory" in out.stderr
    assert ({p: _state(p) for p in (target / "keep",)}, os.stat(target)) == before
    assert os.lstat(path).st_uid != 54321 and (hub / "auth.conf").stat().st_uid != 54321  # nothing given


@needs_scripts
@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() != 0, reason="prepare-files.sh runs as root")
def test_a_failing_listing_stops_prepare_files(hub, outside):
    """The listing filters find's output: a find that fails must still stop the script, never end
    in its success message."""
    real = shutil.which("find")
    shim = outside / "shim"
    _shim(shim, "find", f'case " $* " in *" -print0 "*) exit 1 ;; esac\nexec {real} "$@"\n')
    out = _prepare(hub, path=str(shim))
    assert out.returncode != 0 and "owns the gateway's files" not in out.stderr


@needs_scripts
@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() != 0, reason="prepare-files.sh runs as root")
def test_the_listing_file_never_lives_in_a_tmpdir_the_gateway_can_write(hub, outside):
    """Root may run the script with a TMPDIR the gateway's user can write (sudo -E). The listing file
    is reopened by path between directories, so it must live in the hub directory: here the gateway's
    user swaps everything in its TMPDIR for a link to a root file each time tr runs."""
    first = _prepare(hub)
    assert first.returncode == 0, first.stderr
    tmpdir = outside / "gateway-tmp"
    tmpdir.mkdir(mode=0o700)
    os.chown(tmpdir, 54321, 54321)
    victim = outside / "victim"
    victim.write_text("root's\n")
    victim.chmod(0o600)
    before = _state(victim)
    real, shim = shutil.which("tr"), outside / "shim"
    swap = f'for f in "$1"/*; do [ -e "$f" ] || continue; rm -f "$f"; ln -s {victim} "$f"; done'
    _shim(
        shim,
        "tr",
        f"setpriv --reuid=54321 --regid=54321 --clear-groups sh -c '{swap}' _ {tmpdir}\n"
        f'ls -A {tmpdir} >> {outside}/seen\nexec {real} "$@"\n',
    )
    out = _prepare(hub, path=str(shim), env={"TMPDIR": str(tmpdir)})
    assert out.returncode == 0, out.stderr
    assert _state(victim) == before
    assert not (outside / "seen").read_text().strip()  # nothing was ever created in TMPDIR
    assert not list(hub.glob(".prepare-files.*"))  # and nothing is left in the hub


@needs_scripts
@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() != 0, reason="prepare-files.sh runs as root")
def test_the_left_alone_listing_never_prints_control_characters(hub):
    """The gateway's user picks the names in its directories: the listing of entries it does not own
    shows every unprintable byte as '?', so no escape sequence reaches root's terminal."""
    first = _prepare(hub)
    assert first.returncode == 0, first.stderr
    name = "x\x1b]0;owned\x07\nfake line\r\xc3\xa9"
    (hub / "onboarding").joinpath(os.fsdecode(name.encode("latin-1"))).write_text("")
    out = subprocess.run(
        [str(hub / "prepare-files.sh"), "--uid", "54321", "--identity", "gw"],
        cwd=hub,
        capture_output=True,
    )
    assert out.returncode == 0, out.stderr
    assert b"onboarding/x?]0;owned??fake line???\n" in out.stderr
    assert not set(out.stderr) & (set(range(32)) - {10} | set(range(127, 256)))


# -- rollback confirmation, deadlines, repair, lock ---------------------------------------------------


def test_a_rollback_after_the_reload_confirms_the_user_is_gone(hub):
    rec = Recorder(fail=True)  # hub_steps fails after the user was loaded
    gw = make_gateway(hub, rec)
    token, _ = invite(hub, "gone")
    req, _ = request_for(token)
    with pytest.raises(gateway.HttpError):
        gw.enroll(json.dumps(req).encode(), "127.0.0.1")
    assert rec.refusals == [("gone", req["password"])]
    assert not (hub / "onboarding" / gateway.RELOAD_PENDING).exists()


def test_an_unconfirmed_rollback_stops_enrollments_until_a_restart_reloads(hub):
    rec = Recorder(fail=True)
    gw = make_gateway(hub, rec)
    gw.refused = _boom  # the hub still accepts the rolled-back user
    token, _ = invite(hub, "sticky")
    req, _ = request_for(token)
    with pytest.raises(gateway.HttpError):
        gw.enroll(json.dumps(req).encode(), "127.0.0.1")
    assert (hub / "onboarding" / gateway.RELOAD_PENDING).exists()
    rec.fail = False
    other, record = invite(hub, "next")
    req2, _ = request_for(other)
    with pytest.raises(gateway.HttpError) as caught:
        gw.enroll(json.dumps(req2).encode(), "127.0.0.1")
    assert caught.value.status == 503 and status_of(hub, record["id"]) == "active"  # not spent
    reloads = rec.reloads
    restarted = make_gateway(hub, rec)
    assert restarted.recover() == [] and rec.reloads == reloads + 2  # canary in, canary out
    assert not (hub / "onboarding" / gateway.RELOAD_PENDING).exists()
    restarted.enroll(json.dumps(req2).encode(), "127.0.0.1")


def test_an_owed_reload_is_retried_on_a_request_once_the_retry_interval_passed(hub, monkeypatch):
    rec = Recorder(fail=True)
    gw = make_gateway(hub, rec)
    gw.refused = _boom
    token, _ = invite(hub, "sticky")
    with pytest.raises(gateway.HttpError):
        gw.enroll(json.dumps(request_for(token)[0]).encode(), "127.0.0.1")
    rec.fail = False
    other, _ = invite(hub, "next")
    req2, _ = request_for(other)
    gw.probe = _boom  # the hub does not load anything new: still owed
    monkeypatch.setattr(gateway, "RELOAD_RETRY", 0.0)
    with pytest.raises(gateway.HttpError) as caught:
        gw.enroll(json.dumps(req2).encode(), "127.0.0.1")
    assert caught.value.status == 503 and (hub / "onboarding" / gateway.RELOAD_PENDING).exists()
    gw.probe = rec.probe  # now the canary logs in: confirmed, and the enrollment proceeds
    gw.enroll(json.dumps(req2).encode(), "127.0.0.1")
    assert not (hub / "onboarding" / gateway.RELOAD_PENDING).exists()


def test_a_forged_token_never_starts_a_reload_confirmation(hub, monkeypatch):
    """With a reload owed, only a request with the invite's real secret may retry confirming it:
    a well-formed token with a wrong secret is refused (403) before any auth.conf write or reload."""
    rec = Recorder(fail=True)
    gw = make_gateway(hub, rec)
    gw.refused = _boom
    token, _ = invite(hub, "sticky")
    with pytest.raises(gateway.HttpError):
        gw.enroll(json.dumps(request_for(token)[0]).encode(), "127.0.0.1")
    assert (hub / "onboarding" / gateway.RELOAD_PENDING).exists()
    rec.fail = False
    monkeypatch.setattr(gateway, "RELOAD_RETRY", 0.0)  # a retry would be due
    real, record = invite(hub, "next")
    forged = invites.Token(real.invite_id, real.agent, real.role, real.project, real.ca_fingerprint, "0" * 64)
    req, _ = request_for(forged)
    auth_before, reloads, probes = (hub / "auth.conf").read_bytes(), rec.reloads, len(rec.probes)
    with pytest.raises(gateway.HttpError) as caught:
        gw.enroll(json.dumps(req).encode(), "127.0.0.1")
    assert caught.value.status == 403
    assert rec.reloads == reloads and len(rec.probes) == probes  # no confirmation cycle
    assert (hub / "auth.conf").read_bytes() == auth_before
    assert (hub / "onboarding" / gateway.RELOAD_PENDING).exists()
    assert status_of(hub, record["id"]) == "active"
    # Control: the real secret retries the confirmation, and the enrollment proceeds.
    gw.enroll(json.dumps(request_for(real)[0]).encode(), "127.0.0.1")
    assert rec.reloads > reloads and not (hub / "onboarding" / gateway.RELOAD_PENDING).exists()


def test_the_reload_canary_has_exactly_its_own_subject(hub):
    """The canary is allowed exactly CANARY_SUBJECT, both ways, as a standard client: nothing
    wider (no wildcard, no other subject), checked in the auth.conf the hub reloads with it."""
    seen: list[leaf.UserBlock] = []
    rec = Recorder()

    def reload() -> None:
        rec.reload()
        users = leaf.parse_auth((hub / "auth.conf").read_text())
        seen.extend(b for n, b in users.items() if n.startswith(gateway.CANARY_PREFIX))

    gw = make_gateway(hub, rec)
    gw.reload = reload
    gw._confirm_reload()  # noqa: SLF001
    assert len(seen) == 1, "the canary is in auth.conf for exactly one reload"
    block = seen[0]
    assert block.publish == (enrollment.CANARY_SUBJECT,)
    assert block.subscribe == (enrollment.CANARY_SUBJECT,)
    assert block.connection_types == ("STANDARD",)
    assert rec.probes == [(block.user, rec.probes[0][1])]
    assert not any(
        n.startswith(gateway.CANARY_PREFIX) for n in leaf.parse_auth((hub / "auth.conf").read_text())
    )


def test_an_invite_for_a_reserved_agent_id_is_refused_at_enrollment(hub):
    """An invite store written before the canary prefix was reserved (or edited by hand) cannot
    enroll a reload-canary-* id: the fixed 403, and the invite stays unspent."""
    token, record = invite(hub, "canaryish")
    path = hub / "onboarding" / invites.INVITES_FILE
    stored = json.loads(path.read_text())
    stored["invites"][record["id"]]["agent"] = gateway.CANARY_PREFIX + "abcd"
    path.write_text(json.dumps(stored))
    forged = invites.Token(
        token.invite_id,
        gateway.CANARY_PREFIX + "abcd",
        token.role,
        token.project,
        token.ca_fingerprint,
        token.secret,
    )
    req, _ = request_for(forged)
    rec = Recorder()
    with pytest.raises(gateway.HttpError) as caught:
        make_gateway(hub, rec).enroll(json.dumps(req).encode(), "127.0.0.1")
    assert caught.value.status == 403 and rec.reloads == 0
    assert status_of(hub, record["id"]) == "active"
    assert invites.InviteStore(hub).ledger()[-1]["reason"] == "reserved agent id"


def test_a_retry_finishes_a_rollback_whose_removal_failed(hub, monkeypatch):
    rec = Recorder(fail=True)
    gw = make_gateway(hub, rec)
    gw.refused = _boom
    real_remove = enrollment.remove
    monkeypatch.setattr(enrollment, "remove", _boom)  # the rollback cannot rewrite auth.conf
    token, _ = invite(hub, "stuck")
    with pytest.raises(gateway.HttpError):
        gw.enroll(json.dumps(request_for(token)[0]).encode(), "127.0.0.1")
    assert "stuck" in leaf.parse_auth((hub / "auth.conf").read_text())
    monkeypatch.setattr(enrollment, "remove", real_remove)  # the failure was transient
    monkeypatch.setattr(gateway, "RELOAD_RETRY", 0.0)
    rec.fail = False
    other, _ = invite(hub, "after")
    gw.enroll(json.dumps(request_for(other)[0]).encode(), "127.0.0.1")
    assert "stuck" not in leaf.parse_auth((hub / "auth.conf").read_text())
    assert enrollment.uncommitted(hub) == []


def test_recovery_keeps_the_marker_while_the_reload_is_not_confirmed(hub):
    """A reload that runs without effect (a stopped .path unit, a broken reload command): the
    canary never logs in, so the marker stays and enrollments get 503."""
    (hub / "onboarding").mkdir(mode=0o700, exist_ok=True)
    before = _snapshot(hub)
    rec = Recorder()
    gw = make_gateway(hub, rec)
    gw._mark_reload_pending()  # noqa: SLF001 - a rollback's reload is owed
    gw.probe = _boom
    assert gw.recover() == [] and rec.reloads == 2
    assert (hub / "onboarding" / gateway.RELOAD_PENDING).exists()
    assert _snapshot(hub) == before  # the canary is gone again
    assert not (hub / "onboarding" / "auth.intent").exists()
    token, record = invite(hub, "waiting")
    with pytest.raises(gateway.HttpError) as caught:
        gw.enroll(json.dumps(request_for(token)[0]).encode(), "127.0.0.1")
    assert caught.value.status == 503 and status_of(hub, record["id"]) == "active"


def test_a_failed_recovery_reload_is_retried_at_the_next_start(hub):
    token, _ = invite(hub, "crashed")
    req, _ = request_for(token)
    identity = enrollment.Identity(
        "crashed", "agent", fake_bcrypt("x"), req["signing_key"], "proj", "developer"
    )
    cert, _ = enrollment.issue_certificate(hub, "crashed", enrollment.check_csr(req["csr"]))
    enrollment.add(hub, identity, cert)
    rec = Recorder()
    gw = make_gateway(hub, rec)
    gw.reload = _boom
    assert gw.recover() == ["crashed"]  # starts, but owes the reload
    assert enrollment.uncommitted(hub) == []  # the files are gone, the reload is still owed
    assert (hub / "onboarding" / gateway.RELOAD_PENDING).exists()
    again = make_gateway(hub, rec)
    assert again.recover() == [] and rec.reloads == 2
    assert not (hub / "onboarding" / gateway.RELOAD_PENDING).exists()


def test_an_enrollment_past_its_deadline_is_rolled_back_not_committed(hub, monkeypatch):
    monkeypatch.setattr(gateway, "ENROLL_DEADLINE", -1.0)
    before = _snapshot(hub)
    token, record = invite(hub, "late")
    req, _ = request_for(token)
    with pytest.raises(gateway.HttpError):
        make_gateway(hub).enroll(json.dumps(req).encode(), "127.0.0.1")
    assert _snapshot(hub) == before and not (hub / "enrolled" / "late.toml").exists()
    assert status_of(hub, record["id"]) == "failed"


def test_slow_processing_is_not_cut_by_the_read_deadline(hub, monkeypatch):
    monkeypatch.setattr(gateway, "REQUEST_DEADLINE", 1.0)
    rec = Recorder()
    gw = make_gateway(hub, rec)
    gw.probe = lambda user, password: time.sleep(2.0)  # e.g. a slow hub reload
    token, _ = invite(hub, "patient")
    with running(gw) as url:
        status, _ = post_json(url, hub, request_for(token)[0])
    assert status == 201


class _Crash(BaseException):
    pass


def _crash_mid_rewrite(hub: Path, monkeypatch, new_text: str, keep: int) -> None:
    """rewrite_auth killed after KEEP bytes of the new text reached auth.conf (the restore too)."""
    real = os.pwrite
    dead = []

    def torn(fd, data, offset):
        if not dead and offset < keep:
            real(fd, bytes(data[: keep - offset]), offset)
        dead.append(True)  # the process is gone: its restore never runs
        raise _Crash

    monkeypatch.setattr(enrollment.os, "pwrite", torn)
    with pytest.raises(_Crash):
        enrollment.rewrite_auth(hub, new_text)
    monkeypatch.undo()


def _with_user(hub: Path, name: str) -> str:
    identity = enrollment.Identity(name, "observer", fake_bcrypt("x"), None, "proj", None)
    return enrollment.candidate_auth(hub, identity)


def test_an_auth_conf_the_gateway_left_torn_is_restored_at_startup(hub, monkeypatch):
    auth = hub / "auth.conf"
    good = auth.read_text()
    new = _with_user(hub, "torn")
    _crash_mid_rewrite(hub, monkeypatch, new, len(good) - 2)  # inside the closing bracket
    assert auth.read_text() not in (good, new)  # torn: new's start, then good's last bytes
    assert (hub / "onboarding" / "auth.intent").exists()
    with pytest.raises(ConfigError, match="unfinished auth.conf write"):
        enrollment.rewrite_auth(hub, new)  # never stacked on an unresolved write
    warnings = make_gateway(hub).check()
    assert any("restored" in w for w in warnings) and auth.read_text() == good
    assert not (hub / "onboarding" / "auth.intent").exists()


def test_a_torn_write_that_extended_the_file_is_restored(hub, monkeypatch):
    auth = hub / "auth.conf"
    good = auth.read_text()
    new = _with_user(hub, "longer")
    _crash_mid_rewrite(hub, monkeypatch, new, len(good) + 10)  # past the old end
    assert make_gateway(hub).check() and auth.read_text() == good


def test_a_torn_write_with_zero_bytes_past_the_old_end_is_restored(hub, monkeypatch):
    """A file system may persist a longer size before the data: zeros past the old end."""
    auth = hub / "auth.conf"
    good = auth.read_bytes()
    new = _with_user(hub, "zeros")
    _crash_mid_rewrite(hub, monkeypatch, new, len(good) - 2)
    auth.write_bytes(auth.read_bytes() + b"\0" * 5)
    assert make_gateway(hub).check() and auth.read_bytes() == good


@pytest.mark.parametrize("byte", [b"\n", b"\0"])
def test_a_blank_or_zero_byte_before_the_old_end_is_not_a_torn_mix(byte):
    """Blank lines and zero bytes are accepted only past the old end, a region the write extended.
    Before it, every byte must be the old or the new text's at that offset."""
    pre, new = b"authorization {\n  users: [\n  ]\n}\n", b"authorization {\n  users: [\n    x\n  ]\n}\n"
    offset = 3  # inside "authorization": neither text has a newline or zero byte there
    assert pre[offset : offset + 1] not in (b"\n", b"\0") and new[offset : offset + 1] not in (b"\n", b"\0")
    assert enrollment._torn_between(pre[:offset] + byte + pre[offset + 1 :], pre, new) is False  # noqa: SLF001
    assert enrollment._torn_between(new[:offset] + byte + new[offset + 1 :], pre, new) is False  # noqa: SLF001
    # Control: the same byte past the old end is a state the interrupted write can leave.
    assert enrollment._torn_between(new[: len(pre)] + byte, pre, new) is True  # noqa: SLF001


@pytest.mark.parametrize("byte", [b"\n", b"\0"])
def test_a_torn_mix_with_a_foreign_blank_or_zero_byte_before_the_old_end_is_not_restored(
    hub, monkeypatch, byte
):
    auth = hub / "auth.conf"
    good = auth.read_bytes()
    new = _with_user(hub, "foreign")
    _crash_mid_rewrite(hub, monkeypatch, new, len(good) - 2)
    torn = auth.read_bytes()
    offset = torn.index(b"authorization") + 3  # equal in both texts, and neither a newline nor a zero
    auth.write_bytes(torn[:offset] + byte + torn[offset + 1 :])
    changed = auth.read_bytes()
    with pytest.raises(ConfigError, match="changed after the gateway's interrupted write"):
        make_gateway(hub).check()
    assert auth.read_bytes() == changed  # nothing restored over it
    assert (hub / "onboarding" / "auth.intent").exists()


def test_startup_repair_waits_for_the_lock_gen_auth_holds(hub, monkeypatch):
    import threading

    gw = make_gateway(hub)
    entered = threading.Event()
    real = enrollment.repair_auth
    monkeypatch.setattr(enrollment, "repair_auth", lambda h: (entered.set(), real(h))[1])
    checker = threading.Thread(target=gw.check)
    with invites.InviteStore(hub).locked():  # gen-auth.sh (or an enrollment) holds the lock
        checker.start()
        assert not entered.wait(1.0)  # the repair has not started
    checker.join(10)
    assert entered.is_set()


@pytest.mark.parametrize("state", ["before", "after", "after-padded"])
def test_an_interrupted_write_that_left_a_whole_text_is_kept(hub, state):
    auth = hub / "auth.conf"
    good = auth.read_text()
    new = _with_user(hub, "whole")
    enrollment.rewrite_auth(hub, new)
    (hub / "onboarding" / "auth.intent").write_text(
        json.dumps(
            {
                "format": enrollment.INTENT_FORMAT,
                "pre": enrollment._sha256(good.encode()),  # noqa: SLF001
                "candidate": enrollment._sha256(new.encode()),  # noqa: SLF001
            }
        )
    )
    (hub / "onboarding" / "auth.conf.next").write_text(new)
    expected = {"before": good, "after": new, "after-padded": new + "\n" * 9}[state]
    auth.write_text(expected)
    assert make_gateway(hub).check() == [] and auth.read_text() == expected
    assert not (hub / "onboarding" / "auth.intent").exists()


@needs_scripts
@pytest.mark.parametrize("change", ["comment", "crlf"])
def test_startup_never_brings_back_a_user_gen_auth_removed(hub, change):
    """The audit's reproduction: enroll, gen-auth.sh drops a user, auth.conf is then saved in a
    form nats-server accepts but the gateway does not, restart: refused, never resurrected."""
    from .gatewayhub import run_script

    auth = hub / "auth.conf"
    with_claude = auth.read_text()
    token, _ = invite(hub, "first", "observer")
    req, _ = request_for(token, observer=True)
    make_gateway(hub).enroll(json.dumps(req).encode(), "127.0.0.1")
    assert "claude" in leaf.parse_auth(auth.read_text())
    (hub / "secrets" / "claude.toml").unlink()
    run_script(hub, "gen-auth.sh", "gw", "--gateway", "gw")  # the operator removes claude
    assert "claude" not in leaf.parse_auth(auth.read_text())
    assert "first" in leaf.parse_auth(auth.read_text())  # the enrolled identity is kept
    for name in ("auth.intent", "auth.conf.prev", "auth.conf.next"):
        assert not (hub / "onboarding" / name).exists()
    if change == "comment":
        auth.write_text(auth.read_text() + "# reviewed 2026-12-23\n")
    else:
        auth.write_bytes(auth.read_bytes().replace(b"\n", b"\r\n"))
    edited = auth.read_bytes()
    # Even with a stale backup (from an older gateway) and a stale record naming it.
    (hub / "onboarding" / "auth.conf.prev").write_text(with_claude)
    if change == "comment":
        with pytest.raises(ConfigError, match="restores nothing"):
            make_gateway(hub).check()
    else:
        make_gateway(hub).check()  # read with universal newlines: accepted as it is, kept
    assert auth.read_bytes() == edited and b"claude" not in edited
    stale_new = with_claude[: -len("  ]\n}\n")] + "    # x\n  ]\n}\n"
    (hub / "onboarding" / "auth.conf.next").write_text(stale_new)
    (hub / "onboarding" / "auth.intent").write_text(
        json.dumps(
            {
                "format": enrollment.INTENT_FORMAT,
                "pre": enrollment._sha256(with_claude.encode()),  # noqa: SLF001
                "candidate": enrollment._sha256(stale_new.encode()),  # noqa: SLF001
            }
        )
    )
    with pytest.raises(ConfigError, match="changed after the gateway's interrupted write"):
        make_gateway(hub).check()
    assert auth.read_bytes() == edited


def test_a_record_whose_copies_changed_is_refused(hub, monkeypatch):
    auth = hub / "auth.conf"
    good = auth.read_text()
    _crash_mid_rewrite(hub, monkeypatch, _with_user(hub, "tamper"), len(good) - 2)
    torn = auth.read_bytes()
    (hub / "onboarding" / "auth.conf.prev").write_text(good.replace("human", "humam", 1))
    with pytest.raises(ConfigError, match="no longer match"):
        make_gateway(hub).check()
    assert auth.read_bytes() == torn
    (hub / "onboarding" / "auth.conf.prev").unlink()
    with pytest.raises(ConfigError, match="missing"):
        make_gateway(hub).check()
    (hub / "onboarding" / "auth.conf.prev").write_text(good)
    intent = hub / "onboarding" / "auth.intent"
    record = json.loads(intent.read_text())
    next_copy = hub / "onboarding" / "auth.conf.next"
    candidate = next_copy.read_text()
    next_copy.write_text(candidate.replace("tamper", "tampex"))
    with pytest.raises(ConfigError, match="no longer match"):
        make_gateway(hub).check()
    next_copy.write_text(candidate)
    intent.write_text(json.dumps({**record, "format": "other"}))
    with pytest.raises(ConfigError, match="not a gateway write record"):
        make_gateway(hub).check()
    intent.write_text("{}")
    with pytest.raises(ConfigError, match="not a gateway write record"):
        make_gateway(hub).check()
    assert auth.read_bytes() == torn
    intent.write_text(json.dumps(record))  # intact again: the repair goes ahead
    assert make_gateway(hub).check() and auth.read_text() == good


@pytest.mark.parametrize("change", ["foreign-byte", "too-long", "too-short"])
def test_a_file_no_interrupted_write_can_leave_is_refused(hub, monkeypatch, change):
    """Only the states an interrupted write of exactly those two texts can leave are repaired."""
    auth = hub / "auth.conf"
    good = auth.read_bytes()
    _crash_mid_rewrite(hub, monkeypatch, _with_user(hub, "bounds"), len(good) - 2)
    torn = auth.read_bytes()
    if change == "foreign-byte":  # same length, one byte that is in neither text at that offset
        i = torn.index(b"authorization")
        changed = torn[:i] + b"X" + torn[i + 1 :]
    elif change == "too-long":  # past both texts' ends, even with blank lines only
        changed = torn + b"\n" * (len(torn) + 10)
    else:  # shorter than any truncation point of the write
        changed = torn[:100]
    auth.write_bytes(changed)
    with pytest.raises(ConfigError, match="changed after the gateway's interrupted write"):
        make_gateway(hub).check()
    assert auth.read_bytes() == changed


def test_an_incomplete_auth_conf_without_a_record_is_refused(hub):
    auth = hub / "auth.conf"
    good = auth.read_text()
    (hub / "onboarding").mkdir(mode=0o700, exist_ok=True)
    (hub / "onboarding" / "auth.conf.prev").write_text(good)  # a backup alone proves nothing
    auth.write_text(good[: len(good) // 2])
    with pytest.raises(ConfigError, match="no unfinished gateway write explains it"):
        make_gateway(hub).check()
    assert auth.read_text() == good[: len(good) // 2]


@needs_scripts
def test_gen_auth_clears_the_gateways_write_record(hub, monkeypatch):
    from .gatewayhub import run_script

    good = (hub / "auth.conf").read_text()
    with invites.InviteStore(hub).locked():  # the gateway rewrites under its lock (creating it)
        _crash_mid_rewrite(hub, monkeypatch, _with_user(hub, "cleared"), len(good) - 2)
    names = ("auth.intent", "auth.conf.prev", "auth.conf.next")
    assert all((hub / "onboarding" / n).exists() for n in names)  # a real unfinished write
    stopped = _gen_auth_args(hub, "BAD!")  # stops before installing anything
    assert stopped.returncode != 0
    assert all((hub / "onboarding" / n).exists() for n in names)  # still repairable
    run_script(hub, "gen-auth.sh", "claude", "gw", "--gateway", "gw")
    for name in ("auth.intent", "auth.conf.prev", "auth.conf.next"):
        assert not (hub / "onboarding" / name).exists()
    assert make_gateway(hub).check() == []


def _gen_auth(hub: Path) -> subprocess.CompletedProcess:
    return _gen_auth_args(hub, "claude", "gw", "--gateway", "gw")


def _gen_auth_args(hub: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [str(hub / "gen-auth.sh"), *args],
        cwd=hub,
        capture_output=True,
        text=True,
        timeout=600,
    )


@needs_scripts
@pytest.mark.parametrize("state", ["not-a-directory", "not-traversable", "dangling-lock"])
def test_gen_auth_refuses_to_run_without_the_gateways_lock(hub, state):
    if state == "not-traversable" and os.geteuid() == 0:
        pytest.skip("root traverses any directory; runs as a normal user (CI)")
    before = _snapshot(hub)
    onboarding = hub / "onboarding"
    if state == "not-a-directory":
        onboarding.write_text("")
    else:
        onboarding.mkdir(mode=0o700)
        if state == "dangling-lock":
            (onboarding / ".lock").symlink_to(hub / "nowhere")
        else:
            onboarding.chmod(0)
    try:
        out = _gen_auth(hub)
    finally:
        if onboarding.is_dir():
            onboarding.chmod(0o700)
    reason = {"not-a-directory": "not a directory", "not-traversable": "cannot use it"}
    assert out.returncode == 1 and "sudo ./gen-auth.sh" in out.stderr
    assert reason.get(state, ".lock cannot be opened") in out.stderr
    assert _snapshot(hub) == before


@needs_scripts
@pytest.mark.skipif(shutil.which("flock") is None, reason="needs flock(1)")
def test_gen_auth_creates_a_missing_lock_only_as_root(hub):
    (hub / "onboarding").mkdir(mode=0o700)
    out = _gen_auth(hub)
    if os.geteuid() == 0:
        lock = hub / "onboarding" / ".lock"
        assert out.returncode == 0 and lock.is_file()
        assert lock.stat().st_uid == (hub / "onboarding").stat().st_uid
        assert lock.stat().st_mode & 0o077 == 0
    else:
        assert out.returncode == 1 and ".lock is missing" in out.stderr


@needs_scripts
@pytest.mark.skipif(shutil.which("flock") is None, reason="needs flock(1)")
@pytest.mark.parametrize("uid", ["1000", "0"])
def test_gen_auth_creates_a_missing_lock_only_when_id_says_root(hub, tmp_path, uid):
    """The 'not root and no .lock yet' check on its own, under any real uid: an `id` on PATH reports
    UID. As non-root the script stops before creating the lock, even where it could create it (its
    own directory); uid 0 is the control."""
    if uid == "0" and os.geteuid() != 0:
        pytest.skip("chown --reference to another owner needs real root")
    shim = tmp_path / "shim"
    shim.mkdir()
    fake_id = shim / "id"
    fake_id.write_text(f'#!/bin/sh\n[ "$1" = -u ] && {{ echo {uid}; exit 0; }}\nexec /usr/bin/id "$@"\n')
    fake_id.chmod(0o755)
    (hub / "onboarding").mkdir(mode=0o700)
    before = _snapshot(hub)
    out = subprocess.run(
        [str(hub / "gen-auth.sh"), "claude", "gw", "--gateway", "gw"],
        cwd=hub,
        capture_output=True,
        text=True,
        timeout=600,
        env={**os.environ, "PATH": f"{shim}:{os.environ['PATH']}"},
    )
    if uid == "0":
        assert out.returncode == 0 and (hub / "onboarding" / ".lock").is_file()
    else:
        assert out.returncode == 1 and ".lock is missing" in out.stderr
        assert not (hub / "onboarding" / ".lock").exists()
        assert _snapshot(hub) == before


def test_recovery_removes_a_crash_right_after_the_certificate_write(hub):
    """add() writes the certificate first: a crash there leaves a certificate (and maybe the grant
    and pin) but no auth.conf block. Only the certificate shows it to uncommitted()."""
    before = _snapshot(hub)
    token, _ = invite(hub, "certonly")
    req, _ = request_for(token)
    cert, _ = enrollment.issue_certificate(hub, "certonly", enrollment.check_csr(req["csr"]))
    certs = hub / "pki" / "enrolled"
    certs.mkdir(parents=True, exist_ok=True)
    (certs / "certonly-cert.pem").write_bytes(cert)
    enrollment._set_grant(hub, "certonly", "proj", "developer")  # noqa: SLF001
    enrollment._set_trusted(hub, "certonly", req["signing_key"])  # noqa: SLF001
    assert "certonly" not in (hub / "auth.conf").read_text()
    assert enrollment.uncommitted(hub) == ["certonly"]
    assert make_gateway(hub).recover() == ["certonly"]
    assert not (certs / "certonly-cert.pem").exists()
    assert _snapshot(hub) == before


def test_a_rollback_after_the_audit_entry_writes_a_signed_rolled_back_entry(hub, monkeypatch):
    monkeypatch.setattr(gateway, "ENROLL_DEADLINE", -1.0)  # rolled back after the audit entry
    rec = Recorder()
    token, _ = invite(hub, "undone")
    with pytest.raises(gateway.HttpError):
        make_gateway(hub, rec).enroll(json.dumps(request_for(token)[0]).encode(), "127.0.0.1")
    events = [(audit["event"], audit["agent"]) for _, _, audit in rec.steps]
    assert events == [("enrollment", "undone"), ("rolled-back", "undone")]
    assert rec.steps[1][2]["reason"] == "TimeoutError"
    assert rec.steps[1][2]["cert_sha256"] == rec.steps[0][2]["cert_sha256"]


def test_a_rollback_before_the_audit_entry_writes_no_entry(hub):
    rec = Recorder()
    gw = make_gateway(hub, rec)
    gw.probe = _boom
    token, _ = invite(hub, "unseen")
    with pytest.raises(gateway.HttpError):
        gw.enroll(json.dumps(request_for(token)[0]).encode(), "127.0.0.1")
    assert rec.steps == []


@needs_scripts
@pytest.mark.skipif(shutil.which("flock") is None, reason="needs flock(1)")
def test_gen_auth_waits_for_the_gateways_lock(hub):
    store = invites.InviteStore(hub)
    with store.locked():  # an enrollment in progress
        proc = subprocess.Popen(
            [str(hub / "gen-auth.sh"), "claude", "gw"],
            cwd=hub,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        time.sleep(2.0)
        assert proc.poll() is None  # blocked on onboarding/.lock
    assert proc.wait(timeout=600) == 0


def test_only_an_authorization_refusal_confirms_a_rollback(monkeypatch):
    from context_peer.config import Config

    answers = iter(["ConnectionRefusedError: hub down", None, "Error: nats: 'Authorization Violation'"])
    monkeypatch.setattr(gateway, "_try_login", lambda cfg, user, password: next(answers))
    monkeypatch.setattr(gateway.time, "sleep", lambda s: None)
    gateway.login_refused(Config(agent="gw"), "u", "p", deadline=60)  # down, still accepted, refused
    monkeypatch.setattr(gateway, "_try_login", lambda cfg, user, password: "OSError: unreachable")
    with pytest.raises(CpeerError, match="still accepts"):
        gateway.login_refused(Config(agent="gw"), "u", "p", deadline=0)
    monkeypatch.setattr(gateway, "_try_login", lambda cfg, user, password: None)
    with pytest.raises(CpeerError, match="still accepts"):
        gateway.login_refused(Config(agent="gw"), "u", "p", deadline=0)


def test_a_gateway_enrolled_observer_reads_what_a_gen_auth_observer_reads():
    """Same read-only set from both paths, including the multi-writer context (KV_CPEER_CTXV)."""
    from .test_gen_auth import observer_publish

    publish, subscribe = enrollment.observer_permissions("tiamos", ["human", "claude"])
    assert sorted(publish) == observer_publish("claude")
    assert {
        "$JS.API.STREAM.INFO.KV_CPEER_CTXV",
        "$JS.API.DIRECT.GET.KV_CPEER_CTXV",
        "$JS.API.DIRECT.GET.KV_CPEER_CTXV.>",
        "$JS.API.STREAM.MSG.GET.KV_CPEER_CTXV",
    } <= set(publish)
    assert subscribe == ["_INBOX_tiamos.>"]
