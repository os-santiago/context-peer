"""Onboarding gateway, offline: real HTTPS, real certificate issuance, real hub files; the NATS
steps (inbox consumer, audit entry) and the hub reload are recorded instead of run. The live test
with a real hub is tests/test_gateway_live.py."""

from __future__ import annotations

import http.client
import json
import logging
import os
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
        self.fail = fail

    def reload(self) -> None:
        self.reloads += 1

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


def test_a_replayed_invite_is_refused(hub):
    gw = make_gateway(hub)
    token, _ = invite(hub, "once")
    with running(gw) as url:
        onboard.enroll(url, token.encode())
        req, _ = request_for(token)
        assert post_json(url, hub, req) == (403, REFUSED)
        with pytest.raises(CpeerError, match="HTTP 403"):
            onboard.enroll(url, token.encode())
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

    gw = gateway.Gateway(hub, "tls://127.0.0.1:4222", cfg=Config(agent="claude"), reload=lambda: None)
    with pytest.raises(ConfigError, match="no gateway grant"):
        gw.check()
    gateway.Gateway(hub, "tls://127.0.0.1:4222", cfg=Config(agent="gw"), reload=lambda: None).check()
    with pytest.raises(ConfigError, match="reload-command"):
        gateway.Gateway(hub, "tls://127.0.0.1:4222", cfg=Config(agent="gw")).check()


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
    assert (hub / ".auth.conf.prev").read_text() == auth_with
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
