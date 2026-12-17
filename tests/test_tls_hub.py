"""Against a hub running deploy/nats-tls.conf (TLS with verify: true, i.e. client certificates
required) plus the generated auth.conf.

Set CPEER_TEST_TLS_NATS_URL (tls://127.0.0.1:PORT) and CPEER_TEST_TLS_DIR, the directory where
gen-auth.sh claude codex and gen-tls.sh --ip 127.0.0.1 human claude codex ran. Everything in it is
throwaway material generated for the test run.
"""

import asyncio
import os
import shutil
import subprocess
import uuid
from pathlib import Path

import pytest

from context_peer import cli
from context_peer.client import Peer
from context_peer.config import Config, load
from context_peer.errors import ConfigError, CpeerError

TLS_URL = os.environ.get("CPEER_TEST_TLS_NATS_URL")
TLS_DIR = os.environ.get("CPEER_TEST_TLS_DIR")
SCRIPT = Path(__file__).resolve().parent.parent / "deploy" / "gen-tls.sh"

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not (TLS_URL and TLS_DIR), reason="set CPEER_TEST_TLS_NATS_URL and CPEER_TEST_TLS_DIR"
    ),
]


def cfg_for(user: str, **over) -> Config:
    base = Path(TLS_DIR)
    values = {
        "server": TLS_URL,
        "agent": user,
        "project": f"tls-{uuid.uuid4().hex[:8]}",
        "credentials": str(
            base / "human" / "human.toml" if user == "human" else base / "secrets" / f"{user}.toml"
        ),
        "trusted_keys": str(base / "trusted_keys.toml"),
        "tls_ca": str(base / "tls" / "ca.pem"),
        "tls_cert": str(base / "pki" / "clients" / f"{user}-cert.pem"),
        "tls_key": str(base / "pki" / "clients" / f"{user}-key.pem"),
    }
    values.update(over)
    return Config(**values)


@pytest.fixture(scope="module")
def other_ca(tmp_path_factory) -> Path:
    """A second, unrelated CA with its own hub and client certificates."""
    d = tmp_path_factory.mktemp("other-ca")
    shutil.copy(SCRIPT, d / "gen-tls.sh")
    subprocess.run([str(d / "gen-tls.sh"), "--ip", "127.0.0.1", "codex"], check=True, capture_output=True)
    return d


async def provision() -> None:
    async with Peer(cfg_for("human")) as human:
        await human.provision(["claude", "codex"])


async def test_a_client_with_a_valid_certificate_connects_and_works():
    await provision()
    cfg = cfg_for("codex")
    async with Peer(cfg) as codex, Peer(cfg_for("claude", project=cfg.project)) as claude:
        checks = await codex.check()
        assert checks["inbox-codex"] == "ok"
        sent = await claude.send(to="codex", thread="tls", type="note", body="over mTLS")
        got = [m for m in await codex.inbox() if m["project"] == cfg.project]
        assert [m["id"] for m in got] == [sent["id"]]


async def test_a_client_without_a_certificate_is_refused():
    with pytest.raises(CpeerError, match="requires a client certificate"):
        await Peer(cfg_for("codex", tls_cert=None, tls_key=None)).connect()


async def test_a_certificate_from_another_ca_is_refused(other_ca):
    cfg = cfg_for(
        "codex",
        tls_cert=str(other_ca / "pki" / "clients" / "codex-cert.pem"),
        tls_key=str(other_ca / "pki" / "clients" / "codex-key.pem"),
    )
    with pytest.raises(CpeerError, match="not issued by the hub's CA"):
        await Peer(cfg).connect()


async def test_a_hub_certificate_from_another_ca_is_refused(other_ca):
    with pytest.raises(CpeerError, match="failed verification against the CA"):
        await Peer(cfg_for("codex", tls_ca=str(other_ca / "tls" / "ca.pem"))).connect()


async def test_a_hub_name_the_certificate_was_not_issued_for_is_refused():
    """The hub certificate carries IP:127.0.0.1 only; reaching it as 'localhost' must fail clearly."""
    url = TLS_URL.replace("127.0.0.1", "localhost")
    with pytest.raises(CpeerError, match="not valid for 'localhost'"):
        await Peer(cfg_for("codex", server=url)).connect()


async def test_mtls_does_not_bind_the_certificate_to_the_user():
    """Documented limitation (README, nats-tls.conf): the hub does not check the certificate CN
    against the user. claude's certificate with codex's password logs in as codex; per-user identity
    rests on the password and the signatures."""
    base = Path(TLS_DIR)
    cfg = cfg_for(
        "codex",
        tls_cert=str(base / "pki" / "clients" / "claude-cert.pem"),
        tls_key=str(base / "pki" / "clients" / "claude-key.pem"),
    )
    peer = await Peer(cfg).connect()
    await peer.close()


async def test_a_valid_certificate_with_a_wrong_password_is_still_refused(tmp_path):
    """mTLS adds to the password; it does not replace it."""
    fake = tmp_path / "codex.toml"
    fake.write_text(f'user = "codex"\npassword = "{uuid.uuid4().hex}"\n')  # throwaway password
    fake.chmod(0o600)
    with pytest.raises(CpeerError, match="Authorization"):
        await Peer(cfg_for("codex", credentials=str(fake))).connect()


def test_a_plain_nats_url_is_refused_with_tls_material(tmp_path):
    with pytest.raises(ConfigError, match="must use tls://"):
        load(
            tmp_path / "none.toml",
            {"server": TLS_URL.replace("tls://", "nats://"), "tls_ca": cfg_for("codex").tls_ca},
        )


def test_bundle_onboarding_end_to_end(tmp_path, monkeypatch, capsys):
    """The operator writes one file; the agent installs it and is connected."""
    asyncio.run(provision())  # on a fresh hub this test must not depend on another test
    monkeypatch.chdir(tmp_path)
    args = ["admin", "bundle", "codex", "--server", TLS_URL, "--hub-dir", TLS_DIR, "--project", "tls-bundle"]
    assert cli.main(args) == 0
    cfg_path = tmp_path / "peer" / "config.toml"
    rc = cli.main(["--config", str(cfg_path), "init", "--bundle", "codex.cpeer-bundle.tar"])
    out = capsys.readouterr()
    assert rc == 0, out.err
    assert f"connected to {TLS_URL} as codex" in out.out
