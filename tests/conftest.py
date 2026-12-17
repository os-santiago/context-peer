import os
import uuid
from pathlib import Path

import pytest

from context_peer.client import Peer
from context_peer.config import Config
from context_peer.signing import Signer, write_trusted_keys

NATS_URL = os.environ.get("CPEER_TEST_NATS_URL")

requires_nats = pytest.mark.skipif(
    not NATS_URL, reason="set CPEER_TEST_NATS_URL to a NATS JetStream server to run integration tests"
)


@pytest.fixture(autouse=True)
def isolated_state(tmp_path, monkeypatch):
    """Each test gets its own local replay/rollback state."""
    monkeypatch.setenv("CPEER_STATE_DIR", str(tmp_path / "state"))


@pytest.fixture
def run_id() -> str:
    """Unique suffix so repeated runs against the same server do not interfere."""
    return uuid.uuid4().hex[:8]


class Keyring:
    """Test identities: a fresh Ed25519 key per identity (generated at test time) and a shared
    trusted-keys file. `untrusted` identities get a key that is not pinned."""

    def __init__(self, base: Path):
        self.base = base
        self.trusted = base / "trusted_keys.toml"
        self.pinned: dict[str, str] = {}
        write_trusted_keys(self.trusted, {})

    def credentials(self, identity: str, *, pin: bool = True) -> str:
        signer, seed = Signer.generate(identity)
        path = self.base / f"{identity}.toml"
        path.write_text(f'signing_key = "{seed}"\n')
        path.chmod(0o600)
        if pin:
            self.pinned[identity] = signer.public_key_line()
            write_trusted_keys(self.trusted, self.pinned)
        return str(path)


@pytest.fixture
def keyring(tmp_path) -> Keyring:
    d = tmp_path / "keys"
    d.mkdir()
    return Keyring(d)


@pytest.fixture
def make_peer(run_id, keyring):
    async def factory(
        name: str, project: str | None = None, *, exact: bool = False, pin: bool = True, **over
    ):
        agent = name if exact else f"{name}-{run_id}"
        cfg = Config(
            server=NATS_URL or "nats://127.0.0.1:4222",
            agent=agent,
            project=project or f"proj-{run_id}",
            credentials=keyring.credentials(agent, pin=pin),
            trusted_keys=str(keyring.trusted),
            **over,
        )
        peer = await Peer(cfg).connect()
        await peer.provision([cfg.agent])  # the dev hub has no permissions; anyone may provision
        if pin:
            await peer.check()
        return peer

    return factory


async def close_all(*peers: Peer) -> None:
    for p in peers:
        await p.close()
