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


# The real home's context-peer directories, resolved before any test changes the environment. A
# test must never resolve (let alone write) a state or config path in them: they hold the live
# identities' replay state and credentials (issue #17).
REAL_HOME = Path(os.path.expanduser("~")).resolve()
_PROTECTED = (
    Path(os.environ.get("XDG_STATE_HOME") or REAL_HOME / ".local" / "state") / "context-peer",
    Path(os.environ.get("XDG_CONFIG_HOME") or REAL_HOME / ".config") / "context-peer",
    REAL_HOME / ".local" / "state" / "context-peer",
    REAL_HOME / ".config" / "context-peer",
)


def check_not_live(path: Path | str) -> Path:
    """Fail the test if path is inside the real home's context-peer state or config directory."""
    resolved = Path(path).expanduser().resolve()
    for protected in _PROTECTED:
        if resolved == protected.resolve() or protected.resolve() in resolved.parents:
            pytest.fail(f"a test resolved a path in the live context-peer directory {protected}: {path}")
    return Path(path)


@pytest.fixture(autouse=True)
def isolated_state(tmp_path, monkeypatch):
    """Each test gets its own local replay/rollback state, config and home, so no test (nor a
    subprocess it starts with the inherited environment) can touch the live identities' files."""
    from context_peer import cli, config, state

    home = tmp_path / "isolated-home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg-state"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg-config"))
    monkeypatch.setenv("CPEER_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("CPEER_CONFIG", str(tmp_path / "config" / "config.toml"))

    real_state_dir, real_config_path = state.default_state_dir, config.default_config_path
    real_init = state.LocalState.__init__
    monkeypatch.setattr(state, "default_state_dir", lambda: check_not_live(real_state_dir()))
    guarded_config_path = lambda: check_not_live(real_config_path())  # noqa: E731
    monkeypatch.setattr(config, "default_config_path", guarded_config_path)
    monkeypatch.setattr(cli, "default_config_path", guarded_config_path)

    def guarded_init(self, identity, directory=None, *args, **kwargs):
        check_not_live(directory or state.default_state_dir())  # before anything is created
        real_init(self, identity, directory, *args, **kwargs)

    monkeypatch.setattr(state.LocalState, "__init__", guarded_init)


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
