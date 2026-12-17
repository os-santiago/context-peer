import os
import uuid

import pytest

from context_peer.client import Peer
from context_peer.config import Config

NATS_URL = os.environ.get("CPEER_TEST_NATS_URL")

requires_nats = pytest.mark.skipif(
    not NATS_URL, reason="set CPEER_TEST_NATS_URL to a NATS JetStream server to run integration tests"
)


@pytest.fixture
def run_id() -> str:
    """Unique suffix so repeated runs against the same server do not interfere."""
    return uuid.uuid4().hex[:8]


@pytest.fixture
def make_peer(run_id):
    async def factory(name: str, project: str | None = None, **over) -> Peer:
        cfg = Config(
            server=NATS_URL or "nats://127.0.0.1:4222",
            agent=f"{name}-{run_id}",
            project=project or f"proj-{run_id}",
            **over,
        )
        peer = await Peer(cfg).connect()
        await peer.provision([cfg.agent])  # the dev hub has no permissions; anyone may provision
        await peer.check()
        return peer

    return factory


async def close_all(*peers: Peer) -> None:
    for p in peers:
        await p.close()
