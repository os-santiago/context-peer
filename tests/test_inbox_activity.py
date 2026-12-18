"""Dashboard snapshots never pull messages or enumerate unrelated consumers."""

import asyncio
import json
import sys
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, call

import pytest

from context_peer import client
from context_peer.config import Config, default_config_path
from context_peer.errors import CpeerError

from .conftest import NATS_URL, requires_nats


def observer(*agents):
    peer = client.Peer(Config(agent="dashboard", role="observer"))
    peer.trust = Mock()
    peer.trust.identities.return_value = set(agents)
    peer.nc = Mock()
    peer.nc.request = AsyncMock()
    return peer


def reply(name, **overrides):
    info = dict(
        stream_name="CPEER_MSG",
        name=name,
        num_waiting=1,
        num_pending=2,
        delivered={"last_active": "2026-12-18T11:00:00Z"},
    )
    return SimpleNamespace(data=json.dumps({**info, **overrides}).encode())


@pytest.mark.parametrize(
    "bad",
    [
        SimpleNamespace(data=b"{"),
        SimpleNamespace(data=b"null"),
        reply("inbox-b"),
        reply("inbox-a", stream_name="OTHER"),
        reply("inbox-a", num_waiting=True),
        reply("inbox-a", num_pending=-1),
        reply("inbox-a", delivered={"last_active": "yesterday"}),
    ],
)
async def test_snapshot_rejects_bad_metadata_and_continues(bad):
    peer = observer("b", "a", "human")
    peer.nc.request.side_effect = [
        bad,
        reply("inbox-b"),
        SimpleNamespace(data=b'{"error":{"err_code":10014}}'),
    ]
    assert await peer.inbox_activity() == [
        {"agent": "b", "waiting": 1, "pending": 2, "last_active": "2026-12-18T11:00:00Z"}
    ]
    assert sum(peer.rejected.values()) == 1
    assert peer.nc.mock_calls == [
        call.request(f"$JS.API.CONSUMER.INFO.CPEER_MSG.inbox-{a}", b"", timeout=client.ACTIVITY_TIMEOUT)
        for a in ("a", "b", "human")
    ]


async def test_snapshot_empty_and_denied():
    peer = observer()
    assert await peer.inbox_activity() == []
    assert peer.nc.mock_calls == []

    peer = observer("a")
    peer.nc.request.return_value = SimpleNamespace(data=b'{"error":{"code":403}}')
    with pytest.raises(CpeerError, match="refused"):
        await peer.inbox_activity()


async def test_snapshot_has_one_deadline(monkeypatch):
    peer = observer("a", "b")

    async def stalled(*args, **kwargs):
        await asyncio.Event().wait()

    peer.nc.request.side_effect = stalled
    monkeypatch.setattr(client, "ACTIVITY_TIMEOUT", 0.05)
    async with asyncio.timeout(1):
        with pytest.raises(CpeerError, match="unavailable"):
            await peer.inbox_activity()
    assert peer.nc.request.await_count == 1


@pytest.mark.integration
@requires_nats
async def test_activity_tracks_cli_long_pull(make_peer, keyring):
    agent = await make_peer("watch")
    path = default_config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(agent.cfg.to_toml())
    await agent.close()
    dashboard = await client.Peer(
        Config(server=NATS_URL, agent="dashboard", role="observer", trusted_keys=str(keyring.trusted))
    ).connect()

    async def wait_for_waiting(expected, timeout):
        async with asyncio.timeout(timeout):
            while True:
                (row,) = await dashboard.inbox_activity()
                assert row["agent"] == agent.cfg.agent
                if expected(row["waiting"]):
                    return
                await asyncio.sleep(0.1)

    try:
        proc = await asyncio.create_subprocess_exec(
            sys.executable, "-m", "context_peer.cli", "listen", "--once", "--timeout", "4"
        )
        try:
            await asyncio.sleep(1)  # allow the initial half-second drain to finish
            await wait_for_waiting(lambda n: n >= 1, 5)
            assert proc.returncode is None
            assert await asyncio.wait_for(proc.wait(), 8) == 3
            await wait_for_waiting(lambda n: n == 0, client.LISTEN_PULL_SECONDS)
        finally:
            if proc.returncode is None:
                proc.terminate()
                await asyncio.wait_for(proc.wait(), 3)
    finally:
        await dashboard.close()
