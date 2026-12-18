import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock

import nats.js.errors as js_errors
import pytest

from context_peer.client import FORMAT_V2, STREAM, Peer
from context_peer.config import Config
from context_peer.errors import CpeerError


async def test_new_inbox_bounds_waiters():
    peer = Peer(Config(agent="peer"))
    peer._format = FORMAT_V2
    peer.js = AsyncMock()
    peer.js.consumer_info.side_effect = js_errors.NotFoundError()
    await peer._create_inbox("peer")
    assert peer.js.add_consumer.await_args.args[1].max_waiting == 8


async def test_observe(monkeypatch):
    now = 0
    monkeypatch.setattr("context_peer.client._observe_clock", lambda: now)
    peer = Peer(Config(agent="peer"))
    peer.js = AsyncMock()
    state = SimpleNamespace(last_seq=1, messages=1)
    peer.js.stream_info.return_value = SimpleNamespace(created="a", state=state)
    peer.presence_list = AsyncMock(return_value=[])
    assert await peer.observe() == ([], True)
    peer.js.stream_info.assert_awaited_once_with("KV_CPEER_PRESENCE")
    for tick in (9, 12, 41, 45, 104, 112, 231, 232):
        now = tick
        await asyncio.gather(*(peer.observe() for _ in range(5)))
    assert peer.js.stream_info.await_count == 5
    peer.presence_list.assert_awaited_once()
    state.last_seq += 1
    now = 352
    assert await peer.observe() == ([], True)
    now += 12
    state.messages = 0
    assert await peer.observe() == ([], True)
    assert peer.presence_list.await_count == 3
    assert await peer.observe("messages") == (2, True)
    peer.js.stream_info.assert_awaited_with(STREAM)
    assert await peer.observe("messages") == (2, False)
    with pytest.raises(ValueError):
        await peer.observe("unknown")


async def test_cached_presence_expires_and_cannot_be_edited():
    peer = Peer(Config(agent="peer"))
    peer.js = AsyncMock()
    peer.presence_list = AsyncMock(return_value=[{"agent": "peer", "ts": "signed"}])
    peer._fresh = lambda ts, ttl: True
    rows, _ = await peer.observe()
    rows[0]["agent"] = "edited"
    assert (await peer.observe())[0][0]["agent"] == "peer"
    peer._fresh = lambda ts, ttl: False
    assert await peer.observe() == ([], True)
    assert await peer.observe() == ([], False)
    peer.js.stream_info.assert_awaited_once()


async def test_failed_refresh_limits_retries(monkeypatch):
    now = 0
    monkeypatch.setattr("context_peer.client._observe_clock", lambda: now)
    peer = Peer(Config(agent="peer"))
    peer.js = AsyncMock()
    peer.js.stream_info.side_effect = TimeoutError
    with pytest.raises(TimeoutError):
        await peer.observe()
    with pytest.raises(CpeerError, match="cooldown"):
        await peer.observe()
    peer.js.stream_info.assert_awaited_once()
    now = 10
    peer.js.stream_info.side_effect = None
    peer.presence_list = AsyncMock(return_value=[])
    assert await peer.observe() == ([], True)
