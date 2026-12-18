import asyncio
import time
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock

import nats.errors
import nats.js.errors as js_errors
import pytest

from context_peer import cli
from context_peer.client import FORMAT_V2, PRESENCE_TTL_SECONDS, STREAM, Peer
from context_peer.config import Config
from context_peer.errors import ConfigError, CpeerError
from context_peer.worker import Worker, WorkerOptions


async def test_new_inbox_bounds_waiters():
    peer = Peer(Config(agent="peer"))
    peer._format = FORMAT_V2
    peer.js = AsyncMock()
    peer.js.consumer_info.side_effect = js_errors.NotFoundError()
    await peer._create_inbox("peer")
    assert peer.js.add_consumer.await_args.args[1].max_waiting == 8


@pytest.fixture
def presence_peer(tmp_path):
    path = tmp_path / "trusted.toml"
    path.write_text("")
    return Peer(Config(agent="peer", trusted_keys=str(path)))


async def test_observe(monkeypatch, presence_peer):
    now = 0
    monkeypatch.setattr("context_peer.client._observe_clock", lambda: now)
    peer = presence_peer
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


@pytest.mark.parametrize("stage", ["bucket", "get"])
async def test_presence_read_timeout_keeps_worker_running(presence_peer, stage, capsys):
    peer = presence_peer
    peer.signer = object()
    peer.js = AsyncMock()
    bucket = peer.js.key_value
    kv = bucket.return_value
    read = bucket if stage == "bucket" else kv.get
    read.side_effect = nats.errors.TimeoutError()
    with pytest.raises(CpeerError, match="presence read timed out"):
        await peer.presence_set("idle")
    worker = Worker(peer, WorkerOptions("demo", "developer", [], "demo"), "instance", asyncio.Event())
    await worker._presence("idle", "", force=True)
    assert "presence not updated" in capsys.readouterr().err
    kv.put.assert_not_awaited()
    read.side_effect = None
    kv.get.side_effect = js_errors.KeyNotFoundError()
    peer._sign_doc = lambda *args: b'{"ts":"signed"}'
    await worker._presence("working", "", force=True)
    kv.put.assert_awaited_once()


async def test_cached_presence_recovers_after_clock_jump(presence_peer, monkeypatch):
    peer = presence_peer
    peer.js = AsyncMock()
    now = datetime(2026, 1, 1, tzinfo=UTC)
    clock = SimpleNamespace(now=lambda tz: now, fromisoformat=datetime.fromisoformat)
    monkeypatch.setattr("context_peer.client.datetime", clock)
    row = {"agent": "peer", "ts": "2026-01-01T00:00:00.000000Z"}
    peer.presence_list = AsyncMock(return_value=[row])
    assert await peer.observe() == ([row], True)
    jump = timedelta(seconds=PRESENCE_TTL_SECONDS + 1)
    now += jump
    assert await peer.observe() == ([], True)
    assert await peer.observe() == ([], False)
    now -= jump
    assert await peer.observe() == ([row], True)
    assert await peer.observe() == ([row], False)
    peer.presence_list.assert_awaited_once()


async def test_cached_presence_expires_and_cannot_be_edited(presence_peer):
    peer = presence_peer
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


async def test_failed_refresh_limits_retries(monkeypatch, presence_peer):
    now = 0
    monkeypatch.setattr("context_peer.client._observe_clock", lambda: now)
    peer = presence_peer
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


async def test_observe_rechecks_trust(monkeypatch, presence_peer):
    now = 0
    monkeypatch.setattr("context_peer.client._observe_clock", lambda: now)
    peer = presence_peer
    peer.js = AsyncMock()
    peer._fresh = lambda ts, ttl: True
    row = {"agent": "peer", "ts": "signed"}

    async def rows():
        return [row] if "peer" in peer.trust.identities() else []

    peer.presence_list = rows
    pin = 'peer = "ed25519:' + "A" * 43 + '="'
    for content, expected in [(pin, [row]), ("", []), (pin, [row])]:
        peer.trust.path.write_text(content)
        assert await peer.observe() == (expected, True)
        now += 12
    peer.trust.path.write_text("[")
    with pytest.raises(ConfigError):
        await peer.observe()
    with pytest.raises(CpeerError, match="cooldown"):
        await peer.observe()


@pytest.mark.parametrize("event", ["revoke", "add", "read_error"])
async def test_warm_presence_rechecks_trust(monkeypatch, presence_peer, event):
    now = 0
    monkeypatch.setattr("context_peer.client._observe_clock", lambda: now)
    peer = presence_peer
    peer.js = AsyncMock()
    peer._fresh = lambda ts, ttl: True
    row = {"agent": "peer", "ts": "signed"}
    pin = 'peer = "ed25519:' + "A" * 43 + '="'

    async def rows():
        return [row] if "peer" in peer.trust.identities() else []

    peer.presence_list = AsyncMock(side_effect=rows)
    peer.trust.path.write_text("" if event == "add" else pin)
    assert await peer.observe() == ([] if event == "add" else [row], True)

    now = 1
    if event == "read_error":
        peer.trust.path.rename(peer.trust.path.with_suffix(".missing"))
    else:
        peer.trust.path.write_text(pin if event == "add" else "")
    with pytest.raises(ConfigError if event == "read_error" else CpeerError):
        await peer.observe()
    peer.js.stream_info.assert_awaited_once()
    peer.presence_list.assert_awaited_once()

    if event == "read_error":
        peer.trust.path.with_suffix(".missing").rename(peer.trust.path)
    expected = [] if event == "revoke" else [row]
    assert await peer.observe() == (expected, True)
    assert await peer.observe() == (expected, False)
    assert peer.js.stream_info.await_count == peer.presence_list.await_count == 2


@pytest.mark.parametrize("invalid_store", [False, True])
async def test_observe_discards_scan_on_trust_change(monkeypatch, presence_peer, invalid_store):
    now = 0
    monkeypatch.setattr("context_peer.client._observe_clock", lambda: now)
    peer = presence_peer
    peer.js = AsyncMock()
    peer._fresh = lambda ts, ttl: True
    generation = 1

    def read_generation():
        if invalid_store and generation == 2:
            raise ConfigError("invalid trust store")
        return generation

    async def scan():
        nonlocal generation
        rows = [{"agent": "revoked", "ts": "signed"}]
        await asyncio.sleep(0)  # The second observer queues while we fetch another row.
        generation = 2
        return rows

    monkeypatch.setattr(peer.trust, "generation", read_generation)
    peer.presence_list = AsyncMock(side_effect=scan)
    first, waiting = await asyncio.gather(peer.observe(), peer.observe(), return_exceptions=True)
    assert isinstance(first, ConfigError if invalid_store else CpeerError)
    assert isinstance(waiting, CpeerError) and "cooldown" in str(waiting)
    peer.presence_list.assert_awaited_once()
    assert peer._observations["presence"].marker is None
    assert peer._observations["presence"].data is None

    now = 10
    generation = 3
    peer.presence_list = AsyncMock(return_value=[])
    assert await peer.observe() == ([], True)


@pytest.mark.parametrize("reconnect", [False, True])
def test_listen_setup_timeout(monkeypatch, reconnect):
    async def stalled(cfg, fn):
        nonlocal reconnect
        if reconnect:
            reconnect = False
            raise CpeerError("offline")
        await asyncio.sleep(1)
        return 0

    monkeypatch.setattr(cli, "_with_peer", stalled)
    monkeypatch.setattr(cli.random, "uniform", lambda *_: 0.01)
    args = SimpleNamespace(exec=None, notify=False, once=True, timeout=0.08)
    start = time.monotonic()
    assert cli.cmd_listen(args, Config(agent="peer")) == 3
    assert 0.06 <= time.monotonic() - start < 0.5
