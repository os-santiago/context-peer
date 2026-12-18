import asyncio
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

from nats.js import errors

from context_peer import cli, envelope, signing
from context_peer.client import PRESENCE_TTL_SECONDS, Peer
from context_peer.config import Config


async def test_presence_coalesces_verified_writes(monkeypatch):
    peer = Peer(Config(agent="alice", project="p"))
    peer.signer, _ = signing.Signer.generate("alice")
    peer.trust = Mock()
    peer.trust.verify.return_value = True
    kv = AsyncMock()
    peer.js = AsyncMock()
    peer.js.key_value.return_value = kv
    kv.get.side_effect = errors.KeyNotFoundError()
    first = await peer.presence_set("idle")
    kv.get.side_effect = None
    kv.get.return_value = SimpleNamespace(value=kv.put.await_args.args[1])
    assert await peer.presence_set("idle") == first
    assert kv.put.await_count == 1
    await peer.presence_set("working")
    await peer.presence_set("idle", "new")
    await peer.presence_set("idle", project="other")
    assert kv.put.await_count == 4
    peer.trust.verify.return_value = False
    await peer.presence_set("idle")
    assert kv.put.await_count == 5
    peer.trust.verify.return_value = True
    old = datetime.now(UTC) - timedelta(seconds=PRESENCE_TTL_SECONDS / 3)
    monkeypatch.setattr(envelope, "utc_now", lambda: old.strftime("%Y-%m-%dT%H:%M:%S.%fZ"))
    kv.get.return_value.value = peer._sign_doc(
        "CPEER_PRESENCE", "alice", {"status": "idle", "note": "", "project": "p"}
    )
    await peer.presence_set("idle")
    assert kv.put.await_count == 6
    kv.get.return_value.value = b"{"
    await peer.presence_set("idle")
    assert kv.put.await_count == 7


def test_wait_uses_one_listener(monkeypatch):
    calls = []

    async def session(cfg, fn):
        calls.append("connect")
        return await fn(SimpleNamespace(listen=listen, mark_notified=Mock()))

    async def listen(*, executing=False):
        assert not executing
        calls.append("pull")
        await asyncio.sleep(0)
        yield [{"id": "one"}]
        raise AssertionError("second batch requested")

    monkeypatch.setattr(cli, "_with_peer", session)
    monkeypatch.setattr(cli, "load", lambda path: Config(agent="alice"))
    assert cli.main(["wait", "--json", "--timeout", "1"]) == 0
    assert calls == ["connect", "pull"]


async def test_account_transitions_coalesce_and_sign_work_and_rest():
    peer = Peer(Config(agent="agent", account="openai"))
    peer.signer, _ = signing.Signer.generate("agent")
    peer.trust = Mock()
    peer.trust.verify.return_value = True
    peer.js = AsyncMock()
    kv = peer.js.key_value.return_value
    kv.get.side_effect = errors.KeyNotFoundError()
    for status, fields in [
        ("working", dict(thread="cp-29", started="2026-12-18T15:00:00Z")),
        ("resting", dict(reason="usage-limit", until="2026-12-18T15:40:00Z")),
        ("idle", {}),
    ]:
        first = await peer.presence_set(status, **fields)
        assert first["account"] == "openai"
        kv.get.side_effect = None
        kv.get.return_value = SimpleNamespace(value=kv.put.await_args.args[1])
        assert await peer.presence_set(status, **fields) == first
    assert kv.put.await_count == 3


async def test_closed_connection_during_final_presence(tmp_path, capsys):
    import nats.errors
    import pytest

    from context_peer import rest
    from context_peer.errors import CpeerError

    peer = Peer(Config(agent="alice", project="p"))
    peer.state = SimpleNamespace(dir=tmp_path)
    peer.signer, _ = signing.Signer.generate("alice")
    peer.js = AsyncMock()
    kv = peer.js.key_value.return_value
    kv.get.side_effect = errors.KeyNotFoundError()
    kv.put.side_effect = nats.errors.ConnectionClosedError()
    await rest.publish(peer)
    assert "presence not updated" in capsys.readouterr().err
    with pytest.raises(CpeerError):
        await peer.presence_set("idle")
