import asyncio
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from context_peer import rest
from context_peer.client import Peer
from context_peer.config import Config, load
from context_peer.errors import ConfigError, CpeerError
from context_peer.state import LocalState


@pytest.mark.parametrize(
    ("code", "output", "expected"),
    [
        (0, b"quota", "ok"),
        (9, b"", "transient"),
        (None, b"", "transient"),
        (64, b"", "permanent"),
        (75, b"", "usage-limit"),
        *[(1, p.encode(), "usage-limit") for p in Config().usage_limit_patterns],
    ],
)
def test_classify(code, output, expected):
    assert rest.classify(Config(usage_limit_codes=[75]), code, output)[0] == expected


@pytest.mark.parametrize(
    "value",
    [
        'account="a@example.org"',
        'account="openai-12345"',
        "cooldown_seconds=0",
        "usage_limit_codes=[0]",
        'usage_limit_patterns=[""]',
    ],
)
def test_config_rejects_invalid_settings(tmp_path, value):
    path = tmp_path / "config.toml"
    path.write_text(value)
    with pytest.raises(ConfigError):
        load(path)


def test_custom_config(tmp_path):
    path = tmp_path / "config.toml"
    cfg = Config(account="openai-dev", usage_limit_patterns=["daily cap"], cooldown_seconds=30)
    path.write_text(cfg.to_toml())
    assert load(path) == cfg
    assert rest.classify(cfg, 1, b"DAILY CAP")[0] == "usage-limit"
    assert rest.classify(cfg, 1, b"quota")[0] == "transient"
    assert rest.classify(Config(usage_limit_patterns=["usage limit"]), 64, b"usage limit")[0] == "usage-limit"


@pytest.mark.parametrize(
    "bad",
    [
        dict(reason="unknown"),
        dict(until="invalid"),
        dict(account="private@example.com"),
        dict(started="extra"),
        dict(until=[]),
        dict(status="idle"),
    ],
)
def test_poison_rest_presence(bad):
    data = dict(status="resting", project=None, note="", until="2026-12-18T15:40:00Z", reason="manual")
    assert Peer._valid_presence(data)
    assert not Peer._valid_presence(data | bad)


async def test_shared_rest_probe_backoff_and_clear(tmp_path, monkeypatch):
    at = datetime(2026, 12, 18, 15, 30, tzinfo=UTC)
    monkeypatch.setattr(rest, "now", lambda: at)

    def peer(agent, account):
        return SimpleNamespace(
            cfg=Config(agent=agent, account=account, cooldown_seconds=60),
            state=SimpleNamespace(dir=tmp_path),
            presence_set=AsyncMock(),
        )

    a, b, c = peer("a", "openai"), peer("b", "openai"), peer("c", "google")
    rest.update(a, *rest.classify(a.cfg, 1, b"API usage limit ... try again at 2026-12-18T15:40:00Z"))
    assert rest.current(b) == {"reason": "usage-limit", "until": "2026-12-18T15:40:00Z"}
    assert not rest.current(c)

    async def advance(delay):
        nonlocal at
        assert delay > 0
        at += timedelta(seconds=delay)

    monkeypatch.setattr(asyncio, "sleep", advance)
    await rest.wait(b)
    assert at.minute == 40
    with rest.probe(a) as first, rest.probe(b) as second:
        assert first and not second
    assert b.presence_set.await_count == 3
    with rest.probe(b) as owner:
        rest.update(b, "transient", probe=owner)
    assert rest.current(a)["until"] == "2026-12-18T15:42:00Z"
    rest.update(a, "ok")
    assert rest.current(a)
    for _ in range(15):
        at = datetime.fromisoformat(rest.current(a)["until"])
        rest.update(a, "usage-limit")
    assert datetime.fromisoformat(rest.current(b)["until"]) - at == timedelta(days=1)
    at += timedelta(days=1)
    with rest.probe(b) as owner:
        rest.update(b, "ok", probe=owner)
    rest.update(a, "usage-limit")
    assert datetime.fromisoformat(rest.current(b)["until"]) - at == timedelta(minutes=1)
    rest.update(b, "clear")
    assert not rest.current(a)


def test_release_fenced_by_owner(tmp_path):
    import time
    from contextlib import closing

    with closing(LocalState("test", tmp_path)) as state:
        state.add_unread("m", "a", time.time(), "s", b"{}")
        first = state.claim_exec("m", 10)
        assert state.release_exec("m", first)
        second = state.claim_exec("m", 10)
        assert second and not state.release_exec("m", first)
        assert state.complete_exec("m", second, False)


async def test_worker_makes_no_fetch_until_expiry(tmp_path, monkeypatch):
    from context_peer.worker import Worker, WorkerOptions

    at = datetime(2026, 12, 18, 15, 30, tzinfo=UTC)
    monkeypatch.setattr(rest, "now", lambda: at)
    peer = Peer(Config(agent="worker", account="qwen"))
    peer.signer = object()
    peer.state = SimpleNamespace(dir=tmp_path)
    peer.js = AsyncMock()
    peer.nc = SimpleNamespace(is_closed=False)
    peer.presence_set = AsyncMock()
    stop = asyncio.Event()
    worker = Worker(peer, WorkerOptions("demo", "developer", ["true"], "org/repo"), "instance", stop)
    worker._check_consumer = AsyncMock()
    sub = peer.js.pull_subscribe_bind.return_value
    deadline = at + timedelta(minutes=5)
    rest.update(peer, "manual", deadline)

    async def advance():
        nonlocal at
        assert not sub.fetch.called
        at = deadline
        raise TimeoutError

    monkeypatch.setattr(stop, "wait", advance)

    async def fetch(**kwargs):
        assert at == deadline
        stop.set()
        return []

    sub.fetch.side_effect = fetch
    assert await worker.run() == 0
    sub.fetch.assert_awaited_once()


@pytest.mark.parametrize(
    ("hint", "expected"),
    [
        ("try again at 15:40", None),
        ("resets at 5:30 PM", None),
        ("retry at 5:00 PM-03:00", None),
        ("retry at 17:00 -03:00", None),
        ("retry at 2026-12-18T17:00:00.500 -03:00", None),
        ("retry at 2026-12-18T21:00:00+01:99", None),
        ("retry at 2026-12-18T21:00:00-24:00", None),
        ("retry at 2026-12-18T21:00:00-00:60", None),
        ("retry at 2026-12-18T17:00:00", None),
        ("retry at 2026-12-18T17:00:00Z.", None),
        ("retry at 2026-12-18T15:00:00Z", None),
        ("retry at 2026-12-32T17:00:00Z", None),
        ("retry at tomorrow", None),
        ("try again at 2026-12-18T17:00:00Z please", "2026-12-18T17:00:00Z"),
        ("resets at 2026-12-18T19:00:00+02:30", "2026-12-18T16:30:00Z"),
        ("retry at 2026-12-18T17:00:00,500-03:00", "2026-12-18T20:00:00.500000Z"),
        ("retry at 2026-12-18T17:00:00.500Z", "2026-12-18T17:00:00.500000Z"),
    ],
)
def test_reset_time(hint, expected, tmp_path, monkeypatch):
    at = datetime(2026, 12, 18, 16, tzinfo=UTC)
    monkeypatch.setattr(rest, "now", lambda: at)
    peer = SimpleNamespace(
        cfg=Config(account="openai", cooldown_seconds=90), state=SimpleNamespace(dir=tmp_path)
    )
    outcome, until = rest.classify(peer.cfg, 1, f"API usage limit {hint}".encode())
    assert outcome == "usage-limit"
    assert (rest.iso(until) if until else None) == expected
    rest.update(peer, outcome, until)
    assert rest.current(peer)["until"] == (expected or "2026-12-18T16:01:30Z")


async def test_capture_keeps_only_bounded_tail():
    stream = asyncio.StreamReader()
    stream.feed_data(b"x" * 100000 + b"quota")
    stream.feed_eof()
    tail = bytearray()
    await rest.capture(stream, tail)
    assert len(tail) == 65536 and tail.endswith(b"quota")


def test_late_success_does_not_unlock_expired_probe(tmp_path, monkeypatch):
    at = datetime(2026, 12, 18, tzinfo=UTC)
    monkeypatch.setattr(rest, "now", lambda: at)
    peer = SimpleNamespace(cfg=Config(account="openai"), state=SimpleNamespace(dir=tmp_path))
    rest.update(peer, "usage-limit")
    at += timedelta(minutes=15)
    with rest.probe(peer) as owner:
        assert owner
        rest.update(peer, "ok")
        with rest.probe(peer) as other:
            assert not other
        rest.update(peer, "transient", probe=owner)
    assert rest.current(peer)["until"] == rest.iso(at + timedelta(minutes=30))


def test_automatic_reset_cap(tmp_path):
    peer = SimpleNamespace(cfg=Config(account="openai"), state=SimpleNamespace(dir=tmp_path))
    future = datetime(2099, 1, 1, tzinfo=UTC)
    rest.update(peer, "usage-limit", future)
    assert datetime.fromisoformat(rest.current(peer)["until"]) <= rest.now() + timedelta(days=1)
    rest.update(peer, "manual", future)
    assert rest.current(peer)["until"] == rest.iso(future)


@pytest.mark.parametrize(
    "message",
    [
        b"disk quota exceeded",
        b"EDQUOT: disk quota exceeded; try again at 19:00",
        b"ENOSPC: try again at 19:00",
        b"filesystem usage limit exceeded",
        b"OOM: try again at 19:00",
        b"EDQUOT: user quota",
        b"filesystem quota exceeded",
        b"quota report",
        b"out of memory",
    ],
)
def test_ordinary_errors(message):
    assert rest.classify(Config(), 1, message)[0] == "transient"
    assert rest.classify(Config(), 64, message)[0] == "permanent"


def test_release_budget(tmp_path):
    import time
    from contextlib import closing

    from context_peer.state import INBOX_MAX_DELIVER

    with closing(LocalState("test", tmp_path)) as state:
        state.add_unread("m", "a", time.time(), "s", b"{}")
        for _ in range(INBOX_MAX_DELIVER):
            owner = state.claim_exec("m", 10)
            assert owner and state.release_exec("m", owner)
        assert state.claim_exec("m", 10) is None


@pytest.mark.parametrize("exit_code", [0, 1])
async def test_inherited_stdout(tmp_path, exit_code):
    import sys

    from context_peer.worker import run_command

    marker = tmp_path / "effect"
    child = f"import time;time.sleep(.6);open({str(marker)!r},'w').close()"
    leader = f"import subprocess,sys;subprocess.Popen([sys.executable,'-c',{child!r}]);sys.exit({exit_code})"
    result = await run_command(
        [sys.executable, "-c", leader],
        b"",
        env={},
        cwd=None,
        timeout=0.2,
        interval=5,
        tick=AsyncMock(),
        stop=asyncio.Event(),
    )
    await asyncio.sleep(0.7)
    assert (result, marker.exists()) == ((exit_code, "exited"), False)


def test_probe_cannot_clear_replaced_generation(tmp_path, monkeypatch):
    at = datetime(2026, 12, 18, tzinfo=UTC)
    monkeypatch.setattr(rest, "now", lambda: at)
    peer = SimpleNamespace(cfg=Config(account="openai"), state=SimpleNamespace(dir=tmp_path))
    rest.update(peer, "usage-limit")
    at += timedelta(minutes=15)
    with rest.probe(peer) as stale:
        rest.update(peer, "clear")
        rest.update(peer, "usage-limit")
        at += timedelta(minutes=15)
        rest.update(peer, "ok", probe=stale)
    with rest.probe(peer) as owner, rest.probe(peer) as other:
        assert owner and not other
        rest.update(peer, "ok", probe=owner)
    with rest.probe(peer) as first, rest.probe(peer) as second:
        assert first and second


def test_late_limit_cannot_replace_expired_row_owned_by_probe(tmp_path, monkeypatch):
    at = datetime(2026, 12, 18, tzinfo=UTC)
    monkeypatch.setattr(rest, "now", lambda: at)
    peer = SimpleNamespace(cfg=Config(account="openai"), state=SimpleNamespace(dir=tmp_path))
    with rest.probe(peer) as a:
        with rest.probe(peer) as b:
            rest.update(peer, "usage-limit", probe=b)
        at += timedelta(minutes=16)
        with rest.probe(peer) as c:
            assert c and c.generation is not None
            rest.update(peer, "usage-limit", probe=a)
            rest.update(peer, "ok", probe=c)
    assert not rest.current(peer)
    with rest.probe(peer) as first, rest.probe(peer) as second:
        assert first and second


def test_del_round_trip(tmp_path):
    path = tmp_path / "config.toml"
    cfg = Config(usage_limit_patterns=["\x7f", "🌐", "\x01"])
    path.write_text(cfg.to_toml())
    assert load(path) == cfg


async def test_wait_observes_renewal_during_idle_publish(tmp_path, monkeypatch):
    peer = SimpleNamespace(cfg=Config(agent="a"), state=SimpleNamespace(dir=tmp_path))
    statuses = []

    async def publish(status, **fields):
        statuses.append(status)
        if statuses == ["resting", "idle"]:
            rest.update(peer, "usage-limit")

    async def clear(delay):
        rest.update(peer, "clear")

    peer.presence_set = publish
    monkeypatch.setattr(asyncio, "sleep", clear)
    rest.update(peer, "usage-limit")
    await rest.wait(peer)
    assert statuses == ["resting", "idle", "resting", "idle"]
    assert not rest.current(peer)


@pytest.mark.parametrize("wrapper", ["worker", "listen"])
async def test_denied_group_signals_with_live_leader(wrapper, tmp_path, monkeypatch):
    import time
    from contextlib import closing
    from unittest.mock import Mock

    from context_peer import cli, worker

    proc = SimpleNamespace(
        pid=123, returncode=None, stdout=asyncio.StreamReader(), stdin=Mock(drain=AsyncMock())
    )
    signals = []
    readers = []

    def denied(pid, sig):
        signals.append(sig)
        raise PermissionError

    async def capture(stream, tail):
        readers.append(asyncio.current_task())
        await stream.read()

    monkeypatch.setattr(asyncio, "create_subprocess_exec", AsyncMock(return_value=proc))
    monkeypatch.setattr(rest, "capture", capture)
    monkeypatch.setattr(worker.os, "killpg", denied)
    monkeypatch.setattr(worker, "TERMINATE_GRACE", 0.01)
    monkeypatch.setattr(rest, "KILL_GRACE", 0.03, raising=False)
    async with asyncio.timeout(5):
        if wrapper == "worker":
            with pytest.raises(CpeerError, match="child-exit-unconfirmed pid=123"):
                await worker.run_command(
                    ["true"],
                    b"",
                    env={},
                    cwd=None,
                    timeout=0.01,
                    interval=5,
                    tick=AsyncMock(),
                    stop=asyncio.Event(),
                )
            assert signals == [worker.signal.SIGTERM, worker.signal.SIGKILL]
        else:
            with closing(LocalState("test", tmp_path)) as state:
                state.add_unread("m", "a", time.time(), "s", b"{}")
                owner = state.claim_exec("m", 1)
                with pytest.raises(CpeerError, match="child-exit-unconfirmed pid=123"):
                    await cli._exec(["true"], {"id": "m"}, 0.01, state, owner, bytearray())
                assert signals == [worker.signal.SIGKILL]
    assert proc.returncode is None and len(readers) == 1 and readers[0].cancelled()


async def test_denied_group_signal_after_leader_exit_drains_reader(monkeypatch):
    def denied(pid, sig):
        raise PermissionError

    monkeypatch.setattr(rest.os, "killpg", denied)
    reader = asyncio.create_task(asyncio.sleep(0))
    await rest.finish_group(SimpleNamespace(pid=123, returncode=0), reader)
    assert reader.done() and not reader.cancelled()


async def test_timeout_with_confirmed_term_is_transient(monkeypatch):
    from unittest.mock import Mock

    from context_peer import worker

    proc = SimpleNamespace(
        pid=123, returncode=None, stdout=asyncio.StreamReader(), stdin=Mock(drain=AsyncMock())
    )
    proc.stdout.feed_eof()

    def terminate(pid, sig):
        if sig == worker.signal.SIGTERM:
            proc.returncode = -sig

    monkeypatch.setattr(asyncio, "create_subprocess_exec", AsyncMock(return_value=proc))
    monkeypatch.setattr(worker.os, "killpg", terminate)
    peer = SimpleNamespace(send=AsyncMock())
    async with rest.guard_child(peer, {}) as child:
        code, why = await worker.run_command(
            ["true"],
            b"",
            env={},
            cwd=None,
            timeout=0.01,
            interval=5,
            tick=AsyncMock(),
            stop=asyncio.Event(),
            child=child,
        )
    assert code is None and why.startswith("timed out")
    assert rest.classify(Config(), code, b"")[0] == "transient"
    peer.send.assert_not_awaited()
