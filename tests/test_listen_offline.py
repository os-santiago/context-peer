"""cpeer listen helpers that need no hub."""

import subprocess

from context_peer import cli


def test_notify_passes_neutralised_escaped_text_as_single_argv_items(monkeypatch):
    calls = []
    monkeypatch.setattr(subprocess, "run", lambda argv, **kw: calls.append((argv, kw)))
    env = {
        "id": "x",
        "from": "claude",
        "type": "note",
        "project": "p",
        "thread": "t",
        "body": "--urgency=critical <b>bold</b> & \x1b[31mred\n$(rm -rf ~)",
    }
    cli._notify("/usr/bin/notify-send", env)
    [(argv, kw)] = calls
    assert argv[:3] == ["/usr/bin/notify-send", "--app-name=cpeer", "--"]  # body can never be an option
    title, body = argv[3:]
    assert title == "cpeer: claude note (p/t)"
    assert "<b>" not in body and "&lt;b&gt;" in body and "&amp;" in body
    assert "\x1b" not in body and "\n" not in body
    assert "shell" not in kw  # argv list, never a shell


async def test_migrate_walks_every_page_of_consumers_before_switching():
    """The server returns at most 256 consumers per request: every page is read and re-filtered."""
    from types import SimpleNamespace

    from nats.js import api

    from context_peer import client as client_mod
    from context_peer.config import Config

    agents = [f"a{i:03d}" for i in range(515)]
    infos = [
        SimpleNamespace(
            name=f"inbox-{a}",
            config=api.ConsumerConfig(durable_name=f"inbox-{a}", filter_subject="cpeer.msg.>"),
        )
        for a in agents
    ]
    updated, offsets = [], []

    class FakeJS:
        async def consumers_info(self, stream, offset=None):
            offsets.append(offset)
            return infos[offset : offset + 256]

        async def add_consumer(self, stream, config):
            updated.append(config.durable_name)

    peer = client_mod.Peer(Config(agent="human"))
    peer.js = FakeJS()
    peer._format = client_mod.FORMAT_V2  # already switched: only the filters are re-applied
    result = await peer.migrate()
    assert offsets == [0, 256, 512, 515]
    assert sorted(updated) == [f"inbox-{a}" for a in agents]
    assert result[client_mod.STREAM] == "subject format 2"


async def test_spawn_failure_holds_write_lock_then_rolls_back(tmp_path, monkeypatch, capsys):
    import asyncio
    import sqlite3
    import time
    from contextlib import closing

    import pytest

    from context_peer.state import LocalState

    with closing(LocalState("codex", tmp_path)) as state:
        state.add_unread("a", "claude", time.time(), "s", b"{}")
        owner = state.claim_exec("a", 1)
        expiry = state.db.execute("SELECT expires FROM exec_claims").fetchone()

        async def fail(*args, **kwargs):
            with (
                closing(sqlite3.connect(state.path, timeout=0)) as other,
                pytest.raises(sqlite3.OperationalError, match="locked"),
            ):
                other.execute("BEGIN IMMEDIATE")
            raise FileNotFoundError

        monkeypatch.setattr(asyncio, "create_subprocess_exec", fail)
        assert await cli._exec(["missing"], {"id": "a"}, 60, state, owner) == -1
        assert "spawn failed" in capsys.readouterr().err
        assert not state.db.in_transaction
        assert state.db.execute("SELECT expires FROM exec_claims").fetchone() == expiry


async def test_launch_lock_timeout_fails_without_spawning(tmp_path, monkeypatch, capsys):
    import asyncio
    import sqlite3
    import time
    from contextlib import closing
    from unittest.mock import AsyncMock

    from context_peer.state import LocalState

    with closing(LocalState("codex", tmp_path)) as state:
        state.add_unread("a", "claude", time.time(), "s", b"{}")
        owner = state.claim_exec("a", 1)
        state.db.execute("PRAGMA busy_timeout = 0")
        spawn = AsyncMock()
        spawn.return_value.returncode = 0
        monkeypatch.setattr(asyncio, "create_subprocess_exec", spawn)
        with closing(sqlite3.connect(state.path)) as other:
            other.execute("BEGIN IMMEDIATE")
            assert await cli._exec(["handler"], {"id": "a"}, 1, state, owner) == -1
        spawn.assert_not_called()
        assert "spawn failed for a: StateError" in capsys.readouterr().err
        assert not state.db.in_transaction
        state.add_unread("b", "claude", time.time(), "s", b"{}")
        assert await cli._exec(["handler"], {"id": "b"}, 1, state, state.claim_exec("b", 1)) == 0
        spawn.assert_awaited_once()


async def test_launch_commit_failure_reaps_child_before_return(tmp_path, monkeypatch, capsys):
    import asyncio
    import signal
    import sqlite3
    import sys
    import time
    from contextlib import closing
    from unittest.mock import AsyncMock

    from context_peer.state import LocalState

    def deny_commit(action, arg, *_):
        if action == sqlite3.SQLITE_TRANSACTION and arg == "COMMIT":
            return sqlite3.SQLITE_DENY
        return sqlite3.SQLITE_OK

    spawn = asyncio.create_subprocess_exec
    child = None

    async def capture_child(*args, **kwargs):
        nonlocal child
        child = await spawn(*args, **kwargs)
        child.wait = AsyncMock(wraps=child.wait)
        return child

    with closing(LocalState("codex", tmp_path)) as state:
        state.add_unread("a", "claude", time.time(), "s", b"{}")
        owner = state.claim_exec("a", 1)
        state.db.set_authorizer(deny_commit)
        monkeypatch.setattr(asyncio, "create_subprocess_exec", capture_child)
        try:
            argv = [sys.executable, "-c", "import sys; sys.stdin.read()"]
            assert await cli._exec(argv, {"id": "a"}, 1, state, owner) == -1
            assert "spawn failed for a: StateError" in capsys.readouterr().err
            child.wait.assert_awaited_once()
            assert child.returncode == -signal.SIGKILL
            assert not state.db.in_transaction
        finally:
            if child is not None and child.returncode is None:
                child.kill()
                await child.wait()


async def test_listener_cleans_up_child_inheriting_stdout(tmp_path):
    import asyncio
    import sys
    import time
    from contextlib import closing

    from context_peer.state import LocalState

    marker = tmp_path / "child"
    child = "import time, pathlib, sys; time.sleep(.4); pathlib.Path(sys.argv[1]).touch()"
    leader = (
        "import subprocess, sys; subprocess.Popen([sys.executable, '-c', *sys.argv[1:]]); "
        "print('HTTP 429'); sys.exit(1)"
    )
    with closing(LocalState("codex", tmp_path)) as state:
        state.add_unread("a", "claude", time.time(), "s", b"{}")
        owner = state.claim_exec("a", 2)
        output = bytearray()
        argv = [sys.executable, "-c", leader, child, str(marker)]
        assert await cli._exec(argv, {"id": "a"}, 2, state, owner, output) == 1
        assert b"HTTP 429" in output
        await asyncio.sleep(0.6)
        assert not marker.exists()
