"""Socket-like delivery: per-recipient subjects, the subject-format migration and `cpeer listen`.
Runs against the development hub (CPEER_TEST_NATS_URL); all material is generated at test time."""

import asyncio
import json
import sys
import time

import pytest
from nats.js import api

from context_peer import cli, envelope
from context_peer import client as client_mod
from context_peer.errors import ConfigError

from .conftest import NATS_URL, close_all, requires_nats

pytestmark = requires_nats


def config_file(tmp_path, peer) -> str:
    path = tmp_path / f"{peer.cfg.agent}.toml"
    path.write_text(
        f'server = "{NATS_URL}"\nagent = "{peer.cfg.agent}"\nproject = "{peer.cfg.project}"\n'
        f'credentials = "{peer.cfg.credentials}"\ntrusted_keys = "{peer.cfg.trusted_keys}"\n'
    )
    return str(path)


async def pending(peer) -> int:
    """Messages waiting in the agent's own inbox consumer on the hub."""
    return (
        await peer.js.consumer_info(client_mod.STREAM, client_mod.inbox_consumer_name(peer.cfg.agent))
    ).num_pending


# -- per-recipient subjects -------------------------------------------------------------------


async def test_a_new_hub_uses_per_recipient_subjects_and_filters(make_peer):
    claude = await make_peer("claude")
    try:
        assert await claude.subject_format() == client_mod.FORMAT_V2
        info = await claude.js.consumer_info(
            client_mod.STREAM, client_mod.inbox_consumer_name(claude.cfg.agent)
        )
        assert info.config.filter_subjects == envelope.inbox_filters(claude.cfg.agent)
        sent = await claude.send(to="*", thread="t", type="note", body="hello")
        last = await claude.js.get_last_msg(
            client_mod.STREAM, envelope.subject(claude.cfg.project, "t", claude.cfg.agent, "*")
        )
        assert json.loads(last.data)["id"] == sent["id"]
        assert (await claude.check())["subject format"] == client_mod.FORMAT_V2
    finally:
        await close_all(claude)


async def test_a_flood_to_one_agent_never_reaches_another_agents_inbox(make_peer):
    """Isolation: deliveries to codex (signed or junk) are filtered out of antigravity's consumer,
    so they cost antigravity nothing; broadcasts reach both."""
    claude = await make_peer("claude")
    codex = await make_peer("codex", project=claude.cfg.project)
    antigravity = await make_peer("antigravity", project=claude.cfg.project)
    project = claude.cfg.project
    try:
        for i in range(30):
            await claude.send(to=codex.cfg.agent, thread=f"t{i}", type="note", body=f"for codex {i}")
        junk = envelope.subject(project, "flood", claude.cfg.agent, codex.cfg.agent)
        for i in range(200):
            await claude.nc.publish(junk, f"junk {i}".encode())
        await claude.nc.flush()
        await asyncio.sleep(0.3)
        assert await pending(antigravity) == 0
        assert await pending(codex) == 230
        everyone = await claude.send(to="*", thread="all", type="note", body="for everyone")
        await asyncio.sleep(0.2)
        assert [m["id"] for m in await antigravity.inbox()] == [everyone["id"]]
        assert antigravity.rejected == {}  # never even saw codex's traffic
        got = await codex.inbox(limit=100)
        assert len(got) == 31 and codex.rejected["invalid envelope"] == 200
    finally:
        await close_all(claude, codex, antigravity)


async def test_a_message_filed_under_another_recipient_is_rejected(make_peer):
    """The <to> token must name the envelope's recipient: a signed message to antigravity cannot
    be filed in codex's inbox (or the reverse) to look like a direct message."""
    claude = await make_peer("claude")
    codex = await make_peer("codex", project=claude.cfg.project)
    project = claude.cfg.project
    try:
        env = envelope.build(
            sender=claude.cfg.agent, to="antigravity", project=project, thread="t", type="note", body="x"
        )
        wrong = envelope.subject(project, "t", claude.cfg.agent, codex.cfg.agent)
        env["sig"] = claude.signer.sign(client_mod.signing.message_payload(wrong, env))
        await claude.js.publish(wrong, envelope.encode(env), stream=client_mod.STREAM)
        assert await codex.inbox() == []
        assert codex.rejected["invalid envelope"] == 1
    finally:
        await close_all(claude, codex)


# -- listen ---------------------------------------------------------------------------------


async def test_listen_wakes_within_a_second_and_reports_each_message_once(make_peer):
    claude = await make_peer("claude")
    codex = await make_peer("codex", project=claude.cfg.project)
    try:
        stream = codex.listen()
        waiter = asyncio.ensure_future(anext(stream))
        await asyncio.sleep(1.5)  # let it settle into a long pull
        assert not waiter.done()
        start = time.monotonic()
        sent = await claude.send(to=codex.cfg.agent, thread="t", type="note", body="wake up")
        batch = await asyncio.wait_for(waiter, timeout=5)
        latency = time.monotonic() - start
        assert [m["id"] for m in batch] == [sent["id"]]
        assert latency < 1.0, latency
        codex.mark_notified(batch)
        # Not acked: still unread, but not reported again.
        assert [m["id"] for m in await codex.unread()] == [sent["id"]]
        second = await claude.send(to=codex.cfg.agent, thread="t", type="note", body="second")
        batch = await asyncio.wait_for(anext(stream), timeout=5)
        assert [m["id"] for m in batch] == [second["id"]]
        await stream.aclose()
    finally:
        await close_all(claude, codex)


async def test_unverified_messages_never_trigger_listen(make_peer, tmp_path, capsys):
    claude = await make_peer("claude")
    codex = await make_peer("codex", project=claude.cfg.project)
    project = claude.cfg.project
    try:
        forged = envelope.build(
            sender=claude.cfg.agent, to=codex.cfg.agent, project=project, thread="t", type="note", body="fake"
        )
        subj = envelope.subject(project, "t", claude.cfg.agent, codex.cfg.agent)
        await claude.js.publish(subj, envelope.encode(forged), stream=client_mod.STREAM)  # unsigned
        cfg = config_file(tmp_path, codex)
        rc = await asyncio.to_thread(cli.main, ["--config", cfg, "listen", "--once", "--timeout", "2"])
        assert rc == 3
        assert "1 bad or missing signature" in capsys.readouterr().err
    finally:
        await close_all(claude, codex)


@pytest.mark.parametrize("command", [["listen", "--once"], ["wait"]])
async def test_cli_listen_once_prints_and_leaves_the_message_unread(make_peer, tmp_path, capsys, command):
    claude = await make_peer("claude")
    codex = await make_peer("codex", project=claude.cfg.project)
    try:
        cfg = config_file(tmp_path, codex)
        task = asyncio.ensure_future(
            asyncio.to_thread(cli.main, ["--config", cfg, *command, "--json", "--timeout", "20"])
        )
        await asyncio.sleep(2)
        start = time.monotonic()
        sent = await claude.send(to=codex.cfg.agent, thread="t", type="question", body="ping?")
        assert await asyncio.wait_for(task, timeout=20) == 0
        assert time.monotonic() - start < 2.0  # includes the CLI shutting down
        out = capsys.readouterr().out
        assert json.loads(out.strip().splitlines()[-1])["id"] == sent["id"]
        # Default: no ack. The message is still unread, and the next --once does not repeat it.
        assert [m["id"] for m in await codex.unread()] == [sent["id"]]
        rc = await asyncio.to_thread(cli.main, ["--config", cfg, "listen", "--once", "--timeout", "1"])
        assert rc == 3
        assert await asyncio.to_thread(cli.main, ["--config", cfg, "inbox"]) == 0
        assert "ping?" in capsys.readouterr().out
    finally:
        await close_all(claude, codex)


HANDLER = """
import json, sys
data = json.load(sys.stdin)
with open(sys.argv[1], "a", encoding="utf-8") as fh:
    fh.write(json.dumps({"argv": sys.argv[1:], "message": data["message"]}) + "\\n")
sys.exit(int(sys.argv[2]))
"""


@pytest.mark.parametrize("exit_code, acked", [(0, True), (7, False)])
async def test_exec_gets_the_message_on_stdin_and_is_injection_safe(make_peer, tmp_path, exit_code, acked):
    claude = await make_peer("claude")
    codex = await make_peer("codex", project=claude.cfg.project)
    try:
        handler = tmp_path / "handler.py"
        handler.write_text(HANDLER)
        out = tmp_path / "out.jsonl"
        marker = tmp_path / "pwned"
        body = f"$(touch {marker}) `touch {marker}`; touch {marker} && echo $HOME | touch {marker}"
        cmd = f"{sys.executable} {handler} {out} {exit_code}"
        cfg = config_file(tmp_path, codex)
        task = asyncio.ensure_future(
            asyncio.to_thread(
                cli.main, ["--config", cfg, "listen", "--once", "--ack", "--exec", cmd, "--timeout", "20"]
            )
        )
        await asyncio.sleep(2)
        sent = await claude.send(to=codex.cfg.agent, thread="t", type="note", body=body)
        assert await asyncio.wait_for(task, timeout=20) == 0
        [record] = [json.loads(line) for line in out.read_text().splitlines()]
        assert record["argv"] == [str(out), str(exit_code)]  # nothing from the message in argv
        assert record["message"]["id"] == sent["id"] and record["message"]["body"] == body
        assert not marker.exists()
        unread = [m["id"] for m in await codex.unread()]
        assert unread == ([] if acked else [sent["id"]])  # acked only when the handler succeeded
    finally:
        await close_all(claude, codex)


async def test_listen_refuses_a_missing_exec_command(make_peer, tmp_path, capsys):
    codex = await make_peer("codex")
    try:
        rc = await asyncio.to_thread(
            cli.main, ["--config", config_file(tmp_path, codex), "listen", "--exec", "no-such-command-xyz"]
        )
        assert rc == 1 and "command not found" in capsys.readouterr().err
    finally:
        await close_all(codex)


async def test_listen_reconnects_with_backoff(monkeypatch, tmp_path, make_peer, capsys):
    """A connection failure is retried with growing, jittered waits (no tight loop)."""
    codex = await make_peer("codex")
    await codex.close()
    cfg = tmp_path / "bad.toml"
    cfg.write_text(
        f'server = "nats://127.0.0.1:1"\nagent = "{codex.cfg.agent}"\nproject = "p"\n'
        f'credentials = "{codex.cfg.credentials}"\ntrusted_keys = "{codex.cfg.trusted_keys}"\n'
    )
    waits = []
    monkeypatch.setattr(cli.time, "sleep", waits.append)
    monkeypatch.setattr(cli.random, "uniform", lambda a, b: 1.0)
    rc = await asyncio.to_thread(cli.main, ["--config", str(cfg), "listen", "--once", "--timeout", "40"])
    assert rc == 3
    assert waits[:5] == [1.0, 2.0, 4.0, 8.0, 16.0]  # doubling, then capped; ends at the deadline
    assert all(w <= cli.LISTEN_BACKOFF_MAX for w in waits)
    assert "reconnecting" in capsys.readouterr().err


# -- migration from subject format 1 --------------------------------------------------------


@pytest.fixture
def legacy_hub(monkeypatch, run_id):
    """A mailbox stream of its own (other name and subject prefix) so the shared development
    stream is untouched. It starts in format 1, as an existing hub does."""
    monkeypatch.setattr(client_mod, "STREAM", f"MIG_{run_id}")
    monkeypatch.setattr(envelope, "SUBJECT_PREFIX", f"mig{run_id}.msg")
    return f"MIG_{run_id}"


async def test_migration_from_format_1_keeps_pending_messages_and_isolates_afterwards(make_peer, legacy_hub):
    import nats

    nc = await nats.connect(NATS_URL)
    js = nc.jetstream()
    await js.add_stream(
        api.StreamConfig(name=legacy_hub, subjects=[f"{envelope.SUBJECT_PREFIX}.>"], allow_direct=True)
    )
    try:
        claude = await make_peer("claude")
        codex = await make_peer("codex", project=claude.cfg.project)
        other = await make_peer("antigravity", project=claude.cfg.project)
        project = claude.cfg.project
        assert await claude.subject_format() == client_mod.FORMAT_V1
        info = await js.consumer_info(legacy_hub, client_mod.inbox_consumer_name(codex.cfg.agent))
        assert info.config.filter_subject == f"{envelope.SUBJECT_PREFIX}.>"
        old = await claude.send(to=codex.cfg.agent, thread="t", type="note", body="format 1")
        assert (
            await js.get_last_msg(legacy_hub, envelope.legacy_subject(project, "t", claude.cfg.agent))
        ).data
        await other.inbox()  # antigravity drains its share of format-1 traffic (all of it)

        with pytest.raises(ConfigError, match="migrate' first"):
            await claude.migrate(finish=True)
        result = await claude.migrate()
        assert result[legacy_hub] == "subject format 2-transition (was 1)"
        assert {k: v for k, v in result.items() if k.startswith("inbox-")} == {
            client_mod.inbox_consumer_name(a): "re-filtered"
            for a in (claude.cfg.agent, codex.cfg.agent, other.cfg.agent)
        }
        assert (await claude.migrate())[client_mod.inbox_consumer_name(codex.cfg.agent)] == "ok"  # idempotent

        late = await make_peer("claude2", project=project)  # a client connecting after the switch
        new = await late.send(to=codex.cfg.agent, thread="t", type="note", body="format 2")
        assert await pending(other) == 0  # format 2 direct messages skip other inboxes
        got = [m["id"] for m in await codex.inbox()]
        assert got == [old["id"], new["id"]]  # the pending format-1 message survived the re-filter
        assert [m["id"] for m in await codex.thread(project, "t")] == [old["id"], new["id"]]

        await claude.migrate(finish=True)
        info = await js.consumer_info(legacy_hub, client_mod.inbox_consumer_name(codex.cfg.agent))
        assert info.config.filter_subjects == envelope.inbox_filters(codex.cfg.agent)
        await nc.publish(envelope.legacy_subject(project, "t", claude.cfg.agent), b"late format 1")
        await nc.flush()
        await asyncio.sleep(0.2)
        assert await pending(codex) == 0  # format 1 no longer reaches inboxes
        await close_all(claude, codex, other, late)
    finally:
        await js.delete_stream(legacy_hub)
        await nc.close()


async def test_an_unknown_subject_format_is_refused(make_peer, legacy_hub):
    import nats

    nc = await nats.connect(NATS_URL)
    js = nc.jetstream()
    await js.add_stream(
        api.StreamConfig(
            name=legacy_hub,
            subjects=[f"{envelope.SUBJECT_PREFIX}.>"],
            metadata={client_mod.SUBJECTS_KEY: "3"},
        )
    )
    try:
        with pytest.raises(ConfigError, match="unknown to this client"):
            await make_peer("claude")
    finally:
        await js.delete_stream(legacy_hub)
        await nc.close()


async def test_listen_keeps_reporting_past_a_full_batch_of_unacked_messages(make_peer):
    """More than one batch of unread, unacked messages: the rest follow at once (no long pull in
    between), and a later arrival is still reported, also after a restart."""
    claude = await make_peer("claude")
    codex = await make_peer("codex", project=claude.cfg.project)
    try:
        for i in range(105):
            await claude.send(to=codex.cfg.agent, thread=f"b{i}", type="note", body=f"m{i}")
        assert len(await codex.inbox(limit=200)) == 105  # stored locally, none acked
        stream = codex.listen()
        first = await asyncio.wait_for(anext(stream), timeout=5)
        codex.mark_notified(first)
        start = time.monotonic()
        rest = await asyncio.wait_for(anext(stream), timeout=5)
        assert time.monotonic() - start < 2.0
        codex.mark_notified(rest)
        assert len(first) == 100 and len(rest) == 5
        await stream.aclose()
        await codex.close()
        name = codex.cfg.agent
        codex = await make_peer(name, project=claude.cfg.project, exact=True)  # same agent, same state
        stream = codex.listen()
        waiter = asyncio.ensure_future(anext(stream))
        await asyncio.sleep(1)
        assert not waiter.done()  # the 105 stay unread but are not reported again
        late = await claude.send(to=codex.cfg.agent, thread="late", type="note", body="new one")
        assert [m["id"] for m in await asyncio.wait_for(waiter, timeout=5)] == [late["id"]]
        await stream.aclose()
    finally:
        await close_all(claude, codex)


async def test_inbox_wait_returns_as_soon_as_a_message_arrives(make_peer):
    claude = await make_peer("claude")
    codex = await make_peer("codex", project=claude.cfg.project)
    try:
        waiter = asyncio.ensure_future(codex.inbox(wait=20))
        await asyncio.sleep(1.5)
        start = time.monotonic()
        sent = await claude.send(to=codex.cfg.agent, thread="t", type="note", body="now")
        assert [m["id"] for m in await asyncio.wait_for(waiter, timeout=20)] == [sent["id"]]
        assert time.monotonic() - start < 1.0
    finally:
        await close_all(claude, codex)


async def test_concurrent_exec_claim(make_peer, tmp_path, monkeypatch):
    import threading

    sender = await make_peer("claude")
    receiver = await make_peer("codex", project=sender.cfg.project)
    try:
        await sender.send(to=receiver.cfg.agent, thread="t", type="note", body="race")
        await receiver.inbox()
        barrier = threading.Barrier(2)
        listen = cli.Peer.listen

        async def simultaneous(peer, **kwargs):
            async for batch in listen(peer, **kwargs):
                barrier.wait(timeout=5)
                yield batch

        monkeypatch.setattr(cli.Peer, "listen", simultaneous)
        handler = tmp_path / "handler.py"
        handler.write_text(HANDLER)
        out = tmp_path / "runs"
        args = [
            "--config",
            config_file(tmp_path, receiver),
            "listen",
            "--once",
            "--exec",
            f"{sys.executable} {handler} {out} 0",
            "--timeout",
            "8",
        ]
        assert await asyncio.gather(*(asyncio.to_thread(cli.main, args) for _ in range(2))) == [0, 0]
        assert len(out.read_text().splitlines()) == 1
        assert len(await receiver.unread()) == 1
    finally:
        await close_all(sender, receiver)


async def test_exec_recovers_abandoned_claim(make_peer, tmp_path, monkeypatch):
    from types import SimpleNamespace

    from context_peer import state as state_module

    sender = await make_peer("claude")
    receiver = await make_peer("codex", project=sender.cfg.project)
    try:
        sent = await sender.send(to=receiver.cfg.agent, thread="t", type="note", body="retry")
        await receiver.inbox()
        state = receiver.state
        now = time.time()
        monkeypatch.setattr(state_module, "time", SimpleNamespace(time=lambda: now))
        assert state.claim_exec(sent["id"], 1)
        now += 30
        assert not state.claim_exec(sent["id"], 1)
        assert sent["id"] in state.notified(executing=True)
        # The holder disappears without marking or acking. Simulate lease expiry.
        now += 2
        handler = tmp_path / "handler.py"
        handler.write_text(HANDLER)
        out = tmp_path / "runs"
        args = [
            "--config",
            config_file(tmp_path, receiver),
            "listen",
            "--once",
            "--ack",
            "--exec",
            f"{sys.executable} {handler} {out} 0",
            "--timeout",
            "5",
        ]
        assert await asyncio.to_thread(cli.main, args) == 0
        assert len(out.read_text().splitlines()) == 1
        assert not await receiver.unread()
        assert not state.claim_exec(sent["id"], 1)
    finally:
        await close_all(sender, receiver)


@pytest.mark.parametrize("failure", ["exit", "timeout"])
@pytest.mark.parametrize("ack", [False, True])
async def test_failed_exec_retries_after_plain_report(make_peer, tmp_path, capsys, failure, ack):
    sender = await make_peer("claude")
    receiver = await make_peer("codex", project=sender.cfg.project)
    try:
        msg = await sender.send(to=receiver.cfg.agent, thread="t", type="note", body="retry")
        await receiver.inbox()
        args = ["--config", config_file(tmp_path, receiver), "listen", "--once", "--timeout", "2"]
        assert await asyncio.to_thread(cli.main, args) == 0
        state = receiver.state
        assert msg["id"] in state.notified()

        handler = tmp_path / "handler.py"
        out = tmp_path / "calls"
        handler.write_text(
            HANDLER.replace("sys.exit(int(sys.argv[2]))", "import time; time.sleep(10)")
            if failure == "timeout"
            else HANDLER
        )
        if ack:
            args.append("--ack")
        args.extend(["--exec-timeout", "1", "--exec", f"{sys.executable} {handler} {out} 7"])
        assert await asyncio.to_thread(cli.main, args) == 0
        assert ("timed out" if failure == "timeout" else "exited 7") in capsys.readouterr().err
        assert not state.claim_exec(msg["id"], 1)
        state.db.execute("UPDATE exec_claims SET expires=0")
        handler.write_text(HANDLER)
        args[-1] = f"{sys.executable} {handler} {out} 0"
        assert await asyncio.to_thread(cli.main, args) == 0
        assert len(out.read_text().splitlines()) == 2
        assert not state.db.execute("SELECT * FROM exec_claims").fetchall()
        assert not state.claim_exec(msg["id"], 1)
        assert bool(await receiver.unread()) != ack
    finally:
        await close_all(sender, receiver)


@pytest.mark.parametrize("pause", ["notification", "serialization"])
async def test_takeover_before_spawn(make_peer, tmp_path, monkeypatch, pause):
    sender = await make_peer("claude")
    receiver = await make_peer("codex", project=sender.cfg.project)
    try:
        msg = await sender.send(to=receiver.cfg.agent, thread="t", type="note", body="pause")
        await receiver.inbox()
        handler = tmp_path / "handler.py"
        handler.write_text(HANDLER)
        out = tmp_path / "calls"
        args = [
            "--config",
            config_file(tmp_path, receiver),
            "listen",
            "--once",
            "--timeout",
            "5",
            "--exec",
            f"{sys.executable} {handler} {out} 0",
        ]
        loop = asyncio.get_running_loop()
        takeovers = []

        def takeover(*unused):
            import sqlite3

            takeovers.append(1)
            with sqlite3.connect(receiver.state.path) as db:
                db.execute("UPDATE exec_claims SET expires=0")
            # Keep A paused until B has run the real command and recorded success.
            future = asyncio.run_coroutine_threadsafe(asyncio.to_thread(cli.main, args), loop)
            assert future.result(timeout=10) == 0

        if pause == "notification":
            monkeypatch.setattr(cli, "_notify", takeover)
            monkeypatch.setattr(cli.shutil, "which", lambda cmd: sys.executable)
            first = args + ["--notify"]
        else:
            dumps = json.dumps

            def serialize(value, **kwargs):
                if isinstance(value, dict) and value.get("notice") == cli.UNTRUSTED_NOTICE and not takeovers:
                    takeover()
                return dumps(value, **kwargs)

            monkeypatch.setattr(json, "dumps", serialize)
            first = args
        assert await asyncio.to_thread(cli.main, first) == 0
        assert takeovers == [1]
        assert len(out.read_text().splitlines()) == 1
        assert not receiver.state.claim_exec(msg["id"], 1)
    finally:
        await close_all(sender, receiver)


async def test_stale_completion_and_retry_limit(make_peer):
    from context_peer.state import INBOX_MAX_DELIVER

    sender = await make_peer("claude")
    receiver = await make_peer("codex", project=sender.cfg.project)
    try:
        msg = await sender.send(to=receiver.cfg.agent, thread="t", type="note", body="limit")
        await receiver.inbox()
        state = receiver.state
        mid = msg["id"]
        old = state.claim_exec(mid, 1)
        assert old
        for _ in range(INBOX_MAX_DELIVER - 1):
            state.db.execute("UPDATE exec_claims SET expires=0")
            current = state.claim_exec(mid, 1)
            assert current and current != old
            assert not state.renew_exec(mid, old, 1)
            assert not state.complete_exec(mid, old, True)
            assert state.renew_exec(mid, current, 1)
            old = current
        state.db.execute("UPDATE exec_claims SET expires=0")
        assert not state.claim_exec(mid, 1)
        assert mid in state.notified(executing=True)
        assert mid not in state.notified()
        assert await receiver.unread()
    finally:
        await close_all(sender, receiver)


async def test_handler_can_write_state_and_stale_completion_warns(make_peer, tmp_path, capsys):
    sender = await make_peer("claude")
    receiver = await make_peer("codex", project=sender.cfg.project)
    try:
        msg = await sender.send(to=receiver.cfg.agent, thread="t", type="note", body="expire")
        await receiver.inbox()
        handler = tmp_path / "expire.py"
        handler.write_text(
            "import sqlite3, sys\n"
            "with sqlite3.connect(sys.argv[1], timeout=1) as db:\n"
            "    db.execute('UPDATE exec_claims SET expires=0')\n"
        )
        args = [
            "--config",
            config_file(tmp_path, receiver),
            "listen",
            "--once",
            "--timeout",
            "5",
            "--ack",
            "--exec",
            f"{sys.executable} {handler} {receiver.state.path}",
        ]
        assert await asyncio.to_thread(cli.main, args) == 0
        assert f"lost lease for {msg['id']}" in capsys.readouterr().err
        assert receiver.state.claim_exec(msg["id"], 1)
    finally:
        await close_all(sender, receiver)


async def test_limit_releases_listener_and_gates_pulls(make_peer, tmp_path, monkeypatch):
    from datetime import UTC, datetime

    from context_peer import rest

    at = datetime(2026, 12, 18, 15, 30, tzinfo=UTC)
    monkeypatch.setattr(rest, "now", lambda: at)
    sender = await make_peer("sender")
    agent = await make_peer("listener", project=sender.cfg.project)
    try:
        cfg = config_file(tmp_path, agent)

        async def run(*args):
            return await asyncio.to_thread(cli.main, ["--config", cfg, *args])

        sent = await sender.send(to=agent.cfg.agent, thread="test", type="note", body="test")
        script = (
            "import sys;sys.stderr.write('API usage limit ... try again at 2026-12-18T15:40:00Z');sys.exit(1)"
        )
        cmd = f'{sys.executable} -c "{script}"'
        args = ["listen", "--once", "--ack", "--exec"]
        assert await run(*args, cmd) == 0
        assert [m["id"] for m in await agent.unread()] == [sent["id"]]
        assert sent["id"] not in agent.state.notified(executing=True)

        async def presence():
            return next(e for e in await sender.presence_list() if e["agent"] == agent.cfg.agent)

        row = await presence()
        assert row["status"] == "resting" and row["until"] == "2026-12-18T15:40:00Z"
        await sender.send(to=agent.cfg.agent, thread="test", type="note", body="another")
        assert await run(*args, "true", "--timeout", "0.5") == 3
        assert await pending(agent) == 1
        at = at.replace(minute=40)
        assert await run(*args, "true") == 0
        assert (await presence())["status"] == "idle"
        assert not await agent.unread()
        assert await run("rest", "--until", "2026-12-18T17:00:00+01:00", "--reason", "manual") == 0
        assert (await presence())["until"] == "2026-12-18T16:00:00Z"
        assert await run("rest", "--clear") == 0
        assert not rest.current(agent)
    finally:
        await close_all(sender, agent)
