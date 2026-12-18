"""Work queue, worker and claims logic that needs no hub: claim state, task verification (poison
included), the --exec sandboxing rules and the CLI guards."""

import asyncio
import json
import os
import sys
import types
from datetime import UTC, datetime, timedelta

import pytest

from context_peer import claims, cli, records, tasks
from context_peer.client import Peer
from context_peer.config import Config
from context_peer.errors import ConfigError
from context_peer.signing import Signer
from context_peer.worker import DEFAULT_ENV, build_env, run_command

REPO = "o/r"
NOW = datetime(2026, 12, 17, 12, 0, tzinfo=UTC)


def ts(delta: float = 0.0) -> str:
    return (NOW + timedelta(seconds=delta)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def claim_doc(author: str, delta: float, *, op: str = "claim", ttl: int = 60, **over):
    if op == "release":
        content = {"op": "release", "task": None, "instance": None, "note": ""}
    else:
        content = {
            "op": "claim",
            "since": ts(delta),
            "ttl": ttl,
            "task": None,
            "instance": None,
            "note": "",
            "stolen_from": None,
        }
    content.update(over)
    return {"author": author, "ts": ts(delta), "content": content}


def test_the_newest_signed_document_decides_not_the_newest_sequence():
    old_claim = claim_doc("claude", -30)
    release = claim_doc("claude", -10, op="release")
    # The old claim was replayed on top (higher sequence): the newer release still decides.
    winner = claims.current([(1, old_claim), (2, release), (3, old_claim)], NOW, 600)
    assert winner is release and not claims.live(winner, NOW)


def test_far_future_documents_are_ignored_and_claims_expire():
    future = claim_doc("mallory", 3600, ttl=claims.CLAIM_TTL_MAX)
    real = claim_doc("claude", -5, ttl=60)
    assert claims.current([(1, real), (2, future)], NOW, 600) is real
    assert claims.live(real, NOW)
    assert not claims.live(real, NOW + timedelta(seconds=56))
    assert claims.describe(real, NOW)["age_seconds"] == 5


@pytest.mark.parametrize(
    "doc, ok",
    [
        (claim_doc("claude", 0), True),
        (claim_doc("claude", 0, op="release"), True),
        (claim_doc("human", 0, stolen_from="claude"), True),
        (claim_doc("claude", 0, stolen_from="codex"), False),  # only the operator steals
        (claim_doc("claude", 0, ttl=0), False),
        (claim_doc("claude", 0, ttl=claims.CLAIM_TTL_MAX + 1), False),
        (claim_doc("claude", 0, ttl=True), False),
        (claim_doc("claude", 0, since=ts(5)), False),  # since after the signature
        (claim_doc("claude", 0, task="not-a-uuid"), False),
        (claim_doc("claude", 0, instance="bad name"), False),
        (claim_doc("claude", 0, note="x\x1b[2J"), False),
        (claim_doc("claude", 0, extra=1), False),
        ({"author": "claude", "ts": ts(), "content": "claim"}, False),
    ],
)
def test_claim_content_is_checked_strictly(doc, ok):
    assert claims.valid_content(doc) is ok


def test_claim_and_record_keys():
    assert claims.claim_key("ai-sdlc", 1405) == "ai-sdlc.1405"
    for bad in (0, -1, True, 10**10, "5"):
        with pytest.raises(Exception, match="issue number"):
            claims.claim_key("ai-sdlc", bad)
    tid = "00000000-0000-4000-8000-000000000001"
    assert records.base_key("ai-sdlc", "developer", tid) == f"ai-sdlc.developer.{tid}"
    for args in (("p", "developer", "x.y"), ("p", "manager", tid), ("dlq", "developer", tid)):
        with pytest.raises(Exception, match="task id|role|reserved"):
            records.base_key(*args)
    assert claims.INSTANCE_RE.fullmatch(claims.new_instance())


def test_subjects_and_consumer_names_never_collide():
    assert tasks.consumer_name("a-developer", "reviewer") != tasks.consumer_name("a", "developer")
    assert tasks.parse_subject("cpeer.tasks.ai-sdlc.developer") == ("ai-sdlc", "developer")
    for bad in ("cpeer.tasks.p.manager", "cpeer.tasks.dlq.developer", "cpeer.tasks.p", "cpeer.msg.p.t.a"):
        assert tasks.parse_subject(bad) is None
    with pytest.raises(Exception, match="reserved"):
        tasks.task_subject("dlq", "developer")
    m = tasks.CONSUMER_RE.fullmatch(tasks.consumer_name("x-reviewer", "developer"))
    assert m.groups() == ("x-reviewer", "developer")


@pytest.fixture
def signed(keyring):
    """(peer that verifies, signer peers by name). No connection: only signing and verification."""
    cfg = Config(agent="worker", trusted_keys=str(keyring.trusted), issue_repos={"p": REPO})
    seeds = {}
    for name, pin in (("boss", True), ("peer", True), ("peer2", True), ("stranger", False)):
        path = keyring.credentials(name, pin=pin)
        seeds[name] = path

    def signer_peer(name: str) -> Peer:
        import tomllib

        with open(seeds[name], "rb") as fh:
            seed = tomllib.load(fh)["signing_key"]
        p = Peer(Config(agent=name, trusted_keys=str(keyring.trusted)))
        p.signer = Signer.from_seed(name, seed)
        return p

    return Peer(cfg), signer_peer


def task_bytes(signer: Peer, subject: str = "cpeer.tasks.p.developer", **over) -> bytes:
    content = {
        "id": "00000000-0000-4000-8000-000000000001",
        "project": "p",
        "role": "developer",
        "issue": f"https://github.com/{REPO}/issues/5",
        "note": "fix it",
    }
    content.update(over)
    return signer._sign_doc(tasks.TASKS_STREAM, subject, content)


def verify(peer: Peer, data: bytes, subject: str = "cpeer.tasks.p.developer", **kw):
    return tasks.verify_task(peer, data, subject, submitters={"human", "boss"}, pinned=REPO, **kw)


def test_a_signed_task_from_an_allowed_submitter_verifies(signed):
    peer, signer = signed
    task, reason = verify(peer, task_bytes(signer("boss")))
    assert reason == "" and task["from"] == "boss" and task["issue_number"] == 5
    assert task["thread"] == "p-5"


def test_tasks_that_must_be_refused(signed):
    peer, signer = signed
    boss = signer("boss")
    good = task_bytes(boss)
    cases = {
        "tampered": good.replace(b"fix it", b"rm -rf"),
        "moved to another role": good,  # verified on the reviewer subject below
        "unpinned signer": task_bytes(signer("stranger")),
        "not a submitter": task_bytes(signer("peer")),
        "another repository": task_bytes(boss, issue="https://github.com/x/y/issues/5"),
        "content names another role": task_bytes(boss, role="reviewer"),
        "extra field": task_bytes(boss, run="sh"),
        "control characters": task_bytes(boss, note="a\x1b[31m"),
    }
    reasons = {}
    for name, data in cases.items():
        subject = "cpeer.tasks.p.reviewer" if name == "moved to another role" else "cpeer.tasks.p.developer"
        task, reasons[name] = verify(peer, data, subject)
        assert task is None, name
    assert reasons["not a submitter"] == "signer peer is not an allowed submitter"
    assert reasons["another repository"] == "issue is not in the repository pinned for this project"
    assert reasons["content names another role"] == "task does not match its subject"
    assert reasons["tampered"] == reasons["moved to another role"] == reasons["unpinned signer"]
    task, reason = verify(peer, good, max_age=-700)  # older than any accepted age
    assert task is None and reason == "task too old"


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"\xff\xfe",
        b'"\\ud800"',
        b"[" * 100_000,
        b"null",
        b'{"v":1,"author":"boss","ts":"2026-02-30T00:00:00Z","content":{},"sig":"x"}',
        json.dumps({"v": 1, "author": ["boss"], "ts": "x", "content": None, "sig": 1}).encode(),
    ],
)
def test_poison_tasks_are_refused_without_raising(signed, data):
    peer, _ = signed
    task, reason = verify(peer, data)
    assert task is None and reason
    assert peer.rejected


def test_the_exec_environment_is_an_allowlist():
    source = {"PATH": "/bin", "HOME": "/h", "GH_TOKEN": "x", "CPEER_CREDENTIALS": "/c", "AIDER_MODEL": "m"}
    assert build_env([], source) == {"PATH": "/bin", "HOME": "/h"}
    assert build_env(["AIDER_MODEL", "UNSET"], source) == {"PATH": "/bin", "HOME": "/h", "AIDER_MODEL": "m"}
    for bad in ("CPEER_CREDENTIALS", "NATS_URL", "A=B", "1X", ""):
        with pytest.raises(ConfigError):
            build_env([bad], source)
    assert "CPEER_CREDENTIALS" not in DEFAULT_ENV


async def _noop() -> None:
    return None


async def test_the_command_gets_the_task_on_stdin_no_shell_and_only_its_env(tmp_path):
    out = tmp_path / "seen.json"
    script = (
        "import json, os, sys\n"
        "json.dump({'stdin': sys.stdin.read(), 'argv': sys.argv[1:], 'env': dict(os.environ)},"
        " open(sys.argv[1], 'w'))\n"
    )
    payload = json.dumps({"task": {"note": "$(touch /tmp/pwned) `id`"}}).encode()
    code, why = await run_command(
        [sys.executable, "-c", script, str(out), "$(id)"],
        payload,
        env={"PATH": os.environ["PATH"]},
        cwd=str(tmp_path),
        timeout=30,
        interval=5,
        tick=_noop,
        stop=asyncio.Event(),
    )
    assert (code, why) == (0, "exited")
    seen = json.loads(out.read_text())
    assert json.loads(seen["stdin"]) == {"task": {"note": "$(touch /tmp/pwned) `id`"}}
    assert seen["argv"] == [str(out), "$(id)"]  # literal: never interpreted by a shell
    assert set(seen["env"]) <= {"PATH", "PWD", "LC_CTYPE", "PYTHONCOERCECLOCALE"}  # nothing inherited


# A stop must end the command well inside its own sleep (60 s): if the process group were not
# signalled (no start_new_session), waiting for the leader would outlast this bound and fail.
GROUP_KILL_BOUND = 15


async def test_timeout_stop_and_tick_reasons_end_the_whole_process_group(tmp_path):
    pidfile = tmp_path / "pids"
    script = (
        "import os, subprocess, sys, time\n"
        "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
        "open(sys.argv[1], 'w').write(f'{os.getpid()} {child.pid}')\n"
        "time.sleep(60)\n"
    )
    argv = [sys.executable, "-c", script, str(pidfile)]

    async def until_started():
        for _ in range(100):
            if pidfile.exists() and len(pidfile.read_text().split()) == 2:
                return [int(p) for p in pidfile.read_text().split()]
            await asyncio.sleep(0.05)
        raise AssertionError("command did not start")

    def gone(pid: int) -> bool:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        try:  # a zombie child of an exited parent is reaped by init; treat it as gone
            with open(f"/proc/{pid}/stat") as fh:
                return fh.read().split(")")[-1].split()[0] == "Z"
        except OSError:
            return True

    env = {"PATH": os.environ["PATH"]}
    code, why = await asyncio.wait_for(
        run_command(argv, b"{}", env=env, cwd=None, timeout=1, interval=5, tick=_noop, stop=asyncio.Event()),
        GROUP_KILL_BOUND,
    )
    assert code is None and why.startswith("timed out")

    pidfile.unlink()
    stop = asyncio.Event()
    job = asyncio.create_task(
        run_command(argv, b"{}", env=env, cwd=None, timeout=30, interval=5, tick=_noop, stop=stop)
    )
    pids = await until_started()
    stop.set()
    assert await asyncio.wait_for(job, GROUP_KILL_BOUND) == (None, "stopped")
    for _ in range(50):
        if all(gone(p) for p in pids):
            break
        await asyncio.sleep(0.1)
    assert all(gone(p) for p in pids)  # the command and its own child

    async def lost() -> str:
        return "claim lost: taken over"

    pidfile.unlink()
    code, why = await asyncio.wait_for(
        run_command(
            argv, b"{}", env=env, cwd=None, timeout=30, interval=0.2, tick=lost, stop=asyncio.Event()
        ),
        GROUP_KILL_BOUND,
    )
    assert (code, why) == (None, "claim lost: taken over")


def observer_config(tmp_path):
    path = tmp_path / "config.toml"
    path.write_text(
        'server = "nats://127.0.0.1:1"\nagent = "tiamos"\nrole = "observer"\nproject = "demo"\n'
        'issue_repos = { demo = "o/r" }\n'
    )
    return path


@pytest.mark.parametrize(
    "argv",
    [
        ["task", "submit", "--role", "developer", "--issue", "5"],
        ["worker", "--role", "developer", "--exec", "true"],
    ],
)
def test_observers_cannot_submit_or_work(tmp_path, capsys, monkeypatch, argv):
    def no_connection(*_a, **_k):
        raise AssertionError("refused before connecting")

    monkeypatch.setattr(cli, "_with_peer", no_connection)
    assert cli.main(["--config", str(observer_config(tmp_path)), *argv]) == 1
    assert "is an observer (read-only)" in capsys.readouterr().err


@pytest.mark.parametrize(
    "argv", [["task", "status"], ["task", "dlq", "--project", "demo"], ["issue", "claims"]]
)
def test_observers_may_watch_the_queue_and_claims(tmp_path, monkeypatch, argv):
    reached = []

    async def fake(cfg, run):
        reached.append(cfg.agent)
        return 0

    monkeypatch.setattr(cli, "_with_peer", fake)
    assert cli.main(["--config", str(observer_config(tmp_path)), *argv]) == 0
    assert reached == ["tiamos"]


def agent_config(tmp_path, pins: bool = True):
    path = tmp_path / "agent.toml"
    path.write_text(
        'server = "nats://127.0.0.1:1"\nagent = "aider"\nproject = "demo"\n'
        + ('issue_repos = { demo = "o/r" }\n' if pins else "")
    )
    return path


@pytest.mark.parametrize(
    "extra, error",
    [
        (["--exec", "definitely-not-a-command-xyz"], "command not found"),
        (["--exec", sys.executable, "--env", "CPEER_CREDENTIALS"], "never passed"),
        (["--exec", sys.executable, "--submitter", "Bad!"], "invalid submitter"),
        (["--exec", sys.executable, "--workdir", "/nonexistent-dir-xyz"], "not a directory"),
    ],
)
def test_worker_arguments_are_checked_before_connecting(tmp_path, capsys, monkeypatch, extra, error):
    monkeypatch.setattr(cli, "_run_reconnecting", lambda *a, **k: pytest.fail("connected"))
    assert cli.main(["--config", str(agent_config(tmp_path)), "worker", "--role", "developer", *extra]) == 1
    assert error in capsys.readouterr().err


def test_a_worker_needs_a_pinned_repository(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(cli, "_run_reconnecting", lambda *a, **k: pytest.fail("connected"))
    cfg = agent_config(tmp_path, pins=False)
    assert cli.main(["--config", str(cfg), "worker", "--role", "developer", "--exec", sys.executable]) == 1
    assert "no repository is pinned" in capsys.readouterr().err


def test_task_submit_resolves_a_bare_number_in_the_pinned_repository(tmp_path, monkeypatch):
    seen = {}

    async def fake_submit(peer, **kw):
        seen.update(kw)
        return {**kw, "id": "x", "seq": 1}

    async def fake_with_peer(cfg, run):
        return await run(object())

    monkeypatch.setattr(tasks, "submit", fake_submit)
    monkeypatch.setattr(cli, "_with_peer", fake_with_peer)
    argv = ["--config", str(agent_config(tmp_path)), "task", "submit", "--role", "reviewer", "--issue", "42"]
    assert cli.main(argv) == 0
    assert seen["issue"] == "https://github.com/o/r/issues/42" and seen["role"] == "reviewer"
    bad = ["--config", str(agent_config(tmp_path)), "task", "submit", "--role", "reviewer", "--issue"]
    assert cli.main([*bad, "https://github.com/x/fork/issues/42"]) == 1


class _FakePeer:
    def __init__(self, pulls: int):
        self.pulls_ok = pulls


@pytest.mark.parametrize("pulled, expected", [(0, [1, 2, 4, 8]), (1, [1, 1, 1, 1])])
def test_reconnect_backoff_resets_only_after_a_successful_pull(monkeypatch, pulled, expected):
    """#15 L2: a session that fails right after connecting (before any pull) must keep backing off
    instead of reconnecting about once a second, each time with a bcrypt login on the hub."""
    from context_peer.errors import CpeerError

    waits: list[float] = []
    calls = [0]

    async def fake_with_peer(cfg, run):
        calls[0] += 1
        if calls[0] > len(expected):
            return 0
        await run(_FakePeer(pulled))
        return 0

    async def failing(peer):
        raise CpeerError("could not acknowledge")

    monkeypatch.setattr(cli, "_with_peer", fake_with_peer)
    monkeypatch.setattr(cli.random, "uniform", lambda a, b: 1.0)
    monkeypatch.setattr(cli.time, "sleep", waits.append)
    assert cli._run_reconnecting(Config(agent="aider"), failing) == 0
    assert waits == expected


async def test_a_descendant_that_ignores_sigterm_is_killed_with_its_group(tmp_path):
    pidfile = tmp_path / "pids"
    script = (
        "import os, subprocess, sys, time\n"
        "child = subprocess.Popen([sys.executable, '-c', "
        "'import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)'])\n"
        "open(sys.argv[1], 'w').write(str(child.pid))\n"
        "time.sleep(60)\n"
    )
    stop = asyncio.Event()
    job = asyncio.create_task(
        run_command(
            [sys.executable, "-c", script, str(pidfile)],
            b"{}",
            env={"PATH": os.environ["PATH"]},
            cwd=None,
            timeout=30,
            interval=5,
            tick=_noop,
            stop=stop,
        )
    )
    for _ in range(100):
        if pidfile.exists() and pidfile.read_text():
            break
        await asyncio.sleep(0.05)
    await asyncio.sleep(0.3)  # the child has installed SIG_IGN
    child = int(pidfile.read_text())
    stop.set()
    assert await asyncio.wait_for(job, GROUP_KILL_BOUND) == (None, "stopped")
    for _ in range(50):
        try:
            os.kill(child, 0)
        except ProcessLookupError:
            break
        try:
            with open(f"/proc/{child}/stat") as fh:
                if fh.read().split(")")[-1].split()[0] == "Z":
                    break
        except OSError:  # reaped between the two checks: gone
            break
        await asyncio.sleep(0.1)
    else:
        raise AssertionError("a SIGTERM-ignoring descendant survived")


def test_a_claim_note_that_looks_like_a_secret_is_refused_before_anything_is_written(
    tmp_path, capsys, monkeypatch
):
    monkeypatch.setattr(cli, "_with_peer", lambda *a, **k: pytest.fail("connected"))
    argv = ["--config", str(agent_config(tmp_path)), "issue", "claim", "https://github.com/o/r/issues/1"]
    assert cli.main([*argv, "--no-presence", "--note", "password=hunter22"]) == 1
    assert "secret" in capsys.readouterr().err.lower()
    with pytest.raises(Exception, match="(?i)secret"):
        claims._one_line("token=abcdef123")


def test_a_claim_announcement_too_long_or_blank_is_handled_before_anything_is_written(
    tmp_path, capsys, monkeypatch
):
    monkeypatch.setattr(cli, "_with_peer", lambda *a, **k: pytest.fail("connected"))
    argv = ["--config", str(agent_config(tmp_path)), "issue", "claim", "https://github.com/o/r/issues/1"]
    assert cli.main([*argv, "--no-presence", "--note", "x" * 4001]) == 1
    assert "too long" in capsys.readouterr().err
    sent = {}

    async def fake_with_peer(cfg, fn):
        class P:
            async def send(self, **kw):
                sent.update(kw)
                return {"id": "x"}

        import context_peer.claims as c

        async def claim(self, *a, **k):
            return {"key": "o.1", "expires_in_seconds": 60, "stolen_from": None}

        monkeypatch.setattr(c.Claims, "claim", claim)
        return await fn(P())

    monkeypatch.setattr(cli, "_with_peer", fake_with_peer)
    cli.main([*argv, "--no-presence", "--note", "   "])
    assert sent.get("body", "").startswith("claimed")  # a blank note gets the default text


def test_task_dlq_limit_must_be_positive(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(cli, "_with_peer", lambda *a, **k: pytest.fail("connected"))
    with pytest.raises(SystemExit):
        cli.main(["--config", str(agent_config(tmp_path)), "task", "dlq", "--limit", "0"])
    assert "at least 1" in capsys.readouterr().err


async def test_provisioning_one_project_keeps_the_projects_the_queue_already_serves():
    """Re-audit: an earlier build's stream had a wildcard subject; provisioning project b must not
    narrow it to b alone (project a, known from its consumers, keeps its subjects)."""
    import nats.js.errors as js_errors
    from nats.js import api as js_api

    updated, created = {}, {}

    class JS:
        async def stream_info(self, name, subjects_filter=None):
            if name == f"KV_{records.DONE_BUCKET}":
                return object()
            subjects = ["cpeer.tasks.*.*"] if name == tasks.TASKS_STREAM else ["cpeer.tasks.dlq.*.*"]
            return types.SimpleNamespace(config=js_api.StreamConfig(name=name, subjects=subjects))

        async def consumers_info(self, stream, offset=0):
            names = [tasks.consumer_name("a", r) for r in tasks.ROLES]
            return [types.SimpleNamespace(name=n) for n in names] if offset == 0 else []

        async def update_stream(self, config):
            updated[config.name] = config

        async def consumer_info(self, stream, name):
            raise js_errors.NotFoundError()

        async def add_consumer(self, stream, config):
            created[config.durable_name] = config

    async def admin(op, what):
        return await op

    peer = types.SimpleNamespace(js=JS(), _admin=admin)
    await tasks.provision_queue(peer, ["b"])
    subjects = updated[tasks.TASKS_STREAM].subjects
    assert {tasks.task_subject(p, r) for p in "ab" for r in tasks.ROLES} == set(subjects)
    cfg = updated[tasks.TASKS_STREAM]
    assert cfg.discard_new_per_subject and cfg.max_msgs_per_subject == tasks.TASKS_PER_SUBJECT
    assert cfg.max_bytes >= len(subjects) * tasks.TASKS_PER_SUBJECT * tasks.QUEUE_MSG_MAX
    assert tasks.advisory_subject("a", "developer") in updated[tasks.DLQ_STREAM].subjects
    assert set(created) == {tasks.consumer_name("b", r) for r in tasks.ROLES}  # a has its own already


@pytest.mark.parametrize("value", ["0", "-1", "256", "1.5", "bad"])
def test_invalid_permanent_exit(value, capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["worker", "--role", "developer", "--exec", "true", "--permanent-exit", value])
    assert exc.value.code == 2
    assert "--permanent-exit" in capsys.readouterr().err


def test_permanent_exit_is_repeatable():
    parser = cli.build_parser()
    args = ["worker", "--role", "developer", "--exec", "true"]
    assert parser.parse_args(args).permanent_exit == []
    assert parser.parse_args(args + ["--permanent-exit", "1", "--permanent-exit", "255"]).permanent_exit == [
        1,
        255,
    ]
