"""Work queue, cpeer worker and atomic issue claims against a real JetStream server (dev hub).

Run with CPEER_TEST_NATS_URL (see conftest.py). Every test uses its own project, so its consumers
and claim keys are its own; the CPEER_TASKS streams are shared by the tests on one server.
"""

import asyncio
import inspect
import os
import shlex
import signal
import subprocess
import sys
import time
from pathlib import Path

import nats.errors
import nats.js.errors
import pytest
from nats.js import api

from context_peer import tasks
from context_peer.claims import CLAIMS_BUCKET, ClaimConflictError, Claims
from context_peer.records import DONE_BUCKET, TaskRecords
from context_peer.worker import Worker, WorkerOptions, build_env

from .conftest import close_all, requires_nats

pytestmark = [pytest.mark.integration, requires_nats]

REPO = "o/r"


def issue(n: int) -> str:
    return f"https://github.com/{REPO}/issues/{n}"


RECORD = (
    "import json, sys, time\n"
    "t = json.load(sys.stdin)['task']\n"
    "open(sys.argv[1], 'a').write(t['id'] + ' ' + str(t['attempt']) + '\\n')\n"
    "time.sleep(float(sys.argv[2]) if len(sys.argv) > 2 else 0)\n"
    "sys.exit(int(sys.argv[3]) if len(sys.argv) > 3 else 0)\n"
)


def record_cmd(path: Path, sleep: float = 0.0, code: int = 0) -> list[str]:
    return [sys.executable, "-c", RECORD, str(path), str(sleep), str(code)]


def lines(path: Path) -> list[str]:
    return path.read_text().split() if path.exists() else []


@pytest.fixture
async def factory(make_peer, run_id):
    """A provisioned queue project with a submitter ('boss') and helpers to start workers."""
    project = f"wq-{run_id}"
    pins = {"issue_repos": {project: REPO}}
    boss = await make_peer("boss", project, **pins)
    await boss.provision([boss.cfg.agent], [project], 2)  # ack_wait 2 s keeps redelivery tests short
    peers = [boss]
    running: list[tuple[asyncio.Task, asyncio.Event]] = []

    async def peer(name: str, **over):
        p = await make_peer(name, project, **pins, **over)
        peers.append(p)
        return p

    async def start(name: str, argv: list[str], role: str = "developer", **opts) -> Worker:
        p = await peer(name)
        stop = asyncio.Event()
        options = WorkerOptions(
            project=project,
            role=role,
            argv=argv,
            pinned=REPO,
            submitters={"human", boss.cfg.agent},
            env=build_env([]),
            pull_seconds=0.5,
            workers={x.cfg.agent for x in peers},  # every identity of this test may record
            **opts,
        )
        w = Worker(p, options, f"test:{name}", stop)
        running.append((asyncio.create_task(w.run()), stop))
        return w

    async def outcome(task_id: str, role: str = "developer") -> dict | None:
        state, marker = await TaskRecords(boss, project, role, {x.cfg.agent for x in peers}).outcome(task_id)
        assert state != "squatted"
        return marker

    ns = type("F", (), {})()
    ns.project, ns.boss, ns.peer, ns.start, ns.outcome = project, boss, peer, start, outcome
    try:
        yield ns
    finally:
        for _task, stop in running:
            stop.set()
        for task, _ in running:
            try:
                await asyncio.wait_for(task, timeout=20)
            except Exception:  # noqa: BLE001 - a failing worker must not hide the test's own error
                task.cancel()
        await close_all(*peers)


async def wait_for(predicate, timeout: float = 30.0, step: float = 0.2):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = predicate()
        if inspect.isawaitable(value):
            value = await value
        if value:
            return value
        await asyncio.sleep(step)
    raise AssertionError("condition not met in time")


async def stored(peer, project: str, role: str = "developer") -> int:
    info = await peer.js.stream_info(tasks.TASKS_STREAM, subjects_filter=tasks.task_subject(project, role))
    return sum((info.state.subjects or {}).values())


async def test_two_workers_ten_tasks_each_processed_exactly_once(factory, tmp_path):
    out = tmp_path / "runs"
    submitted = [
        (await tasks.submit(factory.boss, project=factory.project, role="developer", issue=issue(n)))["id"]
        for n in range(1, 11)
    ]
    w1 = await factory.start("w1", record_cmd(out, 0.3))
    w2 = await factory.start("w2", record_cmd(out, 0.3))
    await wait_for(lambda: len(lines(out)) >= 20, timeout=60)
    await wait_for(lambda: w1.processed + w2.processed == 10)
    await asyncio.sleep(1.5)  # nothing is delivered a second time
    runs = lines(out)[0::2]
    assert sorted(runs) == sorted(submitted)  # every task once, none twice
    assert w1.processed and w2.processed  # both workers took a share
    assert await stored(factory.boss, factory.project) == 0  # acked tasks leave the work queue
    for n in range(1, 11):  # each claim was released, each task has its completion marker
        assert await Claims(factory.boss).get(factory.project, n) is None
    assert {(await factory.outcome(t))["outcome"] for t in submitted} == {"completed"}
    thread = await factory.boss.thread(factory.project, f"{factory.project}-3")
    assert [m["type"] for m in thread] == ["handoff-ready"]
    assert thread[0]["to"] == factory.boss.cfg.agent and thread[0]["refs"] == [issue(3)]


def worker_config(tmp_path: Path, peer, name: str) -> Path:
    cfg = peer.cfg
    path = tmp_path / f"{name}.toml"
    path.write_text(
        f'server = "{cfg.server}"\nagent = "{cfg.agent}"\nproject = "{cfg.project}"\n'
        f'credentials = "{cfg.credentials}"\ntrusted_keys = "{cfg.trusted_keys}"\n'
        f'issue_repos = {{ {cfg.project} = "{REPO}" }}\n'
    )
    return path


SLEEPER = (
    "import json, os, sys, time\n"
    "t = json.load(sys.stdin)['task']\n"
    "open(sys.argv[1], 'a').write(f\"{t['id']} {os.getpid()}\\n\")\n"
    "time.sleep(120)\n"
)


def spawn_worker(config: Path, marker: Path, boss: str) -> subprocess.Popen:
    cmd = shlex.join([sys.executable, "-c", SLEEPER, str(marker)])
    return subprocess.Popen(
        [
            sys.executable,
            "-m",
            "context_peer.cli",
            "--config",
            str(config),
            "worker",
            "--role",
            "developer",
            "--exec",
            cmd,
            "--submitter",
            boss,
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


def alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


async def test_a_killed_workers_task_is_redelivered_and_taken_over(factory, tmp_path):
    marker, done = tmp_path / "started", tmp_path / "done"
    task = await tasks.submit(factory.boss, project=factory.project, role="developer", issue=issue(7))
    p1 = await factory.peer("k1")
    proc = spawn_worker(worker_config(tmp_path, p1, "k1"), marker, factory.boss.cfg.agent)
    child = None
    try:
        await wait_for(lambda: len(lines(marker)) == 2, timeout=30)
        tid, child = lines(marker)[0], int(lines(marker)[1])
        assert tid == task["id"]
        held = await Claims(factory.boss).get(factory.project, 7)
        assert held["holder"] == p1.cfg.agent and held["task"] == task["id"]
        proc.kill()  # SIGKILL: no nak, no release
        proc.wait(timeout=10)
        w2 = await factory.start("k2", record_cmd(done))
        await wait_for(lambda: w2.processed == 1, timeout=30)  # after ack_wait (2 s)
        assert lines(done) == [task["id"], "2"]  # second delivery, run once by the new worker
        assert lines(marker)[0] == task["id"] and len(lines(marker)) == 2  # the first run, once
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=10)
        if child and alive(child):
            os.kill(child, signal.SIGKILL)


async def test_sigterm_stops_the_command_naks_and_releases(factory, tmp_path):
    marker, done = tmp_path / "started", tmp_path / "done"
    task = await tasks.submit(factory.boss, project=factory.project, role="developer", issue=issue(8))
    p1 = await factory.peer("t1")
    proc = spawn_worker(worker_config(tmp_path, p1, "t1"), marker, factory.boss.cfg.agent)
    try:
        await wait_for(lambda: len(lines(marker)) == 2, timeout=30)
        child = int(lines(marker)[1])
        proc.send_signal(signal.SIGTERM)
        _, err = proc.communicate(timeout=30)
        assert proc.returncode == 0, err
        assert "returned to the queue" in err
        assert not alive(child)  # the command was stopped with the worker
        assert await Claims(factory.boss).get(factory.project, 8) is None  # released
        started = time.monotonic()
        w2 = await factory.start("t2", record_cmd(done))
        await wait_for(lambda: w2.processed == 1, timeout=30)
        assert time.monotonic() - started < 10
        assert lines(done) == [task["id"], "2"]
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=10)


async def test_concurrent_claims_on_one_issue_have_exactly_one_winner(factory):
    claimants = [Claims(await factory.peer(f"c{i}"), f"test:c{i}") for i in range(4)]
    for n in range(100, 110):
        results = await asyncio.gather(
            *(c.claim(factory.project, n, ttl=60) for c in claimants), return_exceptions=True
        )
        winners = [r for r in results if isinstance(r, dict)]
        losers = [r for r in results if isinstance(r, ClaimConflictError)]
        assert len(winners) == 1 and len(losers) == len(claimants) - 1, results
        holder = winners[0]["holder"]
        assert all(e.claim["holder"] == holder for e in losers)  # every loser is told the holder
        assert "already claimed by" in str(losers[0]) and "for " in str(losers[0])
        assert (await claimants[0].get(factory.project, n))["holder"] == holder


async def test_claim_conflict_renewal_release_and_operator_only_steal(factory):
    a = Claims(await factory.peer("ca"))
    b = Claims(await factory.peer("cb"))
    first = await a.claim(factory.project, 5, ttl=60, note="mine")
    with pytest.raises(ClaimConflictError, match=r"claimed by ca-\w+ for \d+s"):
        await b.claim(factory.project, 5)
    with pytest.raises(ClaimConflictError):
        await b.release(factory.project, 5)
    await asyncio.sleep(0.01)
    renewed = await a.claim(factory.project, 5, ttl=60)  # same claimant: a renewal keeps the age
    assert renewed["since"] == first["since"]
    with pytest.raises(Exception, match="only the operator"):
        await b.claim(factory.project, 5, steal=True)
    assert await a.release(factory.project, 5)
    assert not await a.release(factory.project, 5)  # nothing left to release
    assert (await b.claim(factory.project, 5))["holder"] == b.peer.cfg.agent
    listed = await b.list_live(factory.project)
    assert [(c["issue"], c["holder"]) for c in listed] == [(5, b.peer.cfg.agent)]


async def test_an_expired_claim_frees_the_issue(factory):
    a = Claims(await factory.peer("ea"))
    b = Claims(await factory.peer("eb"))
    await a.claim(factory.project, 6, ttl=1)
    await asyncio.sleep(1.3)
    assert await a.get(factory.project, 6) is None
    assert (await b.claim(factory.project, 6))["holder"] == b.peer.cfg.agent


async def test_junk_and_replayed_claims_neither_count_nor_lock_the_key(factory):
    """Reflected bytes (no CAS header) land on top of a claim key: unsigned junk is ignored, a
    replayed older signed claim loses to the newer release, and writers still compare-and-set."""
    a = Claims(await factory.peer("ja"))
    b = Claims(await factory.peer("jb"))
    key = f"{factory.project}.9"
    await a.claim(factory.project, 9, ttl=600)
    old = await factory.boss.js.get_msg(f"KV_{CLAIMS_BUCKET}", subject=f"$KV.{CLAIMS_BUCKET}.{key}")
    js = factory.boss.js
    await js.publish(
        f"$KV.{CLAIMS_BUCKET}.{key}", b'{"type":"io.nats.jetstream.api.v1.stream_info_response"}'
    )
    with pytest.raises(ClaimConflictError):  # the junk on top does not free the issue
        await b.claim(factory.project, 9)
    await a.claim(factory.project, 9, ttl=600)  # renewal CAS works against the junk's sequence
    assert await a.release(factory.project, 9)
    await js.publish(f"$KV.{CLAIMS_BUCKET}.{key}", old.data)  # replay the first, older claim
    assert await a.get(factory.project, 9) is None  # the release is newer: still free
    assert (await b.claim(factory.project, 9))["holder"] == b.peer.cfg.agent
    assert a.peer.rejected  # the junk was seen and counted


async def test_unsigned_untrusted_and_moved_tasks_are_dead_lettered_never_run(factory, tmp_path):
    out = tmp_path / "runs"
    subject = tasks.task_subject(factory.project, "developer")
    js = factory.boss.js
    await js.publish(subject, b"not json at all")
    await js.publish(subject, b'{"type":"io.nats.jetstream.api.v1.stream_info_response"}')  # reflected
    stranger = await factory.peer("stranger", pin=False)  # signs with a key nobody pinned
    stranger_task = stranger._sign_doc(
        tasks.TASKS_STREAM,
        subject,
        {
            "id": "00000000-0000-4000-8000-000000000001",
            "project": factory.project,
            "role": "developer",
            "issue": issue(1),
            "note": "",
        },
    )
    await js.publish(subject, stranger_task)
    peer = await factory.peer("peer")  # pinned, but not an allowed submitter
    await tasks.submit(peer, project=factory.project, role="developer", issue=issue(2))
    real = await tasks.submit(factory.boss, project=factory.project, role="reviewer", issue=issue(3))
    moved = await js.get_msg(tasks.TASKS_STREAM, seq=real["seq"])
    await js.publish(subject, moved.data)  # a valid reviewer task copied to the developer queue
    foreign = factory.boss._sign_doc(
        tasks.TASKS_STREAM,
        subject,
        {
            "id": "00000000-0000-4000-8000-000000000002",
            "project": factory.project,
            "role": "developer",
            "issue": "https://github.com/other/fork/issues/4",
            "note": "",
        },
    )
    await js.publish(subject, foreign)
    await factory.start("dl", record_cmd(out))
    entries = await wait_for(lambda: _dlq(factory.boss, factory.project, 6), timeout=30)
    assert lines(out) == []  # nothing ran
    reasons = sorted(e["reason"] for e in entries)
    assert reasons == sorted(
        [
            "unsigned, untrusted or malformed task",  # junk
            "unsigned, untrusted or malformed task",  # reflected API response
            "unsigned, untrusted or malformed task",  # unpinned signer
            "unsigned, untrusted or malformed task",  # moved: the signature binds the subject
            f"signer {peer.cfg.agent} is not an allowed submitter",
            "issue is not in the repository pinned for this project",
        ]
    )
    assert all(e["source"] == "worker" and e["by"] == "dl-" + factory.project[3:] for e in entries)
    junk = [e for e in entries if e["preview"] is not None]
    assert any("not json at all" in e["preview"] for e in junk)
    assert await stored(factory.boss, factory.project) == 0  # terminated: gone from the queue


async def _dlq(peer, project, count):
    entries = await tasks.dlq_entries(peer, project)
    return entries if len(entries) >= count else None


async def test_a_failing_task_is_retried_then_dead_lettered_with_a_blocked_result(
    factory, tmp_path, monkeypatch
):
    release = Worker._release

    async def delayed_release(self, task):
        await asyncio.sleep(0.35)
        await release(self, task)

    monkeypatch.setattr(Worker, "_release", delayed_release)
    out = tmp_path / "runs"
    task = await tasks.submit(factory.boss, project=factory.project, role="developer", issue=issue(11))
    await factory.start("f1", record_cmd(out, 0, 3), retry_delay=0.2, permanent_exit={4})
    entries = await wait_for(lambda: _dlq(factory.boss, factory.project, 1), timeout=60)
    assert [int(a) for a in lines(out)[1::2]] == list(range(1, tasks.TASK_MAX_ATTEMPTS + 1))
    [entry] = entries
    assert entry["task"]["id"] == task["id"] and entry["task_from"] == factory.boss.cfg.agent
    assert entry["reason"] == "last attempt failed: exit status 3"
    marker = await wait_for(lambda: factory.outcome(task["id"]), timeout=15)  # written after the DLQ
    assert marker["outcome"] == "dead-lettered"

    async def released():
        return await Claims(factory.boss).get(factory.project, 11) is None

    thread = await wait_for(lambda: factory.boss.thread(factory.project, f"{factory.project}-11"), timeout=15)
    assert [m["type"] for m in thread] == ["blocked"]
    await wait_for(released, timeout=15)


async def test_a_task_for_an_issue_claimed_by_someone_else_waits(factory, tmp_path):
    out = tmp_path / "runs"
    human_like = Claims(await factory.peer("holder"))
    await human_like.claim(factory.project, 12, ttl=600)
    task = await tasks.submit(factory.boss, project=factory.project, role="developer", issue=issue(12))
    await factory.start("n1", record_cmd(out), conflict_delay=0.5)
    await asyncio.sleep(2.5)
    assert lines(out) == []  # nak'ed with a delay, not run
    assert await stored(factory.boss, factory.project) == 1
    await human_like.release(factory.project, 12)
    await wait_for(lambda: lines(out), timeout=30)
    # Deferrals are deliveries, not runs: the task still starts as run 1 of its attempts.
    assert lines(out) == [task["id"], "1"]


async def test_a_replayed_finished_task_is_acked_without_running_again(factory, tmp_path):
    out = tmp_path / "runs"
    task = await tasks.submit(factory.boss, project=factory.project, role="developer", issue=issue(13))
    raw = await factory.boss.js.get_msg(tasks.TASKS_STREAM, seq=task["seq"])
    w = await factory.start("r1", record_cmd(out), permanent_exit={3})
    await wait_for(lambda: w.processed == 1)
    # A peer replays the signed task bytes (as a direct get reflected onto the task subject would).
    await factory.boss.js.publish(tasks.task_subject(factory.project, "developer"), raw.data)
    await wait_for(lambda: _gone(factory.boss, factory.project))
    await asyncio.sleep(0.5)
    assert lines(out) == [task["id"], "1"]  # ran once


async def _gone(peer, project):
    return await stored(peer, project) == 0


async def test_max_deliveries_advisory_is_a_dead_letter_backstop(factory):
    """A task delivered max_deliver times without any worker dead-lettering it shows up in the DLQ
    through the server's advisory, resolved against the (still verified) task."""
    task = await tasks.submit(factory.boss, project=factory.project, role="auditor", issue=issue(14))
    sub = await factory.boss.js.pull_subscribe_bind(
        durable=tasks.consumer_name(factory.project, "auditor"), stream=tasks.TASKS_STREAM
    )
    for _ in range(tasks.TASK_MAX_DELIVERIES + 1):
        [msg] = await sub.fetch(1, timeout=5)
        await msg.nak()
    with pytest.raises(nats.errors.TimeoutError):  # a pull after the last attempt: the server
        await sub.fetch(1, timeout=1)  # gives up on the task and emits the advisory
    await sub.unsubscribe()
    entries = await wait_for(lambda: _dlq(factory.boss, factory.project, 1), timeout=15)
    assert entries[0]["source"] == "advisory" and entries[0]["task"]["id"] == task["id"]
    assert entries[0]["task_from"] == factory.boss.cfg.agent
    # Advisories are unauthenticated: copies of it (reflected or replayed) count once, and an
    # advisory only counts for a task from an allowed submitter when submitters are given.
    adv = entries[0]
    raw = await factory.boss.js.get_msg(tasks.DLQ_STREAM, seq=adv["seq"])
    for _ in range(3):
        await factory.boss.js.publish(raw.subject, raw.data, stream=tasks.DLQ_STREAM)
    again = [e for e in await tasks.dlq_entries(factory.boss, factory.project) if e["source"] == "advisory"]
    assert [e["task"]["id"] for e in again] == [task["id"]]
    assert await tasks.dlq_entries(factory.boss, factory.project, submitters={"human"}) == []
    allowed = await tasks.dlq_entries(factory.boss, factory.project, submitters={factory.boss.cfg.agent})
    assert [e["seq"] for e in allowed] == [adv["seq"]]


async def test_status_shows_queue_depth_in_flight_and_dead_letters(factory, tmp_path):
    for n in (21, 22, 23):
        await tasks.submit(factory.boss, project=factory.project, role="reviewer", issue=issue(n))
    await factory.boss.js.publish(tasks.task_subject(factory.project, "developer"), b"junk")
    state = await tasks.status(factory.boss, factory.project)
    rows = {q["role"]: q for q in state["queues"]}
    assert rows["reviewer"]["pending"] == 3 and rows["reviewer"]["in_flight"] == 0
    out = tmp_path / "runs"
    w = await factory.start("s1", record_cmd(out, 5), role="reviewer")
    await factory.start("s2", record_cmd(out), role="developer")
    await wait_for(lambda: lines(out))

    async def busy():
        st = await tasks.status(factory.boss, factory.project)
        r = {q["role"]: q for q in st["queues"]}
        return st if r["reviewer"]["in_flight"] == 1 and r["developer"]["dead_letters"] == 1 else None

    state = await wait_for(busy, timeout=15)
    assert [(c["holder"], c["issue"]) for c in state["working"]] == [(w.peer.cfg.agent, 21)]


async def test_consumers_are_shared_pull_consumers_with_bounded_deliveries(factory):
    info = await factory.boss.js.consumer_info(
        tasks.TASKS_STREAM, tasks.consumer_name(factory.project, "developer")
    )
    assert info.config.ack_policy == api.AckPolicy.EXPLICIT
    assert info.config.max_deliver == tasks.TASK_MAX_DELIVERIES + 1
    assert info.config.filter_subject == tasks.task_subject(factory.project, "developer")
    assert info.config.deliver_subject is None  # pull: no push delivery subject to abuse
    stream = await factory.boss.js.stream_info(tasks.TASKS_STREAM)
    assert stream.config.retention == api.RetentionPolicy.WORK_QUEUE
    again = await factory.boss.provision([], [factory.project])
    assert again[tasks.consumer_name(factory.project, "developer")] == "exists"


async def test_an_operator_steal_stops_the_running_command(factory, tmp_path):
    out = tmp_path / "runs"
    task = await tasks.submit(factory.boss, project=factory.project, role="developer", issue=issue(15))
    w = await factory.start("st", record_cmd(out, 60))
    await wait_for(lambda: lines(out))
    human = await factory.peer("human", exact=True)
    held = await Claims(human).claim(factory.project, 15, ttl=600, steal=True)
    assert held["stolen_from"] == w.peer.cfg.agent

    async def blocked():
        thread = await factory.boss.thread(factory.project, f"{factory.project}-15")
        return [m for m in thread if m["type"] == "blocked"]

    [msg] = await wait_for(blocked, timeout=15)  # the next heartbeat sees the steal
    assert "claim lost" in msg["body"] and task["id"] in msg["body"]
    assert w.processed == 0
    assert (await Claims(factory.boss).get(factory.project, 15))["holder"] == "human"


async def test_a_replayed_copy_of_a_running_task_waits_instead_of_running_beside_it(factory, tmp_path):
    """A copy of a task that is still running (renewed claim) is deferred, never taken over, and
    once the first run completes, the copy is acked without running."""
    out = tmp_path / "runs"
    task = await tasks.submit(factory.boss, project=factory.project, role="developer", issue=issue(16))
    raw = await factory.boss.js.get_msg(tasks.TASKS_STREAM, seq=task["seq"])
    w1 = await factory.start("p1", record_cmd(out, 4))
    await wait_for(lambda: lines(out))
    await factory.boss.js.publish(tasks.task_subject(factory.project, "developer"), raw.data)
    w2 = await factory.start("p2", record_cmd(out))
    await wait_for(lambda: w1.processed == 1, timeout=30)
    await wait_for(lambda: _gone(factory.boss, factory.project), timeout=30)
    assert lines(out) == [task["id"], "1"]  # one run only
    assert w2.processed == 0


async def test_junk_under_a_task_record_key_is_refused_never_run(factory, tmp_path):
    """Anything stored under a task's outcome key that is not a listed worker's record (here: a
    reflected server reply) makes the worker dead-letter the task instead of running it; junk on a
    run key is skipped. The bucket is write-once, so the junk itself can never be replaced."""
    out = tmp_path / "runs"
    task = await tasks.submit(factory.boss, project=factory.project, role="developer", issue=issue(17))
    base = f"$KV.{DONE_BUCKET}.{factory.project}.developer.{task['id']}"
    junk = b'{"type":"io.nats.jetstream.api.v1.stream_info_response"}'
    await factory.boss.js.publish(f"{base}.run.1", junk)
    await factory.boss.js.publish(f"{base}.done", junk)
    with pytest.raises(nats.js.errors.APIError, match="maximum messages per subject"):
        await factory.boss.js.publish(f"{base}.done", b"again")  # write-once, for everyone
    w = await factory.start("m1", record_cmd(out))
    entries = await wait_for(lambda: _dlq(factory.boss, factory.project, 1), timeout=30)
    assert "does not verify" in entries[0]["reason"] and lines(out) == [] and w.processed == 0
    task2 = await tasks.submit(factory.boss, project=factory.project, role="developer", issue=issue(19))
    await factory.boss.js.publish(f"$KV.{DONE_BUCKET}.{factory.project}.developer.{task2['id']}.run.1", junk)
    await wait_for(lambda: w.processed == 1)
    assert lines(out) == [task2["id"], "1"]  # run.1 squatted: skipped and not counted
    assert (await factory.outcome(task2["id"]))["outcome"] == "completed"


async def test_provision_raises_an_outdated_delivery_budget_in_place(factory):
    """A consumer made by an earlier build (max_deliver 6) is updated, keeping its pending tasks."""
    name = tasks.consumer_name(factory.project, "reviewer")
    js = factory.boss.js
    old = (await js.consumer_info(tasks.TASKS_STREAM, name)).config
    old.max_deliver, old.name = 6, None
    await js.add_consumer(tasks.TASKS_STREAM, old)
    await tasks.submit(factory.boss, project=factory.project, role="reviewer", issue=issue(30))
    result = await factory.boss.provision([factory.boss.cfg.agent], [factory.project])
    assert result[name] == "updated"
    assert result[tasks.consumer_name(factory.project, "developer")] == "exists"
    info = await js.consumer_info(tasks.TASKS_STREAM, name)
    assert info.config.max_deliver == tasks.TASK_MAX_DELIVERIES + 1 and info.num_pending == 1


async def test_limited_worker_returns_task_to_available_worker(factory, tmp_path):
    from context_peer import rest

    task = await tasks.submit(factory.boss, project=factory.project, role="developer", issue=issue(1))
    limited = await factory.start(
        "limited", [sys.executable, "-c", "print('API quota exceeded');raise SystemExit(1)"]
    )
    await wait_for(lambda: rest.current(limited.peer))
    assert not await factory.outcome(task["id"])
    assert await stored(factory.boss, factory.project) == 1
    out = tmp_path / "runs"
    available = await factory.start("available", record_cmd(out))
    await wait_for(lambda: available.processed == 1)
    assert lines(out) == [task["id"], "2"]
    assert limited.processed == 0


async def test_permanent_failure_dead_letters_immediately(factory, tmp_path):
    out = tmp_path / "runs"
    task = await tasks.submit(factory.boss, project=factory.project, role="developer", issue=issue(1))
    await factory.start("permanent", record_cmd(out, 0, 64))
    marker = await wait_for(lambda: factory.outcome(task["id"]))
    assert marker["outcome"] == "dead-lettered"
    assert lines(out) == [task["id"], "1"]


async def test_explicit_permanent_exit_reports_code_on_first_run(factory, tmp_path):
    out = tmp_path / "runs"
    task = await tasks.submit(factory.boss, project=factory.project, role="developer", issue=issue(1))
    argv = record_cmd(out, 0, 3)
    argv[2] = "print('HTTP 429')\n" + RECORD  # An explicit exit overrides usage-limit detection.
    await factory.start("explicit", argv, permanent_exit={1, 3})
    [entry] = await wait_for(lambda: _dlq(factory.boss, factory.project, 1))
    [msg] = await wait_for(lambda: factory.boss.thread(factory.project, f"{factory.project}-1"))
    assert lines(out) == [task["id"], "1"]
    assert msg["type"] == "blocked"
    assert "permanent exit status 3" in entry["reason"]
    assert entry["reason"] in msg["body"]


@pytest.mark.parametrize("timeout", [True, False])
async def test_timeout_and_signal_are_not_permanent(factory, tmp_path, timeout):
    out = tmp_path / "runs"
    await tasks.submit(factory.boss, project=factory.project, role="developer", issue=issue(1))
    argv = record_cmd(out, 30 if timeout else 0)
    if timeout:
        argv[2] = "import signal, sys; signal.signal(signal.SIGTERM, lambda *_: sys.exit(3))\n" + RECORD
    else:
        argv[2] = RECORD.rsplit("sys.exit", 1)[0] + "import signal; signal.raise_signal(signal.SIGTERM)"
    await factory.start("interrupted", argv, permanent_exit={3, 15, 143}, exec_timeout=1, retry_delay=0.1)
    [entry] = await wait_for(lambda: _dlq(factory.boss, factory.project, 1))
    assert len(lines(out)) == 2 * tasks.TASK_MAX_ATTEMPTS
    assert "permanent" not in entry["reason"]
    assert ("timed out" if timeout else "exit status -15") in entry["reason"]


async def test_next_task_lists_verified_unclaimed_tasks_and_takes_nothing(factory):
    """cpeer task next / cpeer_next_task: a read path over stored tasks. Junk, an untrusted signer,
    a task of another role and a claimed issue are skipped (counted), and nothing is consumed."""
    p, boss = factory.project, factory.boss
    await boss.js.publish(tasks.task_subject(p, "developer"), b"not json at all")
    rogue = await factory.peer("rogue", pin=False)
    await tasks.submit(rogue, project=p, role="developer", issue=issue(30))  # untrusted signer
    first = await tasks.submit(boss, project=p, role="developer", issue=issue(31))
    second = await tasks.submit(boss, project=p, role="developer", issue=issue(32))
    await tasks.submit(boss, project=p, role="auditor", issue=issue(33))
    await Claims(boss).claim(p, 31, ttl=600)
    before = await stored(boss, p)
    reader = await factory.peer("reader")
    found = await tasks.next_tasks(reader, p, "developer", {boss.cfg.agent})
    assert [t["id"] for t in found["open"]] == [second["id"]]
    assert found["next"]["issue"] == issue(32) and found["next"]["from"] == boss.cfg.agent
    assert found["claimed"] == 1 and found["unverified"] == 2 and found["open_count"] == 1
    # An auditor task follows the last developer task: the scan still ends complete.
    assert found["truncated"] is False
    # The suggested command keeps the submitters the listing trusted, or the worker would refuse it.
    assert f"--submitter {boss.cfg.agent}" in found["take_with"]
    assert "--submitter" not in (await tasks.next_tasks(reader, p, "auditor"))["take_with"]
    assert reader.rejected  # the junk and the untrusted task were seen and counted
    assert first["id"] not in [t["id"] for t in found["open"]]
    assert await stored(boss, p) == before  # read by sequence, never pulled
    # Without the submitter, the boss's tasks do not verify; without a pin, nothing does.
    assert (await tasks.next_tasks(reader, p, "developer"))["next"] is None
    reader.cfg.issue_repos = None
    assert (await tasks.next_tasks(reader, p, "developer", {boss.cfg.agent}))["next"] is None
