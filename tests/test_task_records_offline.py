"""Task records (write-once CPEER_DONE) and the worker's run/skip decisions, without a hub: who may
sign a record, what a squatted key does, the local finished-task record and the second outcome
check after claiming. The write-once semantics themselves are tested against a hub in
test_work_queue_auth.py."""

import asyncio
import os
import sys
import types
import uuid

import nats.js.errors as js_errors
import pytest

from context_peer import records, rest, tasks, worker
from context_peer.state import LocalState

from .test_work_queue_offline import REPO, signed, task_bytes  # noqa: F401 - fixture

TASK_ID = "00000000-0000-4000-8000-000000000001"


class FakeKV:
    """Write-once keys, like the CPEER_DONE bucket (one message per subject, discard new)."""

    def __init__(self):
        self.data: dict[str, bytes] = {}
        self.markers: set[str] = set()  # keys whose stored message is a KV-Operation marker

    async def get(self, key):
        if key not in self.data:
            raise js_errors.KeyNotFoundError()
        return types.SimpleNamespace(value=self.data[key])

    async def update(self, key, value, last=None):
        if key in self.data:
            raise js_errors.APIError(description="maximum messages per subject exceeded")
        self.data[key] = bytes(value)


class FakeJS:
    def __init__(self, kv: FakeKV):
        self.kv = kv

    async def key_value(self, bucket):
        assert bucket == records.DONE_BUCKET
        return self.kv

    async def get_msg(self, stream, subject=None):
        prefix = f"$KV.{records.DONE_BUCKET}."
        assert stream == f"KV_{records.DONE_BUCKET}" and subject.startswith(prefix)
        key = subject[len(prefix) :]
        if key not in self.kv.data:
            raise js_errors.NotFoundError()
        headers = {"KV-Operation": "DEL"} if key in self.kv.markers else None
        return types.SimpleNamespace(data=self.kv.data[key], headers=headers)

    async def stream_info(self, name, subjects_filter=None):
        assert name == f"KV_{records.DONE_BUCKET}" and subjects_filter.endswith(".*")
        prefix = f"$KV.{records.DONE_BUCKET}."
        head = subjects_filter[len(prefix) : -1]
        subjects = {prefix + k: 1 for k in self.kv.data if k.startswith(head)}
        return types.SimpleNamespace(state=types.SimpleNamespace(subjects=subjects))


@pytest.fixture
def hub(signed):  # noqa: F811
    _, signer_peer = signed
    kv = FakeKV()
    peers = {}
    for name in ("peer", "peer2", "boss"):
        p = signer_peer(name)
        p.js = FakeJS(kv)
        peers[name] = p
    return kv, peers


async def test_only_listed_workers_records_count(hub):
    kv, peers = hub
    mine = records.TaskRecords(peers["peer"], "p", "developer", {"peer", "peer2"})
    assert await mine.outcome(TASK_ID) == ("none", None)
    # boss is trusted (it signs tasks) but is not a worker of p/developer: its marker squats the key.
    forged = records.TaskRecords(peers["boss"], "p", "developer", {"boss"})
    assert await forged.mark(TASK_ID, "completed") == "written"
    state, marker = await mine.outcome(TASK_ID)
    assert (state, marker) == ("squatted", None)
    assert peers["peer"].rejected["task record from an identity that is not a listed worker"] == 1
    assert await mine.mark(TASK_ID, "completed") == "squatted"  # write-once: never overwritten


async def test_a_listed_workers_marker_is_final_and_junk_squats(hub):
    kv, peers = hub
    mine = records.TaskRecords(peers["peer"], "p", "developer", {"peer", "peer2"})
    other = records.TaskRecords(peers["peer2"], "p", "developer", {"peer", "peer2"})
    assert await other.mark(TASK_ID, "dead-lettered") == "written"
    state, marker = await mine.outcome(TASK_ID)
    assert state == "done" and marker["author"] == "peer2" and marker["outcome"] == "dead-lettered"
    assert await mine.mark(TASK_ID, "completed") == "done"
    tid = str(uuid.uuid4())
    kv.data[f"p.developer.{tid}.done"] = b'{"reflected": "junk"}'
    assert (await mine.outcome(tid))[0] == "squatted"
    # A record signed for another role's key does not verify under this one.
    reviewer = records.TaskRecords(peers["peer"], "p", "reviewer", {"peer"})
    kv.data[f"p.reviewer.{tid}.done"] = kv.data[f"p.developer.{TASK_ID}.done"]
    assert (await reviewer.outcome(tid))[0] == "squatted"


async def test_run_numbers_count_listed_workers_records_and_skip_junk(hub):
    kv, peers = hub
    mine = records.TaskRecords(peers["peer"], "p", "developer", {"peer", "peer2"})
    base = f"p.developer.{TASK_ID}"
    kv.data[f"{base}.run.1"] = b"junk"  # squatted ahead of time: skipped, not counted
    assert await mine.record_run(TASK_ID, "h:1", 32) == 1
    forger = records.TaskRecords(peers["boss"], "p", "developer", {"boss"})
    assert await forger.record_run(TASK_ID, None, 32) == 1  # boss writes run.3, which nobody counts
    assert await mine.record_run(TASK_ID, "h:1", 32) == 2
    assert sorted(kv.data) == [f"{base}.run.{n}" for n in (1, 2, 3, 4)]
    for n in range(5, records.RUN_KEYS_MAX + 1):
        kv.data[f"{base}.run.{n}"] = b"junk"
    with pytest.raises(Exception, match="no free run record"):
        await mine.record_run(TASK_ID, "h:1", 32)


# -- the worker's decisions -----------------------------------------------------------------


class FakeMsg:
    def __init__(self, data: bytes, subject: str = "cpeer.tasks.p.developer", delivered: int = 1):
        self.data, self.subject = data, subject
        self.metadata = types.SimpleNamespace(
            stream=tasks.TASKS_STREAM,
            consumer=tasks.consumer_name("p", "developer"),
            num_delivered=delivered,
            sequence=types.SimpleNamespace(stream=7),
        )
        self.calls: list[str] = []

    async def ack_sync(self, timeout=None):
        self.calls.append("ack")

    async def nak(self, delay=None):
        self.calls.append("nak")

    async def term(self):
        self.calls.append("term")


@pytest.fixture
def harness(hub, tmp_path, monkeypatch):
    kv, peers = hub
    peer = peers["peer"]
    peer.state = LocalState("peer", tmp_path / "state")
    peer.nc = types.SimpleNamespace(is_closed=False)
    monkeypatch.setattr(worker, "MARK_RETRY_DELAYS", ())
    opts = worker.WorkerOptions(
        project="p",
        role="developer",
        argv=["true"],
        pinned=REPO,
        submitters={"human", "boss"},
        workers={"peer2"},
    )
    w = worker.Worker(peer, opts, "host:0001", asyncio.Event())
    log: list[str] = []

    async def claim(*a, **k):
        log.append("claim")

    async def release(task):
        log.append("release")

    async def post(task, msg_type, text):
        log.append(f"post {msg_type}")

    async def ran(msg, seq, task, label, permit):
        assert permit == rest.Permit()
        log.append("run")
        return "ran"

    async def dead_letter(peer, **kw):
        log.append(f"dead-letter: {kw['reason']}")
        return 1

    monkeypatch.setattr(w.claims, "claim", claim)
    monkeypatch.setattr(w, "_release", release)
    monkeypatch.setattr(w, "_post", post)
    monkeypatch.setattr(w, "_run", ran)
    monkeypatch.setattr(tasks, "dead_letter", dead_letter)
    task = task_bytes(peers["boss"])
    return w, kv, peers, log, task


async def test_a_fresh_task_runs(harness):
    w, _, _, log, task = harness
    assert await w.handle(FakeMsg(task)) == "ran"
    assert log == ["claim", "run"]


async def test_a_task_finished_while_claiming_is_not_run(harness):
    """The second outcome check: another worker of the role finished the task between the first
    check and the claim. The delivery is acked and the claim released, never run."""
    w, _, peers, log, task = harness
    other = records.TaskRecords(peers["peer2"], "p", "developer", {"peer2"})

    async def claim_while_other_finishes(*a, **k):
        log.append("claim")
        await other.mark(TASK_ID, "completed")

    w.claims.claim = claim_while_other_finishes
    msg = FakeMsg(task)
    out = await w.handle(msg)
    assert out.startswith("skipped") and "completed by peer2" in out
    assert log == ["claim", "release"] and msg.calls == ["ack"]
    assert w.peer.state.task_done(TASK_ID) == "completed"  # remembered locally too


async def test_a_squatted_record_dead_letters_the_task_without_running(harness):
    w, kv, _, log, task = harness
    kv.data[f"p.developer.{TASK_ID}.done"] = b"reflected junk"
    msg = FakeMsg(task)
    out = await w.handle(msg)
    assert out.startswith("dead-lettered") and "run" not in log and "claim" not in log
    assert msg.calls == ["term"] and log[0].startswith("dead-letter: the task's outcome record")
    assert w.peer.state.task_done(TASK_ID) == "dead-lettered"


async def test_a_forged_marker_from_a_trusted_non_worker_does_not_skip_the_task(harness):
    w, _, peers, log, task = harness
    await records.TaskRecords(peers["boss"], "p", "developer", {"boss"}).mark(TASK_ID, "completed")
    msg = FakeMsg(task)
    assert (await w.handle(msg)).startswith("dead-lettered")  # refused, neither skipped nor run
    assert "run" not in log and msg.calls == ["term"]


async def test_a_locally_finished_task_is_never_run_again(harness, monkeypatch):
    """Even if the hub-side record were gone, a replay finds the local record."""
    w, kv, _, log, task = harness
    w.peer.state.record_task_done(TASK_ID, "completed", keep_seconds=3600)
    kv.data.clear()
    msg = FakeMsg(task)
    assert (await w.handle(msg)).endswith("already completed here")
    assert log == [] and msg.calls == ["ack"]


async def test_the_final_outcome_is_recorded_locally_even_if_the_hub_refuses(harness, monkeypatch):
    w, _, _, _, _ = harness

    async def refused(*a, **k):
        raise worker.CpeerError("denied")

    monkeypatch.setattr(w.records, "mark", refused)
    assert await w._mark({"id": TASK_ID}, "completed") is False  # the caller keeps the delivery
    assert w.peer.state.task_done(TASK_ID) == "completed"


async def test_a_redelivery_publishes_an_outcome_the_hub_missed(harness):
    """The hub did not store the outcome the first time; the local record makes the redelivery an
    ack-only no-op and publishes the hub record, so other workers see it from then on."""
    w, kv, _, log, task = harness
    w.peer.state.record_task_done(TASK_ID, "completed", keep_seconds=3600)
    msg = FakeMsg(task)
    assert (await w.handle(msg)).endswith("already completed here")
    assert msg.calls == ["ack"] and log == []
    assert (await w.records.outcome(TASK_ID))[0] == "done"


async def test_the_run_budget_is_checked_before_another_run_is_recorded(hub):
    kv, peers = hub
    mine = records.TaskRecords(peers["peer"], "p", "developer", {"peer"})
    for n in range(1, tasks.TASK_MAX_ATTEMPTS + 1):
        assert await mine.record_run(TASK_ID, None, tasks.TASK_MAX_ATTEMPTS) == n
    before = dict(kv.data)
    with pytest.raises(records.RunsExhausted):
        await mine.record_run(TASK_ID, None, tasks.TASK_MAX_ATTEMPTS)
    assert kv.data == before  # nothing written


@pytest.fixture
def run_harness(harness, monkeypatch):
    """The harness, with the real _run and a counted command."""
    w, kv, peers, log, task = harness
    monkeypatch.setattr(w, "_run", worker.Worker._run.__get__(w))
    verified = tasks.verify_task(w.peer, task, "cpeer.tasks.p.developer", submitters={"boss"}, pinned=REPO)[0]

    async def fake_command(argv, payload, *, output, **kwargs):
        assert isinstance(output, bytearray)
        log.append("command")
        return 0, "exited"

    async def nothing(*a, **k):
        return None

    monkeypatch.setattr(worker, "run_command", fake_command)
    monkeypatch.setattr(w, "_presence", nothing)
    return w, kv, peers, log, task, verified


async def test_an_exhausted_run_budget_dead_letters_without_running(run_harness):
    w, kv, peers, log, task, verified = run_harness
    for _ in range(tasks.TASK_MAX_ATTEMPTS):  # five runs stopped by SIGTERM: no outcome
        await w.records.record_run(TASK_ID, None, tasks.TASK_MAX_ATTEMPTS)
    msg = FakeMsg(task)
    out = await w._run(msg, 7, verified, "t", rest.Permit())
    assert out.startswith("dead-lettered") and "command" not in log and msg.calls == ["term"]
    assert (await w.records.outcome(TASK_ID))[1]["outcome"] == "dead-lettered"


async def test_an_unconfirmed_run_record_defers_instead_of_dead_lettering(run_harness, monkeypatch):
    w, kv, peers, log, task, verified = run_harness

    async def unconfirmed(*a, **k):
        raise worker.CpeerError("not acknowledged")

    monkeypatch.setattr(w.records, "record_run", unconfirmed)
    msg = FakeMsg(task)
    out = await w._run(msg, 7, verified, "t", rest.Permit())
    assert out.startswith("deferred") and msg.calls == ["nak"] and "release" in log
    assert "command" not in log and (await w.records.outcome(TASK_ID))[0] == "none"


async def test_a_completed_run_whose_outcome_the_hub_refuses_is_not_acked(run_harness, monkeypatch):
    w, kv, peers, log, task, verified = run_harness

    async def refused(*a, **k):
        raise worker.CpeerError("denied")

    monkeypatch.setattr(w.records, "mark", refused)
    msg = FakeMsg(task)
    with pytest.raises(worker.CpeerError, match="did not store its outcome"):
        await w._run(msg, 7, verified, "t", rest.Permit())
    assert msg.calls == [] and "release" not in log  # unacked, claim kept
    assert w.peer.state.task_done(TASK_ID) == "completed"


async def test_a_copy_out_of_deliveries_leaves_the_running_tasks_outcome_alone(harness):
    """A replayed copy exhausts its deliveries while the original still runs (its claim is live and
    names the same task): the copy is dropped without a final outcome."""
    w, kv, peers, log, task = harness
    held = {"holder": "peer2", "task": TASK_ID, "instance": "x", "age_seconds": 1, "expires_in_seconds": 99}

    async def conflict(*a, **k):
        raise worker.ClaimConflictError("claimed", held)

    async def get(*a, **k):
        return held

    w.claims.claim = conflict
    w.claims.get = get
    for delivered in (tasks.TASK_MAX_DELIVERIES, tasks.TASK_MAX_DELIVERIES + 1):
        msg = FakeMsg(task, delivered=delivered)
        assert (await w.handle(msg)).startswith("dropped a copy")
        assert msg.calls == ["term"]
    assert (await w.records.outcome(TASK_ID))[0] == "none" and w.peer.state.task_done(TASK_ID) is None
    assert not any(e.startswith("post") for e in log)


def test_a_clock_jump_does_not_prune_local_finished_tasks(tmp_path):
    st = LocalState("peer", tmp_path, skew_seconds=60)
    st.record_task_done("a", "completed", keep_seconds=1000, now=10_000.0, signed_ts=10_000.0)
    # The local clock jumps a day ahead; the next task was signed at the real time.
    st.record_task_done("b", "completed", keep_seconds=1000, now=96_400.0, signed_ts=10_010.0)
    assert st.task_done("a") == "completed"
    st.record_task_done("c", "completed", keep_seconds=1000, now=11_200.0, signed_ts=11_200.0)
    assert st.task_done("a") is None  # pruned once the signed times really move on


def test_local_finished_tasks_are_pruned_after_the_window(tmp_path):
    st = LocalState("peer", tmp_path)
    st.record_task_done("a", "completed", keep_seconds=100, now=1000.0)
    st.record_task_done("b", "completed", keep_seconds=100, now=1050.0)
    assert st.task_done("a") == "completed"
    st.record_task_done("c", "dead-lettered", keep_seconds=100, now=1101.0)
    assert (st.task_done("a"), st.task_done("b"), st.task_done("c")) == (None, "completed", "dead-lettered")


# -- --exec-user ----------------------------------------------------------------------------


def test_exec_user_is_checked_and_sets_its_own_home(monkeypatch):
    import pwd

    with pytest.raises(worker.ConfigError, match="no such user"):
        worker.resolve_exec_user("no-such-user-cpeer-test")
    with pytest.raises(worker.ConfigError, match="as root"):
        worker.resolve_exec_user(pwd.getpwuid(0).pw_name)
    me = pwd.getpwuid(os.geteuid())
    if os.geteuid() != 0:
        with pytest.raises(worker.ConfigError, match="own user"):
            worker.resolve_exec_user(me.pw_name)
    user = worker.ExecUser("agent", 4242, 4242, "/home/agent")
    env = worker.exec_env({"PATH": "/bin", "HOME": "/root", "USER": "root"}, user)
    assert env == {"PATH": "/bin", "HOME": "/home/agent", "USER": "agent", "LOGNAME": "agent"}
    assert worker.exec_env({"HOME": "/root"}, None) == {"HOME": "/root"}


@pytest.mark.skipif(os.geteuid() != 0, reason="switching users needs root")
async def test_exec_user_runs_the_command_as_that_user_without_the_workers_groups():
    import pwd
    import shutil
    import tempfile

    nobody = pwd.getpwnam("nobody")
    shared = tempfile.mkdtemp(prefix="cpeer-exec-user-", dir="/var/tmp")  # pytest's tmp is 0700
    try:
        os.chmod(shared, 0o777)  # noqa: S103 - a throwaway directory the other user writes to
        out = os.path.join(shared, "out")
        user = worker.ExecUser("nobody", nobody.pw_uid, nobody.pw_gid, "/nonexistent")
        script = (
            "import os, sys; open(sys.argv[1], 'w').write("
            "f'{os.getuid()} {os.getgroups()} {os.environ[\"HOME\"]}')"
        )
        code, why = await worker.run_command(
            [sys.executable, "-I", "-c", script, out],
            b"",
            env={"PATH": os.environ["PATH"], "HOME": "/root"},
            cwd=shared,
            timeout=30,
            interval=5,
            tick=_noop,
            stop=asyncio.Event(),
            user=user,
        )
        assert (code, why) == (0, "exited")
        with open(out) as fh:
            uid, rest = fh.read().split(" ", 1)
        groups, home = rest.rsplit(" ", 1)
        assert int(uid) == nobody.pw_uid and home == "/nonexistent"
        assert groups == "[]"  # no supplementary groups of the worker
    finally:
        shutil.rmtree(shared, ignore_errors=True)


async def test_a_command_that_cannot_start_is_a_failed_run(tmp_path):
    code, why = await worker.run_command(
        [str(tmp_path)],  # a directory: not executable
        b"",
        env={"PATH": os.environ["PATH"]},
        cwd=None,
        timeout=5,
        interval=5,
        tick=_noop,
        stop=asyncio.Event(),
    )
    assert code is None and why.startswith("could not start the command")


def test_takeover_staleness_is_measured_on_this_processes_clock(monkeypatch):
    """A claim's age by another worker's signed timestamp would mix clocks; staleness counts how long
    this process has seen the same claim (same signature) without a renewal."""
    from context_peer import claims as claims_mod

    c = claims_mod.Claims(types.SimpleNamespace(), "h:1")
    clock = [100.0]
    monkeypatch.setattr(claims_mod.time, "monotonic", lambda: clock[0])
    doc = {"sig": "s1", "ts": "2000-01-01T00:00:00Z"}  # a signed time far in the past is ignored
    assert c._unchanged_for("p.1", doc) == 0
    clock[0] = 159.0
    assert c._unchanged_for("p.1", doc) == 59
    assert c._unchanged_for("p.1", {"sig": "s2"}) == 0  # a renewal starts over


async def _noop():
    return None


async def test_a_delete_marker_on_the_outcome_key_squats_it(hub):
    """A KV delete marker reflected onto a done key must not read as "no outcome": the KV layer
    reports it as a missing key, so records read the raw stored message instead."""
    kv, peers = hub
    mine = records.TaskRecords(peers["peer"], "p", "developer", {"peer"})
    key = f"p.developer.{TASK_ID}.done"
    kv.data[key] = b""
    kv.markers.add(key)
    assert await mine.outcome(TASK_ID) == ("squatted", None)
    # Even a marker carrying a valid listed worker's record as payload is a marker, not a record.
    tid = str(uuid.uuid4())
    other = records.TaskRecords(peers["peer"], "p", "developer", {"peer"})
    assert await other.mark(tid, "completed") == "written"
    kv.markers.add(f"p.developer.{tid}.done")
    assert await mine.outcome(tid) == ("squatted", None)
    assert await mine.mark(TASK_ID, "completed") == "squatted"


async def test_an_outcome_the_hub_does_not_hold_is_never_taken_as_stored(run_harness, monkeypatch):
    """Only "written" or "done" count as stored; "squatted" and "none" keep the delivery unacked."""
    w, kv, peers, log, task, verified = run_harness
    for state in ("squatted", "none"):

        async def mark(*a, _state=state, **k):
            return _state

        monkeypatch.setattr(w.records, "mark", mark)
        assert await w._publish_outcome({"id": TASK_ID}, "completed") is False
    msg = FakeMsg(task)
    with pytest.raises(worker.CpeerError, match="did not store its outcome"):
        await w._run(msg, 7, verified, "t", rest.Permit())
    assert msg.calls == []


@pytest.mark.parametrize("during", ["presence", "reservation"])
async def test_rest_before_launch_preserves_last_run(run_harness, monkeypatch, during):
    w, kv, peers, log, task, verified = run_harness
    for _ in range(tasks.TASK_MAX_ATTEMPTS - 1):
        await w.records.record_run(TASK_ID, None, tasks.TASK_MAX_ATTEMPTS)

    async def pause(*args, **kwargs):
        rest.update(w.peer, "usage-limit")

    original = kv.update

    async def pause_after_write(*args, **kwargs):
        await original(*args, **kwargs)
        await pause()

    with monkeypatch.context() as patch:
        if during == "presence":
            patch.setattr(w, "_presence", pause)
        else:
            patch.setattr(kv, "update", pause_after_write)
        msg = FakeMsg(task)
        await w._run(msg, 7, verified, "t", rest.Permit())
        assert msg.calls == ["nak"] and log == ["release"]
    rest.update(w.peer, "clear")
    await w._run(FakeMsg(task), 7, verified, "t", rest.Permit())
    assert log.count("command") == 1
    with pytest.raises(records.RunsExhausted):
        await w.records.record_run(TASK_ID, None, tasks.TASK_MAX_ATTEMPTS)


@pytest.mark.parametrize("poison", ["malformed", "other-worker", "wrong-digest"])
async def test_invalid_cancellation_never_refunds_a_run(hub, poison):
    kv, peers = hub
    mine = records.TaskRecords(peers["peer"], "p", "developer", {"peer", "peer2"})
    assert await mine.record_run(TASK_ID, None, 1) == 1
    key = f"{records.base_key('p', 'developer', TASK_ID)}.run.1"
    cancel = f"{key}.cancel"
    if poison == "malformed":
        kv.data[cancel] = b"{"
    else:
        author = peers["peer2" if poison == "other-worker" else "peer"]
        data = kv.data[key] if poison == "other-worker" else b"unrelated"
        kv.data[cancel] = author._sign_doc(records.DONE_BUCKET, cancel, mine._cancellation(TASK_ID, data))
    with pytest.raises(records.RunsExhausted):
        await mine.record_run(TASK_ID, None, 1)
    assert peers["peer"].rejected


async def test_launched_usage_limit_counts_as_run(run_harness, monkeypatch):
    w, _, _, _, task, verified = run_harness

    async def limited(*args, output, **kwargs):
        output.extend(b"API usage limit")
        return 1, "exited"

    monkeypatch.setattr(worker, "run_command", limited)
    msg = FakeMsg(task)
    result = await w._run(msg, 7, verified, "t", rest.Permit())
    assert result.startswith("usage-limit") and msg.calls == ["nak"]
    with pytest.raises(records.RunsExhausted):
        await w.records.record_run(TASK_ID, None, 1)


@pytest.mark.parametrize("mode", ["heartbeat", "stale", "listen", "listen-error"])
def test_live_child_stops_reconnect_and_redelivery(harness, monkeypatch, capsys, mode):
    import time
    from unittest.mock import AsyncMock, Mock

    from context_peer import cli
    from context_peer.errors import CpeerError

    w, _, _, log, task = harness
    peer = w.peer
    peer.presence_set = AsyncMock()
    peer.send = AsyncMock(side_effect=CpeerError("offline"))
    msg = FakeMsg(task)
    msg.in_progress = AsyncMock(side_effect=CpeerError("heartbeat timeout"))
    if mode == "stale":
        msg.in_progress = AsyncMock()
        w.claims.claim = AsyncMock(side_effect=[None, worker.ClaimConflictError("lost", {})])
    w._run = worker.Worker._run.__get__(w)
    w._check_consumer = AsyncMock()
    peer.js.pull_subscribe_bind = AsyncMock()
    sub = peer.js.pull_subscribe_bind.return_value
    sub.fetch.side_effect = [[msg], [msg]]
    monkeypatch.setattr(worker.Worker, "interval", 0.001)
    monkeypatch.setattr(worker, "TERMINATE_GRACE", 0.001)
    monkeypatch.setattr(rest, "KILL_GRACE", 0.01, raising=False)
    monkeypatch.setattr(os, "killpg", Mock(side_effect=PermissionError))
    monkeypatch.setattr(time, "sleep", lambda _: None)
    spawn = AsyncMock()
    monkeypatch.setattr(asyncio, "create_subprocess_exec", spawn)
    connections = []

    async def connect(cfg, session):
        connections.append(cfg)
        assert len(connections) == 1, "reconnected with a live child"
        spawn.return_value = types.SimpleNamespace(
            pid=123, returncode=None, stdout=asyncio.StreamReader(), stdin=Mock(drain=AsyncMock())
        )
        return await session(peer)

    monkeypatch.setattr(cli, "_with_peer", connect)
    if mode.startswith("listen"):
        if mode == "listen-error":
            from contextlib import asynccontextmanager

            @asynccontextmanager
            async def broken_refresh(*args):
                try:
                    yield
                finally:
                    spawn.return_value.returncode = 0  # late exit after KILL grace
                    raise CpeerError("presence failed")

            monkeypatch.setattr(rest, "refresh_work", broken_refresh)

        async def batches(**kwargs):
            yield [dict(id=k, thread="t", project="p", **{"from": "boss"}) for k in ("a", "b")]

        for k in ("a", "b"):
            peer.state.add_unread(k, "boss", time.time(), "s", b"{}")
        peer.listen = batches
        args = types.SimpleNamespace(
            exec="true", exec_timeout=0.01, notify=False, timeout=None, once=True, ack=True
        )
        status = cli.cmd_listen(args, peer.cfg)
        assert len(peer.state.unread()) == 2
        monkeypatch.setattr(time, "time", lambda: 1e11)
        assert peer.state.claim_exec("a", 1) is None
    else:
        status = cli._run_reconnecting(peer.cfg, lambda _: w.run())
        sub.fetch.assert_awaited_once()
        msg.in_progress.assert_awaited()
        assert not msg.calls and "release" not in log
    assert status == 1
    spawn.assert_awaited_once()
    peer.send.assert_awaited_once()
    post = peer.send.await_args.kwargs
    assert post["type"] == "blocked"
    for text in (post["body"], capsys.readouterr().err):
        assert "child-exit-unconfirmed" in text and "pid=123" in text
