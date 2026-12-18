import sqlite3
import time

import pytest

from context_peer import state
from context_peer.errors import StateError

MSG = b'{"x":1}'


def test_state_is_private_and_persists(tmp_path):
    st = state.LocalState("codex", tmp_path / "s")
    assert st.add_unread("a", "claude", time.time(), "cpeer.msg.p.t.human", MSG)
    assert not st.add_unread("a", "claude", time.time(), "cpeer.msg.p.t.human", MSG)  # replay of the same id
    st.raise_ctx_hwm("CPEER_CTX.p.context", 100.0)
    st.raise_ctx_hwm("CPEER_CTX.p.context", 50.0)  # never lowered
    st.close()
    again = state.LocalState("codex", tmp_path / "s")
    assert again.unread() == [("a", "cpeer.msg.p.t.human", MSG)]
    assert again.ctx_hwm("CPEER_CTX.p.context") == 100.0
    assert (tmp_path / "s" / "codex.sqlite3").stat().st_mode & 0o077 == 0
    assert (tmp_path / "s").stat().st_mode & 0o077 == 0


def test_mark_read_drops_the_payload_but_keeps_the_id(tmp_path):
    st = state.LocalState("codex", tmp_path)
    st.add_unread("a", "claude", time.time(), "s", MSG)
    assert st.mark_read("a")
    assert not st.mark_read("a")
    assert st.unread() == []
    assert st.seen("a")
    assert st.db.execute("SELECT data FROM messages WHERE id = 'a'").fetchone() == (None,)


def test_replay_protection_is_bounded_by_age_never_by_count(tmp_path):
    """M1: no flood of valid messages can evict an id while it could still be accepted."""
    st = state.LocalState("codex", tmp_path, retention_seconds=60)
    now = time.time()
    st.add_unread("approval", "claude", now, "s", MSG)
    st.mark_read("approval")
    with st.db:
        st.db.executemany(
            "INSERT INTO messages (id, sender, ts, status) VALUES (?, 'claude', ?, 'read')",
            ((f"flood-{i}", now) for i in range(30_000)),
        )
    st.prune(now)
    assert st.seen("approval")
    st._last_prune = 0
    st.prune(now + 120)  # once older than the window, ids go and the floor rises past them
    assert not st.seen("approval")
    assert st.floor(now + 120) >= now + 60


def test_unread_messages_survive_pruning(tmp_path):
    st = state.LocalState("codex", tmp_path, retention_seconds=60)
    st.add_unread("pending", "claude", time.time() - 3600, "s", MSG)
    st.prune(time.time())
    assert [r[0] for r in st.unread()] == ["pending"]


def test_floor_is_set_when_state_is_created(tmp_path):
    before = time.time()
    st = state.LocalState("codex", tmp_path)
    assert before <= st.floor() <= time.time()
    created = st.floor()
    st.close()
    assert state.LocalState("codex", tmp_path).floor() == created  # not moved by reopening


def test_a_clock_glitch_cannot_poison_the_floor(tmp_path):
    """L1: one run with the clock a year ahead must not refuse every new message for a year."""
    year = 365 * 86400
    st = state.LocalState("codex", tmp_path, retention_seconds=60)
    st.db.execute("UPDATE meta SET v = ? WHERE k = 'floor'", (time.time() + year,))
    st._last_prune = 0
    st.prune(time.time() + year)  # pruned_before = a year ahead minus retention
    now = time.time()
    assert st.floor(now) <= now
    assert st.floor(now + year) <= now + year  # still bounded by now when the clock moves


def test_human_messages_come_first_in_arrival_order(tmp_path):
    st = state.LocalState("codex", tmp_path)
    now = time.time()
    st.add_unread("a1", "claude", now - 100, "s", MSG)
    st.add_unread("h1", "human", now, "s", MSG)
    st.add_unread("a2", "claude", now - 500, "s", MSG)  # back-dated: still after a1
    st.add_unread("h2", "human", now - 900, "s", MSG)  # back-dated human: still after h1
    assert [r[0] for r in st.unread()] == ["h1", "h2", "a1", "a2"]


def test_corrupt_or_unusable_state_is_a_clear_error(tmp_path):
    (tmp_path / "codex.sqlite3").write_bytes(b"this is not a database" * 100)
    with pytest.raises(StateError, match="move it aside"):
        state.LocalState("codex", tmp_path)


def test_a_forward_clock_glitch_cannot_delete_ids_early(tmp_path):
    """M1 (delta audit): one prune with the clock days ahead must not forget an id whose message
    is still acceptable once the clock is back; deletion is bounded by the newest accepted message."""
    st = state.LocalState("codex", tmp_path, retention_seconds=7 * 86400 + 1200, skew_seconds=600)
    now = time.time()
    st.add_unread("approved-once", "human", now - 7 * 86400 + 1200, "s", MSG)  # near the end of its window
    st.add_unread("recent", "claude", now, "s", MSG)
    st.mark_read("approved-once")
    st.mark_read("recent")
    st.prune(now + 7 * 86400)  # the glitch
    assert st.seen("approved-once") and st.seen("recent")
    assert st._meta("pruned_before") < now - 7 * 86400 + 1200  # nor does the pruning mark refuse it


def test_pruning_still_happens_as_messages_keep_arriving(tmp_path):
    st = state.LocalState("codex", tmp_path, retention_seconds=60, skew_seconds=0)
    now = time.time()
    st.add_unread("old", "claude", now - 3600, "s", MSG)
    st.mark_read("old")
    st.add_unread("new", "claude", now, "s", MSG)
    st.prune(now)
    assert not st.seen("old") and st.seen("new")


def test_nothing_is_pruned_before_the_first_accepted_message(tmp_path):
    st = state.LocalState("codex", tmp_path, retention_seconds=60)
    with st.db:
        st.db.execute("INSERT INTO messages (id, sender, ts, status) VALUES ('x', 'claude', 0, 'read')")
    st.prune(time.time() + 10 * 365 * 86400)
    assert st.seen("x")


@pytest.mark.xfail(
    strict=True,
    reason="known limitation (follow-up): a forward glitch shared by the senders moves the pruning bound",
)
def test_limitation_shared_clock_glitch_reopens_replay(tmp_path):
    """If the receiver and a co-located signer jump forward together, the glitch-time message is
    fresh to the receiver, raises the newest accepted timestamp, and the next prune forgets an
    approval id that is still acceptable once the clocks recover. Strict xfail: if this starts
    passing, the limitation is fixed and the README must be updated."""
    day = 86400
    st = state.LocalState("codex", tmp_path, retention_seconds=7 * day + 1200, skew_seconds=600)
    real = time.time()
    st.add_unread("approved-once", "human", real - 6 * day, "s", MSG)
    st.mark_read("approved-once")
    glitch = real + 3 * day
    st.add_unread("during-glitch", "claude", glitch, "s", MSG)  # signed by a co-located, glitched sender
    st.mark_read("during-glitch")
    st.prune(glitch)
    assert st.seen("approved-once")  # fails today: the id was forgotten while still acceptable


def test_raising_the_retention_does_not_reopen_replay_of_pruned_ids(tmp_path):
    """M-B (CWE-294): ids forgotten under a 7-day window stay refused after the window is raised
    to 14 days; the floor never drops below a bound that was already pruned."""
    day = 86400
    now = time.time()
    st = state.LocalState("codex", tmp_path, retention_seconds=7 * day, skew_seconds=600)
    st.db.execute("UPDATE meta SET v = ? WHERE k = 'floor'", (now - 30 * day,))  # state created long ago
    st.add_unread("approval", "human", now - 9 * day, "s", MSG)
    st.mark_read("approval")
    st.add_unread("recent", "claude", now, "s", MSG)
    st.prune(now)
    assert not st.seen("approval")  # forgotten under the 7-day window
    st.close()
    wider = state.LocalState("codex", tmp_path, retention_seconds=14 * day, skew_seconds=600)
    assert wider.floor(now + 60) > now - 9 * day  # the reflected copy is still older than the floor
    wider._last_prune = 0
    wider.prune(now + 120)  # pruning under the wider window keeps the stricter bound
    assert wider.floor(now + 180) > now - 9 * day


def test_a_pruning_mark_never_refuses_fresh_messages(tmp_path):
    """The pruning clamp still bounds a mark written with the clock ahead (L1)."""
    day = 86400
    now = time.time()
    st = state.LocalState("codex", tmp_path, retention_seconds=7 * day)
    st.db.execute("UPDATE meta SET v = ? WHERE k = 'floor'", (now - 30 * day,))
    st.db.execute("INSERT INTO meta (k, v) VALUES ('pruned_before', ?)", (now + 365 * day,))
    st.db.execute("INSERT INTO meta (k, v) VALUES ('prune_retention', ?)", (7 * day,))
    assert st.floor(now) <= now - 7 * day + 1


class _FailingConnection:
    """Wraps a connection; fails one statement and, like SQLite on SQLITE_FULL, may roll back itself."""

    def __init__(self, real, fail_on, auto_rollback):
        self.real, self.fail_on, self.auto_rollback = real, fail_on, auto_rollback

    def execute(self, sql, *args):
        if sql.startswith(self.fail_on):
            if self.auto_rollback:
                self.real.execute("ROLLBACK")
            raise state.sqlite3.OperationalError("database or disk is full")
        return self.real.execute(sql, *args)

    def __getattr__(self, name):
        return getattr(self.real, name)


@pytest.mark.parametrize("auto_rollback", [True, False])
@pytest.mark.parametrize("operation", ["add_unread", "prune"])
def test_a_failed_write_reports_the_original_error(tmp_path, operation, auto_rollback):
    st = state.LocalState("codex", tmp_path, retention_seconds=60, skew_seconds=0)
    now = time.time()
    st.add_unread("old", "claude", now - 3600, "s", MSG)
    st.mark_read("old")
    real = st.db
    st.db = _FailingConnection(
        real, "INSERT OR IGNORE" if operation == "add_unread" else "DELETE", auto_rollback
    )
    with pytest.raises(StateError, match="disk is full"):
        if operation == "add_unread":
            st.add_unread("new", "claude", now, "s", MSG)
        else:
            st.prune(now)
    assert not real.in_transaction
    st.db = real
    assert st.seen("old") and not st.seen("new")


def test_upgrade_preserves_legacy_exec_lease(tmp_path):
    db = sqlite3.connect(tmp_path / "codex.sqlite3")
    with db:
        db.execute("CREATE TABLE exec_claims (id TEXT PRIMARY KEY, expires REAL NOT NULL)")
        db.execute("INSERT INTO exec_claims VALUES ('a', ?)", (time.time() + 60,))
    db.close()
    st = state.LocalState("codex", tmp_path)
    st.add_unread("a", "claude", time.time(), "s", MSG)
    assert not st.claim_exec("a", 1)
    st.db.execute("UPDATE exec_claims SET expires=0")
    owner = st.claim_exec("a", 1)
    assert owner
    st.close()
    again = state.LocalState("codex", tmp_path)
    assert again.complete_exec("a", owner, False)
    assert "a" in again.notified(executing=True)
    assert "a" not in again.notified()
    again.close()
