import time

from context_peer import state

MSG = b'{"x":1}'


def test_state_is_private_and_persists(tmp_path):
    st = state.LocalState("codex", tmp_path / "s")
    assert st.add_unread("a", time.time(), "cpeer.msg.p.t.human", MSG)
    assert not st.add_unread("a", time.time(), "cpeer.msg.p.t.human", MSG)  # replay of the same id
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
    st.add_unread("a", time.time(), "s", MSG)
    assert st.mark_read("a")
    assert not st.mark_read("a")
    assert st.unread() == []
    assert st.seen("a")
    assert st.db.execute("SELECT data FROM messages WHERE id = 'a'").fetchone() == (None,)


def test_replay_protection_is_bounded_by_age_never_by_count(tmp_path):
    """M1: no flood of valid messages can evict an id while it could still be accepted."""
    st = state.LocalState("codex", tmp_path, retention_seconds=60)
    now = time.time()
    st.add_unread("approval", now, "s", MSG)
    st.mark_read("approval")
    with st.db:
        st.db.executemany(
            "INSERT INTO messages (id, ts, status) VALUES (?, ?, 'read')",
            ((f"flood-{i}", now) for i in range(30_000)),
        )
    st.prune(now)
    assert st.seen("approval")
    st._last_prune = 0
    st.prune(now + 120)  # once older than the window, ids go and the floor rises past them
    assert not st.seen("approval")
    assert st.floor() >= now + 60


def test_unread_messages_survive_pruning(tmp_path):
    st = state.LocalState("codex", tmp_path, retention_seconds=60)
    st.add_unread("pending", time.time() - 3600, "s", MSG)
    st.prune(time.time())
    assert [r[0] for r in st.unread()] == ["pending"]


def test_floor_is_set_when_state_is_created(tmp_path):
    before = time.time()
    st = state.LocalState("codex", tmp_path)
    assert before <= st.floor() <= time.time()
    created = st.floor()
    st.close()
    assert state.LocalState("codex", tmp_path).floor() == created  # not moved by reopening
