import time

from context_peer import state


def test_state_persists_and_is_private(tmp_path):
    st = state.LocalState("codex", tmp_path / "s")
    with st.edit() as data:
        data["ids"]["a"] = {"t": time.time(), "s": "unread"}
        data["hwm"]["p.context"] = "2026-12-17T00:00:00Z"
    again = state.LocalState("codex", tmp_path / "s").snapshot()
    assert again["ids"]["a"]["s"] == "unread" and again["hwm"] == {"p.context": "2026-12-17T00:00:00Z"}
    assert (tmp_path / "s" / "codex.json").stat().st_mode & 0o077 == 0


def test_state_prunes_by_age_and_size(tmp_path, monkeypatch):
    monkeypatch.setattr(state, "MAX_IDS", 3)
    st = state.LocalState("codex", tmp_path, max_age_seconds=60)
    now = time.time()
    with st.edit() as data:
        data["ids"]["old"] = {"t": now - 120, "s": "read"}
        for i in range(5):
            data["ids"][f"n{i}"] = {"t": now + i, "s": "read"}
    assert set(st.snapshot()["ids"]) == {"n2", "n3", "n4"}


def test_corrupt_state_starts_empty(tmp_path):
    (tmp_path / "codex.json").write_text("{not json")
    assert state.LocalState("codex", tmp_path).snapshot() == {"ids": {}, "hwm": {}}
