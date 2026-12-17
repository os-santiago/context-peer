"""Local per-identity state in SQLite (stdlib): received messages (replay protection and the unread
set) and the newest signed timestamp seen per context key (rollback protection).

The unread set is local on purpose: the hub can be made to store arbitrary bytes on any subject,
so a hub-side unread store could be tampered with or used to suppress messages. Each row keeps the
signed message as received and is verified again whenever it is read.

Replay protection is bounded by age, never by count: every accepted message id is kept for the
whole acceptance window (max age plus clock skew), so no amount of traffic can evict an id while a
copy of its message could still be accepted. Two floors cover what the table cannot:

* ``floor``: the time this state was created. Messages signed earlier are refused, so a fresh state
  directory does not accept old messages once.
* ``pruned_before``: everything signed before it has been forgotten, so it is refused too (this
  matters if max age is raised later).
"""

from __future__ import annotations

import os
import sqlite3
import time
from pathlib import Path
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v REAL NOT NULL);
CREATE TABLE IF NOT EXISTS messages (
    id TEXT PRIMARY KEY,
    ts REAL NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('unread', 'read')),
    subject TEXT,
    data BLOB
);
CREATE INDEX IF NOT EXISTS messages_ts ON messages (ts);
CREATE INDEX IF NOT EXISTS messages_unread ON messages (status) WHERE status = 'unread';
CREATE TABLE IF NOT EXISTS ctx_hwm (key TEXT PRIMARY KEY, ts REAL NOT NULL);
"""


def default_state_dir() -> Path:
    if env := os.environ.get("CPEER_STATE_DIR"):
        return Path(env).expanduser()
    base = os.environ.get("XDG_STATE_HOME") or str(Path.home() / ".local" / "state")
    return Path(base) / "context-peer"


class LocalState:
    def __init__(self, identity: str, directory: Path | None = None, retention_seconds: float = 7 * 86400):
        self.dir = directory or default_state_dir()
        self.path = self.dir / f"{identity}.sqlite3"
        self.retention = retention_seconds
        self.dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600)
        os.close(fd)
        self.db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript(SCHEMA)
        self.db.execute("INSERT OR IGNORE INTO meta (k, v) VALUES ('floor', ?)", (time.time(),))
        self._last_prune = 0.0

    def close(self) -> None:
        self.db.close()

    def _meta(self, key: str) -> float:
        row = self.db.execute("SELECT v FROM meta WHERE k = ?", (key,)).fetchone()
        return row[0] if row else 0.0

    def floor(self) -> float:
        """Messages signed before this time are refused."""
        return max(self._meta("floor"), self._meta("pruned_before"))

    def prune(self, now: float | None = None) -> None:
        """Forget read messages older than the retention window. Unread ones are kept until read."""
        now = time.time() if now is None else now
        if now - self._last_prune < 60:
            return
        self._last_prune = now
        cutoff = now - self.retention
        with self.db:
            self.db.execute("DELETE FROM messages WHERE ts < ? AND status = 'read'", (cutoff,))
            self.db.execute(
                "INSERT INTO meta (k, v) VALUES ('pruned_before', ?) "
                "ON CONFLICT(k) DO UPDATE SET v = max(v, excluded.v)",
                (cutoff,),
            )

    def seen(self, msg_id: str) -> bool:
        return self.db.execute("SELECT 1 FROM messages WHERE id = ?", (msg_id,)).fetchone() is not None

    def add_unread(self, msg_id: str, ts: float, subject: str, data: bytes) -> bool:
        """Record a newly accepted message. False if the id was already known (a replay)."""
        cur = self.db.execute(
            "INSERT OR IGNORE INTO messages (id, ts, status, subject, data) VALUES (?, ?, 'unread', ?, ?)",
            (msg_id, ts, subject, data),
        )
        return cur.rowcount == 1

    def unread(self) -> list[tuple[str, str, bytes]]:
        return self.db.execute(
            "SELECT id, subject, data FROM messages WHERE status = 'unread' ORDER BY ts, id"
        ).fetchall()

    def mark_read(self, msg_id: str) -> bool:
        cur = self.db.execute(
            "UPDATE messages SET status = 'read', subject = NULL, data = NULL "
            "WHERE id = ? AND status = 'unread'",
            (msg_id,),
        )
        return cur.rowcount == 1

    def ctx_hwm(self, key: str) -> float:
        row = self.db.execute("SELECT ts FROM ctx_hwm WHERE key = ?", (key,)).fetchone()
        return row[0] if row else 0.0

    def raise_ctx_hwm(self, key: str, ts: float) -> None:
        self.db.execute(
            "INSERT INTO ctx_hwm (key, ts) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET ts = max(ts, excluded.ts)",
            (key, ts),
        )

    def snapshot(self) -> dict[str, Any]:
        rows = self.db.execute("SELECT id, status FROM messages").fetchall()
        return {"messages": dict(rows), "floor": self.floor()}
