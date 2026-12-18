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

import contextlib
import functools
import os
import sqlite3
import time
import uuid
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any, TypeVar

from .errors import StateError

INBOX_MAX_DELIVER = 5
HUMAN = "human"
T = TypeVar("T")

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v REAL NOT NULL);
CREATE TABLE IF NOT EXISTS messages (
    id TEXT PRIMARY KEY,
    sender TEXT NOT NULL,
    ts REAL NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('unread', 'read')),
    subject TEXT,
    data BLOB
);
CREATE INDEX IF NOT EXISTS messages_ts ON messages (ts);
CREATE INDEX IF NOT EXISTS messages_unread ON messages (status) WHERE status = 'unread';
CREATE TABLE IF NOT EXISTS ctx_hwm (key TEXT PRIMARY KEY, ts REAL NOT NULL);
CREATE TABLE IF NOT EXISTS exec_claims (id TEXT PRIMARY KEY, expires REAL NOT NULL);
CREATE TABLE IF NOT EXISTS exec_done (id TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS notified (id TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS tasks_done (id TEXT PRIMARY KEY, outcome TEXT NOT NULL, ts REAL NOT NULL);
"""


def default_state_dir() -> Path:
    if env := os.environ.get("CPEER_STATE_DIR"):
        return Path(env).expanduser()
    base = os.environ.get("XDG_STATE_HOME") or str(Path.home() / ".local" / "state")
    return Path(base) / "context-peer"


def _db_errors(fn: Callable[..., T]) -> Callable[..., T]:
    """Report database faults (locked, unreadable, corrupt) as a StateError with a repair hint,
    so the CLI prints one line and MCP returns a clear error instead of a traceback."""

    @functools.wraps(fn)
    def wrapper(self: LocalState, *args: Any, **kwargs: Any) -> T:
        try:
            return fn(self, *args, **kwargs)
        except (sqlite3.Error, OSError) as exc:
            raise StateError(
                f"local state {self.path} failed ({type(exc).__name__}: {exc}). If another cpeer process "
                "holds it, retry; if it is corrupt, move it aside (for example to .bak) and run again: "
                "unread markers are lost, messages stay readable with 'thread', and the new state refuses "
                "messages signed before it was created"
            ) from None

    return wrapper


class LocalState:
    @_db_errors
    def __init__(
        self,
        identity: str,
        directory: Path | None = None,
        retention_seconds: float = 7 * 86400,
        skew_seconds: float = 600,
    ):
        self.dir = directory or default_state_dir()
        self.path = self.dir / f"{identity}.sqlite3"
        self.retention = retention_seconds
        self.skew = skew_seconds
        self.db: sqlite3.Connection | None = None
        self.dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600)
        os.close(fd)
        self.db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript(SCHEMA)
        # Serialize upgrades by listeners starting together. Preserve existing leases.
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            if "owner" not in {r[1] for r in self.db.execute("PRAGMA table_info(exec_claims)")}:
                self.db.execute("ALTER TABLE exec_claims ADD COLUMN owner TEXT")
                self.db.execute("ALTER TABLE exec_claims ADD COLUMN attempts INTEGER NOT NULL DEFAULT 1")
        self.db.execute("INSERT OR IGNORE INTO meta (k, v) VALUES ('floor', ?)", (time.time(),))
        self._last_prune = 0.0

    def close(self) -> None:
        if self.db is not None:
            self.db.close()
            self.db = None

    def _meta(self, key: str) -> float:
        row = self.db.execute("SELECT v FROM meta WHERE k = ?", (key,)).fetchone()
        return row[0] if row else 0.0

    def _rollback(self) -> None:
        """Undo an open transaction without hiding the error that caused the undo. SQLite may already
        have rolled back on its own (for example on SQLITE_FULL), and a failing ROLLBACK must not
        replace the original cause in the report."""
        if not self.db.in_transaction:
            return
        with contextlib.suppress(sqlite3.Error):
            self.db.execute("ROLLBACK")

    @_db_errors
    def floor(self, now: float | None = None) -> float:
        """Messages signed before this time are refused. Both stored marks are clamped when read, so
        one run with a clock far ahead cannot make the client refuse every new message until the
        clock catches up: the creation mark never exceeds now, the pruning mark never exceeds now
        minus the shortest retention window ever used to prune.

        The pruning clamp uses that stored window, not the current setting: raising
        max_message_age_days must not lower the floor below ids already forgotten, or their
        reflected copies would be accepted again. A pruning mark written before that window was
        stored is clamped at now only."""
        now = time.time() if now is None else now
        created = min(self._meta("floor"), now)
        pruned = min(self._meta("pruned_before"), now - self._meta("prune_retention"))
        return max(created, pruned)

    @_db_errors
    def prune(self, now: float | None = None) -> None:
        """Forget read messages older than the retention window. Unread ones are kept until read.

        Deletion must not trust the local clock alone: one run with the clock ahead would forget ids
        whose messages are still inside the acceptance window once the clock is back, and a
        reflected copy would then be accepted again. The cutoff is therefore bounded by the newest
        signed timestamp ever accepted. Nothing is deleted before the first accepted message.

        Scope: this protects against a clock glitch on this client only. If the senders share the
        glitch (same workstation, or a shared NTP source that jumps forward), a message signed
        during the glitch raises the newest accepted timestamp too, ids are pruned early, and after
        recovery the replay window is open again until real time catches up. A monotonic or
        fail-closed bound is a follow-up."""
        now = time.time() if now is None else now
        if now - self._last_prune < 60:
            return
        newest = self._meta("newest_accepted")
        if newest <= 0:
            self._last_prune = now
            return
        cutoff = min(now, newest + self.skew) - self.retention
        # One explicit transaction (autocommit mode: 'with db' would not open one), so no reader
        # ever sees ids forgotten without the floor that refuses them.
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.db.execute("DELETE FROM messages WHERE ts < ? AND status = 'read'", (cutoff,))
            self.db.execute(
                "DELETE FROM notified WHERE id NOT IN (SELECT id FROM messages WHERE status = 'unread')"
            )
            self.db.execute(
                "INSERT INTO meta (k, v) VALUES ('pruned_before', ?) "
                "ON CONFLICT(k) DO UPDATE SET v = max(v, excluded.v)",
                (cutoff,),
            )
            self.db.execute(
                "INSERT INTO meta (k, v) VALUES ('prune_retention', ?) "
                "ON CONFLICT(k) DO UPDATE SET v = min(v, excluded.v)",
                (self.retention,),
            )
            self.db.execute("COMMIT")
        except BaseException:
            self._rollback()
            raise
        self._last_prune = now

    @_db_errors
    def seen(self, msg_id: str) -> bool:
        return self.db.execute("SELECT 1 FROM messages WHERE id = ?", (msg_id,)).fetchone() is not None

    @_db_errors
    def add_unread(self, msg_id: str, sender: str, ts: float, subject: str, data: bytes) -> bool:
        """Record a newly accepted message. False if the id was already known (a replay, or a
        redelivery of a message already read: its read mark is never overwritten).

        Also raises the newest accepted signed timestamp that bounds pruning (see prune for its
        scope). The caller only passes messages that passed the freshness check, so ``ts`` is at
        most this client's now plus the clock-skew allowance."""
        self.db.execute("BEGIN IMMEDIATE")  # the id and the pruning bound change together
        try:
            cur = self.db.execute(
                "INSERT OR IGNORE INTO messages (id, sender, ts, status, subject, data) "
                "VALUES (?, ?, ?, 'unread', ?, ?)",
                (msg_id, sender, ts, subject, data),
            )
            added = cur.rowcount == 1
            if added:
                self.db.execute(
                    "INSERT INTO meta (k, v) VALUES ('newest_accepted', ?) "
                    "ON CONFLICT(k) DO UPDATE SET v = max(v, excluded.v)",
                    (ts,),
                )
            self.db.execute("COMMIT")
        except BaseException:
            self._rollback()
            raise
        return added

    @_db_errors
    def unread(self) -> list[tuple[str, str, bytes]]:
        """Unread messages: the human operator's first, then everyone else's, each in arrival order.
        Arrival, not the signed timestamp, so a back-dated flood cannot bury a human STOP."""
        return self.db.execute(
            "SELECT id, subject, data FROM messages WHERE status = 'unread' ORDER BY sender = ? DESC, rowid",
            (HUMAN,),
        ).fetchall()

    @_db_errors
    def mark_read(self, msg_id: str) -> bool:
        cur = self.db.execute(
            "UPDATE messages SET status = 'read', subject = NULL, data = NULL "
            "WHERE id = ? AND status = 'unread'",
            (msg_id,),
        )
        self.db.execute("DELETE FROM notified WHERE id = ?", (msg_id,))
        self.db.execute("DELETE FROM exec_claims WHERE id = ?", (msg_id,))
        self.db.execute("DELETE FROM exec_done WHERE id = ?", (msg_id,))
        return cur.rowcount == 1

    @_db_errors
    def claim_exec(self, msg_id: str, timeout: float) -> str | None:
        owner = uuid.uuid4().hex
        now = time.time()
        cur = self.db.execute(
            "INSERT INTO exec_claims(id, expires, owner) "
            "SELECT id, ?, ? FROM messages WHERE id = ? AND status = 'unread' "
            "AND NOT EXISTS (SELECT 1 FROM exec_done WHERE id = messages.id) "
            "ON CONFLICT(id) DO UPDATE SET expires = excluded.expires, owner = excluded.owner, "
            "attempts = attempts + 1 WHERE expires <= ? AND attempts < ?",
            (now + timeout + 30, owner, msg_id, now, INBOX_MAX_DELIVER),
        )
        return owner if cur.rowcount else None

    @_db_errors
    def renew_exec(self, msg_id: str, owner: str, timeout: float) -> bool:
        now = time.time()
        return (
            self.db.execute(
                "UPDATE exec_claims SET expires = ? WHERE id = ? AND owner = ? AND expires > ? "
                "AND EXISTS (SELECT 1 FROM messages WHERE id = ? AND status = 'unread')",
                (now + timeout + 30, msg_id, owner, now, msg_id),
            ).rowcount
            == 1
        )

    @contextlib.contextmanager
    def exec_launch(self, msg_id: str, owner: str, timeout: float) -> Iterator[bool]:
        """Exclude takeover from the final lease check through spawn only."""
        try:
            with self.db:
                self.db.execute("BEGIN IMMEDIATE")
                yield self.renew_exec(msg_id, owner, timeout)
        except sqlite3.Error as exc:
            raise StateError(f"cannot reserve handler launch for {msg_id}: {type(exc).__name__}") from exc

    @_db_errors
    def fail_exec(self, msg_id: str, owner: str) -> None:
        """Exhaust retries without acknowledging a handler that may still be running."""
        self.db.execute(
            "UPDATE exec_claims SET attempts=? WHERE id=? AND owner=?",
            (INBOX_MAX_DELIVER, msg_id, owner),
        )

    @_db_errors
    def release_exec(self, msg_id: str, owner: str, *, unstarted: bool = False) -> bool:
        return bool(
            self.db.execute(
                "UPDATE exec_claims SET expires=0, attempts=attempts-? WHERE id=? AND owner=? AND expires>?",
                (int(unstarted), msg_id, owner, time.time()),
            ).rowcount
        )

    @_db_errors
    def complete_exec(self, msg_id: str, owner: str, ack: bool) -> bool:
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            if not self.db.execute(
                "DELETE FROM exec_claims WHERE id = ? AND owner = ? AND expires > ?",
                (msg_id, owner, time.time()),
            ).rowcount:
                return False
            if ack:
                return self.mark_read(msg_id)
            self.db.execute("INSERT INTO exec_done VALUES (?)", (msg_id,))
            return True

    @_db_errors
    def notified(self, *, executing: bool = False) -> set[str]:
        if not executing:
            return {row[0] for row in self.db.execute("SELECT id FROM notified")}
        return {
            row[0]
            for row in self.db.execute(
                "SELECT id FROM exec_done UNION SELECT id FROM exec_claims "
                "WHERE expires > ? OR attempts >= ?",
                (time.time(), INBOX_MAX_DELIVER),
            )
        }

    @_db_errors
    def mark_notified(self, ids: list[str]) -> None:
        self.db.executemany("INSERT OR IGNORE INTO notified (id) VALUES (?)", [(i,) for i in ids])

    @_db_errors
    def ctx_hwm(self, key: str) -> float:
        row = self.db.execute("SELECT ts FROM ctx_hwm WHERE key = ?", (key,)).fetchone()
        return row[0] if row else 0.0

    @_db_errors
    def raise_ctx_hwm(self, key: str, ts: float) -> None:
        self.db.execute(
            "INSERT INTO ctx_hwm (key, ts) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET ts = max(ts, excluded.ts)",
            (key, ts),
        )

    # Work-queue tasks this identity's workers finished (completed or dead-lettered), keyed by task
    # id with the task's signed time. Kept for longer than a task is accepted, so a replayed copy is
    # refused here even if the hub-side record is missing. Like ``prune``, deletion is bounded by
    # the newest signed time recorded, so a local clock that jumps ahead does not forget tasks
    # whose copies are still acceptable once the clock is back.

    @_db_errors
    def task_done(self, task_id: str) -> str | None:
        row = self.db.execute("SELECT outcome FROM tasks_done WHERE id = ?", (task_id,)).fetchone()
        return row[0] if row else None

    @_db_errors
    def record_task_done(
        self,
        task_id: str,
        outcome: str,
        keep_seconds: float,
        now: float | None = None,
        signed_ts: float | None = None,
    ) -> None:
        now = time.time() if now is None else now
        ts = min(signed_ts, now + self.skew) if signed_ts is not None else now
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.db.execute(
                "INSERT OR IGNORE INTO tasks_done (id, outcome, ts) VALUES (?, ?, ?)", (task_id, outcome, ts)
            )
            newest = self.db.execute("SELECT max(ts) FROM tasks_done").fetchone()[0]
            cutoff = min(now, newest + self.skew) - keep_seconds
            self.db.execute("DELETE FROM tasks_done WHERE ts < ?", (cutoff,))
            self.db.execute("COMMIT")
        except BaseException:
            self._rollback()
            raise

    @_db_errors
    def snapshot(self) -> dict[str, Any]:
        rows = self.db.execute("SELECT id, status FROM messages").fetchall()
        return {"messages": dict(rows), "floor": self.floor()}
