"""Local account cooldowns and deterministic provider error classification."""

import asyncio
import fcntl
import os
import re
import signal
import sqlite3
import sys
from contextlib import asynccontextmanager, closing, contextmanager, suppress
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from .config import Config
from .errors import CpeerError, StateError

RESET = re.compile(
    r"\b(?:try again at|resets?(?: at)?|retry at)\s+"
    r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:[.,]\d+)?"
    r"(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d))(?=\s|$)",
    re.I | re.ASCII,
)


def now():
    return datetime.now(UTC)


def iso(t):
    return t.astimezone(UTC).isoformat().replace("+00:00", "Z")


def valid_time(value):
    if not isinstance(value, str) or not value.endswith("Z"):
        return False
    try:
        return iso(datetime.fromisoformat(value)) == value
    except (ValueError, OverflowError):
        return False


def reset_time(output, at):
    match = RESET.search(output)
    if not match:
        return None
    value = match[1].upper().replace("Z", "+00:00").replace(",", ".")
    try:
        dt = datetime.fromisoformat(value).astimezone(UTC)
        return dt if dt > at else None
    except (ValueError, OverflowError):
        return None


def classify(cfg: Config, code: int | None, output: bytes):
    if code == 0:
        return "ok", None
    if code is None or code < 0:
        return "transient", None
    text = output.decode(errors="replace").casefold()
    if code in cfg.usage_limit_codes or any(p.casefold() in text for p in cfg.usage_limit_patterns):
        return "usage-limit", reset_time(text, now())
    return ("permanent" if code in cfg.permanent_codes else "transient"), None


async def leader_exit(proc: asyncio.subprocess.Process) -> None:
    # Process.wait() may wait for EOF on pipes inherited by descendants.
    while proc.returncode is None:
        await asyncio.sleep(0.02)


async def feed(proc, payload):
    with suppress(BrokenPipeError, ConnectionResetError):
        proc.stdin.write(payload)
        await proc.stdin.drain()
        proc.stdin.close()


@dataclass
class Child:
    proc: asyncio.subprocess.Process | None = None
    grace_expired: bool = False


@asynccontextmanager
async def guard_child(peer, env, owner=None):
    """Check the leader even when monitoring or cleanup raises. Never retry an unsafe session."""
    child = Child()
    try:
        yield child
    finally:
        if child.proc is not None and (child.grace_expired or child.proc.returncode is None):
            # Latch before any fallible state or hub writes. Even a disconnect during
            # teardown must not send this process back through the reconnect loop.
            peer.unsafe_pid = child.proc.pid
            reason = f"child-exit-unconfirmed pid={peer.unsafe_pid}"
            print(f"cpeer: {reason}", file=sys.stderr, flush=True)
            if owner is not None:
                try:
                    peer.state.fail_exec(env["id"], owner)
                except Exception as exc:
                    print(f"warning: cannot disable retries: {type(exc).__name__}", file=sys.stderr)
            try:
                async with asyncio.timeout(5):
                    await peer.send(
                        to=env["from"],
                        thread=env["thread"],
                        project=env["project"],
                        type="blocked",
                        body=f"{env['id']}: {reason}",
                        reply_to=env["id"] if owner is not None else None,
                    )
            except Exception as exc:
                print(f"warning: blocked post failed: {type(exc).__name__}", file=sys.stderr)
            raise CpeerError(reason)


KILL_GRACE = 2.0


async def finish_group(proc, reader, child: Child | None = None) -> None:
    """Kill descendants even after leader exit, then drain buffered diagnostics briefly."""
    try:
        with suppress(ProcessLookupError, PermissionError):
            os.killpg(proc.pid, signal.SIGKILL)
        try:
            await asyncio.wait_for(leader_exit(proc), timeout=KILL_GRACE)
        except TimeoutError:
            if child is not None:
                child.grace_expired = True
            raise CpeerError(f"child-exit-unconfirmed pid={proc.pid}") from None
        with suppress(TimeoutError):
            await asyncio.wait_for(reader, timeout=0.2)
    finally:
        reader.cancel()
        await asyncio.gather(reader, return_exceptions=True)


async def capture(stream, tail):
    """Drain both output channels without logging or retaining unbounded adapter data."""
    while chunk := await stream.read(16384):
        tail.extend(chunk)
        del tail[:-65536]


@contextmanager
def database(peer):
    # Independent from identity databases so aliases can share a cooldown without sharing inboxes.
    try:
        with closing(sqlite3.connect(peer.state.dir / ".rest.sqlite3", timeout=2)) as db, db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS rest (account TEXT PRIMARY KEY, deadline TEXT, "
                "reason TEXT, failures INTEGER)"
            )
            yield db, peer.cfg.account or "@" + peer.cfg.require_agent()
    except sqlite3.Error as exc:
        raise StateError("cannot access local rest state") from exc


def current(peer):
    with database(peer) as (db, key):
        row = db.execute("SELECT deadline,reason FROM rest WHERE account=?", (key,)).fetchone()
        if row and datetime.fromisoformat(row[0]) > now():
            return dict(until=row[0], reason=row[1])
    return {}


@dataclass
class Permit:
    generation: int | None = None


@contextmanager
def probe(peer):
    """Only one real exec probes an expired account. Process exit releases the lock."""
    with database(peer) as (db, key):
        row = db.execute("SELECT deadline FROM rest WHERE account=?", (key,)).fetchone()
    if not row:
        yield Permit()
    elif datetime.fromisoformat(row[0]) > now():
        yield False
    else:
        try:
            lock = (peer.state.dir / f".probe-{key}").open("a")
        except OSError as exc:
            raise StateError("cannot open account probe lock") from exc
        with lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                yield False
            else:
                # Re-read after locking: another probe or manual override may have won.
                with database(peer) as (db, key):
                    row = db.execute("SELECT rowid, deadline FROM rest WHERE account=?", (key,)).fetchone()
                permit = Permit(row[0] if row else None)
                try:
                    yield permit if not row or datetime.fromisoformat(row[1]) <= now() else False
                finally:
                    permit.generation = None


def update(peer, outcome, until=None, *, probe: Permit | None = None):
    """Serialize concurrent probes. A late success cannot clear a newer rest."""
    with database(peer) as (db, key):
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT deadline,rowid,failures FROM rest WHERE account=?", (key,)).fetchone()
        at = now()
        active = row and datetime.fromisoformat(row[0]) > at
        owns = row and probe and probe.generation == row[1]
        if outcome in ("clear", "ok"):
            if outcome == "clear" or owns:
                db.execute("DELETE FROM rest WHERE account=?", (key,))
            return
        failures = 0
        if outcome != "manual":
            if probe and probe.generation != (row[1] if row else None):
                return
            if active or (outcome != "usage-limit" and not owns):
                return
            failures = min(18, 1 + (row[2] if row else 0))
            seconds = min(86400, peer.cfg.cooldown_seconds * 2 ** (failures - 1))
            until = min(until or at + timedelta(seconds=seconds), at + timedelta(days=1))
            outcome = "usage-limit"
        # Explicit random rowid avoids generation reuse after delete/reinsert on existing databases.
        db.execute(
            "INSERT INTO rest(rowid,account,deadline,reason,failures) VALUES (random(),?,?,?,?) "
            "ON CONFLICT(account) DO UPDATE SET rowid=excluded.rowid,deadline=excluded.deadline,"
            "reason=excluded.reason,failures=excluded.failures",
            (key, iso(until), outcome, failures),
        )


async def publish(peer, status="idle", **fields):
    resting = current(peer)
    try:
        if resting:
            await peer.presence_set("resting", **resting)
        else:
            await peer.presence_set(status, **fields)
    except CpeerError as exc:
        print(f"warning: presence not updated: {exc}", file=sys.stderr)


@asynccontextmanager
async def refresh_work(peer, fields):
    """Keep long-running listener presence alive with the original start time."""

    async def refresh():
        while True:
            await asyncio.sleep(300)
            await publish(peer, "working", **fields)

    task = asyncio.create_task(refresh())
    try:
        yield
    finally:
        task.cancel()
        with suppress(asyncio.CancelledError):
            await task


async def wait(peer, stop=None):
    """Recheck local manual clears without issuing hub pulls. Refresh only before TTL expiry."""
    refreshed = None
    while True:
        info = current(peer)
        if not info:
            with probe(peer) as ready:
                if ready and not refreshed:
                    return
            if ready:
                await publish(peer)
                if not current(peer):
                    return
                refreshed = None
                continue
        at = now()
        if info and (not refreshed or refreshed[0] != info or at >= refreshed[1]):
            await publish(peer)
            refreshed = (info, at + timedelta(minutes=5))
        delay = min(2, max(0, (datetime.fromisoformat(info["until"]) - at).total_seconds())) if info else 1
        if stop is None:
            await asyncio.sleep(delay)
        else:
            try:
                await asyncio.wait_for(stop.wait(), delay)
                return
            except TimeoutError:
                pass
