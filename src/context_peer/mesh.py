"""Direct, signed node-to-node mailbox transport for small configured factories.

This MVP uses operator-configured endpoints. Endpoint discovery is deliberately separate from
trust: a node accepts only identities already present in its local trusted-keys file and member
map. Frames have independent Ed25519 message signatures and are transported over mutual TLS.
"""

from __future__ import annotations

import asyncio
import contextlib
import functools
import hashlib
import json
import os
import re
import sqlite3
import ssl
import time
import tomllib
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import envelope, secret_guard, signing, tlsinfo
from .client import Peer, check_turn_limit
from .config import Config, load_credentials
from .errors import ConfigError, ValidationError
from .state import default_state_dir

MAX_FRAME = 128 * 1024
IO_TIMEOUT = 5.0
CLOSE_LOCK_TIMEOUT = 5.0
CLOSE_DRAIN_TIMEOUT = 1.0
CLOSE_CANCEL_TIMEOUT = 1.0
CLOSE_SERVER_WAIT_TIMEOUT = IO_TIMEOUT + 0.25
MAX_SYNC_CONTEXT_RECORDS = 16
MAX_SYNC_CONTEXT_BYTES = 256 * 1024


def _context_bytes(value: Any) -> bytes:
    try:
        return json.dumps(
            value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeError):
        raise ValidationError("context value must be strict UTF-8 JSON") from None


def _context_entry_id(factory: str, project: str, key: str, author: str, ts: str, value: Any) -> str:
    payload = signing.doc_payload(f"CPEER_CTX:{factory}", f"{project}.{key}", author, ts, value)
    digest = hashlib.sha256(payload).hexdigest()
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"{author}:{project}:{key}:{ts}:{digest}"))


@dataclass(frozen=True)
class Member:
    host: str
    port: int
    projects: frozenset[str]
    tls_cert_sha256: str


def _tracked_operation(method):
    @functools.wraps(method)
    async def wrapped(self, *args, **kwargs):
        async with self._track_operation():
            return await method(self, *args, **kwargs)

    return wrapped


def _rollback_preserving_error(db: sqlite3.Connection, original: BaseException) -> bool:
    """Roll back an active transaction and report whether its state is still trustworthy."""
    try:
        if db.in_transaction:
            db.rollback()
            if db.in_transaction:
                raise RuntimeError("rollback returned with a transaction still active")
    except BaseException as rollback_error:
        original.add_note(
            "SQLite rollback also failed "
            f"({type(rollback_error).__name__}); transaction state may be uncertain."
        )
        return False
    return True


class MeshNode:
    """One complete node with a local durable inbox and direct connections to configured peers."""

    def __init__(
        self,
        *,
        factory: str,
        identity: str,
        project: str,
        host: str,
        port: int,
        members: dict[str, Member],
        signer: signing.Signer,
        trusted_keys: str,
        tls_ca: str,
        tls_cert: str,
        tls_key: str,
        store: Path,
        max_thread_messages: int = 40,
    ):
        self.factory = envelope.check_token(factory, "factory")
        self.identity = envelope.check_agent(identity)
        self.project = envelope.check_token(project, "project")
        if not 1 <= max_thread_messages <= 10_000:
            raise ConfigError("mesh turn limit must be between 1 and 10000")
        self.max_thread_messages = max_thread_messages
        if signer.identity != identity:
            raise ConfigError("mesh signer identity does not match the node identity")
        if not 0 <= port <= 65535:
            raise ConfigError("mesh port must be between 0 and 65535")
        if identity in members:
            raise ConfigError("mesh member list must not include the local identity")
        for member in members.values():
            if not isinstance(member.tls_cert_sha256, str) or not re.fullmatch(
                r"[0-9a-f]{64}", member.tls_cert_sha256
            ):
                raise ConfigError("each mesh member requires a lowercase SHA-256 TLS certificate pin")
        self.host, self.port = host, port
        self.members = dict(members)
        self.signer = signer
        if not tls_ca or not tls_cert or not tls_key:
            raise ConfigError("mesh requires a CA, node certificate and private key for mutual TLS")
        tlsinfo.check_client_material(tls_ca, tls_cert, tls_key)
        self.tls_ca, self.tls_cert, self.tls_key = tls_ca, tls_cert, tls_key
        self.trust = signing.TrustStore(trusted_keys)
        if self.trust.public_key_line(identity) != signer.public_key_line():
            raise ConfigError("the local signing key is not pinned to this identity")
        self.store = Path(store)
        self.store.parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(self.store)
        self._db_failure: str | None = None
        if hasattr(os, "chmod"):
            with __import__("contextlib").suppress(OSError):
                os.chmod(self.store, 0o600)
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS inbox (id TEXT PRIMARY KEY, sender TEXT NOT NULL, "
            "subject TEXT NOT NULL, payload BLOB NOT NULL, received REAL NOT NULL, "
            "acked INTEGER NOT NULL DEFAULT 0)"
        )
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS sent (id TEXT PRIMARY KEY, project TEXT NOT NULL, "
            "thread TEXT NOT NULL, payload BLOB NOT NULL, peer_accepted INTEGER NOT NULL DEFAULT 0)"
        )
        try:
            self._migrate_sent_schema()
        except sqlite3.Error:
            self._db.close()
            raise
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS context (id TEXT PRIMARY KEY, project TEXT NOT NULL, "
            "key TEXT NOT NULL, author TEXT NOT NULL, ts TEXT NOT NULL, "
            "value BLOB NOT NULL, sig TEXT NOT NULL)"
        )
        self._db.commit()
        self._guard_peer = Peer(Config(agent=identity, trusted_keys=trusted_keys))
        self._guard_peer.trust = self.trust
        self.server: asyncio.AbstractServer | None = None
        self.rejected = 0
        self.handler_failures = 0
        self._send_lock = asyncio.Lock()
        self._lifecycle_lock = asyncio.Lock()
        self._close_lock = asyncio.Lock()
        self._lifecycle_state = "open"
        self._operation_tasks: set[asyncio.Task] = set()
        self._handler_tasks: set[asyncio.Task] = set()
        self._activity_idle = asyncio.Event()
        self._activity_idle.set()
        self._close_lock_timeout = CLOSE_LOCK_TIMEOUT
        self._close_drain_timeout = CLOSE_DRAIN_TIMEOUT
        self._close_cancel_timeout = CLOSE_CANCEL_TIMEOUT
        self._close_server_wait_timeout = CLOSE_SERVER_WAIT_TIMEOUT
        self._writer_close_timeout = IO_TIMEOUT
        self._tls_handshake_timeout = IO_TIMEOUT

    def _ensure_db_usable(self) -> None:
        if self._db_failure is not None:
            raise ConfigError("mesh node is unusable after an unconfirmed SQLite rollback")

    def _ensure_db_usable_after_acceptance(self) -> None:
        if self._db_failure is not None:
            raise ConfigError(
                "peer durable acceptance was received, but local outbox state is uncertain after an "
                "unconfirmed SQLite rollback; this mesh node is unusable"
            )

    def _ensure_sync_available(self) -> None:
        self._ensure_db_usable()
        if self._lifecycle_state in {"closing", "closed"}:
            raise ConfigError("mesh node is closing")

    def _rollback_or_poison(self, original: BaseException) -> bool:
        if _rollback_preserving_error(self._db, original):
            return True
        self._db_failure = "rollback state is unconfirmed"
        return False

    async def start(self) -> tuple[str, int]:
        async with self._lifecycle_lock:
            self._ensure_db_usable()
            if self._lifecycle_state != "open":
                raise ConfigError("mesh node is not available to start")
            if self.server is not None:
                raise ConfigError("mesh node is already listening")
            self._lifecycle_state = "starting"
            try:
                server_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                server_tls.load_cert_chain(self.tls_cert, self.tls_key)
                server_tls.load_verify_locations(self.tls_ca)
                server_tls.verify_mode = ssl.CERT_REQUIRED
                self.server = await asyncio.start_server(
                    self._dispatch,
                    self.host,
                    self.port,
                    ssl=server_tls,
                    ssl_handshake_timeout=self._tls_handshake_timeout,
                    limit=MAX_FRAME + 1,
                )
            except BaseException:
                self._lifecycle_state = "open"
                raise
            sock = self.server.sockets[0]
            address = sock.getsockname()
            self.host, self.port = str(address[0]), int(address[1])
            self._lifecycle_state = "listening"
            return self.host, self.port

    async def close(self) -> None:
        try:
            await asyncio.wait_for(self._close_lock.acquire(), timeout=self._close_lock_timeout)
        except TimeoutError:
            raise ConfigError("another mesh close operation is still in progress") from None
        try:
            try:
                await asyncio.wait_for(self._lifecycle_lock.acquire(), timeout=self._close_lock_timeout)
            except TimeoutError:
                raise ConfigError(
                    "mesh listener start is still in progress; local state remains open"
                ) from None
            try:
                if self._lifecycle_state == "closed":
                    return
                self._lifecycle_state = "closing"
                server = self.server
            finally:
                self._lifecycle_lock.release()

            if server is not None:
                server.close()
            try:
                await asyncio.wait_for(self._activity_idle.wait(), timeout=self._close_drain_timeout)
            except TimeoutError:
                tasks = self._operation_tasks | self._handler_tasks
                for task in tasks:
                    task.cancel()
                if tasks:
                    done, pending = await asyncio.wait(tasks, timeout=self._close_cancel_timeout)
                    if pending:
                        raise ConfigError("mesh close timed out; local SQLite state remains open") from None
                    await asyncio.gather(*done, return_exceptions=True)
            if self._operation_tasks or self._handler_tasks:
                raise ConfigError("mesh close could not quiesce active work; local SQLite state remains open")
            if server is not None:
                try:
                    await asyncio.wait_for(server.wait_closed(), timeout=self._close_server_wait_timeout)
                except TimeoutError:
                    raise ConfigError(
                        "mesh listener transports are still closing; local SQLite state remains open"
                    ) from None
            self._db.close()
            async with self._lifecycle_lock:
                if self.server is server:
                    self.server = None
                self._lifecycle_state = "closed"
        finally:
            self._close_lock.release()

    @contextlib.asynccontextmanager
    async def _track_operation(self):
        task = asyncio.current_task()
        if task is None:
            raise ConfigError("mesh operation has no active asyncio task")
        async with self._lifecycle_lock:
            self._ensure_db_usable()
            if self._lifecycle_state in {"closing", "closed"}:
                raise ConfigError("mesh node is closing")
            self._operation_tasks.add(task)
            self._activity_idle.clear()
        try:
            yield
        finally:
            async with self._lifecycle_lock:
                self._operation_tasks.discard(task)
                if not self._operation_tasks and not self._handler_tasks:
                    self._activity_idle.set()

    def _dispatch(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        if self._db_failure is not None or self._lifecycle_state in {"closing", "closed"}:
            writer.close()
            return
        task = asyncio.create_task(self._receive(reader, writer))
        self._handler_tasks.add(task)
        self._activity_idle.clear()
        task.add_done_callback(self._handler_finished)

    def _handler_finished(self, task: asyncio.Task) -> None:
        self._handler_tasks.discard(task)
        if not task.cancelled():
            try:
                if task.exception() is not None:
                    self.handler_failures += 1
            except asyncio.CancelledError:
                pass
        if not self._operation_tasks and not self._handler_tasks:
            self._activity_idle.set()

    def _persist_inbox_message(self, checked: dict[str, Any], sender: str, subject: str) -> None:
        """Persist an authenticated envelope, accepting only an identical duplicate ID."""
        self._ensure_db_usable()
        payload = signing.canonical(checked)
        try:
            self._db.execute("BEGIN IMMEDIATE")
            self._db.execute(
                "INSERT OR IGNORE INTO inbox(id,sender,subject,payload,received) VALUES(?,?,?,?,?)",
                (checked["id"], sender, subject, payload, time.time()),
            )
            existing = self._db.execute(
                "SELECT sender,subject,payload FROM inbox WHERE id=?", (checked["id"],)
            ).fetchone()
            if existing != (sender, subject, payload):
                raise ValidationError("message ID conflicts with different persisted content")
            self._db.commit()
        except BaseException as exc:
            self._rollback_or_poison(exc)
            raise

    def _member_allows(self, identity: str, project: str) -> bool:
        member = self.members.get(identity)
        return member is not None and project in member.projects

    def _migrate_sent_schema(self) -> None:
        """Atomically add peer acceptance state and preserve legacy delivered values."""
        self._db.execute("BEGIN IMMEDIATE")
        try:
            columns = {row[1] for row in self._db.execute("PRAGMA table_info(sent)")}
            if "peer_accepted" not in columns:
                self._db.execute("ALTER TABLE sent ADD COLUMN peer_accepted INTEGER NOT NULL DEFAULT 0")
                if "delivered" in columns:
                    self._db.execute("UPDATE sent SET peer_accepted=CASE WHEN delivered=1 THEN 1 ELSE 0 END")
            elif "delivered" in columns:
                # Recover databases left between ALTER and copy by the earlier non-atomic migration.
                # The old column is kept in sync by current writes, so reconciling is fail-closed.
                self._db.execute(
                    "UPDATE sent SET peer_accepted=CASE WHEN delivered=1 THEN 1 ELSE 0 END "
                    "WHERE peer_accepted != CASE WHEN delivered=1 THEN 1 ELSE 0 END"
                )
            self._db.commit()
            columns = {row[1] for row in self._db.execute("PRAGMA table_info(sent)")}
            self._sent_has_delivered = "delivered" in columns
        except sqlite3.Error as original:
            self._rollback_or_poison(original)
            raise

    def _mark_peer_accepted(self, msg_id: str) -> None:
        self._ensure_db_usable()
        try:
            if self._sent_has_delivered:
                self._db.execute(
                    "UPDATE sent SET peer_accepted=1,delivered=1 WHERE id=? AND peer_accepted=0", (msg_id,)
                )
            else:
                self._db.execute("UPDATE sent SET peer_accepted=1 WHERE id=? AND peer_accepted=0", (msg_id,))
            self._db.commit()
        except sqlite3.Error as original:
            if not self._rollback_or_poison(original):
                original.add_note(
                    "The peer's durable acceptance was received, but local outbox state is uncertain."
                )
                raise
            try:
                row = self._db.execute("SELECT peer_accepted FROM sent WHERE id=?", (msg_id,)).fetchone()
            except sqlite3.Error:
                row = None
            state = "the message remains pending" if row == (0,) else "the local state needs inspection"
            raise ConfigError(
                f"peer confirmed durable acceptance for message {msg_id}, but local outbox status "
                f"could not be committed, so {state}; retry is safe"
            ) from None

    @staticmethod
    def _tls_peer_certificate(writer: asyncio.StreamWriter) -> bytes:
        ssl_object = writer.get_extra_info("ssl_object")
        certificate = ssl_object.getpeercert(binary_form=True) if ssl_object is not None else None
        if not isinstance(certificate, bytes):
            raise ValidationError("TLS peer certificate is unavailable")
        return certificate

    def _check_client_certificate(self, sender: str, writer: asyncio.StreamWriter) -> None:
        member = self.members.get(sender)
        if member is None:
            raise ValidationError("TLS client certificate sender is not a configured member")
        digest = hashlib.sha256(self._tls_peer_certificate(writer)).hexdigest()
        if digest != member.tls_cert_sha256:
            raise ValidationError("TLS client certificate does not match the signed sender")

    def _scope_payload(self, factory: str, recipient: str, subject: str, env: dict[str, Any]) -> bytes:
        return signing.canonical(
            {
                "v": 1,
                "kind": "message",
                "factory": factory,
                "recipient": recipient,
                "subject": subject,
                "envelope": env,
            }
        )

    @_tracked_operation
    async def send(
        self,
        *,
        to: str,
        thread: str,
        type: str,
        body: str,
        refs: list[str] | None = None,
        reply_to: str | None = None,
        project: str | None = None,
    ) -> dict[str, Any]:
        self._ensure_db_usable()
        target = self.members.get(to)
        selected_project = project or self.project
        if target is None or selected_project not in target.projects:
            raise ConfigError("recipient is not a configured member of this project")
        if selected_project != self.project:
            raise ConfigError("node is not configured for this project")
        env = envelope.build(
            sender=self.identity,
            to=to,
            project=selected_project,
            thread=thread,
            type=type,
            body=body,
            refs=refs,
            reply_to=reply_to,
        )
        secret_guard.ensure_clean_parts([body, *env["refs"]], "message")
        subject = envelope.subject(selected_project, thread, self.identity, to)
        env["sig"] = self.signer.sign(signing.message_payload(subject, env))
        frame = {
            "kind": "message",
            "factory": self.factory,
            "to_node": to,
            "subject": subject,
            "envelope": env,
        }
        frame["proof"] = self.signer.sign(self._scope_payload(self.factory, to, subject, env))
        data = signing.canonical(frame)
        if len(data) > MAX_FRAME:
            raise ValidationError("mesh message exceeds the frame limit")
        async with self._send_lock:
            try:
                self._ensure_db_usable()
                self._db.execute("BEGIN IMMEDIATE")
                count = self._sent_count(selected_project, thread)
                check_turn_limit(count, self.max_thread_messages, thread)
                if self._sent_has_delivered:
                    self._db.execute(
                        "INSERT INTO sent(id,project,thread,payload,peer_accepted,delivered) "
                        "VALUES(?,?,?,?,0,0)",
                        (env["id"], selected_project, thread, data),
                    )
                else:
                    self._db.execute(
                        "INSERT INTO sent(id,project,thread,payload,peer_accepted) VALUES(?,?,?,?,0)",
                        (env["id"], selected_project, thread, data),
                    )
                self._db.commit()
            except BaseException as exc:
                self._rollback_or_poison(exc)
                raise
            await self._exchange(target, data)
            self._ensure_db_usable_after_acceptance()
            self._mark_peer_accepted(env["id"])
        return env

    def _sent_count(self, project: str, thread: str) -> int:
        rows = self._db.execute(
            "SELECT id,payload FROM sent WHERE project=? AND thread=? ORDER BY id", (project, thread)
        ).fetchall()
        count = 0
        for msg_id, raw in rows:
            if self._check_sent(msg_id, raw, project, thread) is not None:
                count += 1
        return count

    def _check_sent(self, msg_id: str, raw: bytes, project: str, thread: str) -> dict[str, Any] | None:
        def check_sent(msg_id=msg_id, raw=raw) -> dict[str, Any]:
            frame = envelope.loads_strict(bytes(raw))
            if (
                not isinstance(frame, dict)
                or frame.get("kind") != "message"
                or frame.get("factory") != self.factory
                or not isinstance(frame.get("subject"), str)
                or not isinstance(frame.get("envelope"), dict)
            ):
                raise ValidationError("invalid stored outgoing message")
            env = frame["envelope"]
            sender, recipient = env.get("from"), env.get("to")
            if (
                env.get("id") != msg_id
                or sender != self.identity
                or frame.get("to_node") != recipient
                or env.get("project") != project
                or env.get("thread") != thread
                or not self.trust.verify(
                    sender,
                    self._scope_payload(self.factory, recipient, frame["subject"], env),
                    frame.get("proof"),
                )
            ):
                raise ValidationError("outgoing message metadata or scope is invalid")
            checked = self._guard_peer._check_msg(signing.canonical(env), frame["subject"], fresh=False)
            if checked is None:
                raise ValidationError("outgoing message signature is invalid")
            return frame

        return self._guard_peer._guard(check_sent)

    @_tracked_operation
    async def retry_outbox(self) -> dict[str, int]:
        """Retry pending signed messages with the same ID and continue after an offline peer."""
        self._ensure_db_usable()
        rows = self._db.execute(
            "SELECT id,project,thread,payload FROM sent WHERE peer_accepted=0 ORDER BY rowid"
        ).fetchall()
        accepted = 0
        pending = 0
        for msg_id, project, thread, raw in rows:
            frame = self._check_sent(msg_id, raw, project, thread)
            if frame is None:
                continue
            recipient = frame["envelope"]["to"]
            target = self.members.get(recipient)
            if target is None or not self._member_allows(recipient, project):
                pending += 1
                continue
            try:
                await self._exchange(target, bytes(raw))
            except ConfigError:
                self._ensure_db_usable()
                pending += 1
                continue
            self._ensure_db_usable_after_acceptance()
            self._mark_peer_accepted(msg_id)
            accepted += 1
        return {"peer_accepted": accepted, "pending": pending}

    def outbox(self) -> list[dict[str, Any]]:
        self._ensure_sync_available()
        rows = self._db.execute(
            "SELECT id,project,thread,payload,peer_accepted FROM sent ORDER BY rowid"
        ).fetchall()
        result = []
        for msg_id, project, thread, raw, accepted in rows:
            frame = self._check_sent(msg_id, raw, project, thread)
            if frame is None:
                continue
            recipient = frame["envelope"]["to"]
            authorized = self._member_allows(recipient, project)
            result.append(
                {
                    "id": msg_id,
                    "to": recipient,
                    "project": project,
                    "thread": thread,
                    "status": (
                        "peer-accepted"
                        if accepted
                        else "pending-peer"
                        if authorized
                        else "blocked-membership"
                    ),
                    "agent_read": "unknown",
                }
            )
        return result

    async def _receive(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        durably_accepted = False
        try:
            self._ensure_db_usable()
            data = await asyncio.wait_for(reader.readline(), timeout=IO_TIMEOUT)
            self._ensure_db_usable()
            if not data or len(data) > MAX_FRAME or not data.endswith(b"\n"):
                raise ValidationError("invalid frame length")
            frame = envelope.loads_strict(data[:-1])
            if not isinstance(frame, dict) or frame.get("kind") not in ("message", "context"):
                raise ValidationError("invalid frame")
            if frame["kind"] == "context":
                transport_sender = frame.get("sender")
            else:
                env = frame.get("envelope")
                transport_sender = env.get("from") if isinstance(env, dict) else None
            if not isinstance(transport_sender, str):
                raise ValidationError("mesh frame has no transport identity")
            self._check_client_certificate(transport_sender, writer)
            if frame["kind"] == "context":
                self._receive_context(frame)
                durably_accepted = True
                writer.write(b'{"accepted":true}\n')
                await writer.drain()
                return
            if set(frame) != {"kind", "factory", "to_node", "subject", "envelope", "proof"}:
                raise ValidationError("invalid frame")
            sender = frame["envelope"].get("from") if isinstance(frame["envelope"], dict) else None
            env = frame["envelope"]
            if (
                frame["factory"] != self.factory
                or frame["to_node"] != self.identity
                or not isinstance(sender, str)
                or env.get("to") != self.identity
                or env.get("project") != self.project
                or not self._member_allows(sender, self.project)
                or not self.trust.verify(
                    sender,
                    self._scope_payload(frame["factory"], self.identity, frame["subject"], env),
                    frame["proof"],
                )
            ):
                raise ValidationError("frame is outside local membership or authentication policy")
            checked = self._guard_peer._check_msg(signing.canonical(env), frame["subject"], fresh=True)
            if checked is None:
                raise ValidationError("message verification failed")
            self._persist_inbox_message(checked, sender, frame["subject"])
            durably_accepted = True
            writer.write(b'{"accepted":true}\n')
            await writer.drain()
        except (sqlite3.Error, ConfigError) as original:
            if self._db_failure is None:
                self._rollback_or_poison(original)
            raise  # local storage and trust configuration faults are not counted as hostile items
        except Exception:  # noqa: BLE001 - hostile network input is counted and never escapes the reader
            if self._db_failure is not None:
                raise
            if not durably_accepted:
                self.rejected += 1
                with contextlib.suppress(Exception):
                    writer.write(b'{"accepted":false}\n')
                    await writer.drain()
        finally:
            writer.close()
            with __import__("contextlib").suppress(Exception):
                await asyncio.wait_for(writer.wait_closed(), timeout=self._writer_close_timeout)

    def inbox(self, limit: int = 50) -> list[dict[str, Any]]:
        self._ensure_sync_available()
        if not 1 <= limit <= 500:
            raise ConfigError("mesh inbox limit must be between 1 and 500")
        rows = self._db.execute(
            "SELECT id, sender, subject, payload FROM inbox WHERE acked=0 ORDER BY received, id LIMIT ?",
            (limit,),
        ).fetchall()
        out = []
        for msg_id, sender, subject, raw in rows:

            def check_item(msg_id=msg_id, sender=sender, subject=subject, raw=raw) -> dict[str, Any] | None:
                data = bytes(raw)
                env = envelope.loads_strict(data)
                if (
                    not isinstance(env, dict)
                    or env.get("id") != msg_id
                    or env.get("from") != sender
                    or env.get("to") != self.identity
                    or env.get("project") != self.project
                    or not self._member_allows(sender, self.project)
                ):
                    raise ValidationError("invalid stored item")
                return self._guard_peer._check_msg(signing.canonical(env), subject, fresh=False)

            value = self._guard_peer._guard(check_item)
            if value is not None:
                out.append(value)
        return out

    def ack(self, msg_id: str) -> bool:
        self._ensure_sync_available()
        try:
            cur = self._db.execute("UPDATE inbox SET acked=1 WHERE id=? AND acked=0", (msg_id,))
            self._db.commit()
        except BaseException as exc:
            self._rollback_or_poison(exc)
            raise
        return cur.rowcount == 1

    def rejected_summary(self) -> str | None:
        return self._guard_peer.rejected_summary()

    def _receive_context(self, frame: dict[str, Any]) -> None:
        self._ensure_db_usable()
        required = {
            "kind",
            "factory",
            "to_node",
            "project",
            "key",
            "sender",
            "author",
            "ts",
            "value",
            "sig",
            "proof",
        }
        if set(frame) != required:
            raise ValidationError("invalid context frame")

        def check_item() -> bool:
            author, sender = frame["author"], frame["sender"]
            project, key, ts = frame["project"], frame["key"], frame["ts"]
            if (
                frame["factory"] != self.factory
                or frame["to_node"] != self.identity
                or project != self.project
                or not isinstance(author, str)
                or not self._member_allows(author, project)
                or not isinstance(sender, str)
                or not self._member_allows(sender, project)
                or not isinstance(key, str)
                or not key.isascii()
                or not key.replace("-", "").replace("_", "").isalnum()
                or len(key) > 64
                or not key.startswith(f"{author}-")
                or not isinstance(ts, str)
                or not envelope.TS_RE.fullmatch(ts)
                or not isinstance(frame["value"], (dict, list, str, int, float, bool, type(None)))
            ):
                raise ValidationError("context item is outside local membership or schema")
            when = datetime.fromisoformat(ts.replace("Z", "+00:00"))
            age = (datetime.now(UTC) - when).total_seconds()
            if age < -600:
                raise ValidationError("context item is from the future")
            payload = signing.doc_payload(
                f"CPEER_CTX:{self.factory}", f"{project}.{key}", author, ts, frame["value"]
            )
            value_data = _context_bytes(frame["value"])
            secret_guard.ensure_clean(value_data.decode("utf-8"), "context")
            if not self.trust.verify(author, payload, frame["sig"]):
                raise ValidationError("context signature is invalid")
            scope = {k: v for k, v in frame.items() if k != "proof"}
            if not self.trust.verify(sender, signing.canonical(scope), frame["proof"]):
                raise ValidationError("context frame authentication failed")
            try:
                self._db.execute(
                    "INSERT OR IGNORE INTO context(id,project,key,author,ts,value,sig) VALUES(?,?,?,?,?,?,?)",
                    (
                        _context_entry_id(self.factory, project, key, author, ts, frame["value"]),
                        project,
                        key,
                        author,
                        ts,
                        value_data,
                        frame["sig"],
                    ),
                )
                self._db.commit()
            except BaseException as exc:
                self._rollback_or_poison(exc)
                raise
            return True

        if self._guard_peer._guard(check_item) is None:
            self._ensure_db_usable()
            raise ValidationError("context verification failed")

    @_tracked_operation
    async def put_context(self, *, to: str, key: str, value: Any) -> dict[str, Any]:
        self._ensure_db_usable()
        target = self.members.get(to)
        if target is None or self.project not in target.projects:
            raise ConfigError("recipient is not a configured member of this project")
        if (
            not isinstance(key, str)
            or not key.isascii()
            or not key.replace("-", "").replace("_", "").isalnum()
            or len(key) > 64
            or not key.startswith(f"{self.identity}-")
        ):
            raise ConfigError(
                f"context key must start with '{self.identity}-' and contain at most "
                "64 ASCII token characters"
            )
        data = _context_bytes(value)
        if len(data) > 64 * 1024:
            raise ConfigError("context value exceeds 64 KiB")
        secret_guard.ensure_clean(data.decode("utf-8"), "context")
        ts = envelope.utc_now()
        payload = signing.doc_payload(
            f"CPEER_CTX:{self.factory}", f"{self.project}.{key}", self.identity, ts, value
        )
        sig = self.signer.sign(payload)
        frame = {
            "kind": "context",
            "factory": self.factory,
            "to_node": to,
            "project": self.project,
            "key": key,
            "sender": self.identity,
            "author": self.identity,
            "ts": ts,
            "value": value,
            "sig": sig,
        }
        frame["proof"] = self.signer.sign(signing.canonical(frame))
        try:
            self._db.execute(
                "INSERT OR IGNORE INTO context(id,project,key,author,ts,value,sig) VALUES(?,?,?,?,?,?,?)",
                (
                    _context_entry_id(self.factory, self.project, key, self.identity, ts, value),
                    self.project,
                    key,
                    self.identity,
                    ts,
                    data,
                    sig,
                ),
            )
            self._db.commit()
        except BaseException as exc:
            self._rollback_or_poison(exc)
            raise
        result = await self._send_context_frame(to, frame)
        self._ensure_db_usable()
        return result

    async def _send_context_frame(self, to: str, frame: dict[str, Any]) -> dict[str, Any]:
        self._ensure_db_usable()
        target = self.members.get(to)
        if target is None or frame["project"] not in target.projects:
            raise ConfigError("recipient is not a configured member of this project")
        frame = {**frame, "to_node": to, "sender": self.identity}
        frame.pop("proof", None)
        frame["proof"] = self.signer.sign(signing.canonical(frame))
        packet = signing.canonical(frame)
        if len(packet) > MAX_FRAME:
            raise ConfigError("context frame exceeds the mesh frame limit")
        await self._exchange(target, packet)
        return {
            "project": frame["project"],
            "key": frame["key"],
            "author": frame["author"],
            "ts": frame["ts"],
            "value": frame["value"],
        }

    async def _exchange(self, target: Member, packet: bytes) -> None:
        self._ensure_db_usable()
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(
                    target.host,
                    target.port,
                    ssl=self._client_tls(),
                    server_hostname=target.host,
                ),
                timeout=IO_TIMEOUT,
            )
            try:
                self._ensure_db_usable()
                try:
                    certificate = self._tls_peer_certificate(writer)
                except ValidationError:
                    raise ConfigError("peer TLS certificate is unavailable") from None
                if hashlib.sha256(certificate).hexdigest() != target.tls_cert_sha256:
                    raise ConfigError("peer TLS certificate does not match its configured identity")
                self._ensure_db_usable()
                writer.write(packet + b"\n")
                await asyncio.wait_for(writer.drain(), timeout=IO_TIMEOUT)
                if await asyncio.wait_for(reader.readline(), timeout=IO_TIMEOUT) != b'{"accepted":true}\n':
                    raise ConfigError("peer refused the direct mesh item")
            finally:
                writer.close()
                with contextlib.suppress(Exception):
                    await asyncio.wait_for(writer.wait_closed(), timeout=self._writer_close_timeout)
        except ConfigError:
            raise
        except (OSError, TimeoutError, ssl.SSLError) as exc:
            raise ConfigError(f"mesh connection failed ({type(exc).__name__})") from None

    @_tracked_operation
    async def sync_context(self, to: str) -> int:
        """Relay locally held signed context entries to a configured peer, preserving author proofs."""
        self._ensure_db_usable()
        rows = self._db.execute(
            "SELECT project,key,author,ts,value,sig FROM context WHERE project=? ORDER BY ts,author,key",
            (self.project,),
        ).fetchall()
        synced = 0
        for project, key, author, ts, raw, sig in rows:

            def check_stored(project=project, key=key, author=author, ts=ts, raw=raw, sig=sig) -> Any | None:
                value = envelope.loads_strict(bytes(raw))
                encoded = _context_bytes(value)
                if (
                    project != self.project
                    or not isinstance(key, str)
                    or not key.isascii()
                    or not key.replace("-", "").replace("_", "").isalnum()
                    or not key.startswith(f"{author}-")
                    or not isinstance(ts, str)
                    or not envelope.TS_RE.fullmatch(ts)
                    or (datetime.now(UTC) - datetime.fromisoformat(ts.replace("Z", "+00:00"))).total_seconds()
                    < -600
                ):
                    raise ValidationError("stored context metadata is invalid")
                secret_guard.ensure_clean(encoded.decode("utf-8"), "context")
                if author != self.identity and not self._member_allows(author, project):
                    raise ValidationError("stored context author is outside local membership")
                payload = signing.doc_payload(
                    f"CPEER_CTX:{self.factory}", f"{project}.{key}", author, ts, value
                )
                if not self.trust.verify(author, payload, sig):
                    raise ValidationError("stored context signature is invalid")
                return {"value": value}

            checked = self._guard_peer._guard(check_stored)
            if checked is None:
                continue
            value = checked["value"]
            frame = {
                "kind": "context",
                "factory": self.factory,
                "to_node": to,
                "project": project,
                "key": key,
                "sender": self.identity,
                "author": author,
                "ts": ts,
                "value": value,
                "sig": sig,
            }
            await self._send_context_frame(to, frame)
            self._ensure_db_usable()
            synced += 1
        return synced

    def _client_tls(self) -> ssl.SSLContext:
        ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=self.tls_ca)
        ctx.load_cert_chain(self.tls_cert, self.tls_key)
        return ctx

    def context(self) -> dict[str, dict[str, Any]]:
        self._ensure_sync_available()
        rows = self._db.execute(
            "SELECT id, project, key, author, ts, value, sig FROM context "
            "WHERE project=? ORDER BY ts, author, id",
            (self.project,),
        ).fetchall()
        latest: dict[str, dict[str, Any]] = {}
        for row in rows:
            item_id, project, key, author, ts, raw, sig = row

            def check_context(
                item_id=item_id, project=project, key=key, author=author, ts=ts, raw=raw, sig=sig
            ) -> dict[str, Any] | None:
                value = envelope.loads_strict(bytes(raw))
                encoded = _context_bytes(value)
                if (
                    project != self.project
                    or not isinstance(key, str)
                    or not key.isascii()
                    or not key.replace("-", "").replace("_", "").isalnum()
                    or not key.startswith(f"{author}-")
                    or not isinstance(ts, str)
                    or not envelope.TS_RE.fullmatch(ts)
                    or (datetime.now(UTC) - datetime.fromisoformat(ts.replace("Z", "+00:00"))).total_seconds()
                    < -600
                    or (author != self.identity and not self._member_allows(author, project))
                ):
                    raise ValidationError("stored context metadata is invalid")
                secret_guard.ensure_clean(encoded.decode("utf-8"), "context")
                payload = signing.doc_payload(
                    f"CPEER_CTX:{self.factory}", f"{project}.{key}", author, ts, value
                )
                if not self.trust.verify(author, payload, sig):
                    raise ValidationError("invalid stored context signature")
                return {
                    "project": project,
                    "key": key,
                    "author": author,
                    "ts": ts,
                    "value": value,
                    "id": item_id,
                }

            checked = self._guard_peer._guard(check_context)
            if checked is not None:
                prior = latest.get(key)
                if prior is None or (checked["ts"], checked["author"], checked["id"]) > (
                    prior["ts"],
                    prior["author"],
                    prior["id"],
                ):
                    latest[key] = checked
        return latest


def from_config(cfg: Config) -> MeshNode:
    """Load a public mesh manifest and the existing locally protected signing key."""
    if not cfg.mesh_config:
        raise ConfigError("mesh is not configured (set mesh_config in the local config)")
    if not cfg.agent:
        raise ConfigError("mesh requires a configured agent identity")
    credentials, _ = load_credentials(cfg.credentials)
    if not credentials.signing_key:
        raise ConfigError("mesh requires the Ed25519 signing key in the local credentials file")
    path = Path(cfg.mesh_config).expanduser()
    try:
        manifest = tomllib.loads(path.read_text("utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise ConfigError(f"mesh manifest cannot be read or is invalid ({type(exc).__name__})") from None
    allowed = {"factory", "project", "host", "port", "members", "tls_ca", "tls_cert", "tls_key"}
    if not isinstance(manifest, dict) or set(manifest) != allowed:
        raise ConfigError(
            "mesh manifest must define factory, project, host, port, members and TLS file paths"
        )
    members_raw = manifest["members"]
    if not isinstance(members_raw, dict):
        raise ConfigError("mesh manifest members must be a table")
    members: dict[str, Member] = {}
    for identity, item in members_raw.items():
        if not isinstance(item, dict) or set(item) != {"host", "port", "projects", "tls_cert_sha256"}:
            raise ConfigError("each mesh member must define host, port, projects and tls_cert_sha256")
        if (
            not isinstance(item["host"], str)
            or not item["host"]
            or not isinstance(item["port"], int)
            or isinstance(item["port"], bool)
            or not 1 <= item["port"] <= 65535
            or not isinstance(item["projects"], list)
            or not all(isinstance(p, str) for p in item["projects"])
            or not isinstance(item["tls_cert_sha256"], str)
            or not re.fullmatch(r"[0-9a-f]{64}", item["tls_cert_sha256"])
        ):
            raise ConfigError("mesh member endpoint, project list or TLS certificate pin is invalid")
        members[envelope.check_agent(identity)] = Member(
            item["host"],
            item["port"],
            frozenset(envelope.check_token(p, "project") for p in item["projects"]),
            item["tls_cert_sha256"],
        )
    if any(
        not isinstance(manifest[key], str) or not manifest[key] for key in ("tls_ca", "tls_cert", "tls_key")
    ):
        raise ConfigError("mesh TLS file paths must be non-empty strings")
    paths = {key: str((path.parent / manifest[key]).resolve()) for key in ("tls_ca", "tls_cert", "tls_key")}
    port = manifest["port"]
    if not isinstance(port, int) or isinstance(port, bool) or not 0 <= port <= 65535:
        raise ConfigError("mesh manifest port must be between 0 and 65535")
    if not isinstance(manifest["host"], str) or not manifest["host"]:
        raise ConfigError("mesh manifest host is invalid")
    return MeshNode(
        factory=manifest["factory"],
        identity=cfg.agent,
        project=manifest["project"],
        host=manifest["host"],
        port=port,
        members=members,
        signer=signing.Signer.from_seed(cfg.agent, credentials.signing_key),
        trusted_keys=cfg.trusted_keys_path(),
        tls_ca=paths["tls_ca"],
        tls_cert=paths["tls_cert"],
        tls_key=paths["tls_key"],
        store=default_state_dir() / "mesh" / f"{cfg.agent}.sqlite3",
        max_thread_messages=cfg.max_thread_messages,
    )
