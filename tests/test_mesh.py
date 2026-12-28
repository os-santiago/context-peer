"""Direct peer mesh MVP: configured membership, signed exchange, isolation and hostile frames."""

from __future__ import annotations

import asyncio
import hashlib
import json
import socket
import sqlite3
import ssl
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier

import pytest

from context_peer import cli, envelope, signing
from context_peer.config import Config
from context_peer.errors import ConfigError, SecretDetectedError, TurnLimitError, ValidationError
from context_peer.mesh import Member, MeshNode, from_config
from tests.pki import CA, write


def tls_material(tmp_path, ca, identity):
    cert, key = ca.issue(identity, client=None, ips=("127.0.0.1",))
    return write(tmp_path / f"{identity}.pem", cert), write(tmp_path / f"{identity}.key", key, 0o600)


def tls_fingerprint(cert_path):
    der = ssl.PEM_cert_to_DER_cert(Path(cert_path).read_text("ascii"))
    return hashlib.sha256(der).hexdigest()


def member(host, port, cert_path, projects=frozenset({"factory"})):
    return Member(host, port, projects, tls_fingerprint(cert_path))


def node(tmp_path, identity, signer, trusted, members, ca_path, cert, key, port=0):
    return MeshNode(
        factory="skydive",
        identity=identity,
        project="factory",
        host="127.0.0.1",
        port=port,
        members=members,
        signer=signer,
        trusted_keys=str(trusted),
        tls_ca=str(ca_path),
        tls_cert=cert,
        tls_key=key,
        store=tmp_path / f"{identity}.sqlite3",
    )


def local_node_without_network(tmp_path):
    signer, _ = signing.Signer.generate("codex")
    ca = CA()
    ca_path = write(tmp_path / "factory-ca.pem", ca.pem)
    cert, key = tls_material(tmp_path, ca, "codex")
    trusted = tmp_path / "trusted.toml"
    signing.write_trusted_keys(trusted, {"codex": signer.public_key_line()})
    return node(tmp_path, "codex", signer, trusted, {}, ca_path, cert, key)


def test_mesh_send_cli_passes_task_references_and_reply_id(monkeypatch, capsys):
    captured = {}

    class FakeNode:
        handler_failures = 0

        async def send(self, **kwargs):
            captured.update(kwargs)
            return {
                "id": "00000000-0000-0000-0000-000000000042",
                "to": kwargs["to"],
                "project": kwargs["project"],
            }

        def rejected_summary(self):
            return None

        async def close(self):
            captured["closed"] = True

    fake = FakeNode()
    monkeypatch.setattr("context_peer.mesh.from_config", lambda _cfg: fake)
    args = cli.build_parser().parse_args(
        [
            "mesh",
            "send",
            "--to",
            "codex",
            "--thread",
            "task-42",
            "--type",
            "review-request",
            "--project",
            "factory",
            "--ref",
            "issue:42",
            "--ref",
            "commit:synthetic-abc123",
            "--reply-to",
            "00000000-0000-0000-0000-000000000041",
            "Review synthetic change 42",
        ]
    )

    assert cli.cmd_mesh(args, Config(agent="skydive")) == 0
    assert captured == {
        "to": "codex",
        "thread": "task-42",
        "type": "review-request",
        "body": "Review synthetic change 42",
        "refs": ["issue:42", "commit:synthetic-abc123"],
        "reply_to": "00000000-0000-0000-0000-000000000041",
        "project": "factory",
        "closed": True,
    }
    assert "sent 00000000-0000-0000-0000-000000000042" in capsys.readouterr().out


@pytest.mark.asyncio
async def test_put_context_commits_before_transport_callback(tmp_path):
    receiver = local_node_without_network(tmp_path)
    receiver.members["skydive"] = Member("127.0.0.1", 7442, frozenset({"factory"}), "0" * 64)
    observed = []

    async def fake_send_context(to, frame):
        assert not receiver._db.in_transaction
        independent = sqlite3.connect(receiver.store)
        try:
            row = independent.execute(
                "SELECT project,key,author,ts,value,sig FROM context WHERE key=?", (frame["key"],)
            ).fetchone()
        finally:
            independent.close()
        observed.append((to, row))
        assert row is not None
        assert row[:3] == ("factory", frame["key"], "codex")
        return {"to": to, "key": frame["key"]}

    receiver._send_context_frame = fake_send_context
    try:
        result = await receiver.put_context(to="skydive", key="codex-committed-first", value="synthetic")
        assert result == {"to": "skydive", "key": "codex-committed-first"}
        assert observed and observed[0][1] is not None
    finally:
        await receiver.close()


class FaultingSqliteConnection:
    def __init__(self, connection, *, commit_failure=None, fail_rollback=False):
        self.connection = connection
        self.commit_failure = commit_failure
        self.fail_rollback = fail_rollback
        self.rollback_calls = 0

    @property
    def in_transaction(self):
        return self.connection.in_transaction

    def execute(self, *args, **kwargs):
        return self.connection.execute(*args, **kwargs)

    def commit(self):
        if self.commit_failure == "before":
            raise sqlite3.OperationalError("synthetic commit failure before delegate")
        self.connection.commit()
        if self.commit_failure == "after":
            raise sqlite3.OperationalError("synthetic commit failure after delegate")

    def rollback(self):
        self.rollback_calls += 1
        if self.fail_rollback:
            raise sqlite3.OperationalError("synthetic rollback failure")
        self.connection.rollback()

    def __getattr__(self, name):
        return getattr(self.connection, name)


def unused_local_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@pytest.mark.asyncio
async def test_configured_nodes_join_and_exchange_signed_messages(tmp_path, monkeypatch):
    a, _ = signing.Signer.generate("skydive")
    b, _ = signing.Signer.generate("codex")
    c, _ = signing.Signer.generate("aider")
    ca = CA()
    ca_path = write(tmp_path / "factory-ca.pem", ca.pem)
    a_cert, a_key = tls_material(tmp_path, ca, "skydive")
    b_cert, b_key = tls_material(tmp_path, ca, "codex")
    c_cert, c_key = tls_material(tmp_path, ca, "aider")
    trusted_a, trusted_b, trusted_c = (tmp_path / f"{name}-trusted.toml" for name in ("a", "b", "c"))
    pins = {"codex": b.public_key_line(), "skydive": a.public_key_line(), "aider": c.public_key_line()}
    for path in (trusted_a, trusted_b, trusted_c):
        signing.write_trusted_keys(path, pins)
    left = node(
        tmp_path,
        "skydive",
        a,
        trusted_a,
        {
            "codex": member("127.0.0.1", 0, b_cert),
            "aider": member("127.0.0.1", 0, c_cert),
        },
        ca_path,
        a_cert,
        a_key,
    )
    right = node(
        tmp_path,
        "codex",
        b,
        trusted_b,
        {
            "skydive": member("127.0.0.1", 0, a_cert),
            "aider": member("127.0.0.1", 0, c_cert),
        },
        ca_path,
        b_cert,
        b_key,
    )
    joining = node(
        tmp_path,
        "aider",
        c,
        trusted_c,
        {
            "skydive": member("127.0.0.1", 0, a_cert),
            "codex": member("127.0.0.1", 0, b_cert),
        },
        ca_path,
        c_cert,
        c_key,
    )
    left.max_thread_messages = 1
    try:
        host, port = await right.start()
        left.members["codex"] = member(host, port, b_cert)
        left_host, left_port = await left.start()
        right.members["skydive"] = member(left_host, left_port, a_cert)
        fail_once = [True]

        def fail_local_mark_once():
            should_fail = fail_once[0]
            fail_once[0] = False
            return int(should_fail)

        left._db.create_function("fail_local_mark_once", 0, fail_local_mark_once)
        left._db.executescript(
            "CREATE TRIGGER simulated_delivery_mark_failure BEFORE UPDATE OF peer_accepted ON sent "
            "WHEN fail_local_mark_once() BEGIN SELECT RAISE(ABORT, 'synthetic local failure'); END;"
        )
        with pytest.raises(ConfigError, match="peer confirmed durable acceptance"):
            await left.send(to="codex", thread="mesh-smoke", type="note", body="hello from Skydive")
        assert left._db.execute("SELECT peer_accepted FROM sent").fetchone() == (0,)
        assert not left._db.in_transaction
        assert len(right.inbox()) == 1  # remote accepted before local delivery marking failed
        # The one-shot SQLite fault is consumed. Retry succeeds without manual transaction cleanup.
        assert await left.retry_outbox() == {"peer_accepted": 1, "pending": 0}
        assert left.outbox()[0]["status"] == "peer-accepted"
        assert left.outbox()[0]["agent_read"] == "unknown"
        received = right.inbox()
        assert len(received) == 1  # retry used the same signed ID and was deduplicated
        assert received[0]["from"] == "skydive" and received[0]["body"] == "hello from Skydive"
        assert right.ack(received[0]["id"])
        assert right.inbox() == []
        with pytest.raises(TurnLimitError):
            await left.send(to="codex", thread="mesh-smoke", type="note", body="turn limit")
        await left.put_context(to="codex", key="skydive-plan", value={"issue": 17, "status": "active"})
        with pytest.raises(SecretDetectedError):
            await left.put_context(to="codex", key="skydive-secret-test", value="ghp_" + "A" * 36)
        await right.put_context(to="skydive", key="codex-decision", value="use one project context")
        assert left.context()["codex-decision"]["value"] == "use one project context"
        assert right.context()["skydive-plan"]["value"] == {"issue": 17, "status": "active"}
        same_ts = envelope.utc_now()
        monkeypatch.setattr(envelope, "utc_now", lambda: same_ts)
        await left.put_context(to="codex", key="skydive-race", value="first")
        await left.put_context(to="codex", key="skydive-race", value="second")
        assert left._db.execute("SELECT COUNT(*) FROM context WHERE key='skydive-race'").fetchone() == (2,)
        assert right._db.execute("SELECT COUNT(*) FROM context WHERE key='skydive-race'").fetchone() == (2,)
        assert left.context()["skydive-race"] == right.context()["skydive-race"]
        join_host, join_port = await joining.start()
        left.members["aider"] = member(join_host, join_port, c_cert)
        right.members["aider"] = member(join_host, join_port, c_cert)
        assert await left.sync_context("aider") == 4
        assert set(joining.context()) == {"skydive-plan", "codex-decision", "skydive-race"}
    finally:
        await left.close()
        await right.close()
        await joining.close()


@pytest.mark.asyncio
async def test_project_isolation_rejects_out_of_scope_send(tmp_path):
    a, _ = signing.Signer.generate("skydive")
    b, _ = signing.Signer.generate("codex")
    ca = CA()
    ca_path = write(tmp_path / "factory-ca.pem", ca.pem)
    a_cert, a_key = tls_material(tmp_path, ca, "skydive")
    b_cert, b_key = tls_material(tmp_path, ca, "codex")
    ta, tb = tmp_path / "a.toml", tmp_path / "b.toml"
    signing.write_trusted_keys(ta, {"codex": b.public_key_line(), "skydive": a.public_key_line()})
    signing.write_trusted_keys(tb, {"codex": b.public_key_line(), "skydive": a.public_key_line()})
    left = node(
        tmp_path,
        "skydive",
        a,
        ta,
        {"codex": member("127.0.0.1", 1, b_cert, frozenset({"other"}))},
        ca_path,
        a_cert,
        a_key,
    )
    try:
        with pytest.raises(ConfigError, match="configured member"):
            await left.send(to="codex", thread="isolated", type="note", body="blocked")
    finally:
        await left.close()


@pytest.mark.asyncio
async def test_separate_node_instances_serialize_the_last_turn_in_shared_sqlite(tmp_path):
    a, _ = signing.Signer.generate("skydive")
    b, _ = signing.Signer.generate("codex")
    ca = CA()
    ca_path = write(tmp_path / "factory-ca.pem", ca.pem)
    a_cert, a_key = tls_material(tmp_path, ca, "skydive")
    b_cert, b_key = tls_material(tmp_path, ca, "codex")
    trusted_a, trusted_b = tmp_path / "a-trusted.toml", tmp_path / "b-trusted.toml"
    pins = {"skydive": a.public_key_line(), "codex": b.public_key_line()}
    signing.write_trusted_keys(trusted_a, pins)
    signing.write_trusted_keys(trusted_b, pins)
    right = node(
        tmp_path,
        "codex",
        b,
        trusted_b,
        {"skydive": member("127.0.0.1", 0, a_cert)},
        ca_path,
        b_cert,
        b_key,
    )
    host, port = await right.start()
    members = {"codex": member(host, port, b_cert)}
    left_one = node(tmp_path, "skydive", a, trusted_a, members, ca_path, a_cert, a_key)
    left_two = node(tmp_path, "skydive", a, trusted_a, members, ca_path, a_cert, a_key)
    left_one.max_thread_messages = left_two.max_thread_messages = 1

    async def attempt(peer, body):
        try:
            return await peer.send(to="codex", thread="race", type="note", body=body)
        except TurnLimitError as exc:
            return exc

    try:
        results = await asyncio.gather(attempt(left_one, "one"), attempt(left_two, "two"))
        assert sum(isinstance(result, TurnLimitError) for result in results) == 1
        assert sum(isinstance(result, dict) for result in results) == 1
        assert len(right.inbox()) == 1
    finally:
        await left_one.close()
        await left_two.close()
        await right.close()


@pytest.mark.asyncio
async def test_lost_reply_survives_sender_restart_and_retries_identical_frame(tmp_path):
    a, _ = signing.Signer.generate("skydive")
    b, _ = signing.Signer.generate("codex")
    ca = CA()
    ca_path = write(tmp_path / "factory-ca.pem", ca.pem)
    a_cert, a_key = tls_material(tmp_path, ca, "skydive")
    b_cert, b_key = tls_material(tmp_path, ca, "codex")
    trusted = tmp_path / "trusted.toml"
    signing.write_trusted_keys(trusted, {"skydive": a.public_key_line(), "codex": b.public_key_line()})
    receiver = node(
        tmp_path,
        "codex",
        b,
        trusted,
        {"skydive": member("127.0.0.1", 0, a_cert)},
        ca_path,
        b_cert,
        b_key,
    )
    host, port = await receiver.start()
    members = {"codex": member(host, port, b_cert)}
    sender = node(tmp_path, "skydive", a, trusted, members, ca_path, a_cert, a_key)
    real_exchange = sender._exchange

    async def lose_response(target, packet):
        await real_exchange(target, packet)
        raise ConfigError("synthetic lost response")

    sender._exchange = lose_response
    try:
        with pytest.raises(ConfigError, match="synthetic lost response"):
            await sender.send(to="codex", thread="reconnect", type="note", body="persist first")
        msg_id, original = sender._db.execute("SELECT id,payload FROM sent").fetchone()
        assert sender.outbox()[0]["status"] == "pending-peer"
        assert [m["id"] for m in receiver.inbox()] == [msg_id]
        assert receiver.ack(msg_id)
        assert receiver.inbox() == []
        persisted_after_ack = receiver._db.execute(
            "SELECT sender,subject,payload,received,acked FROM inbox WHERE id=?", (msg_id,)
        ).fetchone()
        assert persisted_after_ack is not None and persisted_after_ack[-1] == 1
        await sender.close()

        sender = node(tmp_path, "skydive", a, trusted, members, ca_path, a_cert, a_key)
        resent = []
        real_exchange = sender._exchange

        async def capture_retry(target, packet):
            resent.append(packet)
            await real_exchange(target, packet)

        sender._exchange = capture_retry
        assert await sender.retry_outbox() == {"peer_accepted": 1, "pending": 0}
        assert resent == [original]
        assert envelope.loads_strict(original)["envelope"]["id"] == msg_id
        assert receiver.inbox() == []  # a late duplicate cannot resurrect an acknowledged message
        assert (
            receiver._db.execute(
                "SELECT sender,subject,payload,received,acked FROM inbox WHERE id=?", (msg_id,)
            ).fetchone()
            == persisted_after_ack
        )
        assert sender.outbox()[0]["agent_read"] == "unknown"
    finally:
        await sender.close()
        await receiver.close()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("variant", "second_identity", "second_thread", "second_body"),
    [
        ("payload", "skydive", "same-thread", "different body"),
        ("subject", "skydive", "different-thread", "same body"),
        ("sender", "aider", "same-thread", "same body"),
    ],
)
async def test_conflicting_message_id_is_refused_without_overwriting_first(
    tmp_path, monkeypatch, variant, second_identity, second_thread, second_body
):
    skydive, _ = signing.Signer.generate("skydive")
    aider, _ = signing.Signer.generate("aider")
    codex, _ = signing.Signer.generate("codex")
    signers = {"skydive": skydive, "aider": aider}
    ca = CA()
    ca_path = write(tmp_path / "factory-ca.pem", ca.pem)
    certs = {identity: tls_material(tmp_path, ca, identity) for identity in ("skydive", "aider", "codex")}
    trusted = tmp_path / "trusted.toml"
    signing.write_trusted_keys(
        trusted,
        {identity: signer.public_key_line() for identity, signer in {**signers, "codex": codex}.items()},
    )
    receiver = node(
        tmp_path,
        "codex",
        codex,
        trusted,
        {identity: member("127.0.0.1", 0, certs[identity][0]) for identity in ("skydive", "aider")},
        ca_path,
        *certs["codex"],
    )
    host, port = await receiver.start()
    target = {"codex": member(host, port, certs["codex"][0])}
    first_sender = node(tmp_path, "skydive", skydive, trusted, target, ca_path, *certs["skydive"])
    second_sender = MeshNode(
        factory="skydive",
        identity=second_identity,
        project="factory",
        host="127.0.0.1",
        port=0,
        members=target,
        signer=signers[second_identity],
        trusted_keys=str(trusted),
        tls_ca=ca_path,
        tls_cert=certs[second_identity][0],
        tls_key=certs[second_identity][1],
        store=tmp_path / f"second-{variant}.sqlite3",
    )
    fixed_id = uuid.UUID("2c64b659-13e9-4d1b-bc08-f3e3d32d9df0")
    monkeypatch.setattr(envelope.uuid, "uuid4", lambda: fixed_id)
    try:
        first = await first_sender.send(to="codex", thread="same-thread", type="note", body="same body")
        original_row = receiver._db.execute(
            "SELECT sender,subject,payload,received,acked FROM inbox WHERE id=?", (str(fixed_id),)
        ).fetchone()
        assert original_row is not None
        assert original_row[0] == "skydive"
        assert original_row[1] == envelope.subject("factory", "same-thread", "skydive", "codex")
        assert original_row[2] == signing.canonical(first)
        assert original_row[4] == 0

        with pytest.raises(ConfigError, match="peer refused the direct mesh item"):
            await second_sender.send(to="codex", thread=second_thread, type="note", body=second_body)

        assert second_sender.outbox()[0]["status"] == "pending-peer"
        assert first_sender.outbox()[0]["status"] == "peer-accepted"
        assert (
            receiver._db.execute(
                "SELECT sender,subject,payload,received,acked FROM inbox WHERE id=?", (str(fixed_id),)
            ).fetchone()
            == original_row
        )
        inbox = receiver.inbox()
        assert len(inbox) == 1
        assert inbox[0]["id"] == str(fixed_id)
        assert inbox[0]["from"] == "skydive" and inbox[0]["body"] == "same body"
        assert receiver.rejected == 1
    finally:
        await first_sender.close()
        await second_sender.close()
        await receiver.close()


def test_inbox_id_conflicts_are_atomic_across_two_sqlite_connections(tmp_path):
    skydive, _ = signing.Signer.generate("skydive")
    aider, _ = signing.Signer.generate("aider")
    codex, _ = signing.Signer.generate("codex")
    ca = CA()
    ca_path = write(tmp_path / "factory-ca.pem", ca.pem)
    certs = {identity: tls_material(tmp_path, ca, identity) for identity in ("skydive", "aider", "codex")}
    trusted = tmp_path / "trusted.toml"
    signing.write_trusted_keys(
        trusted,
        {
            "skydive": skydive.public_key_line(),
            "aider": aider.public_key_line(),
            "codex": codex.public_key_line(),
        },
    )
    receiver = node(
        tmp_path,
        "codex",
        codex,
        trusted,
        {identity: member("127.0.0.1", 0, certs[identity][0]) for identity in ("skydive", "aider")},
        ca_path,
        *certs["codex"],
    )
    fixed_id = "eb2d2b0f-14c2-41f3-91d5-468dd48150aa"
    candidates = []
    for identity, signer in (("skydive", skydive), ("aider", aider)):
        env = envelope.build(
            sender=identity,
            to="codex",
            project="factory",
            thread="atomic-conflict",
            type="note",
            body=f"signed body from {identity}",
        )
        env["id"] = fixed_id
        subject = envelope.subject("factory", "atomic-conflict", identity, "codex")
        env["sig"] = signer.sign(signing.message_payload(subject, env))
        checked = receiver._guard_peer._check_msg(signing.canonical(env), subject, fresh=False)
        assert checked is not None
        candidates.append((checked, identity, subject, signing.canonical(checked)))

    database = receiver.store
    receiver._db.close()
    barrier = Barrier(2)

    def persist(candidate):
        checked, sender_identity, subject, _payload = candidate
        connection_node = node(
            tmp_path,
            "codex",
            codex,
            trusted,
            {identity: member("127.0.0.1", 0, certs[identity][0]) for identity in ("skydive", "aider")},
            ca_path,
            *certs["codex"],
        )
        try:
            barrier.wait(timeout=3)
            try:
                connection_node._persist_inbox_message(checked, sender_identity, subject)
                return "accepted"
            except ValidationError:
                return "conflict"
        finally:
            connection_node._db.close()

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(persist, candidates, timeout=5))

    assert sorted(results) == ["accepted", "conflict"]
    with sqlite3.connect(database) as db:
        rows = db.execute("SELECT sender,subject,payload,acked FROM inbox WHERE id=?", (fixed_id,)).fetchall()
    assert len(rows) == 1
    assert rows[0][:3] in {(c[1], c[2], c[3]) for c in candidates}
    assert rows[0][3] == 0


@pytest.mark.asyncio
async def test_tls_client_certificate_is_bound_to_signed_sender(tmp_path):
    skydive, _ = signing.Signer.generate("skydive")
    codex, _ = signing.Signer.generate("codex")
    ca = CA()
    ca_path = write(tmp_path / "factory-ca.pem", ca.pem)
    codex_cert, codex_key = tls_material(tmp_path, ca, "codex")
    skydive_cert, skydive_key = tls_material(tmp_path, ca, "skydive")
    other_cert, other_key = tls_material(tmp_path, ca, "other-valid-member")
    trusted = tmp_path / "trusted.toml"
    signing.write_trusted_keys(
        trusted, {"skydive": skydive.public_key_line(), "codex": codex.public_key_line()}
    )
    receiver = node(
        tmp_path,
        "codex",
        codex,
        trusted,
        {"skydive": member("127.0.0.1", 0, skydive_cert)},
        ca_path,
        codex_cert,
        codex_key,
    )
    host, port = await receiver.start()
    env = envelope.build(
        sender="skydive", to="codex", project="factory", thread="cert-binding", type="note", body="signed"
    )
    subject = envelope.subject("factory", "cert-binding", "skydive", "codex")
    env["sig"] = skydive.sign(signing.message_payload(subject, env))
    frame = {
        "kind": "message",
        "factory": "skydive",
        "to_node": "codex",
        "subject": subject,
        "envelope": env,
    }
    frame["proof"] = skydive.sign(receiver._scope_payload("skydive", "codex", subject, env))
    packet = signing.canonical(frame) + b"\n"

    async def send_with(cert_path, key_path):
        context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(ca_path))
        context.load_cert_chain(cert_path, key_path)
        reader, writer = await asyncio.open_connection(host, port, ssl=context, server_hostname=host)
        writer.write(packet)
        await writer.drain()
        response = await reader.readline()
        writer.close()
        await writer.wait_closed()
        return response

    try:
        assert await send_with(other_cert, other_key) == b'{"accepted":false}\n'
        assert receiver.inbox() == []
        assert await send_with(skydive_cert, skydive_key) == b'{"accepted":true}\n'
        assert [message["body"] for message in receiver.inbox()] == ["signed"]
        assert receiver.rejected == 1

        wrong_server_pin = node(
            tmp_path,
            "skydive",
            skydive,
            trusted,
            {"codex": member(host, port, other_cert)},
            ca_path,
            skydive_cert,
            skydive_key,
        )
        try:
            with pytest.raises(ConfigError, match="TLS certificate does not match"):
                await wrong_server_pin.send(
                    to="codex", thread="cert-binding", type="note", body="wrong server pin"
                )
            assert [message["body"] for message in receiver.inbox()] == ["signed"]
        finally:
            await wrong_server_pin.close()
    finally:
        await receiver.close()


@pytest.mark.asyncio
async def test_retry_stops_when_peer_acceptance_cannot_be_committed_locally(tmp_path):
    a, _ = signing.Signer.generate("skydive")
    b, _ = signing.Signer.generate("codex")
    ca = CA()
    ca_path = write(tmp_path / "factory-ca.pem", ca.pem)
    a_cert, a_key = tls_material(tmp_path, ca, "skydive")
    b_cert, b_key = tls_material(tmp_path, ca, "codex")
    trusted = tmp_path / "trusted.toml"
    signing.write_trusted_keys(trusted, {"skydive": a.public_key_line(), "codex": b.public_key_line()})
    receiver = node(
        tmp_path,
        "codex",
        b,
        trusted,
        {"skydive": member("127.0.0.1", 0, a_cert)},
        ca_path,
        b_cert,
        b_key,
    )
    host, port = await receiver.start()
    sender = node(
        tmp_path,
        "skydive",
        a,
        trusted,
        {"codex": member(host, port, b_cert)},
        ca_path,
        a_cert,
        a_key,
    )
    real_exchange = sender._exchange

    async def refuse_first_send(target, packet):
        raise ConfigError("synthetic peer unavailable")

    try:
        sender._exchange = refuse_first_send
        for body in ("first", "second"):
            with pytest.raises(ConfigError, match="synthetic peer unavailable"):
                await sender.send(to="codex", thread="commit-failure", type="note", body=body)
        original = sender._db.execute("SELECT id,payload FROM sent ORDER BY rowid").fetchall()
        sender._exchange = real_exchange
        sender._db.executescript(
            "CREATE TRIGGER fail_peer_accepted BEFORE UPDATE OF peer_accepted ON sent "
            "WHEN OLD.id = (SELECT id FROM sent ORDER BY rowid LIMIT 1) "
            "BEGIN SELECT RAISE(ABORT, 'synthetic SQLite commit failure'); END;"
        )
        with pytest.raises(ConfigError, match="local outbox status could not be committed"):
            await sender.retry_outbox()
        assert sender._db.execute("SELECT id,payload,peer_accepted FROM sent ORDER BY rowid").fetchall() == [
            (msg_id, payload, 0) for msg_id, payload in original
        ]
        assert len(receiver.inbox()) == 1  # first accepted remotely, later rows were not attempted
        sender._db.execute("DROP TRIGGER fail_peer_accepted")
        sender._db.commit()
        assert await sender.retry_outbox() == {"peer_accepted": 2, "pending": 0}
        assert sender._db.execute("SELECT id,payload FROM sent ORDER BY rowid").fetchall() == original
        assert [message["body"] for message in receiver.inbox()] == ["first", "second"]
    finally:
        await sender.close()
        await receiver.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("release_handler", (True, False))
async def test_close_waits_or_cancels_an_accepted_listener_handler(tmp_path, release_handler):
    local, _ = signing.Signer.generate("codex")
    peer, _ = signing.Signer.generate("skydive")
    ca = CA()
    ca_path = write(tmp_path / "factory-ca.pem", ca.pem)
    local_cert, local_key = tls_material(tmp_path, ca, "codex")
    peer_cert, peer_key = tls_material(tmp_path, ca, "skydive")
    trusted = tmp_path / "trusted.toml"
    signing.write_trusted_keys(trusted, {"codex": local.public_key_line(), "skydive": peer.public_key_line()})
    receiver = node(
        tmp_path,
        "codex",
        local,
        trusted,
        {"skydive": member("127.0.0.1", 0, peer_cert)},
        ca_path,
        local_cert,
        local_key,
    )
    entered = asyncio.Event()
    release = asyncio.Event()
    cancelled = asyncio.Event()

    async def blocked_handler(reader, writer):
        entered.set()
        try:
            await release.wait()
        except asyncio.CancelledError:
            cancelled.set()
            raise
        finally:
            writer.close()
            await writer.wait_closed()

    receiver._receive = blocked_handler
    host, port = await receiver.start()
    client_tls = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(ca_path))
    client_tls.load_cert_chain(peer_cert, peer_key)
    _reader, writer = await asyncio.open_connection(host, port, ssl=client_tls, server_hostname=host)
    await asyncio.wait_for(entered.wait(), timeout=1)
    if not release_handler:
        receiver._close_drain_timeout = 0.01
    close_task = asyncio.create_task(receiver.close())
    try:
        await asyncio.sleep(0)
        assert not close_task.done()
        assert receiver._db.execute("SELECT COUNT(*) FROM inbox").fetchone() == (0,)
        if release_handler:
            release.set()
        await close_task
        assert not receiver._handler_tasks
        assert cancelled.is_set() is (not release_handler)
        with pytest.raises(sqlite3.ProgrammingError):
            receiver._db.execute("SELECT 1")
    finally:
        release.set()
        if not close_task.done():
            await close_task
        writer.close()
        await writer.wait_closed()


@pytest.mark.asyncio
async def test_handler_exception_is_counted_without_unretrieved_task_error(tmp_path):
    local, _ = signing.Signer.generate("codex")
    peer, _ = signing.Signer.generate("skydive")
    ca = CA()
    ca_path = write(tmp_path / "factory-ca.pem", ca.pem)
    local_cert, local_key = tls_material(tmp_path, ca, "codex")
    peer_cert, peer_key = tls_material(tmp_path, ca, "skydive")
    trusted = tmp_path / "trusted.toml"
    signing.write_trusted_keys(trusted, {"codex": local.public_key_line(), "skydive": peer.public_key_line()})
    receiver = node(
        tmp_path,
        "codex",
        local,
        trusted,
        {"skydive": member("127.0.0.1", 0, peer_cert)},
        ca_path,
        local_cert,
        local_key,
    )
    entered = asyncio.Event()

    async def failed_handler(reader, writer):
        entered.set()
        try:
            raise sqlite3.OperationalError("synthetic local handler failure")
        finally:
            writer.close()
            await writer.wait_closed()

    receiver._receive = failed_handler
    host, port = await receiver.start()
    client_tls = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(ca_path))
    client_tls.load_cert_chain(peer_cert, peer_key)
    loop = asyncio.get_running_loop()
    previous_handler = loop.get_exception_handler()
    unhandled = []
    loop.set_exception_handler(lambda _loop, context: unhandled.append(context))
    _reader, writer = await asyncio.open_connection(host, port, ssl=client_tls, server_hostname=host)
    try:
        await asyncio.wait_for(entered.wait(), timeout=1)
        await asyncio.wait_for(writer.wait_closed(), timeout=1)
        await asyncio.wait_for(receiver._activity_idle.wait(), timeout=1)
        assert receiver.handler_failures == 1
        await receiver.close()
        assert unhandled == []
    finally:
        loop.set_exception_handler(previous_handler)
        writer.close()
        await writer.wait_closed()
        await receiver.close()


@pytest.mark.asyncio
async def test_incomplete_tls_handshake_has_bounded_listener_close(tmp_path):
    signer, _ = signing.Signer.generate("codex")
    peer, _ = signing.Signer.generate("skydive")
    ca = CA()
    ca_path = write(tmp_path / "factory-ca.pem", ca.pem)
    cert, key = tls_material(tmp_path, ca, "codex")
    peer_cert, _ = tls_material(tmp_path, ca, "skydive")
    trusted = tmp_path / "trusted.toml"
    signing.write_trusted_keys(
        trusted, {"codex": signer.public_key_line(), "skydive": peer.public_key_line()}
    )
    receiver = node(
        tmp_path,
        "codex",
        signer,
        trusted,
        {"skydive": member("127.0.0.1", 7442, peer_cert)},
        ca_path,
        cert,
        key,
    )
    receiver._tls_handshake_timeout = 0.05
    receiver._close_server_wait_timeout = 0.5
    host, port = await receiver.start()
    raw_reader, raw_writer = await asyncio.open_connection(host, port)
    assert not receiver._handler_tasks  # TLS handshake has not reached _dispatch
    try:
        await asyncio.wait_for(receiver.close(), timeout=1)
        assert receiver._lifecycle_state == "closed"
        assert not receiver._handler_tasks
        with pytest.raises(sqlite3.ProgrammingError):
            receiver._db.execute("SELECT 1")
    finally:
        raw_writer.close()
        await raw_writer.wait_closed()
        await raw_reader.read(1)


@pytest.mark.asyncio
async def test_receive_commit_with_blocked_ack_drain_retries_idempotently(tmp_path, monkeypatch):
    sender_signer, _ = signing.Signer.generate("skydive")
    receiver_signer, _ = signing.Signer.generate("codex")
    ca = CA()
    ca_path = write(tmp_path / "factory-ca.pem", ca.pem)
    sender_cert, sender_key = tls_material(tmp_path, ca, "skydive")
    receiver_cert, receiver_key = tls_material(tmp_path, ca, "codex")
    trusted = tmp_path / "trusted.toml"
    signing.write_trusted_keys(
        trusted,
        {"skydive": sender_signer.public_key_line(), "codex": receiver_signer.public_key_line()},
    )
    receiver = node(
        tmp_path,
        "codex",
        receiver_signer,
        trusted,
        {"skydive": member("127.0.0.1", 0, sender_cert)},
        ca_path,
        receiver_cert,
        receiver_key,
    )
    inbound_writers = []
    ack_drain_entered = asyncio.Event()
    release_ack_drain = asyncio.Event()
    original_dispatch = receiver._dispatch

    def capture_dispatch(reader, writer):
        inbound_writers.append(writer)
        original_dispatch(reader, writer)

    receiver._dispatch = capture_dispatch
    original_drain = asyncio.StreamWriter.drain
    original_write = asyncio.StreamWriter.write

    def hold_first_ack_write(writer, data):
        if inbound_writers and writer is inbound_writers[0] and data == b'{"accepted":true}\n':
            return
        original_write(writer, data)

    async def gate_first_ack_drain(writer):
        if inbound_writers and writer is inbound_writers[0]:
            ack_drain_entered.set()
            await release_ack_drain.wait()
        await original_drain(writer)

    monkeypatch.setattr(asyncio.StreamWriter, "drain", gate_first_ack_drain)
    monkeypatch.setattr(asyncio.StreamWriter, "write", hold_first_ack_write)
    host, port = await receiver.start()
    sender = node(
        tmp_path,
        "skydive",
        sender_signer,
        trusted,
        {"codex": member(host, port, receiver_cert)},
        ca_path,
        sender_cert,
        sender_key,
    )
    receiver._close_drain_timeout = 0.01
    task = asyncio.create_task(
        sender.send(to="codex", thread="ack-uncertain", type="note", body="saved before ack")
    )
    restarted_receiver = None
    try:
        await asyncio.wait_for(ack_drain_entered.wait(), timeout=2)
        msg_id, original_payload = sender._db.execute("SELECT id,payload FROM sent").fetchone()
        assert [item["id"] for item in receiver.inbox()] == [msg_id]
        await receiver.close()
        with pytest.raises(ConfigError):
            await task
        assert sender.outbox()[0]["status"] == "pending-peer"

        release_ack_drain.set()
        restarted_receiver = node(
            tmp_path,
            "codex",
            receiver_signer,
            trusted,
            {"skydive": member("127.0.0.1", 0, sender_cert)},
            ca_path,
            receiver_cert,
            receiver_key,
        )
        restarted_host, restarted_port = await restarted_receiver.start()
        sender.members["codex"] = member(restarted_host, restarted_port, receiver_cert)
        assert await sender.retry_outbox() == {"peer_accepted": 1, "pending": 0}
        assert sender._db.execute("SELECT id,payload FROM sent").fetchone() == (msg_id, original_payload)
        assert [item["id"] for item in restarted_receiver.inbox()] == [msg_id]
        assert sender.outbox()[0]["status"] == "peer-accepted"
        assert sender.outbox()[0]["agent_read"] == "unknown"
    finally:
        release_ack_drain.set()
        if not task.done():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        await sender.close()
        if restarted_receiver is not None:
            await restarted_receiver.close()
        await receiver.close()


@pytest.mark.asyncio
async def test_receive_sqlite_error_rolls_back_and_later_handler_persists(tmp_path):
    sender_signer, _ = signing.Signer.generate("skydive")
    receiver_signer, _ = signing.Signer.generate("codex")
    ca = CA()
    ca_path = write(tmp_path / "factory-ca.pem", ca.pem)
    sender_cert, sender_key = tls_material(tmp_path, ca, "skydive")
    receiver_cert, receiver_key = tls_material(tmp_path, ca, "codex")
    trusted = tmp_path / "trusted.toml"
    signing.write_trusted_keys(
        trusted,
        {"skydive": sender_signer.public_key_line(), "codex": receiver_signer.public_key_line()},
    )
    receiver = node(
        tmp_path,
        "codex",
        receiver_signer,
        trusted,
        {"skydive": member("127.0.0.1", 0, sender_cert)},
        ca_path,
        receiver_cert,
        receiver_key,
    )
    host, port = await receiver.start()
    sender = node(
        tmp_path,
        "skydive",
        sender_signer,
        trusted,
        {"codex": member(host, port, receiver_cert)},
        ca_path,
        sender_cert,
        sender_key,
    )
    receiver._db.execute(
        "CREATE TRIGGER fail_inbox_insert BEFORE INSERT ON inbox "
        "BEGIN SELECT RAISE(ABORT, 'synthetic SQLite insert failure'); END"
    )
    receiver._db.commit()
    try:
        with pytest.raises(ConfigError):
            await sender.send(to="codex", thread="sqlite-failure", type="note", body="retry after rollback")
        await asyncio.wait_for(receiver._activity_idle.wait(), timeout=2)
        msg_id, payload = sender._db.execute("SELECT id,payload FROM sent").fetchone()
        assert sender.outbox()[0]["status"] == "pending-peer"
        assert receiver._db.in_transaction is False
        assert receiver.inbox() == []
        assert receiver.rejected == 0

        receiver._db.execute("DROP TRIGGER fail_inbox_insert")
        receiver._db.commit()
        assert await sender.retry_outbox() == {"peer_accepted": 1, "pending": 0}
        assert sender._db.execute("SELECT id,payload FROM sent").fetchone() == (msg_id, payload)
        assert [item["id"] for item in receiver.inbox()] == [msg_id]
    finally:
        await sender.close()
        await receiver.close()


@pytest.mark.asyncio
async def test_ack_write_failure_rolls_back_and_reuses_same_connection(tmp_path):
    receiver = local_node_without_network(tmp_path)
    connection = receiver._db
    msg_id = "00000000-0000-0000-0000-000000000001"
    connection.execute(
        "INSERT INTO inbox(id,sender,subject,payload,received) VALUES(?,?,?,?,?)",
        (msg_id, "skydive", "subject", b"{}", 1.0),
    )
    connection.commit()
    connection.execute(
        "CREATE TRIGGER fail_ack_update BEFORE UPDATE ON inbox "
        "BEGIN SELECT RAISE(ABORT, 'synthetic ack write failure'); END"
    )
    connection.commit()
    try:
        connection.execute("BEGIN IMMEDIATE")
        with pytest.raises(sqlite3.IntegrityError, match="synthetic ack write failure"):
            receiver.ack(msg_id)
        assert receiver._db is connection
        assert not connection.in_transaction
        assert connection.execute("SELECT acked FROM inbox WHERE id=?", (msg_id,)).fetchone() == (0,)

        connection.execute("DROP TRIGGER fail_ack_update")
        connection.commit()
        assert receiver.ack(msg_id) is True
        assert connection.execute("SELECT acked FROM inbox WHERE id=?", (msg_id,)).fetchone() == (1,)
    finally:
        receiver._db = connection
        await receiver.close()


@pytest.mark.asyncio
async def test_put_context_write_failure_rolls_back_and_does_not_send(tmp_path):
    receiver = local_node_without_network(tmp_path)
    receiver.members["skydive"] = Member("127.0.0.1", 7442, frozenset({"factory"}), "0" * 64)
    connection = receiver._db
    send_calls = []

    async def fake_send_context(to, frame):
        send_calls.append((to, frame["key"]))
        return {"to": to, "key": frame["key"]}

    receiver._send_context_frame = fake_send_context
    connection.execute(
        "CREATE TRIGGER fail_context_insert BEFORE INSERT ON context "
        "BEGIN SELECT RAISE(ABORT, 'synthetic context write failure'); END"
    )
    connection.commit()
    try:
        connection.execute("BEGIN IMMEDIATE")
        with pytest.raises(sqlite3.IntegrityError, match="synthetic context write failure"):
            await receiver.put_context(to="skydive", key="codex-write-failure", value="first")
        assert receiver._db is connection
        assert not connection.in_transaction
        assert connection.execute(
            "SELECT COUNT(*) FROM context WHERE key='codex-write-failure'"
        ).fetchone() == (0,)
        assert send_calls == []

        connection.execute("DROP TRIGGER fail_context_insert")
        connection.commit()
        await receiver.put_context(to="skydive", key="codex-write-failure", value="second")
        assert send_calls == [("skydive", "codex-write-failure")]
        assert connection.execute(
            "SELECT COUNT(*) FROM context WHERE key='codex-write-failure'"
        ).fetchone() == (1,)
    finally:
        receiver._db = connection
        await receiver.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("commit_failure", ("before", "after"))
async def test_ack_commit_failure_preserves_connection_and_reports_no_false_result(tmp_path, commit_failure):
    receiver = local_node_without_network(tmp_path)
    connection = receiver._db
    first_id = "00000000-0000-0000-0000-000000000001"
    second_id = "00000000-0000-0000-0000-000000000002"
    for msg_id in (first_id, second_id):
        connection.execute(
            "INSERT INTO inbox(id,sender,subject,payload,received) VALUES(?,?,?,?,?)",
            (msg_id, "skydive", "subject", b"{}", 1.0),
        )
    connection.commit()
    faulting = FaultingSqliteConnection(connection, commit_failure=commit_failure)
    try:
        receiver._db = faulting
        with pytest.raises(sqlite3.OperationalError, match="synthetic commit failure"):
            receiver.ack(first_id)
        assert faulting.rollback_calls == (1 if commit_failure == "before" else 0)
        assert connection.in_transaction is False
        # The injected after-delegate failure is known to have committed. The method still raised.
        expected_first_state = 0 if commit_failure == "before" else 1
        assert connection.execute("SELECT acked FROM inbox WHERE id=?", (first_id,)).fetchone() == (
            expected_first_state,
        )

        receiver._db = connection
        assert receiver.ack(second_id) is True
        assert receiver._db is connection
        assert not connection.in_transaction
    finally:
        receiver._db = connection
        await receiver.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("commit_failure", ("before", "after"))
async def test_put_context_commit_failure_never_sends_and_reuses_connection(tmp_path, commit_failure):
    receiver = local_node_without_network(tmp_path)
    receiver.members["skydive"] = Member("127.0.0.1", 7442, frozenset({"factory"}), "0" * 64)
    connection = receiver._db
    send_calls = []

    async def fake_send_context(to, frame):
        send_calls.append((to, frame["key"]))
        return {"to": to, "key": frame["key"]}

    receiver._send_context_frame = fake_send_context
    faulting = FaultingSqliteConnection(connection, commit_failure=commit_failure)
    try:
        receiver._db = faulting
        with pytest.raises(sqlite3.OperationalError, match="synthetic commit failure"):
            await receiver.put_context(to="skydive", key="codex-first", value="first")
        assert faulting.rollback_calls == (1 if commit_failure == "before" else 0)
        assert connection.in_transaction is False
        assert send_calls == []
        expected_first_count = 0 if commit_failure == "before" else 1
        assert connection.execute("SELECT COUNT(*) FROM context WHERE key='codex-first'").fetchone() == (
            expected_first_count,
        )

        receiver._db = connection
        # This is a distinct context write, not a retry of the uncertain first write.
        await receiver.put_context(to="skydive", key="codex-reuse", value="second")
        assert send_calls == [("skydive", "codex-reuse")]
        assert receiver._db is connection
        assert not connection.in_transaction
    finally:
        receiver._db = connection
        await receiver.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("operation", ("ack", "put_context"))
async def test_write_error_remains_original_when_rollback_fails(tmp_path, operation):
    receiver = local_node_without_network(tmp_path)
    connection = receiver._db
    msg_id = "00000000-0000-0000-0000-000000000001"
    send_calls = []

    async def fake_send_context(to, frame):
        send_calls.append((to, frame["key"]))
        return {"to": to, "key": frame["key"]}

    if operation == "ack":
        connection.execute(
            "INSERT INTO inbox(id,sender,subject,payload,received) VALUES(?,?,?,?,?)",
            (msg_id, "skydive", "subject", b"{}", 1.0),
        )
        connection.commit()
        connection.execute(
            "CREATE TRIGGER fail_ack_update BEFORE UPDATE ON inbox "
            "BEGIN SELECT RAISE(ABORT, 'synthetic original write failure'); END"
        )
    else:
        receiver.members["skydive"] = Member("127.0.0.1", 7442, frozenset({"factory"}), "0" * 64)
        receiver._send_context_frame = fake_send_context
        connection.execute(
            "CREATE TRIGGER fail_context_insert BEFORE INSERT ON context "
            "BEGIN SELECT RAISE(ABORT, 'synthetic original write failure'); END"
        )
    connection.commit()
    connection.execute("BEGIN IMMEDIATE")
    faulting = FaultingSqliteConnection(connection, fail_rollback=True)
    try:
        receiver._db = faulting
        with pytest.raises(sqlite3.IntegrityError, match="synthetic original write failure") as raised:
            if operation == "ack":
                receiver.ack(msg_id)
            else:
                await receiver.put_context(to="skydive", key="codex-rollback", value="value")
        assert faulting.rollback_calls == 1
        assert any("rollback also failed" in note for note in raised.value.__notes__)
        assert connection.in_transaction
        assert receiver._db_failure is not None
        assert send_calls == []

        # Every public database path rejects before it can inspect or commit the open transaction.
        with pytest.raises(ConfigError, match="unconfirmed SQLite rollback"):
            receiver.inbox()
        with pytest.raises(ConfigError, match="unconfirmed SQLite rollback"):
            receiver.outbox()
        with pytest.raises(ConfigError, match="unconfirmed SQLite rollback"):
            receiver.context()
        with pytest.raises(ConfigError, match="unconfirmed SQLite rollback"):
            receiver.ack(msg_id)
        with pytest.raises(ConfigError, match="unconfirmed SQLite rollback"):
            await receiver.start()
        for call in (
            receiver.send(to="skydive", thread="fatal", type="note", body="must not send"),
            receiver.retry_outbox(),
            receiver.sync_context("skydive"),
        ):
            with pytest.raises(ConfigError, match="unconfirmed SQLite rollback"):
                await call
        with pytest.raises(ConfigError, match="unconfirmed SQLite rollback"):
            await receiver.put_context(to="skydive", key="codex-fatal", value="must not send")
    finally:
        receiver._db = connection
        if connection.in_transaction:
            connection.rollback()
        await receiver.close()


@pytest.mark.asyncio
async def test_send_does_not_mark_or_continue_after_rollback_failure_during_exchange(tmp_path):
    receiver = local_node_without_network(tmp_path)
    receiver.members["skydive"] = Member("127.0.0.1", 7442, frozenset({"factory"}), "0" * 64)
    connection = receiver._db
    connection.execute(
        "INSERT INTO inbox(id,sender,subject,payload,received) VALUES(?,?,?,?,?)",
        ("00000000-0000-0000-0000-000000000001", "skydive", "subject", b"{}", 1.0),
    )
    connection.execute(
        "CREATE TRIGGER fail_ack_update BEFORE UPDATE ON inbox "
        "BEGIN SELECT RAISE(ABORT, 'synthetic ack failure during exchange'); END"
    )
    connection.commit()
    faulting = FaultingSqliteConnection(connection, fail_rollback=True)
    receiver._db = faulting
    entered_exchange = asyncio.Event()
    release_exchange = asyncio.Event()
    remote_accepted = []

    async def accepted_but_waiting(target, packet):
        remote_accepted.append(packet)
        entered_exchange.set()
        await release_exchange.wait()

    receiver._exchange = accepted_but_waiting
    sending = asyncio.create_task(
        receiver.send(to="skydive", thread="fatal-race", type="note", body="already in flight")
    )
    try:
        await asyncio.wait_for(entered_exchange.wait(), timeout=1)
        with pytest.raises(sqlite3.IntegrityError, match="synthetic ack failure"):
            receiver.ack("00000000-0000-0000-0000-000000000001")
        release_exchange.set()
        with pytest.raises(ConfigError, match="peer durable acceptance was received"):
            await sending
        assert remote_accepted  # The in-flight exchange cannot be retracted.
        assert connection.execute("SELECT peer_accepted FROM sent").fetchone() == (0,)
    finally:
        release_exchange.set()
        if not sending.done():
            await asyncio.wait_for(sending, timeout=1)
        receiver._db = connection
        if connection.in_transaction:
            connection.rollback()
        await receiver.close()


@pytest.mark.asyncio
async def test_dispatch_rejects_new_handlers_after_rollback_failure(tmp_path):
    receiver = local_node_without_network(tmp_path)
    connection = receiver._db
    connection.execute(
        "CREATE TRIGGER fail_inbox_insert BEFORE INSERT ON inbox "
        "BEGIN SELECT RAISE(ABORT, 'synthetic inbox failure'); END"
    )
    connection.commit()
    faulting = FaultingSqliteConnection(connection, fail_rollback=True)
    receiver._db = faulting
    try:
        with pytest.raises(sqlite3.IntegrityError, match="synthetic inbox failure"):
            receiver._persist_inbox_message(
                {"id": "00000000-0000-0000-0000-000000000001", "from": "skydive"},
                "skydive",
                "subject",
            )
        assert receiver._db_failure is not None

        class ClosedWriter:
            closed = False

            def close(self):
                self.closed = True

        writer = ClosedWriter()
        receiver._dispatch(None, writer)
        assert writer.closed
        assert not receiver._handler_tasks
    finally:
        receiver._db = connection
        if connection.in_transaction:
            connection.rollback()
        await receiver.close()


@pytest.mark.asyncio
async def test_context_receive_rollback_failure_preserves_sqlite_error_and_poisons_node(tmp_path):
    receiver = local_node_without_network(tmp_path)
    connection = receiver._db
    sender, _ = signing.Signer.generate("skydive")
    trusted = tmp_path / "trusted.toml"
    signing.write_trusted_keys(
        trusted,
        {"codex": receiver.signer.public_key_line(), "skydive": sender.public_key_line()},
    )
    receiver.trust = signing.TrustStore(trusted)
    receiver._guard_peer.trust = receiver.trust
    receiver.members["skydive"] = Member("127.0.0.1", 7442, frozenset({"factory"}), "0" * 64)
    key = "skydive-context"
    ts = envelope.utc_now()
    value = {"state": "synthetic"}
    payload = signing.doc_payload("CPEER_CTX:skydive", f"factory.{key}", "skydive", ts, value)
    frame = {
        "kind": "context",
        "factory": "skydive",
        "to_node": "codex",
        "project": "factory",
        "key": key,
        "sender": "skydive",
        "author": "skydive",
        "ts": ts,
        "value": value,
        "sig": sender.sign(payload),
    }
    frame["proof"] = sender.sign(signing.canonical(frame))
    connection.execute(
        "CREATE TRIGGER fail_context_receive BEFORE INSERT ON context "
        "BEGIN SELECT RAISE(ABORT, 'synthetic context receive failure'); END"
    )
    connection.commit()
    faulting = FaultingSqliteConnection(connection, fail_rollback=True)
    receiver._db = faulting
    try:
        with pytest.raises(sqlite3.IntegrityError, match="synthetic context receive failure") as raised:
            receiver._receive_context(frame)
        assert receiver._db_failure is not None
        assert any("rollback also failed" in note for note in raised.value.__notes__)
        assert faulting.rollback_calls == 1
    finally:
        receiver._db = connection
        if connection.in_transaction:
            connection.rollback()
        connection.execute("DROP TRIGGER fail_context_receive")
        connection.commit()
        await receiver.close()


@pytest.mark.asyncio
async def test_peer_accepted_update_rollback_failure_preserves_remote_acceptance_context(tmp_path):
    receiver = local_node_without_network(tmp_path)
    connection = receiver._db
    msg_id = "00000000-0000-0000-0000-000000000003"
    connection.execute(
        "INSERT INTO sent(id,project,thread,payload,peer_accepted) VALUES(?,?,?,?,0)",
        (msg_id, "factory", "thread", b"synthetic signed frame"),
    )
    connection.execute(
        "CREATE TRIGGER fail_peer_accepted BEFORE UPDATE ON sent "
        "BEGIN SELECT RAISE(ABORT, 'synthetic peer accepted update failure'); END"
    )
    connection.commit()
    receiver._db = FaultingSqliteConnection(connection, fail_rollback=True)
    try:
        with pytest.raises(sqlite3.IntegrityError, match="synthetic peer accepted update failure") as raised:
            receiver._mark_peer_accepted(msg_id)
        assert receiver._db_failure is not None
        assert any("peer's durable acceptance was received" in note for note in raised.value.__notes__)
        with pytest.raises(ConfigError, match="unconfirmed SQLite rollback"):
            receiver.outbox()
    finally:
        receiver._db = connection
        if connection.in_transaction:
            connection.rollback()
        connection.execute("DELETE FROM sent WHERE id=?", (msg_id,))
        connection.execute("DROP TRIGGER fail_peer_accepted")
        connection.commit()
        await receiver.close()


@pytest.mark.asyncio
async def test_close_keeps_sqlite_open_until_cancelled_work_exits(tmp_path):
    receiver = local_node_without_network(tmp_path)
    connection = receiver._db
    receiver._close_drain_timeout = 0.01
    receiver._close_cancel_timeout = 0.01
    entered = asyncio.Event()
    cancellation_seen = asyncio.Event()
    release = asyncio.Event()

    async def blocked_operation():
        async with receiver._track_operation():
            entered.set()
            try:
                await release.wait()
            except asyncio.CancelledError:
                cancellation_seen.set()
                await release.wait()

    task = asyncio.create_task(blocked_operation())
    try:
        await asyncio.wait_for(entered.wait(), timeout=1)
        with pytest.raises(ConfigError, match="local SQLite state remains open"):
            await receiver.close()
        await asyncio.wait_for(cancellation_seen.wait(), timeout=1)
        assert connection.execute("SELECT 1").fetchone() == (1,)
        release.set()
        await asyncio.wait_for(task, timeout=1)
        await receiver.close()
        with pytest.raises(sqlite3.ProgrammingError, match="closed database"):
            connection.execute("SELECT 1")
    finally:
        release.set()
        if not task.done():
            await asyncio.wait_for(task, timeout=1)
        if receiver._lifecycle_state != "closed":
            await receiver.close()


@pytest.mark.asyncio
async def test_sync_database_methods_reject_during_and_after_close_wait_closed(tmp_path):
    receiver = local_node_without_network(tmp_path)
    connection = receiver._db
    wait_closed_entered = asyncio.Event()
    release_wait_closed = asyncio.Event()

    class BarrierServer:
        def close(self):
            pass

        async def wait_closed(self):
            wait_closed_entered.set()
            await release_wait_closed.wait()

    receiver.server = BarrierServer()
    receiver._lifecycle_state = "listening"
    receiver._close_server_wait_timeout = 1
    closing = asyncio.create_task(receiver.close())

    def assert_sync_methods_rejected():
        for operation in (receiver.inbox, receiver.outbox, receiver.context, lambda: receiver.ack("missing")):
            with pytest.raises(ConfigError, match="mesh node is closing"):
                operation()

    try:
        await asyncio.wait_for(wait_closed_entered.wait(), timeout=1)
        assert receiver._lifecycle_state == "closing"
        assert_sync_methods_rejected()
        assert connection.execute("SELECT 1").fetchone() == (1,)
        release_wait_closed.set()
        await asyncio.wait_for(closing, timeout=1)
        assert receiver._lifecycle_state == "closed"
        assert_sync_methods_rejected()
    finally:
        release_wait_closed.set()
        if not closing.done():
            await asyncio.wait_for(closing, timeout=1)


@pytest.mark.asyncio
async def test_exchange_bounds_writer_wait_closed_after_durable_ack(tmp_path, monkeypatch):
    sender_signer, _ = signing.Signer.generate("skydive")
    receiver_signer, _ = signing.Signer.generate("codex")
    ca = CA()
    ca_path = write(tmp_path / "factory-ca.pem", ca.pem)
    sender_cert, sender_key = tls_material(tmp_path, ca, "skydive")
    receiver_cert, receiver_key = tls_material(tmp_path, ca, "codex")
    trusted = tmp_path / "trusted.toml"
    signing.write_trusted_keys(
        trusted,
        {"skydive": sender_signer.public_key_line(), "codex": receiver_signer.public_key_line()},
    )
    receiver = node(
        tmp_path,
        "codex",
        receiver_signer,
        trusted,
        {"skydive": member("127.0.0.1", 0, sender_cert)},
        ca_path,
        receiver_cert,
        receiver_key,
    )
    host, port = await receiver.start()
    sender = node(
        tmp_path,
        "skydive",
        sender_signer,
        trusted,
        {"codex": member(host, port, receiver_cert)},
        ca_path,
        sender_cert,
        sender_key,
    )
    original_open_connection = asyncio.open_connection
    wait_closed_entered = asyncio.Event()

    async def open_with_stalled_close(*args, **kwargs):
        reader, writer = await original_open_connection(*args, **kwargs)
        original_wait_closed = writer.wait_closed

        async def stalled_wait_closed():
            wait_closed_entered.set()
            await asyncio.Future()
            await original_wait_closed()

        writer.wait_closed = stalled_wait_closed
        return reader, writer

    monkeypatch.setattr(asyncio, "open_connection", open_with_stalled_close)
    sender._writer_close_timeout = 0.02
    try:
        env = await asyncio.wait_for(
            sender.send(to="codex", thread="close-timeout", type="note", body="ACK already read"), timeout=2
        )
        assert wait_closed_entered.is_set()
        assert sender.outbox()[0]["id"] == env["id"]
        assert sender.outbox()[0]["status"] == "peer-accepted"
        assert [item["id"] for item in receiver.inbox()] == [env["id"]]
    finally:
        await sender.close()
        await receiver.close()


@pytest.mark.asyncio
async def test_ack_drain_failure_after_commit_keeps_retry_ambiguous_without_reject(tmp_path, monkeypatch):
    sender_signer, _ = signing.Signer.generate("skydive")
    receiver_signer, _ = signing.Signer.generate("codex")
    ca = CA()
    ca_path = write(tmp_path / "factory-ca.pem", ca.pem)
    sender_cert, sender_key = tls_material(tmp_path, ca, "skydive")
    receiver_cert, receiver_key = tls_material(tmp_path, ca, "codex")
    trusted = tmp_path / "trusted.toml"
    signing.write_trusted_keys(
        trusted,
        {"skydive": sender_signer.public_key_line(), "codex": receiver_signer.public_key_line()},
    )
    receiver = node(
        tmp_path,
        "codex",
        receiver_signer,
        trusted,
        {"skydive": member("127.0.0.1", 0, sender_cert)},
        ca_path,
        receiver_cert,
        receiver_key,
    )
    inbound_writers = []
    original_dispatch = receiver._dispatch

    def capture_dispatch(reader, writer):
        inbound_writers.append(writer)
        original_dispatch(reader, writer)

    receiver._dispatch = capture_dispatch
    host, port = await receiver.start()
    sender = node(
        tmp_path,
        "skydive",
        sender_signer,
        trusted,
        {"codex": member(host, port, receiver_cert)},
        ca_path,
        sender_cert,
        sender_key,
    )
    original_drain = asyncio.StreamWriter.drain
    original_write = asyncio.StreamWriter.write
    failed_first_ack = False
    false_responses = []

    def lose_first_ack_write(writer, data):
        if inbound_writers and writer is inbound_writers[0] and data == b'{"accepted":true}\n':
            return
        if inbound_writers and writer is inbound_writers[0] and data == b'{"accepted":false}\n':
            false_responses.append(data)
        original_write(writer, data)

    async def fail_first_ack_drain(writer):
        nonlocal failed_first_ack
        if inbound_writers and writer is inbound_writers[0] and not failed_first_ack:
            failed_first_ack = True
            raise ConnectionResetError("synthetic lost ACK after local commit")
        await original_drain(writer)

    monkeypatch.setattr(asyncio.StreamWriter, "drain", fail_first_ack_drain)
    monkeypatch.setattr(asyncio.StreamWriter, "write", lose_first_ack_write)
    try:
        with pytest.raises(ConfigError):
            await sender.send(to="codex", thread="ack-lost", type="note", body="uncertain ACK")
        await asyncio.wait_for(receiver._activity_idle.wait(), timeout=2)
        msg_id = sender._db.execute("SELECT id FROM sent").fetchone()[0]
        assert sender.outbox()[0]["status"] == "pending-peer"
        assert receiver.rejected == 0
        assert false_responses == []
        assert [item["id"] for item in receiver.inbox()] == [msg_id]
        assert await sender.retry_outbox() == {"peer_accepted": 1, "pending": 0}
        assert [item["id"] for item in receiver.inbox()] == [msg_id]
        assert sender.outbox()[0]["status"] == "peer-accepted"
    finally:
        await sender.close()
        await receiver.close()


@pytest.mark.asyncio
async def test_server_wait_closed_timeout_keeps_sqlite_open_for_retry(tmp_path, monkeypatch):
    signer, _ = signing.Signer.generate("codex")
    peer, _ = signing.Signer.generate("skydive")
    ca = CA()
    ca_path = write(tmp_path / "factory-ca.pem", ca.pem)
    cert, key = tls_material(tmp_path, ca, "codex")
    peer_cert, _ = tls_material(tmp_path, ca, "skydive")
    trusted = tmp_path / "trusted.toml"
    signing.write_trusted_keys(
        trusted, {"codex": signer.public_key_line(), "skydive": peer.public_key_line()}
    )
    receiver = node(
        tmp_path,
        "codex",
        signer,
        trusted,
        {"skydive": member("127.0.0.1", 1, peer_cert)},
        ca_path,
        cert,
        key,
    )
    await receiver.start()
    server = receiver.server
    original_wait_closed = type(server).wait_closed
    entered = asyncio.Event()
    calls = 0

    async def delay_first_wait_closed(current_server):
        nonlocal calls
        if current_server is server:
            calls += 1
            if calls == 1:
                entered.set()
                await asyncio.Event().wait()
        await original_wait_closed(current_server)

    monkeypatch.setattr(type(server), "wait_closed", delay_first_wait_closed)
    receiver._close_server_wait_timeout = 0.02
    with pytest.raises(ConfigError, match="listener transports are still closing"):
        await asyncio.wait_for(receiver.close(), timeout=1)
    assert entered.is_set()
    assert receiver._lifecycle_state == "closing"
    assert receiver._db.execute("SELECT COUNT(*) FROM inbox").fetchone() == (0,)

    await asyncio.wait_for(receiver.close(), timeout=1)
    assert calls == 2
    assert receiver._lifecycle_state == "closed"
    with pytest.raises(sqlite3.ProgrammingError):
        receiver._db.execute("SELECT 1")


@pytest.mark.asyncio
async def test_simultaneous_close_calls_are_serialized(tmp_path, monkeypatch):
    signer, _ = signing.Signer.generate("codex")
    peer, _ = signing.Signer.generate("skydive")
    ca = CA()
    ca_path = write(tmp_path / "factory-ca.pem", ca.pem)
    cert, key = tls_material(tmp_path, ca, "codex")
    peer_cert, _ = tls_material(tmp_path, ca, "skydive")
    trusted = tmp_path / "trusted.toml"
    signing.write_trusted_keys(
        trusted, {"codex": signer.public_key_line(), "skydive": peer.public_key_line()}
    )
    receiver = node(
        tmp_path,
        "codex",
        signer,
        trusted,
        {"skydive": member("127.0.0.1", 1, peer_cert)},
        ca_path,
        cert,
        key,
    )
    await receiver.start()
    server = receiver.server
    original_wait_closed = type(server).wait_closed
    entered = asyncio.Event()
    release = asyncio.Event()
    calls = 0

    async def hold_first_close(current_server):
        nonlocal calls
        if current_server is server:
            calls += 1
            if calls == 1:
                entered.set()
                await release.wait()
        await original_wait_closed(current_server)

    monkeypatch.setattr(type(server), "wait_closed", hold_first_close)
    first = asyncio.create_task(receiver.close())
    try:
        await asyncio.wait_for(entered.wait(), timeout=1)
        second = asyncio.create_task(receiver.close())
        await asyncio.sleep(0)
        assert not second.done()
        release.set()
        await asyncio.wait_for(asyncio.gather(first, second), timeout=2)
        assert calls == 1
        assert receiver._lifecycle_state == "closed"
        with pytest.raises(sqlite3.ProgrammingError):
            receiver._db.execute("SELECT 1")
    finally:
        release.set()
        if not first.done():
            await first
        await receiver.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("phase", ("send", "retry", "put_context", "sync_context"))
async def test_close_during_inflight_operation_preserves_durable_retry_state(tmp_path, phase):
    sender_signer, _ = signing.Signer.generate("skydive")
    receiver_signer, _ = signing.Signer.generate("codex")
    ca = CA()
    ca_path = write(tmp_path / "factory-ca.pem", ca.pem)
    sender_cert, sender_key = tls_material(tmp_path, ca, "skydive")
    receiver_cert, receiver_key = tls_material(tmp_path, ca, "codex")
    trusted = tmp_path / "trusted.toml"
    signing.write_trusted_keys(
        trusted,
        {"skydive": sender_signer.public_key_line(), "codex": receiver_signer.public_key_line()},
    )
    receiver = node(
        tmp_path,
        "codex",
        receiver_signer,
        trusted,
        {"skydive": member("127.0.0.1", 0, sender_cert)},
        ca_path,
        receiver_cert,
        receiver_key,
    )
    host, port = await receiver.start()
    members = {"codex": member(host, port, receiver_cert)}
    sender = node(tmp_path, "skydive", sender_signer, trusted, members, ca_path, sender_cert, sender_key)
    real_exchange = sender._exchange

    async def unavailable(target, packet):
        raise ConfigError("synthetic peer unavailable")

    if phase == "retry":
        sender._exchange = unavailable
        with pytest.raises(ConfigError, match="synthetic peer unavailable"):
            await sender.send(to="codex", thread="close-flight", type="note", body="durable first")
    elif phase == "sync_context":
        sender._exchange = unavailable
        with pytest.raises(ConfigError, match="synthetic peer unavailable"):
            await sender.put_context(to="codex", key="skydive-close", value="durable context")

    accepted = asyncio.Event()
    hold_after_accept = asyncio.Event()

    async def accept_then_wait(target, packet):
        await real_exchange(target, packet)
        accepted.set()
        await hold_after_accept.wait()

    sender._exchange = accept_then_wait
    sender._close_drain_timeout = 0.01
    if phase == "send":
        operation = sender.send(to="codex", thread="close-flight", type="note", body="durable first")
    elif phase == "retry":
        operation = sender.retry_outbox()
    elif phase == "put_context":
        operation = sender.put_context(to="codex", key="skydive-close", value="durable context")
    else:
        operation = sender.sync_context("codex")
    task = asyncio.create_task(operation)
    try:
        await asyncio.wait_for(accepted.wait(), timeout=1)
        if phase in {"send", "retry"}:
            msg_id, original = sender._db.execute(
                "SELECT id,payload FROM sent ORDER BY rowid LIMIT 1"
            ).fetchone()
            assert [message["id"] for message in receiver.inbox()] == [msg_id]
        else:
            assert receiver.context()["skydive-close"]["value"] == "durable context"
        await sender.close()
        with pytest.raises(asyncio.CancelledError):
            await task

        sender = node(tmp_path, "skydive", sender_signer, trusted, members, ca_path, sender_cert, sender_key)
        sender._exchange = real_exchange
        if phase in {"send", "retry"}:
            assert sender.outbox()[0]["status"] == "pending-peer"
            assert sender._db.execute("SELECT id,payload FROM sent").fetchone() == (msg_id, original)
            assert await sender.retry_outbox() == {"peer_accepted": 1, "pending": 0}
            assert len(receiver.inbox()) == 1
            assert sender.outbox()[0]["agent_read"] == "unknown"
        else:
            assert sender.context()["skydive-close"]["value"] == "durable context"
            assert await sender.sync_context("codex") == 1
            assert receiver._db.execute(
                "SELECT COUNT(*) FROM context WHERE key='skydive-close'"
            ).fetchone() == (1,)
    finally:
        hold_after_accept.set()
        if not task.done():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        await sender.close()
        await receiver.close()


@pytest.mark.asyncio
async def test_start_and_close_race_is_bounded_and_does_not_close_live_sqlite(tmp_path, monkeypatch):
    signer, _ = signing.Signer.generate("codex")
    peer, _ = signing.Signer.generate("skydive")
    ca = CA()
    ca_path = write(tmp_path / "factory-ca.pem", ca.pem)
    cert, key = tls_material(tmp_path, ca, "codex")
    peer_cert, _ = tls_material(tmp_path, ca, "skydive")
    trusted = tmp_path / "trusted.toml"
    signing.write_trusted_keys(
        trusted, {"codex": signer.public_key_line(), "skydive": peer.public_key_line()}
    )
    receiver = node(
        tmp_path,
        "codex",
        signer,
        trusted,
        {"skydive": member("127.0.0.1", 7442, peer_cert)},
        ca_path,
        cert,
        key,
    )
    real_start_server = asyncio.start_server
    start_entered = asyncio.Event()
    allow_start = asyncio.Event()

    async def delayed_start_server(*args, **kwargs):
        start_entered.set()
        await allow_start.wait()
        return await real_start_server(*args, **kwargs)

    monkeypatch.setattr("context_peer.mesh.asyncio.start_server", delayed_start_server)
    receiver._close_lock_timeout = 0.02
    start_task = asyncio.create_task(receiver.start())
    try:
        await asyncio.wait_for(start_entered.wait(), timeout=1)
        with pytest.raises(ConfigError, match="listener start is still in progress"):
            await receiver.close()
        assert receiver._lifecycle_state == "starting"
        assert receiver._db.execute("SELECT COUNT(*) FROM inbox").fetchone() == (0,)
        allow_start.set()
        host, port = await start_task
        assert host == "127.0.0.1" and port > 0
        await receiver.close()
    finally:
        allow_start.set()
        if not start_task.done():
            await start_task
        await receiver.close()


@pytest.mark.asyncio
async def test_close_leaves_sqlite_open_when_operation_ignores_cancellation(tmp_path):
    sender_signer, _ = signing.Signer.generate("skydive")
    receiver_signer, _ = signing.Signer.generate("codex")
    ca = CA()
    ca_path = write(tmp_path / "factory-ca.pem", ca.pem)
    sender_cert, sender_key = tls_material(tmp_path, ca, "skydive")
    receiver_cert, receiver_key = tls_material(tmp_path, ca, "codex")
    trusted = tmp_path / "trusted.toml"
    signing.write_trusted_keys(
        trusted,
        {"skydive": sender_signer.public_key_line(), "codex": receiver_signer.public_key_line()},
    )
    receiver = node(
        tmp_path,
        "codex",
        receiver_signer,
        trusted,
        {"skydive": member("127.0.0.1", 0, sender_cert)},
        ca_path,
        receiver_cert,
        receiver_key,
    )
    host, port = await receiver.start()
    sender = node(
        tmp_path,
        "skydive",
        sender_signer,
        trusted,
        {"codex": member(host, port, receiver_cert)},
        ca_path,
        sender_cert,
        sender_key,
    )
    real_exchange = sender._exchange
    accepted = asyncio.Event()
    cancellation_seen = asyncio.Event()
    release = asyncio.Event()

    async def accept_then_ignore_cancel(target, packet):
        await real_exchange(target, packet)
        accepted.set()
        try:
            await asyncio.Future()
        except asyncio.CancelledError:
            cancellation_seen.set()
            await release.wait()

    sender._exchange = accept_then_ignore_cancel
    sender._close_drain_timeout = 0.01
    sender._close_cancel_timeout = 0.01
    task = asyncio.create_task(
        sender.send(to="codex", thread="close-resistant", type="note", body="uncertain until settled")
    )
    try:
        await asyncio.wait_for(accepted.wait(), timeout=1)
        with pytest.raises(ConfigError, match="SQLite state remains open"):
            await sender.close()
        await asyncio.wait_for(cancellation_seen.wait(), timeout=1)
        assert not task.done()
        assert sender._db.execute("SELECT peer_accepted FROM sent").fetchone() == (0,)
        release.set()
        await task
        assert sender._db.execute("SELECT peer_accepted FROM sent").fetchone() == (1,)
        await sender.close()
        assert len(receiver.inbox()) == 1
    finally:
        release.set()
        if not task.done():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        await sender.close()
        await receiver.close()


@pytest.mark.asyncio
async def test_close_cancels_send_waiting_in_writer_wait_closed(tmp_path, monkeypatch):
    sender_signer, _ = signing.Signer.generate("skydive")
    receiver_signer, _ = signing.Signer.generate("codex")
    ca = CA()
    ca_path = write(tmp_path / "factory-ca.pem", ca.pem)
    sender_cert, sender_key = tls_material(tmp_path, ca, "skydive")
    receiver_cert, _ = tls_material(tmp_path, ca, "codex")
    trusted = tmp_path / "trusted.toml"
    signing.write_trusted_keys(
        trusted,
        {"skydive": sender_signer.public_key_line(), "codex": receiver_signer.public_key_line()},
    )
    sender = node(
        tmp_path,
        "skydive",
        sender_signer,
        trusted,
        {"codex": member("127.0.0.1", 7442, receiver_cert)},
        ca_path,
        sender_cert,
        sender_key,
    )
    peer_der = ssl.PEM_cert_to_DER_cert(Path(receiver_cert).read_text("ascii"))
    wait_closed_entered = asyncio.Event()
    wait_closed_cancelled = asyncio.Event()
    connection_count = 0

    class FakeSSLObject:
        def getpeercert(self, binary_form=False):
            return peer_der if binary_form else {}

    class FakeReader:
        async def readline(self):
            return b'{"accepted":true}\n'

    class FakeWriter:
        def __init__(self, block):
            self.block = block
            self.ssl_object = FakeSSLObject()

        def get_extra_info(self, name):
            return self.ssl_object if name == "ssl_object" else None

        def write(self, data):
            self.packet = data

        async def drain(self):
            return None

        def close(self):
            self.closed = True

        async def wait_closed(self):
            if not self.block:
                return None
            wait_closed_entered.set()
            try:
                await asyncio.Future()
            except asyncio.CancelledError:
                wait_closed_cancelled.set()
                raise

    async def fake_open_connection(*args, **kwargs):
        nonlocal connection_count
        connection_count += 1
        return FakeReader(), FakeWriter(block=connection_count == 1)

    monkeypatch.setattr("context_peer.mesh.asyncio.open_connection", fake_open_connection)
    sender._close_drain_timeout = 0.01
    task = asyncio.create_task(
        sender.send(to="codex", thread="writer-close", type="note", body="persist before transport")
    )
    try:
        await asyncio.wait_for(wait_closed_entered.wait(), timeout=1)
        await sender.close()
        with pytest.raises(asyncio.CancelledError):
            await task
        await asyncio.wait_for(wait_closed_cancelled.wait(), timeout=1)

        sender = node(
            tmp_path,
            "skydive",
            sender_signer,
            trusted,
            {"codex": member("127.0.0.1", 7442, receiver_cert)},
            ca_path,
            sender_cert,
            sender_key,
        )
        assert sender.outbox()[0]["status"] == "pending-peer"
        assert await sender.retry_outbox() == {"peer_accepted": 1, "pending": 0}
    finally:
        if not task.done():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        await sender.close()


@pytest.mark.asyncio
async def test_legacy_delivered_column_migrates_without_changing_acceptance_state(tmp_path):
    signer, _ = signing.Signer.generate("codex")
    peer, _ = signing.Signer.generate("skydive")
    ca = CA()
    ca_path = write(tmp_path / "factory-ca.pem", ca.pem)
    cert, key = tls_material(tmp_path, ca, "codex")
    peer_cert, _ = tls_material(tmp_path, ca, "skydive")
    trusted = tmp_path / "trusted.toml"
    signing.write_trusted_keys(
        trusted, {"codex": signer.public_key_line(), "skydive": peer.public_key_line()}
    )
    store = tmp_path / "codex.sqlite3"
    old = sqlite3.connect(store)
    old.execute(
        "CREATE TABLE sent (id TEXT PRIMARY KEY, project TEXT NOT NULL, thread TEXT NOT NULL, "
        "payload BLOB NOT NULL, delivered INTEGER NOT NULL)"
    )
    old.executemany(
        "INSERT INTO sent(id,project,thread,payload,delivered) VALUES(?,?,?,?,?)",
        [
            ("old-accepted", "factory", "old", b"accepted", 1),
            ("old-pending", "factory", "old", b"pending", 0),
        ],
    )
    old.executescript(
        "CREATE TRIGGER interrupt_legacy_copy BEFORE UPDATE ON sent "
        "WHEN OLD.id='old-pending' BEGIN SELECT RAISE(ABORT, 'synthetic migration interruption'); END;"
    )
    old.commit()
    old.close()
    with pytest.raises(sqlite3.IntegrityError, match="synthetic migration interruption"):
        node(
            tmp_path,
            "codex",
            signer,
            trusted,
            {"skydive": member("127.0.0.1", 1, peer_cert)},
            ca_path,
            cert,
            key,
        )
    interrupted = sqlite3.connect(store)
    try:
        columns = {row[1] for row in interrupted.execute("PRAGMA table_info(sent)")}
        assert "peer_accepted" not in columns
        assert interrupted.execute("SELECT id,delivered FROM sent ORDER BY id").fetchall() == [
            ("old-accepted", 1),
            ("old-pending", 0),
        ]
        interrupted.execute("DROP TRIGGER interrupt_legacy_copy")
        interrupted.commit()
    finally:
        interrupted.close()
    peer_node = node(
        tmp_path,
        "codex",
        signer,
        trusted,
        {"skydive": member("127.0.0.1", 1, peer_cert)},
        ca_path,
        cert,
        key,
    )
    try:
        assert peer_node._db.execute("SELECT id,peer_accepted FROM sent ORDER BY id").fetchall() == [
            ("old-accepted", 1),
            ("old-pending", 0),
        ]

        async def accept_synthetically(target, packet):
            return None

        peer_node._exchange = accept_synthetically
        await peer_node.send(to="skydive", thread="legacy", type="note", body="new row")
        assert peer_node._db.execute(
            "SELECT peer_accepted,delivered FROM sent WHERE thread='legacy'"
        ).fetchone() == (1, 1)
        await peer_node.close()
        partial = sqlite3.connect(store)
        partial.execute("UPDATE sent SET peer_accepted=1 WHERE id='old-pending'")
        partial.commit()
        partial.close()
        peer_node = node(
            tmp_path,
            "codex",
            signer,
            trusted,
            {"skydive": member("127.0.0.1", 1, peer_cert)},
            ca_path,
            cert,
            key,
        )
        assert peer_node._db.execute(
            "SELECT peer_accepted,delivered FROM sent WHERE id='old-pending'"
        ).fetchone() == (0, 0)
    finally:
        peer_node._db.close()


def test_concurrent_node_initialization_serializes_legacy_migration(tmp_path, monkeypatch):
    signer, _ = signing.Signer.generate("codex")
    peer, _ = signing.Signer.generate("skydive")
    ca = CA()
    ca_path = write(tmp_path / "factory-ca.pem", ca.pem)
    cert, key = tls_material(tmp_path, ca, "codex")
    peer_cert, _ = tls_material(tmp_path, ca, "skydive")
    trusted = tmp_path / "trusted.toml"
    signing.write_trusted_keys(
        trusted, {"codex": signer.public_key_line(), "skydive": peer.public_key_line()}
    )
    store = tmp_path / "codex.sqlite3"
    old = sqlite3.connect(store)
    old.execute(
        "CREATE TABLE sent (id TEXT PRIMARY KEY, project TEXT NOT NULL, thread TEXT NOT NULL, "
        "payload BLOB NOT NULL, delivered INTEGER NOT NULL)"
    )
    old.executemany(
        "INSERT INTO sent(id,project,thread,payload,delivered) VALUES(?,?,?,?,?)",
        [
            ("old-accepted", "factory", "old", b"accepted", 1),
            ("old-pending", "factory", "old", b"pending", 0),
        ],
    )
    old.commit()
    old.close()
    original_migrate = MeshNode._migrate_sent_schema
    barrier = Barrier(2)

    def synchronized_migrate(instance):
        barrier.wait(timeout=5)
        original_migrate(instance)

    monkeypatch.setattr(MeshNode, "_migrate_sent_schema", synchronized_migrate)

    def initialize_and_read():
        instance = node(
            tmp_path,
            "codex",
            signer,
            trusted,
            {"skydive": member("127.0.0.1", 7442, peer_cert)},
            ca_path,
            cert,
            key,
        )
        try:
            return instance._db.execute("SELECT id,peer_accepted FROM sent ORDER BY id").fetchall()
        finally:
            instance._db.close()

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _index: initialize_and_read(), range(2)))
    expected = [("old-accepted", 1), ("old-pending", 0)]
    assert results == [expected, expected]


@pytest.mark.asyncio
async def test_retry_skips_a_down_destination_and_delivers_to_a_healthy_peer(tmp_path):
    a, _ = signing.Signer.generate("skydive")
    b, _ = signing.Signer.generate("aider")
    c, _ = signing.Signer.generate("codex")
    ca = CA()
    ca_path = write(tmp_path / "factory-ca.pem", ca.pem)
    a_cert, a_key = tls_material(tmp_path, ca, "skydive")
    b_cert, b_key = tls_material(tmp_path, ca, "aider")
    c_cert, c_key = tls_material(tmp_path, ca, "codex")
    trusted = tmp_path / "trusted.toml"
    signing.write_trusted_keys(
        trusted,
        {"skydive": a.public_key_line(), "aider": b.public_key_line(), "codex": c.public_key_line()},
    )
    receiver = node(
        tmp_path,
        "aider",
        b,
        trusted,
        {"skydive": member("127.0.0.1", 0, a_cert)},
        ca_path,
        b_cert,
        b_key,
    )
    host, port = await receiver.start()
    sender = node(
        tmp_path,
        "skydive",
        a,
        trusted,
        {
            "codex": member("127.0.0.1", unused_local_port(), c_cert),
            "aider": member(host, port, b_cert),
        },
        ca_path,
        a_cert,
        a_key,
    )
    real_exchange = sender._exchange
    try:
        with pytest.raises(ConfigError, match="mesh connection failed"):
            await sender.send(to="codex", thread="down", type="note", body="offline")

        async def lose_healthy_reply(target, packet):
            await real_exchange(target, packet)
            raise ConfigError("synthetic lost response")

        sender._exchange = lose_healthy_reply
        with pytest.raises(ConfigError, match="synthetic lost response"):
            await sender.send(to="aider", thread="healthy", type="note", body="online")
        sender._exchange = real_exchange
        assert await sender.retry_outbox() == {"peer_accepted": 1, "pending": 1}
        states = {item["to"]: item["status"] for item in sender.outbox()}
        assert states == {"codex": "pending-peer", "aider": "peer-accepted"}
        assert [m["body"] for m in receiver.inbox()] == ["online"]
    finally:
        await sender.close()
        await receiver.close()


@pytest.mark.asyncio
async def test_revoked_pending_recipient_remains_visible_but_is_not_retried(tmp_path):
    sender_signer, _ = signing.Signer.generate("skydive")
    recipient_signer, _ = signing.Signer.generate("codex")
    ca = CA()
    ca_path = write(tmp_path / "factory-ca.pem", ca.pem)
    sender_cert, sender_key = tls_material(tmp_path, ca, "skydive")
    recipient_cert, _ = tls_material(tmp_path, ca, "codex")
    trusted = tmp_path / "trusted.toml"
    signing.write_trusted_keys(
        trusted,
        {"skydive": sender_signer.public_key_line(), "codex": recipient_signer.public_key_line()},
    )
    sender = node(
        tmp_path,
        "skydive",
        sender_signer,
        trusted,
        {"codex": member("127.0.0.1", 7443, recipient_cert)},
        ca_path,
        sender_cert,
        sender_key,
    )
    attempted = []

    async def unavailable(target, packet):
        attempted.append((target, packet))
        raise ConfigError("synthetic peer unavailable")

    sender._exchange = unavailable
    try:
        with pytest.raises(ConfigError, match="synthetic peer unavailable"):
            await sender.send(to="codex", thread="revoked", type="note", body="private body")
        sender.members.pop("codex")
        row = sender.outbox()[0]
        assert row["status"] == "blocked-membership"
        assert row["to"] == "codex"
        assert "body" not in row and "payload" not in row and "refs" not in row
        assert await sender.retry_outbox() == {"peer_accepted": 0, "pending": 1}
        assert len(attempted) == 1  # only the original send was attempted
        assert sender._db.execute("SELECT peer_accepted FROM sent").fetchone() == (0,)
    finally:
        await sender.close()


@pytest.mark.asyncio
async def test_unpinned_sender_is_rejected_even_when_endpoint_is_configured(tmp_path):
    a, _ = signing.Signer.generate("skydive")
    rogue, _ = signing.Signer.generate("intruder")
    codex, _ = signing.Signer.generate("codex")
    ca = CA()
    ca_path = write(tmp_path / "factory-ca.pem", ca.pem)
    cert, key = tls_material(tmp_path, ca, "codex")
    rogue_cert, rogue_key = tls_material(tmp_path, ca, "intruder")
    trusted = tmp_path / "trusted.toml"
    signing.write_trusted_keys(trusted, {"codex": codex.public_key_line(), "skydive": a.public_key_line()})
    receiver = node(
        tmp_path,
        "codex",
        codex,
        trusted,
        {"intruder": member("127.0.0.1", 0, rogue_cert)},
        ca_path,
        cert,
        key,
    )
    host, port = await receiver.start()
    env = envelope.build(
        sender="intruder", to="codex", project="factory", thread="auth", type="note", body="spoof"
    )
    subject = envelope.subject("factory", "auth", "intruder", "codex")
    env["sig"] = rogue.sign(signing.message_payload(subject, env))
    frame = {
        "kind": "message",
        "factory": "skydive",
        "to_node": "codex",
        "subject": subject,
        "envelope": env,
        "proof": rogue.sign(
            signing.canonical(
                {
                    "v": 1,
                    "kind": "message",
                    "factory": "skydive",
                    "recipient": "codex",
                    "subject": subject,
                    "envelope": env,
                }
            )
        ),
    }
    try:
        ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(ca_path))
        ctx.load_cert_chain(rogue_cert, rogue_key)
        reader, writer = await asyncio.open_connection(host, port, ssl=ctx, server_hostname=host)
        writer.write(json.dumps(frame, separators=(",", ":")).encode() + b"\n")
        await writer.drain()
        assert await reader.readline() == b'{"accepted":false}\n'
        writer.close()
        await writer.wait_closed()
        assert receiver.rejected == 1
        assert receiver.inbox() == []
    finally:
        await receiver.close()


def test_poisoned_local_item_is_counted_and_skipped(tmp_path):
    a, _ = signing.Signer.generate("skydive")
    b, _ = signing.Signer.generate("codex")
    ca = CA()
    ca_path = write(tmp_path / "factory-ca.pem", ca.pem)
    a_cert, a_key = tls_material(tmp_path, ca, "skydive")
    cert, key = tls_material(tmp_path, ca, "codex")
    trusted = tmp_path / "trusted.toml"
    signing.write_trusted_keys(trusted, {"codex": b.public_key_line(), "skydive": a.public_key_line()})
    receiver = node(
        tmp_path,
        "codex",
        b,
        trusted,
        {"skydive": member("127.0.0.1", 1, a_cert)},
        ca_path,
        cert,
        key,
    )
    try:
        receiver._db.execute(
            "INSERT INTO inbox(id,sender,subject,payload,received) VALUES(?,?,?,?,?)",
            ("00000000-0000-0000-0000-000000000000", "skydive", "cpeer.msg.factory.t.skydive.codex", b"{", 0),
        )
        receiver._db.execute(
            "INSERT INTO context(id,project,key,author,ts,value,sig) VALUES(?,?,?,?,?,?,?)",
            ("poison", "factory", "poison", "skydive", "2026-01-01T00:00:00Z", b"{", "invalid"),
        )
        receiver._db.execute(
            "INSERT INTO sent(id,project,thread,payload) VALUES(?,?,?,?)",
            ("poison", "factory", "thread", b"{"),
        )
        receiver._db.commit()
        assert receiver.inbox() == []
        assert receiver.context() == {}
        assert receiver._sent_count("factory", "thread") == 0
        assert receiver._guard_peer.rejected_summary() is not None
    finally:
        receiver._db.close()


def test_local_manifest_builds_a_standalone_node_without_network_access(tmp_path):
    signer, seed = signing.Signer.generate("codex")
    other, _ = signing.Signer.generate("skydive")
    trusted = tmp_path / "trusted.toml"
    signing.write_trusted_keys(
        trusted, {"codex": signer.public_key_line(), "skydive": other.public_key_line()}
    )
    credentials = tmp_path / "codex.toml"
    credentials.write_text(f'signing_key = "{seed}"\n', "utf-8")
    credentials.chmod(0o600)
    ca = CA()
    ca_path = write(tmp_path / "ca.pem", ca.pem)
    cert, key = tls_material(tmp_path, ca, "codex")
    peer_cert, _ = tls_material(tmp_path, ca, "skydive")
    manifest = tmp_path / "mesh.toml"
    manifest_text = (
        'factory = "skydive"\nproject = "factory"\nhost = "127.0.0.1"\nport = 0\n'
        'tls_ca = "ca.pem"\ntls_cert = "codex.pem"\ntls_key = "codex.key"\n'
        '[members.skydive]\nhost = "127.0.0.1"\nport = 7442\nprojects = ["factory"]\n'
    )
    node_cfg = Config(
        agent="codex", credentials=str(credentials), trusted_keys=str(trusted), mesh_config=str(manifest)
    )
    manifest.write_text(manifest_text, "utf-8")
    with pytest.raises(ConfigError, match="tls_cert_sha256"):
        from_config(node_cfg)
    manifest.write_text(manifest_text + f'tls_cert_sha256 = "{tls_fingerprint(peer_cert)}"\n', "utf-8")
    peer = from_config(node_cfg)
    try:
        assert peer.identity == "codex" and peer.project == "factory"
        assert peer.members["skydive"].port == 7442
        assert peer.tls_ca == str(ca_path)
        assert peer.tls_cert == cert and peer.tls_key == key
    finally:
        peer._db.close()


def test_manifest_non_string_tls_path_is_a_config_error(tmp_path):
    signer, seed = signing.Signer.generate("codex")
    trusted = tmp_path / "trusted.toml"
    signing.write_trusted_keys(trusted, {"codex": signer.public_key_line()})
    credentials = tmp_path / "codex.toml"
    credentials.write_text(f'signing_key = "{seed}"\n', "utf-8")
    credentials.chmod(0o600)
    manifest = tmp_path / "mesh.toml"
    manifest.write_text(
        'factory = "skydive"\nproject = "factory"\nhost = "127.0.0.1"\nport = 0\n'
        'tls_ca = ["ca.pem"]\ntls_cert = "codex.pem"\ntls_key = "codex.key"\n'
        "members = {}\n",
        "utf-8",
    )
    node_cfg = Config(
        agent="codex", credentials=str(credentials), trusted_keys=str(trusted), mesh_config=str(manifest)
    )
    with pytest.raises(ConfigError, match="mesh TLS file paths must be non-empty strings"):
        from_config(node_cfg)
