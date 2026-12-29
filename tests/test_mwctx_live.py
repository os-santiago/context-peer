"""Multi-writer context on one live JetStream server (docs/adr/0001-multi-writer-context.md).

Set CPEER_TEST_MWCTX=1 with podman or docker available. The module starts its own throwaway NATS
server (unique name, a port on 127.0.0.1 chosen by the runtime) and removes it at the end. It does not
share the server of the other integration tests, because the bucket switches every client on a server
to the multi-writer context.
"""

import os
import re
import shutil
import subprocess
import time
import uuid
from pathlib import Path

import pytest

from context_peer import mwctx, signing
from context_peer.client import Peer
from context_peer.config import Config
from context_peer.errors import ConflictError, NotFoundError, ValidationError

ROOT = Path(__file__).resolve().parent.parent
IMAGE = re.search(
    r"image: (docker\.io/library/nats:\S+)", (ROOT / "deploy" / "compose.yaml").read_text()
).group(1)
RUNTIME = os.environ.get("CPEER_TEST_CONTAINER_RUNTIME") or shutil.which("podman") or shutil.which("docker")
PREFIX = os.environ.get("CPEER_TEST_CONTAINER_PREFIX", "cpeer-mw")

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        os.environ.get("CPEER_TEST_MWCTX") != "1" or not RUNTIME,
        reason="set CPEER_TEST_MWCTX=1 (needs podman or docker)",
    ),
]
RUNTIME_ENV = dict(os.environ)


def rt(*args: str) -> str:
    out = subprocess.run([RUNTIME, *args], capture_output=True, text=True, timeout=120, env=RUNTIME_ENV)
    if out.returncode != 0:
        raise RuntimeError(f"{RUNTIME} {args[0]} failed: {out.stderr.strip()}")
    return out.stdout.strip()


@pytest.fixture(scope="module")
def server_url():
    name = f"{PREFIX}-{uuid.uuid4().hex[:8]}-nats"
    rt("run", "-d", "--rm", "--name", name, "-p", "127.0.0.1::4222", IMAGE, "-js")
    try:
        port = int(rt("port", name, "4222/tcp").splitlines()[0].rsplit(":", 1)[1])
        url = f"nats://127.0.0.1:{port}"
        deadline = time.time() + 30
        while True:
            try:
                import socket

                socket.create_connection(("127.0.0.1", port), timeout=1).close()
                break
            except OSError:
                if time.time() > deadline:
                    raise
                time.sleep(0.3)
        yield url
    finally:
        subprocess.run([RUNTIME, "rm", "-f", name], capture_output=True, timeout=60, env=RUNTIME_ENV)


@pytest.fixture
def mk(server_url, run_id, keyring):
    peers: list[Peer] = []

    async def factory(name: str, project: str | None = None) -> Peer:
        agent = name if name == "human" else f"{name}-{run_id}"
        cfg = Config(
            server=server_url,
            agent=agent,
            project=project or f"mw-{run_id}",
            credentials=keyring.credentials(agent),
            trusted_keys=str(keyring.trusted),
        )
        peer = await Peer(cfg).connect()
        await peer.provision([agent], multi_writer_ctx=True)
        peers.append(peer)
        return peer

    yield factory
    # closed by each test through close()


async def close(*ps: Peer) -> None:
    for p in ps:
        await p.close()


async def raw_entry(
    peer: Peer, project: str, key: str, value: str, vv: dict[str, int], home: str = "hub"
) -> bytes:
    """Store a signed entry directly, without the client's revision check (a write made on another
    node during a partition looks exactly like this once it arrives)."""
    me = peer.cfg.agent
    data = peer._sign_doc(mwctx.BUCKET, f"{project}.{key}.{me}", mwctx.content(value, vv, home))
    await peer.js.publish(f"$KV.{mwctx.BUCKET}.{project}.{key}.{me}", data, stream=f"KV_{mwctx.BUCKET}")
    return data


async def test_write_read_compare_and_set_and_blind_overwrite(mk):
    claude = await mk("claude")
    codex = await mk("codex", claude.cfg.project)
    p = claude.cfg.project
    try:
        r1 = await claude.ctx_put(p, "environment", "e1")
        assert r1 == 1
        assert await codex.ctx_get(p, "environment") == ("e1", 1)
        with pytest.raises(ConflictError, match="already exists"):
            await codex.ctx_put(p, "environment", "blind")
        r2 = await codex.ctx_put(p, "environment", "e2", expected_revision=r1)
        assert r2 == 2
        with pytest.raises(ConflictError, match="revision check failed"):
            await claude.ctx_put(p, "environment", "stale", expected_revision=r1)
        assert await claude.ctx_get(p, "environment") == ("e2", 2)
        view = await claude.ctx_view(p, "environment")
        assert not view.conflict
        assert view.winner.vv == {claude.cfg.agent: 1, codex.cfg.agent: 1}
        assert view.winner.home == "hub"  # a server without a JetStream domain
        assert await claude.ctx_conflicts(p) == []
    finally:
        await close(claude, codex)


async def test_concurrent_versions_are_flagged_listed_and_resolved(mk):
    claude = await mk("claude")
    codex = await mk("codex", claude.cfg.project)
    p = claude.cfg.project
    try:
        await raw_entry(codex, p, "environment", "codex on leaf a", {codex.cfg.agent: 1}, home="leaf-a")
        await raw_entry(claude, p, "environment", "claude on the hub", {claude.cfg.agent: 1})
        view = await codex.ctx_view(p, "environment")
        assert view.conflict and len(view.heads) == 2
        expected_winner = max(view.heads, key=lambda e: (e.ts, e.writer, e.digest))
        assert view.winner is expected_winner
        assert view.revision == 2
        # Every reader shows the same winner and revision.
        assert await claude.ctx_get(p, "environment") == (expected_winner.value, 2)
        (item,) = await claude.ctx_conflicts(p)
        assert item["key"] == f"{p}.environment"
        assert {h["value"] for h in item["heads"]} == {"codex on leaf a", "claude on the hub"}
        assert [h["winner"] for h in item["heads"]].count(True) == 1
        assert {h["home"] for h in item["heads"]} == {"leaf-a", "hub"}
        with pytest.raises(ConflictError, match="concurrent versions"):
            await claude.ctx_put(p, "environment", "merged", expected_revision=2)
        r = await claude.ctx_put(p, "environment", "merged", expected_revision=2, resolve=True)
        assert r == 3  # claude 2 + codex 1
        view = await codex.ctx_view(p, "environment")
        assert not view.conflict and view.winner.value == "merged"
        assert await codex.ctx_conflicts(p) == []
    finally:
        await close(claude, codex)


async def test_the_local_revision_check_is_atomic(mk):
    """An entry stored between the read and the write (by another local writer, or by replication)
    fails the write: the publish carries the last sequence of the whole key."""
    claude = await mk("claude")
    codex = await mk("codex", claude.cfg.project)
    p = claude.cfg.project
    try:
        r1 = await claude.ctx_put(p, "environment", "e1")
        stale = await codex._ctx_merged(p, "environment")
        await raw_entry(claude, p, "environment", "racing", {claude.cfg.agent: 2})

        async def read_before_the_race(project, key):
            return stale

        codex._ctx_merged = read_before_the_race
        with pytest.raises(ConflictError, match="changed concurrently"):
            await codex.ctx_put(p, "environment", "lost?", expected_revision=r1)
    finally:
        await close(claude, codex)


async def test_the_legacy_value_takes_part_as_v1_and_a_later_legacy_write_conflicts(mk):
    claude = await mk("claude")
    codex = await mk("codex", claude.cfg.project)
    p = claude.cfg.project
    try:
        legacy_rev = await claude.ctx_put(p, "environment", "from an older client", legacy=True)
        view = await codex.ctx_view(p, "environment")
        assert [(e.writer, e.author, e.value) for e in view.heads] == [
            (mwctx.LEGACY_WRITER, claude.cfg.agent, "from an older client")
        ]
        assert view.revision == legacy_rev
        r = await codex.ctx_put(p, "environment", "v2 on top", expected_revision=legacy_rev)
        assert r == legacy_rev + 1
        view = await claude.ctx_view(p, "environment")
        assert view.winner.vv == {mwctx.LEGACY_WRITER: legacy_rev, codex.cfg.agent: 1}
        assert not view.conflict
        # An older client keeps writing the legacy bucket: concurrent, so visible, not hidden.
        await claude.ctx_put(
            p, "environment", "older client again", expected_revision=legacy_rev, legacy=True
        )
        view = await codex.ctx_view(p, "environment")
        assert view.conflict
        assert {e.value for e in view.heads} == {"v2 on top", "older client again"}
        assert {e.author for e in view.heads} == {claude.cfg.agent, codex.cfg.agent}
    finally:
        await close(claude, codex)


async def test_context_is_human_only_in_the_multi_writer_bucket(mk):
    human = await mk("human")
    codex = await mk("codex", human.cfg.project)
    p = human.cfg.project
    try:
        with pytest.raises(ValidationError, match="only the 'human'"):
            await codex.ctx_put(p, "context", "agents may not write context")
        rev = await human.ctx_put(p, "context", "Goal: ship")
        assert await codex.ctx_get(p, "context") == ("Goal: ship", rev)
        # An agent's correctly signed entry under human's subject, or under its own, is never read.
        forged = codex._sign_doc(mwctx.BUCKET, f"{p}.context.human", mwctx.content("x", {"human": 9}, "hub"))
        await codex.js.publish(f"$KV.{mwctx.BUCKET}.{p}.context.human", forged, stream=f"KV_{mwctx.BUCKET}")
        await raw_entry(codex, p, "context", "mine", {codex.cfg.agent: 1})
        assert await codex.ctx_get(p, "context") == ("Goal: ship", rev)
        assert codex.rejected["wrong author"] == 1
    finally:
        await close(human, codex)


async def test_poison_entries_are_counted_and_never_change_the_value(mk):
    claude = await mk("claude")
    codex = await mk("codex", claude.cfg.project)
    p = claude.cfg.project
    other = f"{p}-other"
    me = codex.cfg.agent
    subject = f"$KV.{mwctx.BUCKET}.{p}.environment.{me}"
    stream = f"KV_{mwctx.BUCKET}"
    try:
        genuine = await raw_entry(codex, p, "environment", "genuine", {me: 1})
        for junk in (b"", b"{", b"[]", b'{"v":1}', b"\xff" * 10, b"x" * 230_000):
            await claude.js.publish(subject, junk, stream=stream)
        # Cross-key and cross-project replays of the genuine entry.
        await claude.js.publish(f"$KV.{mwctx.BUCKET}.{other}.environment.{me}", genuine, stream=stream)
        await claude.js.publish(f"$KV.{mwctx.BUCKET}.{p}.context.{me}", genuine, stream=stream)
        # A legacy document replayed into the multi-writer bucket.
        legacy = codex._sign_doc("CPEER_CTX", f"{p}.environment", "legacy doc")
        await claude.js.publish(subject, legacy, stream=stream)
        # Another identity's signature on codex's subject.
        await claude.js.publish(
            subject,
            claude._sign_doc(mwctx.BUCKET, f"{p}.environment.{me}", mwctx.content("x", {me: 5}, "hub")),
            stream=stream,
        )
        # Correctly signed, malformed vectors and content.
        for content in (
            {"value": "x", "vv": {"someone": 3}, "home": "hub"},
            {"value": "x", "vv": {me: 0}, "home": "hub"},
            {"value": "x", "vv": {me: True}, "home": "hub"},
            {"value": "x", "vv": {me: 2}, "home": "a b"},
            "just text",
        ):
            await codex.js.publish(
                subject, codex._sign_doc(mwctx.BUCKET, f"{p}.environment.{me}", content), stream=stream
            )
        view = await claude.ctx_view(p, "environment")
        assert view.winner.value == "genuine" and not view.conflict
        with pytest.raises(NotFoundError):
            await claude.ctx_get(other, "environment")
        rejected = claude.rejected
        assert rejected["malformed document"] >= 9
        assert rejected["bad or missing signature"] == 2  # the cross-project replay and the legacy document
        assert rejected["wrong author"] == 1
        assert rejected["document too large"] == 1
        # Still writable on top of the junk, with the revision the reader saw.
        assert await claude.ctx_put(p, "environment", "next", expected_revision=view.revision) == 2
    finally:
        await close(claude, codex)


async def test_a_future_dated_entry_is_ignored(mk):
    from datetime import UTC, datetime, timedelta

    claude = await mk("claude")
    codex = await mk("codex", claude.cfg.project)
    p = claude.cfg.project
    me = claude.cfg.agent
    try:
        await claude.ctx_put(p, "environment", "now")
        ahead = (datetime.now(UTC) + timedelta(seconds=3600)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        key = f"{p}.environment.{me}"
        content = mwctx.content("from the future", {me: 7}, "hub")
        sig = claude.signer.sign(signing.doc_payload(mwctx.BUCKET, key, me, ahead, content))
        doc = signing.canonical({"v": 1, "author": me, "ts": ahead, "content": content, "sig": sig})
        await claude.js.publish(f"$KV.{mwctx.BUCKET}.{key}", doc, stream=f"KV_{mwctx.BUCKET}")
        assert (await codex.ctx_get(p, "environment"))[0] == "now"
        assert codex.rejected["future timestamp"] == 1
    finally:
        await close(claude, codex)


async def test_a_rollback_by_history_eviction_is_refused(mk):
    claude = await mk("claude")
    codex = await mk("codex", claude.cfg.project)
    p = claude.cfg.project
    me = claude.cfg.agent
    subject = f"$KV.{mwctx.BUCKET}.{p}.environment.{me}"
    stream = f"KV_{mwctx.BUCKET}"
    try:
        r1 = await claude.ctx_put(p, "environment", "v1")
        first = (await claude.js.get_msg(stream, subject=subject)).data
        r2 = await claude.ctx_put(p, "environment", "v2", expected_revision=r1)
        assert await codex.ctx_get(p, "environment") == ("v2", r2)
        for i in range(mwctx.HISTORY):
            await claude.js.publish(subject, f"junk {i}".encode(), stream=stream)
        await claude.js.publish(subject, first, stream=stream)
        with pytest.raises(NotFoundError):
            await codex.ctx_get(p, "environment")
        assert codex.rejected["rolled back"] == 1
        with pytest.raises(ConflictError, match="older state"):
            await codex.ctx_put(p, "environment", "on a rolled back node", expected_revision=r1)
    finally:
        await close(claude, codex)


async def test_without_the_bucket_the_client_keeps_the_legacy_behaviour(server_url, run_id, keyring):
    """A node where the operator has not enabled the multi-writer context: reads and writes stay
    on the legacy bucket (the revision is the hub's sequence)."""
    # A separate account is not available on this server, so use a second server with no bucket.
    name = f"{PREFIX}-{uuid.uuid4().hex[:8]}-legacy"
    rt("run", "-d", "--rm", "--name", name, "-p", "127.0.0.1::4222", IMAGE, "-js")
    try:
        port = int(rt("port", name, "4222/tcp").splitlines()[0].rsplit(":", 1)[1])
        cfg = Config(
            server=f"nats://127.0.0.1:{port}",
            agent=f"claude-{run_id}",
            project=f"legacy-{run_id}",
            credentials=keyring.credentials(f"claude-{run_id}"),
            trusted_keys=str(keyring.trusted),
        )
        deadline = time.time() + 30
        while True:
            try:
                peer = await Peer(cfg).connect()
                break
            except Exception:
                if time.time() > deadline:
                    raise
                time.sleep(0.3)
        try:
            await peer.provision([cfg.agent])
            assert await peer._ctxv() is None
            rev = await peer.ctx_put(cfg.project, "environment", "legacy")
            kv = await peer.js.key_value("CPEER_CTX")
            assert (await kv.get(f"{cfg.project}.environment")).revision == rev
            assert await peer.ctx_get(cfg.project, "environment") == ("legacy", rev)
        finally:
            await peer.close()
    finally:
        subprocess.run([RUNTIME, "rm", "-f", name], capture_output=True, timeout=60, env=RUNTIME_ENV)


async def test_revoking_a_writer_is_not_taken_for_a_rollback(mk, keyring, tmp_path):
    """The rollback check is per writer: once an identity is revoked its entries are no longer read
    and the revision drops, but the key stays readable and writable."""
    from context_peer.signing import write_trusted_keys

    claude = await mk("claude")
    codex = await mk("codex", claude.cfg.project)
    p = claude.cfg.project
    try:
        r1 = await claude.ctx_put(p, "environment", "e1")
        r2 = await codex.ctx_put(p, "environment", "e2", expected_revision=r1)
        assert await claude.ctx_get(p, "environment") == ("e2", r2)
        revoked = tmp_path / "trusted-after-revocation.toml"
        write_trusted_keys(revoked, {k: v for k, v in keyring.pinned.items() if k != codex.cfg.agent})
        after = await Peer(Config(**{**claude.cfg.__dict__, "trusted_keys": str(revoked)})).connect()
        try:
            assert await after.ctx_get(p, "environment") == ("e1", r1)
            assert after.rejected["rolled back"] == 0
            assert await after.ctx_put(p, "environment", "e3", expected_revision=r1) == r1 + 1
        finally:
            await after.close()
    finally:
        await close(claude, codex)
