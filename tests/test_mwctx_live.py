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
from context_peer.errors import ConflictError, CpeerError, NotFoundError, ValidationError
from context_peer.signing import write_trusted_keys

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
        assert await codex.ctx_get(p, "environment") == ("e1", r1)
        with pytest.raises(ConflictError, match="already exists"):
            await codex.ctx_put(p, "environment", "blind")
        r2 = await codex.ctx_put(p, "environment", "e2", expected_revision=r1)
        assert r2 not in (0, r1)
        with pytest.raises(ConflictError, match="revision check failed"):
            await claude.ctx_put(p, "environment", "stale", expected_revision=r1)
        assert await claude.ctx_get(p, "environment") == ("e2", r2)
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
        rev = view.revision
        assert rev == mwctx.token([h.digest for h in view.heads])
        # Every reader shows the same winner and revision.
        assert await claude.ctx_get(p, "environment") == (expected_winner.value, rev)
        (item,) = await claude.ctx_conflicts(p)
        assert item["key"] == f"{p}.environment"
        assert {h["value"] for h in item["heads"]} == {"codex on leaf a", "claude on the hub"}
        assert [h["winner"] for h in item["heads"]].count(True) == 1
        assert {h["home"] for h in item["heads"]} == {"leaf-a", "hub"}
        with pytest.raises(ConflictError, match="concurrent versions"):
            await claude.ctx_put(p, "environment", "merged", expected_revision=rev)
        r = await claude.ctx_put(p, "environment", "merged", expected_revision=rev, resolve=True)
        view = await codex.ctx_view(p, "environment")
        assert not view.conflict and view.winner.value == "merged"
        assert r == view.revision != rev
        assert view.winner.vv == {claude.cfg.agent: 2, codex.cfg.agent: 1}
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
        assert view.revision == mwctx.token([view.heads[0].digest])
        # The legacy bucket's own revision names a different thing here: refused, never confused.
        with pytest.raises(ConflictError, match="revision check failed"):
            await codex.ctx_put(p, "environment", "v2 on top", expected_revision=legacy_rev)
        r = await codex.ctx_put(p, "environment", "v2 on top", expected_revision=view.revision)
        view = await claude.ctx_view(p, "environment")
        assert r == view.revision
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
        rev = await claude.ctx_put(p, "environment", "next", expected_revision=view.revision)
        assert rev == (await codex.ctx_view(p, "environment")).revision != view.revision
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
            r3 = await after.ctx_put(p, "environment", "e3", expected_revision=r1)
            assert r3 not in (r1, r2)
            assert await after.ctx_get(p, "environment") == ("e3", r3)
        finally:
            await after.close()
    finally:
        await close(claude, codex)


# Regression tests from the independent audit of PR #50 (round 1).


async def _reconnect(peer: Peer, **over) -> Peer:
    return await Peer(Config(**{**peer.cfg.__dict__, **over})).connect()


async def accepted(write) -> int:
    """A write that must succeed: a refusal fails the test as an assertion, with its reason."""
    try:
        return await write
    except CpeerError as exc:
        raise AssertionError(f"write refused: {exc}") from None


async def test_a_key_rotation_keeps_the_key_readable_and_writable(mk, keyring):
    """README 'To rotate a key': same identity, new key. The old entries no longer verify; the
    rollback mark is per pinned key, so this is not taken for a rollback."""
    claude = await mk("claude")
    codex = await mk("codex", claude.cfg.project)
    p = claude.cfg.project
    r1 = await claude.ctx_put(p, "environment", "e1")
    r2 = await codex.ctx_put(p, "environment", "e2", expected_revision=r1)
    assert await claude.ctx_get(p, "environment") == ("e2", r2)
    await close(claude, codex)
    new_creds = keyring.credentials(codex.cfg.agent)  # rotation: a new key pinned for codex
    claude2 = await _reconnect(claude)
    codex2 = await _reconnect(codex, credentials=new_creds)
    try:
        view = await claude2.ctx_view(p, "environment")
        assert not view.rolled_back and claude2.rejected["rolled back"] == 0
        assert (view.winner.value, view.revision) == ("e1", r1)
        r3 = await accepted(codex2.ctx_put(p, "environment", "e3", expected_revision=r1))
        assert codex2.rejected["rolled back"] == 0
        assert await claude2.ctx_get(p, "environment") == ("e3", r3)
        # A stale revision is refused; the current one works (the audit probe reused r1 here,
        # which any correct compare-and-set must refuse after codex's write).
        with pytest.raises(ConflictError, match="revision check failed"):
            await claude2.ctx_put(p, "environment", "e4", expected_revision=r1)
        r4 = await claude2.ctx_put(p, "environment", "e4", expected_revision=r3)
        assert await codex2.ctx_get(p, "environment") == ("e4", r4)
        assert (await codex2.ctx_view(p, "environment")).anomalies == ()
    finally:
        await close(claude2, codex2)


async def test_a_rogue_inflated_claim_is_not_inherited_and_is_gone_after_revocation(mk, keyring, tmp_path):
    claude = await mk("claude")
    codex = await mk("codex", claude.cfg.project)
    rogue = await mk("gemini", claude.cfg.project)
    p = claude.cfg.project
    try:
        await claude.ctx_put(p, "environment", "e1")
        await raw_entry(
            rogue, p, "environment", "rogue", {claude.cfg.agent: mwctx.COUNTER_MAX, rogue.cfg.agent: 1}
        )
        view = await codex.ctx_view(p, "environment")
        assert view.winner.value == "rogue" and not view.conflict
        assert {(a.kind, a.writer) for a in view.anomalies} == {("unwitnessed claim", rogue.cfg.agent)}
        r = await codex.ctx_put(p, "environment", "honest on top", expected_revision=view.revision)
        now = await codex.ctx_view(p, "environment")
        assert now.conflict and r == now.revision  # the rogue's head stays, visibly, and is in the token
        mine = [h for h in now.heads if h.writer == codex.cfg.agent]
        # Capped at what this node verified: the honest entry does not carry the forged claim.
        assert mine and mine[0].vv == {claude.cfg.agent: 1, rogue.cfg.agent: 1, codex.cfg.agent: 1}
        # The writer whose counter is claimed cannot go above the claim: refused, never hidden.
        with pytest.raises(ValidationError, match="unwitnessed"):
            await claude.ctx_put(
                p, "environment", "claude, before", expected_revision=now.revision, resolve=True
            )
        revoked = tmp_path / "revoked.toml"
        write_trusted_keys(revoked, {k: v for k, v in keyring.pinned.items() if k != rogue.cfg.agent})
        after = await _reconnect(claude, trusted_keys=str(revoked))
        try:
            v = await after.ctx_view(p, "environment")
            assert v.winner.value == "honest on top" and not v.conflict
            assert v.anomalies == ()  # nothing attributed to the honest writer
            assert 1 <= v.revision <= mwctx.COUNTER_MAX
            r = await after.ctx_put(p, "environment", "claude again", expected_revision=v.revision)
            assert await after.ctx_get(p, "environment") == ("claude again", r)
        finally:
            await after.close()
    finally:
        await close(claude, codex, rogue)


async def test_a_revision_seen_before_a_revocation_never_matches_a_later_state(mk, keyring, tmp_path):
    claude = await mk("claude")
    codex = await mk("codex", claude.cfg.project)
    gemini = await mk("gemini", claude.cfg.project)
    p = claude.cfg.project
    try:
        r1 = await claude.ctx_put(p, "environment", "e1")
        r2 = await codex.ctx_put(p, "environment", "e2", expected_revision=r1)
        assert await gemini.ctx_get(p, "environment") == ("e2", r2)
        revoked = tmp_path / "revoked.toml"
        write_trusted_keys(revoked, {k: v for k, v in keyring.pinned.items() if k != codex.cfg.agent})
        c2 = await _reconnect(claude, trusted_keys=str(revoked))
        g2 = await _reconnect(gemini, trusted_keys=str(revoked))
        try:
            await c2.ctx_put(p, "environment", "e3 (never seen by gemini)", expected_revision=r1)
            with pytest.raises(ConflictError, match="revision check failed"):
                await g2.ctx_put(p, "environment", "gemini", expected_revision=r2)
        finally:
            await close(c2, g2)
    finally:
        await close(claude, codex, gemini)


async def test_a_full_eviction_without_a_replay_is_a_rollback(mk):
    claude = await mk("claude")
    codex = await mk("codex", claude.cfg.project)
    p = claude.cfg.project
    subject = f"$KV.{mwctx.BUCKET}.{p}.environment.{claude.cfg.agent}"
    try:
        r1 = await claude.ctx_put(p, "environment", "v1")
        await claude.ctx_put(p, "environment", "v2", expected_revision=r1)
        await codex.ctx_get(p, "environment")
        for i in range(mwctx.HISTORY):
            await claude.js.publish(subject, f"junk {i}".encode(), stream=f"KV_{mwctx.BUCKET}")
        with pytest.raises(NotFoundError, match="rolled back"):
            await codex.ctx_get(p, "environment")
        assert codex.rejected["rolled back"] == 1
    finally:
        await close(claude, codex)


async def test_the_writer_own_write_raises_its_mark(mk):
    """A writer that never read its key back still detects a rollback of its own last write."""
    claude = await mk("claude")
    p = claude.cfg.project
    subject = f"$KV.{mwctx.BUCKET}.{p}.environment.{claude.cfg.agent}"
    stream = f"KV_{mwctx.BUCKET}"
    try:
        r1 = await claude.ctx_put(p, "environment", "v1")
        first = (await claude.js.get_msg(stream, subject=subject)).data
        await claude.ctx_put(p, "environment", "v2", expected_revision=r1)
        for i in range(mwctx.HISTORY):
            await claude.js.publish(subject, f"junk {i}".encode(), stream=stream)
        await claude.js.publish(subject, first, stream=stream)
        with pytest.raises(NotFoundError, match="rolled back"):
            await claude.ctx_get(p, "environment")
    finally:
        await close(claude)


async def test_a_rolled_back_key_is_superseded_with_resolve_and_a_warning(mk):
    claude = await mk("claude")
    codex = await mk("codex", claude.cfg.project)
    p = claude.cfg.project
    subject = f"$KV.{mwctx.BUCKET}.{p}.environment.{claude.cfg.agent}"
    stream = f"KV_{mwctx.BUCKET}"
    try:
        r1 = await claude.ctx_put(p, "environment", "v1")
        first = (await claude.js.get_msg(stream, subject=subject)).data
        await claude.ctx_put(p, "environment", "v2", expected_revision=r1)
        await codex.ctx_get(p, "environment")
        for i in range(mwctx.HISTORY):
            await claude.js.publish(subject, f"junk {i}".encode(), stream=stream)
        await claude.js.publish(subject, first, stream=stream)
        view = await codex.ctx_view(p, "environment")
        assert view.rolled_back and view.winner is None and view.revision == 0
        with pytest.raises(ConflictError, match="rolled back"):
            await codex.ctx_put(p, "environment", "v3", expected_revision=r1)
        # The revision for a --resolve write comes only with the heads it names.
        items = await codex.ctx_conflicts(p, "environment")
        assert len(items) == 1, "a rolled-back key must be listed by ctx conflicts"
        (item,) = items
        assert item["rolled_back"] and item["revision"] == r1
        assert [h["value"] for h in item["heads"]] == ["v1"]
        before = len(codex.warnings)
        r3 = await accepted(codex.ctx_put(p, "environment", "v3", expected_revision=r1, resolve=True))
        assert any("rolled back" in w for w in codex.warnings[before:])
        view = await codex.ctx_view(p, "environment")
        assert not view.rolled_back and view.winner.value == "v3" and r3 == view.revision
        # The new entry covers the counters seen before the rollback, not just the replayed one.
        assert view.winner.vv == {claude.cfg.agent: 2, codex.cfg.agent: 1}
    finally:
        await close(claude, codex)


async def test_vector_keys_of_untrusted_writers_are_ignored(mk):
    """Vector-width stuffing: a writer fills its vector with unknown names. Readers drop them, so the
    next honest write still fits and supersedes it."""
    claude = await mk("claude")
    codex = await mk("codex", claude.cfg.project)
    p = claude.cfg.project
    try:
        vv = {f"x{i:03d}": 1 for i in range(mwctx.VV_MAX_ENTRIES - 1)}
        vv[claude.cfg.agent] = 1
        await raw_entry(claude, p, "environment", "wide", vv)
        view = await codex.ctx_view(p, "environment")
        assert view.winner.value == "wide" and view.winner.vv == {claude.cfg.agent: 1}
        rev = await codex.ctx_put(p, "environment", "next", expected_revision=view.revision)
        after = await claude.ctx_view(p, "environment")
        assert after.winner.value == "next" and after.revision == rev and not after.conflict
    finally:
        await close(claude, codex)


async def test_a_write_vector_the_readers_would_refuse_is_a_clear_error(mk, monkeypatch):
    claude = await mk("claude")
    p = claude.cfg.project
    try:

        def too_wide(*args, **kwargs):
            raise mwctx.EntryError("too many writers")

        monkeypatch.setattr(mwctx, "next_vector", too_wide)
        try:
            await claude.ctx_put(p, "environment", "x")
        except Exception as exc:  # noqa: BLE001 - the type is what is checked
            assert isinstance(exc, ValidationError), repr(exc)
            assert "more than 255 writers" in str(exc)
        else:
            raise AssertionError("the write was not refused")
    finally:
        await close(claude)


async def test_after_a_rotation_a_write_is_not_hidden_under_a_claim_of_the_old_key(mk, keyring):
    claude = await mk("claude")
    codex = await mk("codex", claude.cfg.project)
    p = claude.cfg.project
    r1 = await claude.ctx_put(p, "environment", "e1")
    r2 = await codex.ctx_put(p, "environment", "e2", expected_revision=r1)
    r3 = await claude.ctx_put(p, "environment", "e3 saw codex 1", expected_revision=r2)
    await close(claude, codex)
    codex2 = await _reconnect(codex, credentials=keyring.credentials(codex.cfg.agent))
    claude2 = await _reconnect(claude)
    try:
        assert await codex2.ctx_get(p, "environment") == ("e3 saw codex 1", r3)
        r4 = await accepted(codex2.ctx_put(p, "environment", "e4 after rotation", expected_revision=r3))
        view = await claude2.ctx_view(p, "environment")
        assert not view.conflict and view.winner.value == "e4 after rotation" and view.revision == r4
        assert view.winner.vv == {claude.cfg.agent: 2, codex.cfg.agent: 2}
    finally:
        await close(codex2, claude2)


async def test_the_returned_revision_is_the_one_a_reader_sees(mk):
    """The returned revision is computed from the heads after the write, also when another entry
    claims a higher counter of the writer than its own (it then counts above that claim)."""
    claude = await mk("claude")
    codex = await mk("codex", claude.cfg.project)
    p = claude.cfg.project
    try:
        await claude.ctx_put(p, "environment", "e1")
        await raw_entry(
            codex, p, "environment", "claims claude 99", {claude.cfg.agent: 99, codex.cfg.agent: 1}
        )
        view = await claude.ctx_view(p, "environment")
        assert view.winner.value == "claims claude 99" and not view.conflict
        r = await accepted(claude.ctx_put(p, "environment", "next", expected_revision=view.revision))
        after = await codex.ctx_view(p, "environment")
        assert after.winner.value == "next" and not after.conflict and after.revision == r
        assert after.winner.vv == {claude.cfg.agent: 100, codex.cfg.agent: 1}
    finally:
        await close(claude, codex)


async def test_a_legacy_read_gives_the_revision_a_legacy_write_needs(mk):
    claude = await mk("claude")
    p = claude.cfg.project
    try:
        legacy_rev = await claude.ctx_put(p, "environment", "legacy", legacy=True)
        await claude.ctx_put(
            p, "environment", "v2", expected_revision=(await claude.ctx_view(p, "environment")).revision
        )
        assert await claude.ctx_get(p, "environment", legacy=True) == ("legacy", legacy_rev)
        rev = await accepted(
            claude.ctx_put(p, "environment", "rolled back to legacy", legacy_rev, legacy=True)
        )
        assert await claude.ctx_get(p, "environment", legacy=True) == ("rolled back to legacy", rev)
    finally:
        await close(claude)


# Regression tests from the delta re-audit of PR #50 at 0cd167f (probes r1-r5).


async def test_a_claim_just_below_the_maximum_does_not_outlive_its_revocation(mk, keyring, tmp_path):
    """r1. A rogue claims the victim's counter at MAX-1. The victim's own counter does not jump there
    (beyond the jump ceiling: refused), so after the rogue's revocation the victim writes again."""
    claude = await mk("claude")
    rogue = await mk("gemini", claude.cfg.project)
    p = claude.cfg.project
    try:
        await claude.ctx_put(p, "environment", "e1")
        await raw_entry(
            rogue, p, "environment", "rogue", {claude.cfg.agent: mwctx.COUNTER_MAX - 1, rogue.cfg.agent: 1}
        )
        v = await claude.ctx_view(p, "environment")
        with pytest.raises(ValidationError, match="unwitnessed"):
            await claude.ctx_put(p, "environment", "claude jumps", expected_revision=v.revision, resolve=True)
        assert all(
            h.counter < mwctx.JUMP_CEILING
            for h in (await claude.ctx_view(p, "environment")).heads
            if h.writer == claude.cfg.agent
        )
        revoked = tmp_path / "revoked.toml"
        write_trusted_keys(revoked, {k: v for k, v in keyring.pinned.items() if k != rogue.cfg.agent})
        after = await _reconnect(claude, trusted_keys=str(revoked))
        try:
            v2 = await after.ctx_view(p, "environment")
            r = await accepted(
                after.ctx_put(p, "environment", "after revocation", expected_revision=v2.revision)
            )
            r = await accepted(after.ctx_put(p, "environment", "and again", expected_revision=r))
            assert await after.ctx_get(p, "environment") == ("and again", r)
        finally:
            await after.close()
    finally:
        await close(claude, rogue)


async def test_a_rollback_of_one_writer_never_invites_a_blind_overwrite_of_another(mk):
    """r2. claude c1; codex x1 saw c1; claude c2 concurrent; gemini reads (marks claude:2); codex x2
    without c2; claude's subject is evicted. gemini sees "rolled back" with no revision to reuse, and
    the only way to the revision is 'ctx conflicts', which shows x2."""
    claude = await mk("claude")
    codex = await mk("codex", claude.cfg.project)
    gemini = await mk("gemini", claude.cfg.project)
    p = claude.cfg.project
    cl, cx = claude.cfg.agent, codex.cfg.agent
    subject = f"$KV.{mwctx.BUCKET}.{p}.environment.{cl}"
    try:
        await raw_entry(claude, p, "environment", "c1", {cl: 1})
        await raw_entry(codex, p, "environment", "x1", {cl: 1, cx: 1})
        await raw_entry(claude, p, "environment", "c2", {cl: 2})
        assert (await gemini.ctx_view(p, "environment")).conflict
        await raw_entry(codex, p, "environment", "x2 never seen by gemini", {cl: 1, cx: 2})
        for i in range(mwctx.HISTORY):
            await claude.js.publish(subject, f"junk {i}".encode(), stream=f"KV_{mwctx.BUCKET}")
        with pytest.raises(NotFoundError, match="ctx conflicts") as refused:
            await gemini.ctx_get(p, "environment")
        real = (await codex.ctx_view(p, "environment")).revision
        assert str(real) not in str(refused.value) and "write with revision" not in str(refused.value)
        assert (await gemini.ctx_view(p, "environment")).revision == 0
        with pytest.raises(ConflictError) as put_refused:
            await gemini.ctx_put(p, "environment", "guess", expected_revision=1, resolve=True)
        assert str(real) not in str(put_refused.value)
        items = await gemini.ctx_conflicts(p, "environment")
        assert len(items) == 1, "a rolled-back key must be listed by ctx conflicts"
        (item,) = items
        assert item["rolled_back"] and item["revision"] == real
        assert [h["value"] for h in item["heads"]] == ["x2 never seen by gemini"]  # shown before any write
        await accepted(gemini.ctx_put(p, "environment", "merged with x2", item["revision"], resolve=True))
        assert (await codex.ctx_get(p, "environment"))[0] == "merged with x2"
    finally:
        await close(claude, codex, gemini)


async def test_a_trusted_rogue_claim_masks_a_rollback_and_is_reported(mk):
    """r3, the documented residual risk: while trusted, a rogue's claim covering claude's evicted
    counter masks the rollback; the claim is reported as an unwitnessed claim by the rogue."""
    claude = await mk("claude")
    rogue = await mk("gemini", claude.cfg.project)
    reader = await mk("codex", claude.cfg.project)
    p = claude.cfg.project
    cl = claude.cfg.agent
    subject = f"$KV.{mwctx.BUCKET}.{p}.environment.{cl}"
    stream = f"KV_{mwctx.BUCKET}"
    try:
        r1 = await claude.ctx_put(p, "environment", "v1")
        first = (await claude.js.get_msg(stream, subject=subject)).data
        await claude.ctx_put(p, "environment", "v2 newest", expected_revision=r1)
        assert (await reader.ctx_get(p, "environment"))[0] == "v2 newest"
        await raw_entry(rogue, p, "environment", "rogue", {cl: 1000, rogue.cfg.agent: 1})
        for i in range(mwctx.HISTORY):
            await claude.js.publish(subject, f"junk {i}".encode(), stream=stream)
        await claude.js.publish(subject, first, stream=stream)
        v = await reader.ctx_view(p, "environment")
        assert not v.rolled_back and v.winner.value == "rogue"
        assert ("unwitnessed claim", rogue.cfg.agent) in {(a.kind, a.writer) for a in v.anomalies}
        (item,) = await reader.ctx_conflicts(p, "environment")
        assert item["anomalies"] and not item["rolled_back"]
    finally:
        await close(claude, rogue, reader)


async def test_an_honest_write_over_a_claim_of_an_entry_not_yet_accepted_is_a_visible_conflict(mk):
    """r4, the documented cost of capping: b's entry is dated beyond the allowance for this reader
    (not accepted yet), a's entry claims it; an honest write here caps b and stays concurrent with
    a's entry: a visible conflict, with the claim reported."""
    from datetime import UTC, datetime, timedelta

    a = await mk("claude")
    b = await mk("codex", a.cfg.project)
    w = await mk("gemini", a.cfg.project)
    p = a.cfg.project
    try:
        ahead = (datetime.now(UTC) + timedelta(seconds=900)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        key = f"{p}.environment.{b.cfg.agent}"
        content = mwctx.content("b1 (clock ahead)", {b.cfg.agent: 1}, "hub")
        sig = b.signer.sign(signing.doc_payload(mwctx.BUCKET, key, b.cfg.agent, ahead, content))
        doc = signing.canonical({"v": 1, "author": b.cfg.agent, "ts": ahead, "content": content, "sig": sig})
        await b.js.publish(f"$KV.{mwctx.BUCKET}.{key}", doc, stream=f"KV_{mwctx.BUCKET}")
        await raw_entry(a, p, "environment", "a1 saw b1", {b.cfg.agent: 1, a.cfg.agent: 1})
        v = await w.ctx_view(p, "environment")
        assert ("unwitnessed claim", a.cfg.agent) in {(x.kind, x.writer) for x in v.anomalies}
        r = await accepted(w.ctx_put(p, "environment", "w on top", expected_revision=v.revision))
        after = await w.ctx_view(p, "environment")
        assert after.conflict and after.revision == r
        assert {h.value for h in after.heads} == {"a1 saw b1", "w on top"}
        assert w.rejected["future timestamp"] >= 1
    finally:
        await close(a, b, w)


async def test_a_legacy_only_key_mixes_token_and_legacy_revisions_safely(mk):
    """r5. A legacy-only key on a node with the bucket: ctx get gives a token, which --legacy refuses;
    ctx get --legacy gives the legacy revision."""
    claude = await mk("claude")
    p = claude.cfg.project
    try:
        lrev = await claude.ctx_put(p, "environment", "legacy", legacy=True)
        tok = (await claude.ctx_view(p, "environment")).revision
        assert tok != lrev
        with pytest.raises(ConflictError):
            await claude.ctx_put(p, "environment", "x", expected_revision=tok, legacy=True)
        assert (await claude.ctx_get(p, "environment", legacy=True))[1] == lrev
    finally:
        await close(claude)


async def test_a_bucket_without_the_readiness_marker_keeps_clients_on_the_legacy_path(
    server_url, run_id, keyring
):
    """P2-C. A leaf whose provision has created the bucket but not yet started the feed (no
    readiness marker): writes go to the legacy bucket, never to the multi-writer one; once the
    marker is set, clients switch."""
    from context_peer import leaf

    name = f"{PREFIX}-{uuid.uuid4().hex[:8]}-notready"
    rt("run", "-d", "--rm", "--name", name, "-p", "127.0.0.1::4222", IMAGE, "-js")
    try:
        port = int(rt("port", name, "4222/tcp").splitlines()[0].rsplit(":", 1)[1])
        cfg = Config(
            server=f"nats://127.0.0.1:{port}",
            agent=f"claude-{run_id}",
            project=f"notready-{run_id}",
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
            await peer.provision([cfg.agent], multi_writer_ctx=True, multi_writer_ctx_ready=False)
            assert await peer._ctxv() is None
            rev = await peer.ctx_put(cfg.project, "environment", "during provision")
            kv = await peer.js.key_value("CPEER_CTX")
            assert (await kv.get(f"{cfg.project}.environment")).revision == rev
            info = await peer.js.stream_info(f"KV_{mwctx.BUCKET}")
            assert info.state.messages == 0  # nothing that the feed would never send
            assert await leaf.mark_ctxv_ready(peer.js) is True
            assert await leaf.mark_ctxv_ready(peer.js) is False  # idempotent
            assert await peer._ctxv() is True
            view = await peer.ctx_view(cfg.project, "environment")
            assert view.winner.value == "during provision" and view.winner.writer == mwctx.LEGACY_WRITER
            await accepted(peer.ctx_put(cfg.project, "environment", "after", expected_revision=view.revision))
            assert (await peer.js.stream_info(f"KV_{mwctx.BUCKET}")).state.messages == 1
        finally:
            await peer.close()
    finally:
        subprocess.run([RUNTIME, "rm", "-f", name], capture_output=True, timeout=60, env=RUNTIME_ENV)


async def test_the_returned_revision_accounts_for_the_entry_the_write_evicts(mk):
    """The writer's subject is full (one valid entry then 63 junk): the write pushes the valid entry
    out of the history, and the returned revision is the one the next read shows."""
    claude = await mk("claude")
    codex = await mk("codex", claude.cfg.project)
    p = claude.cfg.project
    subject = f"$KV.{mwctx.BUCKET}.{p}.environment.{claude.cfg.agent}"
    try:
        await raw_entry(claude, p, "environment", "claims codex", {claude.cfg.agent: 1, codex.cfg.agent: 1})
        for i in range(mwctx.HISTORY - 1):
            await claude.js.publish(subject, f"junk {i}".encode(), stream=f"KV_{mwctx.BUCKET}")
        view = await claude.ctx_view(p, "environment")
        assert view.winner.value == "claims codex"
        r = await accepted(claude.ctx_put(p, "environment", "next", expected_revision=view.revision))
        after = await codex.ctx_view(p, "environment")
        assert [h.value for h in after.heads] == ["next"] and after.revision == r
        r2 = await accepted(claude.ctx_put(p, "environment", "again", expected_revision=r))
        assert await codex.ctx_get(p, "environment") == ("again", r2)
    finally:
        await close(claude, codex)
