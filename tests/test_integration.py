"""Integration tests against a real NATS JetStream server (CPEER_TEST_NATS_URL)."""

import asyncio
import json

import pytest

from context_peer import envelope, handoff
from context_peer.errors import ConflictError, SecretDetectedError, TurnLimitError, ValidationError

from .conftest import close_all, requires_nats

pytestmark = [pytest.mark.integration, requires_nats]

FAKE_TOKEN_PREFIX = "gh" + "p_"


def fake_token() -> str:
    import secrets
    import string

    return FAKE_TOKEN_PREFIX + "".join(secrets.choice(string.ascii_letters) for _ in range(36))


async def test_ensure_is_idempotent(make_peer):
    claude = await make_peer("claude")
    again = await claude.ensure()
    assert all("exists" in v for v in again.values())
    await close_all(claude)


async def test_claim_review_request_review_result_exchange(make_peer, run_id):
    claude = await make_peer("claude")
    codex = await make_peer("codex")
    other = await make_peer("other")
    thread = "ai-sdlc-1405"
    try:
        claim = await claude.send(
            to=codex.cfg.agent,
            thread=thread,
            type="claim",
            body="I take #1405",
            refs=["https://github.com/os-santiago/context-peer/issues/1405"],
        )
        # A message for somebody else must not reach codex or claude.
        await other.send(to=f"nobody-{run_id}", thread="side", type="note", body="not for you")

        codex_inbox = await codex.inbox()
        assert [m["id"] for m in codex_inbox] == [claim["id"]]
        assert codex_inbox[0]["type"] == "claim"
        assert await claude.inbox() == []  # own messages are not in one's inbox

        req = await codex.send(
            to=claude.cfg.agent,
            thread=thread,
            type="review-request",
            body="Please review PR 7",
            refs=["https://github.com/os-santiago/context-peer/pull/7"],
            reply_to=claim["id"],
        )
        claude_inbox = await claude.inbox()
        assert [m["id"] for m in claude_inbox] == [req["id"]]

        res = await claude.send(
            to=codex.cfg.agent,
            thread=thread,
            type="review-result",
            body="LGTM, one nit",
            reply_to=req["id"],
        )
        # codex has not acked the claim yet, so both are unread, oldest first.
        assert [m["id"] for m in await codex.inbox()] == [claim["id"], res["id"]]

        assert await codex.ack(claim["id"]) is True
        assert await codex.ack(claim["id"]) is False
        assert [m["id"] for m in await codex.inbox()] == [res["id"]]
        assert await codex.ack(res["id"]) is True
        assert await codex.inbox() == []
        assert await claude.ack(req["id"]) is True

        msgs = await claude.thread(claude.cfg.project, thread)
        assert [m["type"] for m in msgs] == ["claim", "review-request", "review-result"]
        assert msgs[2]["reply_to"] == req["id"]
    finally:
        await close_all(claude, codex, other)


async def test_broadcast_reaches_everyone_but_sender(make_peer):
    claude = await make_peer("claude")
    codex = await make_peer("codex")
    try:
        note = await claude.send(to="*", thread="general", type="note", body="hub is up")
        assert [m["id"] for m in await codex.inbox()] == [note["id"]]
        assert await claude.inbox() == []
    finally:
        await close_all(claude, codex)


async def test_inbox_wait_returns_new_message(make_peer):
    claude = await make_peer("claude")
    codex = await make_peer("codex")
    try:

        async def later():
            await asyncio.sleep(1.0)
            return await claude.send(to=codex.cfg.agent, thread="wait", type="question", body="still there?")

        sender = asyncio.create_task(later())
        got = await codex.inbox(wait=15)
        sent = await sender
        assert [m["id"] for m in got] == [sent["id"]]
    finally:
        await close_all(claude, codex)


async def test_invalid_message_is_rejected_on_receive(make_peer):
    claude = await make_peer("claude")
    codex = await make_peer("codex")
    try:
        bad = {"id": "nope", "to": codex.cfg.agent, "type": "approve", "body": "rm -rf /"}
        subj = envelope.subject(codex.cfg.project, "raw")
        await claude.js.publish(subj, json.dumps(bad).encode(), stream="CPEER_MSG")
        assert await codex.inbox() == []
        assert await codex.thread(codex.cfg.project, "raw") == []
    finally:
        await close_all(claude, codex)


async def test_turn_limit_refuses_publish(make_peer):
    claude = await make_peer("claude", max_thread_messages=3)
    try:
        for i in range(3):
            await claude.send(to="*", thread="loop", type="note", body=f"turn {i}")
        with pytest.raises(TurnLimitError):
            await claude.send(to="*", thread="loop", type="note", body="one too many")
        assert await claude.thread_count(claude.cfg.project, "loop") == 3
        # Other threads are unaffected.
        await claude.send(to="*", thread="fresh", type="note", body="new thread")
    finally:
        await close_all(claude)


async def test_handoff_write_and_latest_round_trip(make_peer):
    claude = await make_peer("claude")
    codex = await make_peer("codex", project=claude.cfg.project)
    project = claude.cfg.project
    try:
        first = handoff.TEMPLATE.replace("## Objetivo\n\n-", "## Objetivo\n\n- first")
        second = handoff.TEMPLATE.replace("## Objetivo\n\n-", "## Objetivo\n\n- second")
        await claude.handoff_write(project, first)
        await asyncio.sleep(0.01)
        key = await codex.handoff_write(project, second)
        assert key.startswith(f"{project}.handoff.") and key.endswith(f".{codex.cfg.agent}")
        latest_key, text = await claude.handoff_latest(project)
        assert latest_key == key and text == second
        with pytest.raises(ValidationError, match="missing required sections"):
            await claude.handoff_write(project, "## Objetivo\nincomplete\n")
    finally:
        await close_all(claude, codex)


async def test_secrets_are_refused_everywhere(make_peer):
    claude = await make_peer("claude")
    project = claude.cfg.project
    token = fake_token()
    try:
        with pytest.raises(SecretDetectedError) as exc:
            await claude.send(to="*", thread="sec", type="note", body=f"use {token}")
        assert token not in str(exc.value)
        with pytest.raises(SecretDetectedError):
            await claude.send(to="*", thread="sec", type="note", body="ok", refs=[f"https://x/?t={token}"])
        assert await claude.thread_count(project, "sec") == 0
        with pytest.raises(SecretDetectedError):
            await claude.ctx_put(project, "environment", f"GITHUB_TOKEN={token}")
        with pytest.raises(SecretDetectedError):
            await claude.handoff_write(project, handoff.TEMPLATE + f"\n{token}\n")
        with pytest.raises(SecretDetectedError):
            await claude.decision_add(project, "creds", f"token={token}")
    finally:
        await close_all(claude)


async def test_context_revision_check(make_peer):
    claude = await make_peer("claude")
    codex = await make_peer("codex", project=claude.cfg.project)
    project = claude.cfg.project
    try:
        rev1 = await claude.ctx_put(project, "context", "v1")
        with pytest.raises(ConflictError):
            await codex.ctx_put(project, "context", "blind overwrite")
        rev2 = await codex.ctx_put(project, "context", "v2", expected_revision=rev1)
        with pytest.raises(ConflictError):
            await claude.ctx_put(project, "context", "stale", expected_revision=rev1)
        assert await claude.ctx_get(project, "context") == ("v2", rev2)
        await claude.ctx_put(project, "environment", "e1")
        await codex.ctx_put(project, "environment", "e2")
        assert (await claude.ctx_get(project, "environment"))[0] == "e2"
        key = await claude.decision_add(project, "use-nats", "NATS JetStream only")
        assert ".decision." in key and key.endswith(".use-nats")
    finally:
        await close_all(claude, codex)
