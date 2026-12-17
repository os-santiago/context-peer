"""Issue-driven coordination helpers: strict URL parsing, thread naming, and the CLI wrappers."""

import asyncio

import pytest

from context_peer import cli, work
from context_peer.errors import CpeerError

from .conftest import NATS_URL, close_all, requires_nats

ISSUE = "https://github.com/os-santiago/ai-sdlc/issues/1405"
PR = "https://github.com/os-santiago/ai-sdlc/pull/1410"


def test_thread_is_project_dash_issue_number():
    assert work.thread_for("ai-sdlc", ISSUE) == "ai-sdlc-1405"
    assert work.parse_pr(PR) == ("os-santiago", "ai-sdlc", 1410)


@pytest.mark.parametrize(
    "url",
    [
        "http://github.com/o/r/issues/1",  # not https
        "https://github.com.evil.example/o/r/issues/1",
        "https://github.com/o/r/pull/1",  # a PR is not an issue
        "https://github.com/o/r/issues/0",
        "https://github.com/o/r/issues/1#x",
        "https://github.com/o/r/issues/1\nnext line",
        "https://github.com/o/../issues/1/x",
        "ai-sdlc-1405",
    ],
)
def test_only_exact_issue_urls_are_accepted(url):
    with pytest.raises(CpeerError):
        work.parse_issue(url)


def test_presence_note_is_bounded():
    assert work.presence_note("ai-sdlc-1", None, "claimed") == "ai-sdlc-1: claimed"
    assert len(work.presence_note("ai-sdlc-1", "x" * 500, "claimed")) == 200


class FakePeer:
    calls: list = []

    def __init__(self, cfg):
        self.cfg = cfg
        self.warnings = []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return None

    def rejected_summary(self):
        return ""

    async def send(self, **kw):
        FakePeer.calls.append(("send", kw))
        return {"id": "00000000-0000-4000-8000-000000000001"}

    async def presence_set(self, status, note, project):
        FakePeer.calls.append(("presence", {"status": status, "note": note, "project": project}))
        return {"agent": "codex", "status": status}


@pytest.fixture
def fake(monkeypatch, tmp_path):
    FakePeer.calls = []
    monkeypatch.setattr(cli, "Peer", FakePeer)
    path = tmp_path / "config.toml"
    path.write_text('agent = "codex"\nproject = "ai-sdlc"\n')
    return ["--config", str(path)]


def test_claim_sends_the_issue_url_and_sets_presence(fake, capsys):
    assert cli.main([*fake, "issue", "claim", ISSUE, "--note", "starting with the parser"]) == 0
    (_, send), (_, presence) = FakePeer.calls
    assert send == {
        "to": "*",
        "thread": "ai-sdlc-1405",
        "type": "claim",
        "body": "starting with the parser",
        "refs": [ISSUE],
        "project": "ai-sdlc",
    }
    assert presence == {
        "status": "working",
        "note": "ai-sdlc-1405: starting with the parser",
        "project": "ai-sdlc",
    }


def test_review_request_carries_the_pr_url_first(fake):
    assert cli.main([*fake, "issue", "review", ISSUE, "--pr", PR, "--to", "claude", "--no-presence"]) == 0
    [(_, send)] = FakePeer.calls
    assert send["type"] == "review-request" and send["to"] == "claude"
    assert send["refs"] == [PR, ISSUE] and send["body"] == f"review requested: {PR}"


def test_release_and_thread(fake, capsys):
    assert cli.main([*fake, "issue", "release", ISSUE]) == 0
    assert [c[1].get("type") or c[1]["status"] for c in FakePeer.calls] == ["release", "idle"]
    capsys.readouterr()
    assert cli.main([*fake, "issue", "thread", ISSUE]) == 0
    assert capsys.readouterr().out.strip() == "ai-sdlc-1405"


def test_bad_urls_are_refused_before_sending(fake, capsys):
    assert cli.main([*fake, "issue", "claim", "https://example.com/issues/1"]) == 1
    assert cli.main([*fake, "issue", "review", ISSUE, "--pr", ISSUE, "--to", "claude"]) == 1
    assert FakePeer.calls == []
    assert "not a GitHub" in capsys.readouterr().err


@requires_nats
async def test_issue_flow_on_a_hub(make_peer, keyring, tmp_path, run_id):
    """claim -> review -> release land in the issue thread, verified, with presence updates."""
    project = f"ai-sdlc-{run_id}"
    claude = await make_peer("claude", project)
    codex = await make_peer("codex", project)
    try:
        path = tmp_path / "codex.toml"
        path.write_text(
            f'server = "{NATS_URL}"\nagent = "{codex.cfg.agent}"\nproject = "{project}"\n'
            f'credentials = "{codex.cfg.credentials}"\ntrusted_keys = "{keyring.trusted}"\n'
        )
        base = ["--config", str(path), "issue"]
        assert await asyncio.to_thread(cli.main, [*base, "claim", ISSUE]) == 0
        assert (
            await asyncio.to_thread(cli.main, [*base, "review", ISSUE, "--pr", PR, "--to", claude.cfg.agent])
            == 0
        )
        assert (
            await asyncio.to_thread(cli.main, [*base, "release", ISSUE, "--note", "merged by the human"]) == 0
        )
        thread = await claude.thread(project, f"{project}-1405")
        assert [m["type"] for m in thread] == ["claim", "review-request", "release"]
        assert all(m["from"] == codex.cfg.agent for m in thread)
        assert thread[1]["refs"] == [PR, ISSUE]
        presence = {e["agent"]: e for e in await claude.presence_list()}
        assert presence[codex.cfg.agent]["status"] == "idle"
    finally:
        await close_all(claude, codex)
