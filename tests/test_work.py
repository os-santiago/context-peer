"""Issue-driven coordination helpers: strict URL parsing, thread naming, and the CLI wrappers."""

import asyncio
import json
from pathlib import Path

import pytest

from context_peer import cli, config, work
from context_peer.errors import ConfigError, CpeerError

from .conftest import NATS_URL, close_all, requires_nats

ISSUE = "https://github.com/os-santiago/ai-sdlc/issues/1405"
PR = "https://github.com/os-santiago/ai-sdlc/pull/1410"
REPO = "os-santiago/ai-sdlc"


def test_thread_is_project_dash_issue_number():
    assert work.thread_for("ai-sdlc", ISSUE, REPO) == "ai-sdlc-1405"
    assert work.thread_for("ai-sdlc", ISSUE, "OS-Santiago/AI-SDLC") == "ai-sdlc-1405"  # case-insensitive
    assert work.parse_pr(PR) == ("os-santiago", "ai-sdlc", 1410)


def test_issues_of_another_repository_are_refused():
    """M1: os-santiago/ai-sdlc#27 and someone/fork#27 must not share the thread ai-sdlc-27."""
    with pytest.raises(CpeerError, match="not an issue of os-santiago/ai-sdlc"):
        work.thread_for("ai-sdlc", "https://github.com/someone/ai-sdlc/issues/1405", REPO)
    with pytest.raises(CpeerError, match="not an issue of"):
        work.thread_for("ai-sdlc", "https://github.com/os-santiago/fork/issues/1405", REPO)
    with pytest.raises(ConfigError, match="no repository is pinned"):
        work.thread_for("ai-sdlc", ISSUE, None)


def test_the_review_pr_must_be_in_the_issue_repository():
    assert work.pr_in_repo(PR, REPO) == 1410
    with pytest.raises(CpeerError, match="not a pull request of"):
        work.pr_in_repo("https://github.com/someone/ai-sdlc/pull/1410", REPO)


@pytest.mark.parametrize(
    "repo",
    [
        "os-santiago/.",
        "os-santiago/..",
        "-owner/repo",
        "owner-/repo",
        "ow--ner/repo",
        "o/r/x",
        "owner",
        "a" * 40 + "/r",
    ],
)
def test_repository_names_follow_github_rules(repo, tmp_path):
    with pytest.raises(ConfigError):
        work.check_repo(repo)
    with pytest.raises(ConfigError):
        config.load(tmp_path / "none.toml", {"issue_repos": {"ai-sdlc": repo}})
    assert work.check_repo("os-santiago/ai-sdlc.v2_x") == "os-santiago/ai-sdlc.v2_x"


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
        "https://github.com/o/../issues/1",
        "https://github.com/o/./issues/1",
        "https://github.com/-o/r/issues/1",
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
        return {"id": "00000000-0000-4000-8000-000000000001", "project": "ai-sdlc", "thread": kw["thread"]}

    class js:  # noqa: N801 - a hub without the claims bucket (provisioned before claims)
        @staticmethod
        async def key_value(bucket):
            import nats.js.errors

            raise nats.js.errors.BucketNotFoundError

    def _require_writer(self, action):
        return None

    def _require_signer(self):
        return None

    async def presence_set(self, status, note, project):
        FakePeer.calls.append(("presence", {"status": status, "note": note, "project": project}))
        return {"agent": "codex", "status": status}


@pytest.fixture
def fake(monkeypatch, tmp_path):
    FakePeer.calls = []
    monkeypatch.setattr(cli, "Peer", FakePeer)
    path = tmp_path / "config.toml"
    path.write_text(
        'agent = "codex"\nproject = "ai-sdlc"\nissue_repos = { ai-sdlc = "os-santiago/ai-sdlc" }\n'
    )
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
    assert cli.main([*fake, "issue", "claim", "https://github.com/someone/fork/issues/1405"]) == 1
    fork_pr = "https://github.com/someone/fork/pull/9"
    assert cli.main([*fake, "issue", "review", ISSUE, "--pr", fork_pr, "--to", "claude"]) == 1
    assert FakePeer.calls == []
    err = capsys.readouterr().err
    assert (
        "not a GitHub" in err
        and "not an issue of os-santiago/ai-sdlc" in err
        and "not a pull request of" in err
    )


def test_a_repo_flag_that_differs_from_the_pin_is_refused(fake, capsys):
    """B2: --repo must not override a pin, or a fork's #3 would land in ai-sdlc-3 again."""
    other = "https://github.com/os-santiago/context-peer/issues/3"
    assert cli.main([*fake, "issue", "claim", other, "--repo", "os-santiago/context-peer"]) == 1
    assert "differs from os-santiago/ai-sdlc" in capsys.readouterr().err
    assert cli.main([*fake, "issue", "thread", ISSUE, "--repo", "OS-Santiago/AI-SDLC"]) == 0  # same repo
    assert FakePeer.calls == []


def test_pins_are_per_project(fake, capsys):
    """B2: with --project context-peer an ai-sdlc issue must not map to context-peer-<n>."""
    assert cli.main([*fake, "issue", "thread", ISSUE, "--project", "context-peer"]) == 1
    assert "no repository is pinned" in capsys.readouterr().err
    assert cli.main([*fake, "issue", "pin", "os-santiago/context-peer", "--project", "context-peer"]) == 0
    capsys.readouterr()
    assert cli.main([*fake, "issue", "thread", ISSUE, "--project", "context-peer"]) == 1
    assert "not an issue of os-santiago/context-peer" in capsys.readouterr().err
    cp_issue = "https://github.com/os-santiago/context-peer/issues/3"
    assert cli.main([*fake, "issue", "thread", cp_issue, "--project", "context-peer"]) == 0
    assert capsys.readouterr().out.strip() == "context-peer-3"
    assert cli.main([*fake, "issue", "thread", ISSUE]) == 0  # the ai-sdlc pin is untouched
    assert capsys.readouterr().out.strip() == "ai-sdlc-1405"


def test_pin_command_lists_writes_and_needs_replace(fake, capsys):
    cfg_path = fake[1]
    assert cli.main([*fake, "issue", "pin"]) == 0
    assert capsys.readouterr().out.strip() == "ai-sdlc = os-santiago/ai-sdlc"
    assert cli.main([*fake, "issue", "pin", "someone/fork"]) == 1
    assert "--replace" in capsys.readouterr().err
    assert cli.main([*fake, "issue", "pin", "someone/fork", "--replace"]) == 0
    assert config.load(Path(cfg_path)).issue_repos == {"ai-sdlc": "someone/fork"}
    assert cli.main([*fake, "issue", "pin", "a/.."]) == 1


def test_pins_from_the_environment(tmp_path, monkeypatch):
    monkeypatch.setenv(
        "CPEER_ISSUE_REPOS", "ai-sdlc=os-santiago/ai-sdlc, context-peer=os-santiago/context-peer"
    )
    cfg = config.load(tmp_path / "none.toml")
    assert cfg.issue_repos == {"ai-sdlc": "os-santiago/ai-sdlc", "context-peer": "os-santiago/context-peer"}
    monkeypatch.setenv("CPEER_ISSUE_REPOS", "ai-sdlc")
    with pytest.raises(ConfigError, match="project=OWNER/REPO"):
        config.load(tmp_path / "none.toml")


def test_resolve_repo_rules():
    pins = {"ai-sdlc": REPO}
    assert work.resolve_repo(pins, "ai-sdlc", None) == REPO
    assert work.resolve_repo(pins, "other", None) is None
    assert work.resolve_repo(pins, "other", "o/r") == "o/r"  # no pin: --repo is used
    with pytest.raises(ConfigError, match="differs"):
        work.resolve_repo(pins, "ai-sdlc", "someone/ai-sdlc")


def test_an_invalid_note_sends_nothing(fake, capsys):
    """L4: the presence note is validated before the message is sent, so a claim cannot half-succeed."""
    assert cli.main([*fake, "issue", "claim", ISSUE, "--note", "line one\nline two"]) == 1
    assert FakePeer.calls == []
    # Without presence, a multi-line body is fine (messages allow it).
    assert cli.main([*fake, "issue", "claim", ISSUE, "--note", "line one\nline two", "--no-presence"]) == 0
    assert [c[0] for c in FakePeer.calls] == ["send"]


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
            f'issue_repos = {{ {project} = "os-santiago/ai-sdlc" }}\n'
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


def test_review_result_carries_the_verdict_and_leaves_presence_alone(fake, capsys):
    request_id = "00000000-0000-4000-8000-0000000000aa"
    argv = ["issue", "review-result", ISSUE, "--pr", PR, "--to", "claude", "--verdict", "changes-requested"]
    assert cli.main([*fake, *argv, "--reply-to", request_id]) == 0
    [(kind, send)] = FakePeer.calls  # no presence update
    assert kind == "send"
    assert send == {
        "to": "claude",
        "thread": "ai-sdlc-1405",
        "type": "review-result",
        "body": f"review changes-requested: {PR}",
        "refs": [PR, ISSUE],
        "project": "ai-sdlc",
        "reply_to": request_id,
        "verdict": "changes-requested",
    }
    assert "(changes-requested)" in capsys.readouterr().out


def test_review_result_needs_a_known_verdict_and_a_pr_of_the_repository(fake, capsys):
    base = [*fake, "issue", "review-result", ISSUE, "--pr", PR, "--to", "claude"]
    with pytest.raises(SystemExit):
        cli.main(base)  # --verdict is required
    with pytest.raises(SystemExit):
        cli.main([*base, "--verdict", "approved"])
    fork_pr = "https://github.com/someone/fork/pull/9"
    argv = [*fake, "issue", "review-result", ISSUE, "--pr", fork_pr, "--to", "claude", "--verdict", "approve"]
    assert cli.main(argv) == 1
    assert FakePeer.calls == []


def test_send_verdict_only_with_review_result(fake, capsys):
    argv = [*fake, "send", "--to", "claude", "--thread", "t1", "--verdict", "approve"]
    assert cli.main([*argv, "--type", "note", "hi"]) == 1
    assert "--verdict only applies to --type review-result" in capsys.readouterr().err
    assert FakePeer.calls == []
    assert cli.main([*argv, "--type", "review-result", "looks good"]) == 0
    [(_, send)] = FakePeer.calls
    assert send["verdict"] == "approve" and send["type"] == "review-result"


@requires_nats
async def test_a_verdict_is_signed_and_old_readers_reject_it_safely(make_peer, run_id, monkeypatch):
    """The verdict travels signed: a reader verifies it, and changing it breaks the signature. A reader
    whose schema predates the field drops the message, counts it, and keeps reading the thread."""
    from jsonschema import Draft202012Validator

    from context_peer import envelope

    project = f"verdict-{run_id}"
    claude = await make_peer("claude", project)
    codex = await make_peer("codex", project)
    try:
        await codex.send(to=claude.cfg.agent, thread="t1", type="note", body="before")
        sent = await codex.send(
            to=claude.cfg.agent, thread="t1", type="review-result", body="lgtm", verdict="approve"
        )
        await codex.send(to=claude.cfg.agent, thread="t1", type="note", body="after")
        thread = await claude.thread(project, "t1")
        assert [m.get("verdict") for m in thread] == [None, "approve", None]
        assert not claude.rejected
        # Tampering: the same signature over a different verdict does not verify.
        forged = {k: v for k, v in sent.items() if not k.startswith("_")}
        forged["verdict"] = "changes-requested"
        subject = envelope.subject(project, "t1", codex.cfg.agent, claude.cfg.agent)
        assert not claude._verify_msg(forged, subject, fresh=False)
        # An old reader: same schema without the field (additionalProperties stays false).
        old = json.loads(json.dumps(envelope.schema()))
        del old["properties"]["verdict"]
        del old["allOf"]
        monkeypatch.setattr(envelope, "_validator", lambda: Draft202012Validator(old))
        claude.rejected.clear()
        assert [m["body"] for m in await claude.thread(project, "t1")] == ["before", "after"]
        assert sum(claude.rejected.values()) == 1
    finally:
        await close_all(claude, codex)
