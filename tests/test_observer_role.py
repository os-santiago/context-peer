"""The observer role without a hub: configuration, early CLI refusals and the MCP tool list."""

import sys

import pytest
from mcp import Client
from mcp.client.stdio import StdioServerParameters

from context_peer import cli, config
from context_peer.errors import ConfigError, CpeerError

from .test_mcp_smoke import EXPECTED_TOOLS, base_env


def observer_config(tmp_path):
    path = tmp_path / "config.toml"
    path.write_text('server = "nats://127.0.0.1:1"\nagent = "tiamos"\nrole = "observer"\nproject = "demo"\n')
    return path


@pytest.mark.parametrize("role", ["agent", "admin", "Observer"])
def test_only_the_observer_role_is_accepted(tmp_path, role):
    path = tmp_path / "config.toml"
    path.write_text(f'agent = "tiamos"\nrole = "{role}"\n')
    with pytest.raises(ConfigError, match="role must be"):
        config.load(path)


def test_role_round_trips_and_comes_from_the_environment(tmp_path, monkeypatch):
    cfg = config.load(observer_config(tmp_path))
    assert cfg.observer and 'role = "observer"' in cfg.to_toml()
    monkeypatch.setenv("CPEER_ROLE", "observer")
    other = tmp_path / "agent.toml"
    other.write_text('agent = "claude"\n')
    assert config.load(other).observer
    monkeypatch.delenv("CPEER_ROLE")
    assert not config.load(other).observer


REFUSED = [
    ["send", "--to", "claude", "--thread", "t1", "--type", "note", "hi"],
    ["inbox"],
    ["ack", "00000000-0000-4000-8000-000000000000"],
    ["ctx", "put", "demo", "environment", "--value", "x"],
    ["handoff", "write", "demo", "--file", "-"],
    ["decision", "add", "demo", "slug", "--text", "x"],
    ["presence", "set", "working"],
    ["admin", "provision"],
    ["admin", "reset-inbox", "claude"],
    ["issue", "claim", "https://github.com/o/r/issues/1", "--repo", "o/r"],
    [
        "issue",
        "review",
        "https://github.com/o/r/issues/1",
        "--repo",
        "o/r",
        "--pr",
        "https://github.com/o/r/pull/2",
        "--to",
        "claude",
    ],
    ["issue", "release", "https://github.com/o/r/issues/1", "--repo", "o/r"],
]


@pytest.mark.parametrize("argv", REFUSED, ids=lambda a: " ".join(a[:2]))
def test_publishing_commands_refuse_before_connecting(tmp_path, capsys, monkeypatch, argv):
    def no_connection(*_a, **_k):
        raise AssertionError("an observer's write must be refused before connecting")

    monkeypatch.setattr(cli, "_with_peer", no_connection)
    assert cli.main(["--config", str(observer_config(tmp_path)), *argv]) == 1
    assert "is an observer (read-only)" in capsys.readouterr().err


@pytest.mark.parametrize(
    "argv",
    [
        ["thread", "demo", "t1"],
        ["ctx", "get", "demo", "context"],
        ["handoff", "latest", "demo"],
        ["decision", "list", "demo"],
        ["presence", "list"],
    ],
)
def test_reading_commands_are_not_refused(tmp_path, monkeypatch, argv):
    reached = []

    async def fake(cfg, run):
        reached.append(cfg.agent)
        return 0

    monkeypatch.setattr(cli, "_with_peer", fake)
    assert cli.main(["--config", str(observer_config(tmp_path)), *argv]) == 0
    assert reached == ["tiamos"]


def test_issue_thread_is_not_refused(tmp_path, capsys):
    rc = cli.main(
        [
            "--config",
            str(observer_config(tmp_path)),
            "issue",
            "thread",
            "https://github.com/o/r/issues/7",
            "--repo",
            "o/r",
        ]
    )
    assert rc == 0 and capsys.readouterr().out.strip() == "demo-7"


async def test_mcp_offers_an_observer_only_reading_tools(tmp_path):
    env = {**base_env(tmp_path, "tiamos", "demo"), "CPEER_ROLE": "observer"}
    # This checkout's server, never another cpeer found on PATH.
    params = StdioServerParameters(command=sys.executable, args=["-m", "context_peer.cli", "mcp"], env=env)
    async with Client(params) as client:
        names = {t.name for t in (await client.list_tools()).tools}
    assert names == EXPECTED_TOOLS - {
        "msg_send",
        "msg_inbox",
        "msg_ack",
        "ctx_put",
        "handoff_write",
        "decision_add",
        "presence_set",
        "cpeer_onboard",
        "mesh_send",
        "mesh_inbox",
        "mesh_ack",
        "mesh_context",
        "mesh_context_put",
        "mesh_context_sync",
        "mesh_retry",
        "mesh_outbox",
    }


def test_observer_check_refuses_a_signing_key_or_a_pinned_key(tmp_path):
    from context_peer import signing
    from context_peer.client import Peer

    signer, _ = signing.Signer.generate("tiamos")
    claude, _ = signing.Signer.generate("claude")
    trusted = tmp_path / "trusted_keys.toml"
    signing.write_trusted_keys(trusted, {"claude": claude.public_key_line()})
    cfg = config.Config(agent="tiamos", role="observer", trusted_keys=str(trusted))
    assert Peer(cfg)._check_observer() == {"observer": "ok (read-only; verifies 1 trusted identities)"}
    keyed = Peer(cfg)
    keyed.signer = signer
    with pytest.raises(ConfigError, match="must not have a signing_key"):
        keyed._check_observer()
    signing.write_trusted_keys(
        trusted, {"claude": claude.public_key_line(), "tiamos": signer.public_key_line()}
    )
    with pytest.raises(ConfigError, match="pins a key for observer"):
        Peer(cfg)._check_observer()


def _commands():
    """Every (command, subcommand) the CLI parser knows, so a new one is covered automatically."""
    import argparse

    def subparsers(parser):
        return next((a for a in parser._actions if isinstance(a, argparse._SubParsersAction)), None)

    out = []
    for name, parser in subparsers(cli.build_parser()).choices.items():
        inner = subparsers(parser)
        out.extend([(name, sub) for sub in inner.choices] if inner else [(name, None)])
    return out


def test_the_gate_is_deny_by_default():
    """Each known command is either explicitly allowed for an observer or refused: nothing falls
    through because it is new."""
    import argparse

    cfg = config.Config(agent="tiamos", role="observer")
    allowed, refused = [], []
    for command, sub in _commands():
        if command == "init" or (command, sub) == ("admin", "bundle"):
            continue  # local, before any config is loaded
        args = argparse.Namespace(command=command, **({f"{command}_cmd": sub} if sub else {}))
        try:
            cli.refuse_observer(args, cfg)
            allowed.append((command, sub))
        except CpeerError:
            refused.append((command, sub))
    reads = {
        ("ctx", "get"),
        ("handoff", "latest"),
        ("handoff", "get"),
        ("handoff", "template"),
        ("decision", "list"),
        ("presence", "list"),
        ("issue", "thread"),
        ("issue", "pin"),
        ("issue", "claims"),
        ("task", "status"),
        ("task", "dlq"),
        ("task", "next"),
    }
    assert set(allowed) == reads | {("config", None), ("thread", None), ("mcp", None)}
    assert ("send", None) in refused and ("issue", "claim") in refused
    assert ("task", "submit") in refused and ("worker", None) in refused
