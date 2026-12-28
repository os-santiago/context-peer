"""Synthetic end-to-end checks for the direct mesh tools over MCP stdio."""

from __future__ import annotations

import asyncio
import hashlib
import json
import ssl
import sys
import tomllib
from pathlib import Path

import pytest
from mcp import Client
from mcp.client.stdio import StdioServerParameters, stdio_client

from context_peer import signing
from context_peer.mesh import Member, MeshNode
from tests.pki import CA, write


def _fingerprint(cert_path: str) -> str:
    der = ssl.PEM_cert_to_DER_cert(Path(cert_path).read_text("ascii"))
    return hashlib.sha256(der).hexdigest()


def _payload(result) -> dict:
    if result.structured_content:
        return result.structured_content
    return json.loads(result.content[0].text)


def _toml_string(value: str) -> str:
    return json.dumps(value)


async def _close_nodes(nodes: dict[str, MeshNode]) -> None:
    results = await asyncio.gather(
        *(asyncio.wait_for(node.close(), timeout=5) for node in nodes.values()),
        return_exceptions=True,
    )
    errors = [result for result in results if isinstance(result, Exception)]
    if errors:
        raise ExceptionGroup("one or more synthetic mesh nodes did not close cleanly", errors)


def _child_env(
    tmp_path: Path,
    checkout: Path,
    identity: str,
    manifest: Path,
    trusted: Path,
    creds: Path,
) -> dict[str, str]:
    home = tmp_path / f"home-{identity}"
    config = tmp_path / f"{identity}.toml"
    config.write_text("# isolated synthetic MCP configuration\n", encoding="utf-8")
    return {
        "HOME": str(home),
        "XDG_CONFIG_HOME": str(tmp_path / f"xdg-config-{identity}"),
        "XDG_STATE_HOME": str(tmp_path / f"xdg-state-{identity}"),
        "CPEER_CONFIG": str(config),
        "CPEER_MESH_CONFIG": str(manifest),
        "CPEER_TRUSTED_KEYS": str(trusted),
        "CPEER_CREDENTIALS": str(creds),
        "CPEER_STATE_DIR": str(tmp_path / f"state-{identity}"),
        "CPEER_AGENT": identity,
        "CPEER_PROJECT": "factory",
        "CPEER_SERVER": "nats://127.0.0.1:1",
        "PATH": str(Path(sys.executable).parent),
        "PYTHONPATH": str(checkout / "src"),
    }


def _manifest(
    path: Path,
    own_cert: str,
    own_key: str,
    ca_path: str,
    target: str,
    target_port: int,
    target_cert: str,
) -> None:
    path.write_text(
        "\n".join(
            (
                f"factory = {_toml_string('factory')}",
                f"project = {_toml_string('factory')}",
                f"host = {_toml_string('127.0.0.1')}",
                "port = 0",
                f"tls_ca = {_toml_string(ca_path)}",
                f"tls_cert = {_toml_string(own_cert)}",
                f"tls_key = {_toml_string(own_key)}",
                "",
                f"[members.{target}]",
                f"host = {_toml_string('127.0.0.1')}",
                f"port = {target_port}",
                f"projects = [{_toml_string('factory')}]",
                f"tls_cert_sha256 = {_toml_string(_fingerprint(target_cert))}",
                "",
            )
        ),
        encoding="utf-8",
    )


async def test_mesh_tools_over_stdio_with_isolated_children(tmp_path, monkeypatch):
    # The MCP SDK merges a default inherited environment into StdioServerParameters.env.
    # Suppress that merge so the child receives exactly the synthetic environment below.
    import mcp.client.stdio as stdio

    monkeypatch.setattr(stdio, "get_default_environment", lambda: {})
    child_processes = []
    open_process = stdio.anyio.open_process

    async def record_child_process(*args, **kwargs):
        process = await open_process(*args, **kwargs)
        child_processes.append(process)
        return process

    monkeypatch.setattr(stdio.anyio, "open_process", record_child_process)
    checkout = Path(__file__).resolve().parents[1]
    identities = {name: signing.Signer.generate(name) for name in ("skydive", "codex")}
    signers = {name: pair[0] for name, pair in identities.items()}
    ca = CA("synthetic MCP mesh CA")
    ca_path = write(tmp_path / "factory-ca.pem", ca.pem)
    materials = {
        name: tuple(
            write(tmp_path / f"{name}{suffix}", data, 0o600 if suffix == ".key" else 0o644)
            for suffix, data in zip(
                (".pem", ".key"), ca.issue(name, client=None, ips=("127.0.0.1",)), strict=True
            )
        )
        for name in identities
    }
    trusted = tmp_path / "trusted_keys.toml"
    signing.write_trusted_keys(trusted, {name: signers[name].public_key_line() for name in identities})

    state_dirs = {name: tmp_path / f"state-{name}" for name in identities}
    nodes = {}
    manifests = {}
    credentials = {}
    try:
        for name, target in (("skydive", "codex"), ("codex", "skydive")):
            nodes[name] = MeshNode(
                factory="factory",
                identity=name,
                project="factory",
                host="127.0.0.1",
                port=0,
                members={
                    target: Member("127.0.0.1", 1, frozenset({"factory"}), _fingerprint(materials[target][0]))
                },
                signer=signers[name],
                trusted_keys=str(trusted),
                tls_ca=ca_path,
                tls_cert=materials[name][0],
                tls_key=materials[name][1],
                store=state_dirs[name] / "mesh" / f"{name}.sqlite3",
            )
        for name in identities:
            credentials[name] = tmp_path / f"{name}-credentials.toml"
            credentials[name].write_text(f'signing_key = "{identities[name][1]}"\n', encoding="utf-8")
            credentials[name].chmod(0o600)
        ports = {}
        async with asyncio.timeout(30):
            for name, node in nodes.items():
                _host, ports[name] = await node.start()
            for name, target in (("skydive", "codex"), ("codex", "skydive")):
                manifests[name] = tmp_path / f"{name}-mesh.toml"
                _manifest(
                    manifests[name],
                    materials[name][0],
                    materials[name][1],
                    ca_path,
                    target,
                    ports[target],
                    materials[target][0],
                )

            params = {
                name: StdioServerParameters(
                    command=sys.executable,
                    args=["-m", "context_peer.cli", "mcp"],
                    env=_child_env(tmp_path, checkout, name, manifests[name], trusted, credentials[name]),
                    cwd=tmp_path,
                )
                for name in identities
            }
            async with asyncio.timeout(10):
                async with Client(params["skydive"]) as skydive:
                    sent = _payload(
                        await skydive.call_tool(
                            "mesh_send",
                            {
                                "to": "codex",
                                "thread": "task-42",
                                "type": "review-request",
                                "body": "Review the synthetic change for task 42",
                                "refs": ["issue:42", "commit:synthetic-abc123"],
                            },
                        )
                    )
                    outbox = _payload(await skydive.call_tool("mesh_outbox", {}))
                    assert outbox["messages"][0]["id"] == sent["sent"]["id"]
                    assert outbox["messages"][0]["status"] == "peer-accepted"
                    assert outbox["messages"][0]["agent_read"] == "unknown"
                    refused = await skydive.call_tool(
                        "mesh_send",
                        {"to": "unconfigured", "thread": "task-42", "type": "note", "body": "no route"},
                    )
                    assert refused.is_error

                    async with Client(params["codex"]) as codex:
                        inbox = _payload(await codex.call_tool("mesh_inbox", {}))
                        assert [item["id"] for item in inbox["messages"]] == [sent["sent"]["id"]]
                        request = inbox["messages"][0]
                        assert request["body"] == "Review the synthetic change for task 42"
                        assert request["type"] == "review-request"
                        assert request["refs"] == ["issue:42", "commit:synthetic-abc123"]

                        result = _payload(
                            await codex.call_tool(
                                "mesh_send",
                                {
                                    "to": "skydive",
                                    "thread": "task-42",
                                    "type": "review-result",
                                    "body": "Synthetic review complete: no changes requested",
                                    "refs": ["issue:42", "commit:synthetic-abc123"],
                                    "reply_to": request["id"],
                                },
                            )
                        )
                        assert result["sent"]["reply_to"] == request["id"]
                        result_outbox = _payload(await codex.call_tool("mesh_outbox", {}))
                        assert result_outbox["messages"][0]["id"] == result["sent"]["id"]
                        assert result_outbox["messages"][0]["status"] == "peer-accepted"
                        assert result_outbox["messages"][0]["agent_read"] == "unknown"

                        context_write = _payload(
                            await codex.call_tool(
                                "mesh_context_put",
                                {
                                    "to": "skydive",
                                    "key": "codex-task-42-result",
                                    "value": "synthetic review complete: no changes requested",
                                },
                            )
                        )
                        assert context_write["project"] == "factory"
                        assert context_write["key"] == "codex-task-42-result"
                        assert context_write["author"] == "codex"
                        assert context_write["value"] == "synthetic review complete: no changes requested"
                        ctx_on_codex = _payload(await codex.call_tool("mesh_context", {}))
                        assert (
                            ctx_on_codex["context"]["codex-task-42-result"]["value"]
                            == "synthetic review complete: no changes requested"
                        )

                        ack = _payload(await codex.call_tool("mesh_ack", {"message_id": request["id"]}))
                        assert ack["acked"] is True
                        assert _payload(await codex.call_tool("mesh_inbox", {}))["messages"] == []

                        # This call runs on Skydive's MCP process and reads its SQLite store, proving
                        # the context authored by Codex arrived at the recipient node.
                        response_inbox = _payload(await skydive.call_tool("mesh_inbox", {}))
                        response = response_inbox["messages"][0]
                        assert response["id"] == result["sent"]["id"]
                        assert response["reply_to"] == request["id"]
                        assert response["refs"] == ["issue:42", "commit:synthetic-abc123"]
                        assert response["body"] == "Synthetic review complete: no changes requested"
                        response_ack = _payload(
                            await skydive.call_tool("mesh_ack", {"message_id": response["id"]})
                        )
                        assert response_ack["acked"] is True
                        assert _payload(await skydive.call_tool("mesh_inbox", {}))["messages"] == []
                        task_context = _payload(await skydive.call_tool("mesh_context", {}))
                        assert (
                            task_context["context"]["codex-task-42-result"]["value"]
                            == "synthetic review complete: no changes requested"
                        )
                        skydive_context_write = _payload(
                            await skydive.call_tool(
                                "mesh_context_put",
                                {
                                    "to": "codex",
                                    "key": "skydive-task-42-status",
                                    "value": "review request completed",
                                },
                            )
                        )
                        assert skydive_context_write["project"] == "factory"
                        assert skydive_context_write["key"] == "skydive-task-42-status"
                        assert skydive_context_write["author"] == "skydive"
                        assert skydive_context_write["value"] == "review request completed"

                        # Codex reads its own node database after Skydive's context write.
                        ctx_on_codex = _payload(await codex.call_tool("mesh_context", {}))
                        assert (
                            ctx_on_codex["context"]["skydive-task-42-status"]["value"]
                            == "review request completed"
                        )
                        assert ctx_on_codex["context"]["skydive-task-42-status"]["author"] == "skydive"

            bad_env = _child_env(
                tmp_path,
                checkout,
                "skydive",
                tmp_path / "missing-mesh-manifest.toml",
                trusted,
                credentials["skydive"],
            )
            bad_params = StdioServerParameters(
                command=sys.executable,
                args=["-m", "context_peer.cli", "mcp"],
                env=bad_env,
                cwd=tmp_path,
            )
            async with asyncio.timeout(10):
                async with Client(bad_params) as bad_client:
                    error = await bad_client.call_tool("mesh_context", {})
                    assert error.is_error
                    assert "mesh manifest cannot be read" in error.content[0].text
                    assert await bad_client.list_tools()
            assert len(child_processes) == 3
            assert all(process.returncode is not None for process in child_processes)
    finally:
        await _close_nodes(nodes)


def test_toml_string_round_trips_a_windows_path():
    windows_path = r"C:\synthetic\factory-ca.pem"
    assert tomllib.loads(f"tls_ca = {_toml_string(windows_path)}") == {"tls_ca": windows_path}


async def test_stdio_shutdown_kills_child_that_ignores_stdin_eof(tmp_path, monkeypatch):
    """The stdio shutdown grace expires, and its own child is terminated and reaped."""
    import mcp.client.stdio as stdio

    monkeypatch.setattr(stdio, "get_default_environment", lambda: {})
    child_processes = []
    open_process = stdio.anyio.open_process

    async def record_child_process(*args, **kwargs):
        process = await open_process(*args, **kwargs)
        child_processes.append(process)
        return process

    monkeypatch.setattr(stdio.anyio, "open_process", record_child_process)
    child_dir = tmp_path / "stdio-timeout-child"
    child_dir.mkdir()
    params = StdioServerParameters(
        command=sys.executable,
        args=["-c", "import time; time.sleep(30)"],
        env={
            "HOME": str(child_dir / "home"),
            "XDG_CONFIG_HOME": str(child_dir / "xdg-config"),
            "XDG_STATE_HOME": str(child_dir / "xdg-state"),
            "PATH": str(Path(sys.executable).parent),
            "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src"),
        },
        cwd=child_dir,
    )
    async with asyncio.timeout(10):
        async with stdio_client(params):
            assert len(child_processes) == 1
            child_pid = child_processes[0].pid
            assert child_pid > 0 and child_processes[0].returncode is None
    assert len(child_processes) == 1
    assert child_processes[0].pid == child_pid
    exit_code = await asyncio.wait_for(child_processes[0].wait(), timeout=1)
    assert isinstance(exit_code, int) and exit_code != 0
    assert child_processes[0].returncode is not None


@pytest.mark.asyncio
async def test_node_cleanup_attempts_every_node_when_one_close_fails():
    closed = []

    class SyntheticNode:
        def __init__(self, identity: str, fail: bool = False):
            self.identity = identity
            self.fail = fail

        async def close(self):
            closed.append(self.identity)
            if self.fail:
                raise RuntimeError("synthetic close failure")

    with pytest.raises(ExceptionGroup, match="synthetic mesh nodes"):
        await _close_nodes({"first": SyntheticNode("first", fail=True), "second": SyntheticNode("second")})
    assert set(closed) == {"first", "second"}
