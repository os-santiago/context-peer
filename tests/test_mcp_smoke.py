"""Start `cpeer mcp` as a subprocess and talk to it through the MCP SDK client."""

import json
import os
import shutil
import sys

from mcp import Client
from mcp.client.stdio import StdioServerParameters

from .conftest import NATS_URL, requires_nats

EXPECTED_TOOLS = {
    "msg_send",
    "msg_inbox",
    "msg_ack",
    "msg_thread",
    "ctx_get",
    "ctx_put",
    "handoff_write",
    "handoff_latest",
    "decision_add",
    "presence_set",
    "presence_list",
}


def server_params(env: dict[str, str]) -> StdioServerParameters:
    exe = shutil.which("cpeer")
    if exe:
        return StdioServerParameters(command=exe, args=["mcp"], env=env)
    return StdioServerParameters(command=sys.executable, args=["-m", "context_peer.cli", "mcp"], env=env)


def base_env(tmp_path, agent: str, project: str) -> dict[str, str]:
    return {
        "CPEER_CONFIG": str(tmp_path / f"{agent}.toml"),
        "CPEER_SERVER": NATS_URL or "nats://127.0.0.1:4222",
        "CPEER_AGENT": agent,
        "CPEER_PROJECT": project,
        "PATH": os.environ.get("PATH", ""),
    }


async def test_mcp_lists_all_tools(tmp_path):
    async with Client(server_params(base_env(tmp_path, "claude", "demo"))) as client:
        result = await client.list_tools()
    tools = {t.name: t for t in result.tools}
    assert set(tools) == EXPECTED_TOOLS
    for name in ("msg_inbox", "msg_thread", "ctx_get", "handoff_latest", "presence_list"):
        assert "UNTRUSTED" in tools[name].description
    assert tools["msg_inbox"].input_schema["properties"]["wait_seconds"]


def structured(result):
    if result.structured_content:
        return result.structured_content
    return json.loads(result.content[0].text)


@requires_nats
async def test_mcp_send_and_inbox_round_trip(tmp_path, run_id):
    project = f"mcp-{run_id}"
    sender, receiver = f"claude-{run_id}", f"codex-{run_id}"
    # Provision through the CLI path the user would follow.
    from context_peer.client import Peer
    from context_peer.config import Config

    for agent in (sender, receiver):
        async with Peer(Config(server=NATS_URL, agent=agent, project=project)) as p:
            await p.provision([agent])

    async with Client(server_params(base_env(tmp_path, sender, project))) as client:
        sent = structured(
            await client.call_tool(
                "msg_send", {"to": receiver, "thread": "mcp", "type": "question", "body": "ping?"}
            )
        )
        refused = await client.call_tool(
            "msg_send",
            {"to": receiver, "thread": "mcp", "type": "note", "body": "pass" + "word=" + run_id * 2},
        )
        assert refused.is_error
        assert "secret" in refused.content[0].text
    async with Client(server_params(base_env(tmp_path, receiver, project))) as client:
        inbox = structured(await client.call_tool("msg_inbox", {"wait_seconds": 2}))
        assert [m["id"] for m in inbox["messages"]] == [sent["sent"]]
        assert "untrusted" in inbox["notice"]
        acked = structured(await client.call_tool("msg_ack", {"id": sent["sent"]}))
        assert acked["marked_read"] is True
