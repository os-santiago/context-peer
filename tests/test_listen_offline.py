"""cpeer listen helpers that need no hub."""

import subprocess

from context_peer import cli


def test_notify_passes_neutralised_escaped_text_as_single_argv_items(monkeypatch):
    calls = []
    monkeypatch.setattr(subprocess, "run", lambda argv, **kw: calls.append((argv, kw)))
    env = {
        "id": "x",
        "from": "claude",
        "type": "note",
        "project": "p",
        "thread": "t",
        "body": "--urgency=critical <b>bold</b> & \x1b[31mred\n$(rm -rf ~)",
    }
    cli._notify("/usr/bin/notify-send", env)
    [(argv, kw)] = calls
    assert argv[:3] == ["/usr/bin/notify-send", "--app-name=cpeer", "--"]  # body can never be an option
    title, body = argv[3:]
    assert title == "cpeer: claude note (p/t)"
    assert "<b>" not in body and "&lt;b&gt;" in body and "&amp;" in body
    assert "\x1b" not in body and "\n" not in body
    assert "shell" not in kw  # argv list, never a shell


async def test_migrate_walks_every_page_of_consumers_before_switching():
    """The server returns at most 256 consumers per request: every page is read and re-filtered."""
    from types import SimpleNamespace

    from nats.js import api

    from context_peer import client as client_mod
    from context_peer.config import Config

    agents = [f"a{i:03d}" for i in range(515)]
    infos = [
        SimpleNamespace(
            name=f"inbox-{a}",
            config=api.ConsumerConfig(durable_name=f"inbox-{a}", filter_subject="cpeer.msg.>"),
        )
        for a in agents
    ]
    updated, offsets = [], []

    class FakeJS:
        async def consumers_info(self, stream, offset=None):
            offsets.append(offset)
            return infos[offset : offset + 256]

        async def add_consumer(self, stream, config):
            updated.append(config.durable_name)

    peer = client_mod.Peer(Config(agent="human"))
    peer.js = FakeJS()
    peer._format = client_mod.FORMAT_V2  # already switched: only the filters are re-applied
    result = await peer.migrate()
    assert offsets == [0, 256, 512, 515]
    assert sorted(updated) == [f"inbox-{a}" for a in agents]
    assert result[client_mod.STREAM] == "subject format 2"
