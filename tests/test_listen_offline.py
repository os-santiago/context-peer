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
