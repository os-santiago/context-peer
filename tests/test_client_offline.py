"""Client behaviour that needs no hub."""

import os
import subprocess
import sys
import time

import pytest

from context_peer.client import Peer, _is_loopback
from context_peer.config import Config
from context_peer.errors import CpeerError, StateError


async def test_refused_connection_fails_fast_with_a_clean_error(tmp_path):
    start = time.monotonic()
    with pytest.raises(CpeerError, match="cannot connect"):
        await Peer(Config(server="nats://127.0.0.1:1", agent="claude", project="p")).connect()
    assert time.monotonic() - start < 10


@pytest.mark.parametrize(
    ("server", "loopback"),
    [
        ("nats://127.0.0.1:4222", True),
        ("nats://localhost:4222", True),
        ("nats://[::1]:4222", True),
        ("nats://192.168.1.10:4222", False),
        ("nats://hub.example.org:4222", False),
    ],
)
def test_loopback_detection_for_the_cleartext_warning(server, loopback):
    assert _is_loopback(server) is loopback


async def test_corrupt_state_is_reported_before_connecting(tmp_path, monkeypatch):
    monkeypatch.setenv("CPEER_STATE_DIR", str(tmp_path))
    (tmp_path / "claude.sqlite3").write_bytes(b"not a database" * 200)
    with pytest.raises(StateError, match="move it aside"):
        await Peer(Config(server="nats://127.0.0.1:1", agent="claude", project="p")).connect()


def test_cli_reports_a_corrupt_state_without_a_traceback(tmp_path):
    (tmp_path / "claude.sqlite3").write_bytes(b"not a database" * 200)
    env = {
        "PATH": os.environ.get("PATH", ""),
        "CPEER_CONFIG": str(tmp_path / "missing.toml"),
        "CPEER_SERVER": "nats://127.0.0.1:1",
        "CPEER_AGENT": "claude",
        "CPEER_PROJECT": "p",
        "CPEER_STATE_DIR": str(tmp_path),
    }
    r = subprocess.run(
        [sys.executable, "-m", "context_peer.cli", "inbox"],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert r.returncode != 0
    assert "Traceback" not in r.stderr
    assert "move it aside" in r.stderr
