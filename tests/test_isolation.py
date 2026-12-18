"""Tests never touch the live identities' state or config (issue #17)."""

import os
import subprocess
import sys
from pathlib import Path

import pytest

from context_peer import config, state

from .conftest import REAL_HOME, check_not_live

ROOT = Path(__file__).resolve().parent.parent


def test_state_and_config_resolve_inside_the_test_directory(tmp_path):
    assert tmp_path in state.default_state_dir().parents
    assert tmp_path in config.default_config_path().parents
    assert Path.home() == tmp_path / "isolated-home"


@pytest.mark.parametrize("sub", [".local/state/context-peer", ".config/context-peer/config.toml"])
def test_the_guard_fails_a_test_that_resolves_a_live_path(sub):
    with pytest.raises(pytest.fail.Exception, match="live context-peer directory"):
        check_not_live(REAL_HOME / sub)


def test_the_guard_covers_local_state(monkeypatch):
    with pytest.raises(pytest.fail.Exception, match="live context-peer directory"):
        state.LocalState("claude", REAL_HOME / ".local" / "state" / "context-peer")
    monkeypatch.delenv("CPEER_STATE_DIR")
    monkeypatch.setenv("XDG_STATE_HOME", str(REAL_HOME / ".local" / "state"))
    with pytest.raises(pytest.fail.Exception, match="live context-peer directory"):
        state.LocalState("claude")


def test_a_test_run_leaves_the_home_untouched(tmp_path):
    """Run a few state-writing test modules in a fresh pytest with HOME pointing to an empty
    directory and none of the state/config variables set: nothing may appear in that home."""
    home = tmp_path / "home-under-test"
    home.mkdir()
    drop = {"CPEER_STATE_DIR", "CPEER_CONFIG", "XDG_STATE_HOME", "XDG_CONFIG_HOME", "HOME"}
    env = {k: v for k, v in os.environ.items() if k not in drop} | {"HOME": str(home)}
    r = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "-q",
            "-p",
            "no:cacheprovider",
            f"--basetemp={tmp_path / 'base'}",
            "tests/test_client_offline.py",
            "tests/test_state.py",
            "tests/test_work_queue_offline.py",
        ],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=600,
    )
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-3000:]
    assert sorted(p.relative_to(home).as_posix() for p in home.rglob("*")) == []
