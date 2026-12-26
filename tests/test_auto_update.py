"""Behaviour tests for deploy/auto-update/cpeer-auto-update.sh, run against fake gh and python."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

BASH = shutil.which("bash") or "/bin/bash"

SCRIPT = Path(__file__).resolve().parents[1] / "deploy" / "auto-update" / "cpeer-auto-update.sh"
SHA_A = "a" * 40
SHA_B = "b" * 40

FAKE_GH = """#!/bin/bash
case "$2" in
  */commits/main) cat "$FAKE_DIR/main_sha" ;;
  */check-runs*) cat "$FAKE_DIR/checks" ;;
esac
"""

# `python -m venv DIR` makes a fake venv whose pip and cpeer obey FAKE_DIR switches.
FAKE_PYTHON = """#!/bin/bash
dir="$3"; mkdir -p "$dir/bin"
printf '#!/bin/bash\\n[ -e "%s/pip_fails" ] && exit 1; echo "$@" > "$(dirname "$0")/installed"\\n' \
  "$FAKE_DIR" > "$dir/bin/pip"
printf '#!/bin/bash\\n[ -e "%s/cpeer_fails" ] && exit 1; exit 0\\n' "$FAKE_DIR" > "$dir/bin/cpeer"
chmod +x "$dir/bin/pip" "$dir/bin/cpeer"
"""


@pytest.fixture()
def env(tmp_path: Path) -> dict[str, str]:
    fake = tmp_path / "fake"
    fake.mkdir()
    for name, body in (("gh", FAKE_GH), ("python", FAKE_PYTHON)):
        p = fake / name
        p.write_text(body)
        p.chmod(0o755)
    (fake / "main_sha").write_text(SHA_A + "\n")
    (fake / "checks").write_text("completed/success\ncompleted/skipped\n")
    return {
        **os.environ,
        "FAKE_DIR": str(fake),
        "CPEER_AU_GH": str(fake / "gh"),
        "CPEER_AU_PYTHON": str(fake / "python"),
        "CPEER_AU_ROOT": str(tmp_path / "root"),
        "CPEER_AU_RESTART": "",
    }


def run(env: dict[str, str], *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([BASH, str(SCRIPT), *args], env=env, capture_output=True, text=True)


def current(env: dict[str, str]) -> str | None:
    link = Path(env["CPEER_AU_ROOT"]) / "current"
    return Path(os.readlink(link)).name if link.is_symlink() else None


def test_deploys_green_main_and_is_idempotent(env):
    r = run(env)
    assert r.returncode == 0, r.stderr
    assert current(env) == SHA_A
    installed = Path(env["CPEER_AU_ROOT"]) / "releases" / SHA_A / "bin" / "installed"
    assert f"@{SHA_A}" in installed.read_text()
    assert "deployed" not in run(env).stdout  # second run is a no-op


PENDING_OR_FAILED = ["in_progress/null", "queued/null", "completed/failure", "completed/cancelled"]


@pytest.mark.parametrize("state", PENDING_OR_FAILED)
def test_does_not_deploy_unless_every_check_is_green(env, state):
    Path(env["FAKE_DIR"], "checks").write_text(f"completed/success\n{state}\n")
    r = run(env)
    assert r.returncode == 0
    assert current(env) is None
    expected = "CI failed" if state.startswith("completed/") else "CI still running"
    assert expected in r.stdout


def test_does_not_deploy_without_any_ci(env):
    Path(env["FAKE_DIR"], "checks").write_text("")
    r = run(env)
    assert r.returncode == 0
    assert current(env) is None
    assert "no CI yet" in r.stdout


@pytest.mark.parametrize("switch", ["pip_fails", "cpeer_fails"])
def test_failed_install_or_smoke_keeps_current(env, switch):
    assert run(env).returncode == 0
    Path(env["FAKE_DIR"], "main_sha").write_text(SHA_B)
    Path(env["FAKE_DIR"], switch).touch()
    r = run(env)
    assert r.returncode != 0
    assert current(env) == SHA_A
    assert not (Path(env["CPEER_AU_ROOT"]) / "releases" / SHA_B).exists()


def test_refuses_malformed_sha(env):
    Path(env["FAKE_DIR"], "main_sha").write_text("main; rm -rf /")
    r = run(env)
    assert r.returncode != 0
    assert current(env) is None


def test_rollback_and_pruning(env):
    shas = [c * 40 for c in "abcde"]
    for sha in shas:
        Path(env["FAKE_DIR"], "main_sha").write_text(sha)
        assert run(env).returncode == 0
    releases = sorted(p.name for p in (Path(env["CPEER_AU_ROOT"]) / "releases").iterdir())
    assert len(releases) == 3 and shas[-1] in releases
    assert run(env, "--rollback").returncode == 0
    assert current(env) != shas[-1] and current(env) in releases
