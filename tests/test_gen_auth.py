"""Regression tests for deploy/gen-auth.sh: an existing installation must reuse the operator's
credential and never silently generate a new one. Everything runs on a throwaway copy of the
script in a temporary directory; only digests of credential files are compared, never contents."""

import hashlib
import os
import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "deploy" / "gen-auth.sh"

pytestmark = pytest.mark.skipif(
    shutil.which("openssl") is None or not any(shutil.which(t) for t in ("htpasswd", "podman", "docker")),
    reason="gen-auth.sh needs openssl and htpasswd, podman or docker",
)


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(hub: Path, *args: str, human_dir: Path | None = None) -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items() if k != "CPEER_HUMAN_DIR"}
    if human_dir is not None:
        env["CPEER_HUMAN_DIR"] = str(human_dir)
    return subprocess.run(
        [str(hub / "gen-auth.sh"), *args], env=env, capture_output=True, text=True, timeout=300
    )


def human_key_line(hub: Path) -> str:
    lines = [ln for ln in (hub / "trusted_keys.toml").read_text().splitlines() if ln.startswith("human = ")]
    assert len(lines) == 1
    return lines[0]  # a public key: safe to compare and show


@pytest.fixture
def installed(tmp_path):
    hub = tmp_path / "hub"
    hub.mkdir()
    shutil.copy(SCRIPT, hub / "gen-auth.sh")
    first = run(hub, "claude")
    assert first.returncode == 0, first.stderr  # stderr names files only, never their contents
    operator = tmp_path / "operator"
    operator.mkdir(mode=0o700)
    shutil.move(hub / "human" / "human.toml", operator / "human.toml")  # as the README recommends
    return hub, operator


@pytest.mark.parametrize("leftover", ["missing", "empty"])
def test_existing_install_without_the_operator_credential_stops(installed, leftover):
    hub, _ = installed
    if leftover == "empty":
        (hub / "human" / "human.toml").write_text("")
    files = [hub / "auth.conf", hub / "trusted_keys.toml", hub / "secrets" / "claude.toml"]
    before = {p.name: digest(p) for p in files}
    result = run(hub, "codex")
    code, stopped = result.returncode, "CPEER_HUMAN_DIR" in result.stderr
    assert code == 1
    assert stopped
    assert {p.name: digest(p) for p in files} == before
    assert not (hub / "secrets" / "codex.toml").exists()
    human = hub / "human" / "human.toml"
    assert not human.exists() or human.stat().st_size == 0  # no new operator identity


def test_human_dir_reuses_the_operator_password_and_signing_key(installed):
    hub, operator = installed
    cred = operator / "human.toml"
    cred_before, claude_before, key_before = (
        digest(cred),
        digest(hub / "secrets" / "claude.toml"),
        human_key_line(hub),
    )
    result = run(hub, "codex", human_dir=operator)
    assert result.returncode == 0, result.stderr
    assert digest(cred) == cred_before  # same password and signing key
    assert digest(hub / "secrets" / "claude.toml") == claude_before
    assert human_key_line(hub) == key_before
    assert (hub / "secrets" / "codex.toml").exists()
    assert not (hub / "human" / "human.toml").exists()
