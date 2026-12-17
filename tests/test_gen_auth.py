"""Regression tests for deploy/gen-auth.sh: an existing installation must reuse the operator's
credential and never silently generate a new one. Everything runs on a throwaway copy of the
script in a temporary directory; only digests of credential files are compared, never contents."""

import hashlib
import os
import re
import shutil
import subprocess
import tomllib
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


OBSERVER_PUBLISH = sorted(
    [f"$JS.API.STREAM.INFO.{s}" for s in ("CPEER_MSG", "KV_CPEER_PRESENCE", "KV_CPEER_LOG", "KV_CPEER_CTX")]
    + [
        f"$JS.API.DIRECT.GET.{s}{suffix}"
        for s in ("CPEER_MSG", "KV_CPEER_PRESENCE", "KV_CPEER_LOG", "KV_CPEER_CTX")
        for suffix in ("", ".>")
    ]
    + [
        f"$JS.API.STREAM.MSG.GET.{s}"
        for s in ("CPEER_MSG", "KV_CPEER_PRESENCE", "KV_CPEER_LOG", "KV_CPEER_CTX")
    ]
)


def user_permissions(auth_conf: str, user: str) -> tuple[list[str], list[str], str]:
    """(publish allow, subscribe allow, whole block) of one user in the generated auth.conf."""
    start = auth_conf.index(f'user: "{user}"')
    block = auth_conf[start : auth_conf.index("\n    }", start)]
    publish = block[block.index("publish:") : block.index("subscribe:")]
    subscribe = block[block.index("subscribe:") :]
    return re.findall(r'"([^"]+)"', publish), re.findall(r'"([^"]+)"', subscribe), block


def test_observer_gets_the_read_only_permission_set_and_no_signing_key(tmp_path):
    hub = tmp_path / "hub"
    hub.mkdir()
    shutil.copy(SCRIPT, hub / "gen-auth.sh")
    result = run(hub, "claude", "--observer", "tiamos")
    assert result.returncode == 0, result.stderr
    publish, subscribe, block = user_permissions((hub / "auth.conf").read_text(), "tiamos")
    assert sorted(publish) == OBSERVER_PUBLISH  # nothing more (a write), nothing less (a read)
    assert subscribe == ["_INBOX_tiamos.>"]
    assert "deny" not in block and "allow_responses" not in block
    cred = hub / "observers" / "tiamos.toml"
    assert cred.stat().st_mode & 0o777 == 0o600
    assert sorted(tomllib.loads(cred.read_text())) == ["password", "user"]  # keys only, no values
    assert "tiamos" not in tomllib.loads((hub / "trusted_keys.toml").read_text())
    before = digest(cred)
    again = run(hub, "codex")  # a later run keeps the observer and its password
    assert again.returncode == 0, again.stderr
    assert digest(cred) == before
    assert user_permissions((hub / "auth.conf").read_text(), "tiamos")[0] == publish


@pytest.mark.parametrize(
    "args",
    [["claude", "--observer", "claude"], ["--observer", "human"], ["--observer", "Bad!"], ["--observer"]],
)
def test_observer_names_are_checked(tmp_path, args):
    hub = tmp_path / "hub"
    hub.mkdir()
    shutil.copy(SCRIPT, hub / "gen-auth.sh")
    assert run(hub, *args).returncode == 2
    assert not (hub / "auth.conf").exists()


def test_an_observer_file_with_a_signing_key_is_refused(tmp_path):
    hub = tmp_path / "hub"
    hub.mkdir()
    shutil.copy(SCRIPT, hub / "gen-auth.sh")
    assert run(hub, "claude", "--observer", "tiamos").returncode == 0
    conf = digest(hub / "auth.conf")
    with (hub / "observers" / "tiamos.toml").open("a") as fh:
        fh.write('signing_key = "not-a-real-key"\n')
    result = run(hub, "claude")
    assert result.returncode == 1 and "observers never sign" in result.stderr
    assert digest(hub / "auth.conf") == conf


@pytest.mark.parametrize(
    "line",
    [
        'signing_key = "x"',
        'signing_key="x"',
        '  signing_key = "x"',
        '"signing_key" = "x"',
        "'signing_key'='x'",
    ],
)
def test_every_toml_spelling_of_a_signing_key_is_refused(tmp_path, line):
    hub = tmp_path / "hub"
    hub.mkdir()
    shutil.copy(SCRIPT, hub / "gen-auth.sh")
    assert run(hub, "claude", "--observer", "tiamos").returncode == 0
    with (hub / "observers" / "tiamos.toml").open("a") as fh:
        fh.write(line + "\n")
    result = run(hub, "claude")
    assert result.returncode == 1 and "observers never sign" in result.stderr


def test_an_observer_only_hub_is_generated(tmp_path):
    """No agent: the operator and the observer only; nothing fails on an empty secrets/."""
    hub = tmp_path / "hub"
    hub.mkdir()
    shutil.copy(SCRIPT, hub / "gen-auth.sh")
    result = run(hub, "--observer", "tiamos")
    assert result.returncode == 0, result.stderr
    assert (hub / "observers" / "tiamos.toml").stat().st_mode & 0o777 == 0o600
    assert (hub / "auth.conf").stat().st_mode & 0o777 == 0o600
    assert sorted(tomllib.loads((hub / "trusted_keys.toml").read_text())) == ["human"]
