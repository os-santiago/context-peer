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


OBSERVED_STREAMS = (
    "CPEER_MSG",
    "KV_CPEER_PRESENCE",
    "KV_CPEER_LOG",
    "KV_CPEER_CTX",
    "KV_CPEER_CTXV",
    "CPEER_TASKS",
    "CPEER_TASKS_DLQ",
    "KV_CPEER_CLAIMS",
)
OBSERVER_PUBLISH = sorted(
    [f"$JS.API.STREAM.INFO.{s}" for s in OBSERVED_STREAMS]
    + [f"$JS.API.DIRECT.GET.{s}{suffix}" for s in OBSERVED_STREAMS for suffix in ("", ".>")]
    + [f"$JS.API.STREAM.MSG.GET.{s}" for s in OBSERVED_STREAMS]
    + ["$JS.API.CONSUMER.LIST.CPEER_TASKS"]  # queue depth and in-flight counts (read-only)
)


def observer_publish(*agents):
    # Exact allowlist excludes CREATE, DURABLE.CREATE, DELETE, PAUSE, MSG.NEXT and broader wildcards.
    return sorted(
        OBSERVER_PUBLISH + [f"$JS.API.CONSUMER.INFO.CPEER_MSG.inbox-{a}" for a in ("human", *agents)]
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
    # The shared helper extracts quoted subjects. Reject unquoted extras (including wildcards) too.
    allow = block.split("publish:", 1)[1].split("subscribe:", 1)[0]
    allow = re.sub(r"(?m)^[ \t]*#.*$", "", allow)
    assert re.fullmatch(r'\s*\{\s*allow:\s*\[(?:[\s,]|"[^"]+")*\]\s*\}\s*', allow)
    assert sorted(publish) == observer_publish("claude")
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
    assert sorted(user_permissions((hub / "auth.conf").read_text(), "tiamos")[0]) == observer_publish(
        "claude", "codex"
    )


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
        '"signing\\u005fkey" = "x"',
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


def _run_without_python(hub, tmp_path, *args):
    fake = tmp_path / "bin"
    fake.mkdir(exist_ok=True)
    (fake / "python3").write_text("#!/bin/sh\nexit 1\n")  # no usable python3 / tomllib
    (fake / "python3").chmod(0o755)
    env = {k: v for k, v in os.environ.items() if k != "CPEER_HUMAN_DIR"}
    env["PATH"] = f"{fake}:{env['PATH']}"
    return subprocess.run(
        [str(hub / "gen-auth.sh"), *args], env=env, capture_output=True, text=True, timeout=300
    )


@pytest.mark.parametrize("parser", ["tomllib", "line format"])
@pytest.mark.parametrize(
    "line, error",
    [
        ('signing_key = "x"', "observers never sign|only user and password"),
        ('"signing\\u005fkey" = "x"', "observers never sign|only user and password"),
        ('role = "agent"', "only user and password"),
    ],
)
def test_an_observer_file_may_hold_only_user_and_password(tmp_path, parser, line, error):
    """Without python3 3.11+ every line must be exactly as the script writes it."""
    hub = tmp_path / "hub"
    hub.mkdir()
    shutil.copy(SCRIPT, hub / "gen-auth.sh")
    assert run(hub, "claude", "--observer", "tiamos").returncode == 0
    cred = hub / "observers" / "tiamos.toml"
    clean = cred.read_text()
    cred.write_text(clean + line + "\n")

    def again():
        return run(hub, "claude") if parser == "tomllib" else _run_without_python(hub, tmp_path, "claude")

    result = again()
    assert result.returncode == 1 and re.search(error, result.stderr)
    cred.write_text(clean)
    ok = again()
    assert ok.returncode == 0, ok.stderr


def test_every_generated_secret_is_git_ignored(tmp_path):
    """Everything gen-auth.sh and gen-tls.sh write into deploy/ (credentials, observers, operator,
    auth.conf, trusted keys, PKI) is ignored by the repository's .gitignore."""
    repo = SCRIPT.parent.parent
    git = shutil.which("git")
    if git is None or not (repo / ".git").exists():
        pytest.skip("needs git and the repository checkout")
    tracked = set(
        subprocess.run(
            [git, "-C", str(repo), "ls-files", "deploy"], capture_output=True, text=True
        ).stdout.split()
    )
    hub = tmp_path / "deploy"
    hub.mkdir()
    for rel in tracked:
        dest = tmp_path / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(repo / rel, dest)
    assert run(hub, "claude", "--observer", "tiamos").returncode == 0
    tls = subprocess.run(
        [str(hub / "gen-tls.sh"), "--ip", "127.0.0.1", "human", "claude", "tiamos"],
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert tls.returncode == 0, tls.stderr
    generated = sorted(
        str(p.relative_to(tmp_path))
        for p in hub.rglob("*")
        if p.is_file() and str(p.relative_to(tmp_path)) not in tracked
    )
    assert any(p.startswith("deploy/observers/") for p in generated)
    assert any(p.startswith("deploy/secrets/") for p in generated)
    check = subprocess.run(
        [git, "-C", str(repo), "check-ignore", "--no-index", "--verbose", "--non-matching", *generated],
        capture_output=True,
        text=True,
    )
    not_ignored = [ln.split("\t", 1)[1] for ln in check.stdout.splitlines() if ln.startswith("::")]
    assert not_ignored == []


def test_message_subjects_bind_the_sender_with_and_without_the_legacy_format(tmp_path):
    hub = tmp_path / "hub"
    hub.mkdir()
    shutil.copy(SCRIPT, hub / "gen-auth.sh")
    assert run(hub, "claude").returncode == 0
    publish, _, _ = user_permissions((hub / "auth.conf").read_text(), "claude")
    assert [p for p in publish if p.startswith("cpeer.msg.")] == [
        "cpeer.msg.*.*.claude.*",
        "cpeer.msg.*.*.claude",
    ]
    human, _, _ = user_permissions((hub / "auth.conf").read_text(), "human")
    assert {"$JS.API.STREAM.UPDATE.CPEER_MSG", "$JS.API.CONSUMER.LIST.CPEER_MSG"} <= set(human)
    hardened = run(hub, "claude", "--no-legacy-subjects")
    assert hardened.returncode == 0
    assert "format-1" not in hardened.stderr
    for user in ("claude", "human"):
        publish, _, _ = user_permissions((hub / "auth.conf").read_text(), user)
        assert [p for p in publish if p.startswith("cpeer.msg.")] == [f"cpeer.msg.*.*.{user}.*"]
    regenerated = run(hub, "claude")
    assert regenerated.returncode == 0
    assert "format-1" in regenerated.stderr and "--no-legacy-subjects" in regenerated.stderr


# Everything an agent could do before the work queue existed (with legacy subjects): a later run
# must keep every one of these rights and add only the listed work-queue ones.
AGENT_BEFORE = [
    "cpeer.msg.*.*.{u}.*",
    "cpeer.msg.*.*.{u}",
    "$JS.API.INFO",
    "$JS.API.STREAM.INFO.*",
    "$JS.API.STREAM.MSG.GET.*",
    "$JS.API.DIRECT.GET.>",
    "$JS.API.CONSUMER.INFO.CPEER_MSG.inbox-{u}",
    "$JS.API.CONSUMER.MSG.NEXT.CPEER_MSG.inbox-{u}",
    "$JS.ACK.CPEER_MSG.inbox-{u}.>",
    "$KV.CPEER_PRESENCE.{u}",
    "$KV.CPEER_CTX.*.environment",
    "$KV.CPEER_CTXV.*.environment.{u}",  # the multi-writer context: its own subject only
    "$KV.CPEER_LOG.*.handoff.*.{u}",
    "$KV.CPEER_LOG.*.decision.*.*.{u}",
]
AGENT_QUEUE = ["$KV.CPEER_CLAIMS.*.*", "$JS.API.CONSUMER.LIST.CPEER_TASKS"]


def worker_rights(project: str, role: str) -> list[str]:
    c = f"tasks-{project}-{role}"
    return [
        f"$JS.API.CONSUMER.INFO.CPEER_TASKS.{c}",
        f"$JS.API.CONSUMER.MSG.NEXT.CPEER_TASKS.{c}",
        f"$JS.ACK.CPEER_TASKS.{c}.>",
        f"cpeer.tasks.dlq.{project}.{role}",
        f"$KV.CPEER_DONE.{project}.{role}.>",  # its own role's write-once task records only
    ]


def fresh_hub(tmp_path):
    hub = tmp_path / "hub"
    hub.mkdir()
    shutil.copy(SCRIPT, hub / "gen-auth.sh")
    return hub


def test_work_queue_grants_add_exact_rights_and_widen_nothing(tmp_path):
    hub = fresh_hub(tmp_path)
    result = run(
        hub,
        "claude",
        "codex",
        "aider",
        "--worker",
        "aider:ai-sdlc:developer",
        "--worker",
        "codex:ai-sdlc:reviewer",
        "--submitter",
        "claude:ai-sdlc",
        "--observer",
        "tiamos",
    )
    assert result.returncode == 0, result.stderr
    conf = (hub / "auth.conf").read_text()
    expected = {
        "claude": ["cpeer.tasks.ai-sdlc.*"],
        "codex": worker_rights("ai-sdlc", "reviewer"),
        "aider": worker_rights("ai-sdlc", "developer"),
    }
    for user, extra in expected.items():
        publish, subscribe, block = user_permissions(conf, user)
        before = [p.format(u=user) for p in AGENT_BEFORE]
        assert sorted(publish) == sorted(before + AGENT_QUEUE + extra), user
        assert subscribe == [f"_INBOX_{user}.>"] and "deny" not in block
    human, _, _ = user_permissions(conf, "human")
    assert {
        "cpeer.tasks.*.*",
        "$JS.API.STREAM.CREATE.CPEER_TASKS",
        "$JS.API.STREAM.CREATE.CPEER_TASKS_DLQ",
        "$JS.API.STREAM.CREATE.KV_CPEER_CLAIMS",
        "$JS.API.STREAM.CREATE.KV_CPEER_DONE",
        "$JS.API.STREAM.UPDATE.CPEER_TASKS",
        "$JS.API.STREAM.UPDATE.CPEER_TASKS_DLQ",
        "$JS.API.CONSUMER.DURABLE.CREATE.CPEER_TASKS.*",
        "$JS.API.CONSUMER.INFO.CPEER_TASKS.*",
    } <= set(human)
    assert not any("CPEER_TASKS" in p and ("DELETE" in p or "PURGE" in p) for p in human)
    assert sorted(user_permissions(conf, "tiamos")[0]) == observer_publish("claude", "codex", "aider")
    roles = (hub / "roles.conf").read_text().splitlines()
    assert [ln for ln in roles if not ln.startswith("#")] == [
        "worker aider ai-sdlc developer",
        "worker codex ai-sdlc reviewer",
        "submitter claude ai-sdlc",
    ]
    assert (hub / "roles.conf").stat().st_mode & 0o777 == 0o644
    # A later run without the options keeps the grants (and adds a new one without duplicates).
    again = run(hub, "--worker", "aider:ai-sdlc:developer", "--submitter", "codex:other")
    assert again.returncode == 0, again.stderr
    conf2 = (hub / "auth.conf").read_text()
    assert sorted(user_permissions(conf2, "aider")[0]) == sorted(user_permissions(conf, "aider")[0])
    assert "cpeer.tasks.other.*" in user_permissions(conf2, "codex")[0]
    assert sum(ln.startswith("worker aider") for ln in (hub / "roles.conf").read_text().splitlines()) == 1


def test_without_grants_agents_only_gain_claims_and_the_consumer_list(tmp_path):
    hub = fresh_hub(tmp_path)
    assert run(hub, "claude").returncode == 0
    publish, _, _ = user_permissions((hub / "auth.conf").read_text(), "claude")
    assert sorted(publish) == sorted([p.format(u="claude") for p in AGENT_BEFORE] + AGENT_QUEUE)
    assert not (hub / "roles.conf").exists()


def test_the_multi_writer_context_grants_each_writer_only_its_own_subject(tmp_path):
    """docs/adr/0001-multi-writer-context.md: an agent writes environment under its own name only;
    human also writes context, under its own name only, and creates the bucket. Nothing else."""
    hub = fresh_hub(tmp_path)
    assert run(hub, "claude", "codex").returncode == 0
    conf = (hub / "auth.conf").read_text()
    for user in ("claude", "codex"):
        ctxv = [p for p in user_permissions(conf, user)[0] if "CPEER_CTXV" in p]
        assert ctxv == [f"$KV.CPEER_CTXV.*.environment.{user}"], user
    human = [p for p in user_permissions(conf, "human")[0] if "CPEER_CTXV" in p]
    assert sorted(human) == sorted(
        [
            "$KV.CPEER_CTXV.*.environment.human",
            "$KV.CPEER_CTXV.*.context.human",
            "$JS.API.STREAM.CREATE.KV_CPEER_CTXV",
        ]
    )


@pytest.mark.parametrize(
    "args, error",
    [
        (["claude", "--worker", "claude:p:manager"], "invalid role"),
        (["claude", "--worker", "claude:p"], "invalid role"),
        (["claude", "--worker", "claude:p:developer:x"], "NAME:PROJECT:ROLE"),
        (["claude", "--worker", "claude:dlq:developer"], "invalid project"),
        (["claude", "--worker", "claude:a.b:developer"], "invalid project"),
        (["claude", "--worker", "human:p:developer"], "needs no"),
        (["claude", "--worker", "codex:p:developer"], "not an agent"),
        (["claude", "--submitter", "Claude:p"], "invalid id"),
        (["claude", "--observer", "tiamos", "--submitter", "tiamos:p"], "not an agent"),
    ],
)
def test_bad_grants_are_refused_and_nothing_is_written(tmp_path, args, error):
    hub = fresh_hub(tmp_path)
    result = run(hub, *args)
    assert result.returncode == 2 and error in result.stderr
    assert not (hub / "auth.conf").exists() and not (hub / "roles.conf").exists()


def test_a_tampered_roles_conf_is_refused(tmp_path):
    hub = fresh_hub(tmp_path)
    assert run(hub, "claude", "--worker", "claude:p:developer").returncode == 0
    conf = digest(hub / "auth.conf")
    with (hub / "roles.conf").open("a") as fh:
        fh.write('worker claude p" developer\n')
    result = run(hub, "claude")
    assert result.returncode == 2 and "invalid project" in result.stderr
    assert digest(hub / "auth.conf") == conf
