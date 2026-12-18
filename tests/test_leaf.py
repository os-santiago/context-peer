"""Leaf nodes, offline: the replication plan, the permission mapping and `cpeer admin leaf create`.

The live behaviour (partition, heal, permissions across the link) is in test_leaf_live.py.
"""

import json
import os
import re
import shutil
import subprocess
import tarfile
import tomllib
from pathlib import Path

import pytest

from context_peer import cli, leaf
from context_peer.client import Peer
from context_peer.config import Config, load
from context_peer.errors import ConfigError, CpeerError

ROOT = Path(__file__).resolve().parent.parent
DEPLOY = ROOT / "deploy"

needs_tools = pytest.mark.skipif(
    shutil.which("openssl") is None or not any(shutil.which(t) for t in ("htpasswd", "podman", "docker")),
    reason="needs openssl and htpasswd, podman or docker",
)


def block(user: str, publish: list[str], subscribe: list[str] | None = None) -> leaf.UserBlock:
    return leaf.UserBlock(user, "$2y$11$x", tuple(publish), tuple(subscribe or [f"_INBOX_{user}.>"]))


AGENT_PUBLISH = [
    "cpeer.msg.*.*.codex.*",
    "$JS.API.CONSUMER.MSG.NEXT.CPEER_MSG.inbox-codex",
    "$KV.CPEER_PRESENCE.codex",
    "$KV.CPEER_CTX.*.environment",
]


def test_the_plan_covers_the_streams_and_only_the_context_is_hub_written():
    assert [r.stream for r in leaf.REPLICAS] == [
        "CPEER_MSG",
        "KV_CPEER_LOG",
        "KV_CPEER_PRESENCE",
        "KV_CPEER_CTX",
    ]
    assert {"CPEER_CTX"} == leaf.HUB_WRITTEN_BUCKETS
    for r in leaf.REPLICAS:
        assert (r.mode == leaf.SOURCE) == bool(r.origin)
        for t in r.origin:
            assert t.count("{u}") == 1 and t.endswith(("{u}", "{u}.*"))


def test_the_hub_never_feeds_a_leaf_its_own_identities():
    """Loop prevention: an item written on a leaf must never come back to it (a down feed that
    included homed identities would bounce every item between the two nodes)."""
    everyone = ["aider", "claude", "codex", "gemini", "human"]
    for r in leaf.REPLICAS:
        filters = leaf.down_filters(r, everyone, ["codex", "aider"])
        if r.mode == leaf.MIRROR:
            assert filters is None
            continue
        assert filters == leaf.origin_filters(r, ["claude", "gemini", "human"])
        assert not [f for f in filters if ".codex" in f or ".aider" in f]
    assert leaf.down_filters(leaf.REPLICAS[0], ["codex"], ["codex"]) == []


def test_a_source_stream_never_refuses_a_sourced_item():
    """A refused sourced item is retried forever and stalls everything behind it (audit finding 1)."""
    from nats.js import api

    log = next(r for r in leaf.REPLICAS if r.stream == "KV_CPEER_LOG")
    cfg = api.StreamConfig(
        name="KV_CPEER_LOG",
        max_msgs_per_subject=1,
        discard=api.DiscardPolicy.NEW,
        discard_new_per_subject=True,
    )
    fixed, changes = leaf.replicable_config(log, cfg)
    assert (
        fixed.discard_new_per_subject is False
        and fixed.max_msgs_per_subject == leaf.KEYED_HISTORY
        and changes
    )
    # A write-once stream that readers do not resolve by "first verified copy" is refused.
    once = leaf.Replica("CPEER_DONE", leaf.SOURCE, ("$KV.CPEER_DONE.{u}",))
    with pytest.raises(CpeerError, match="mirror"):
        leaf.replicable_config(once, api.StreamConfig(name="CPEER_DONE", discard_new_per_subject=True))
    queue = leaf.Replica("CPEER_TASKS", leaf.SOURCE, ("cpeer.tasks.{u}",))
    with pytest.raises(CpeerError, match="discard old"):
        leaf.replicable_config(
            queue, api.StreamConfig(name="CPEER_TASKS", max_msgs=10, discard=api.DiscardPolicy.NEW)
        )
    msg = leaf.REPLICAS[0]
    fixed, _ = leaf.replicable_config(
        msg, api.StreamConfig(name="CPEER_MSG", max_age=86400.0, duplicate_window=120.0)
    )
    assert fixed.duplicate_window == 86400.0  # ids remembered for the whole retention
    for r in leaf.REPLICAS:
        if r.mode == leaf.SOURCE and not r.keyed_once:
            leaf.replicable_config(r, api.StreamConfig(name=r.stream, max_msgs_per_subject=1))  # allowed


def test_fresh_first_seq_is_above_any_earlier_incarnation():
    """A recreated stream must start above every sequence a peer remembers (audit finding 2)."""
    old_start = leaf.fresh_first_seq(1_700_000_000.0)
    one_hour_later = leaf.fresh_first_seq(1_700_003_600.0)
    assert old_start >= leaf.TIME_SEQ_FLOOR
    assert one_hour_later > old_start + 1_000_000  # an old copy with a million items is still below
    assert leaf.fresh_first_seq(1_700_000_000.0) > 10_000_000  # and so is a hub that started at 1
    assert leaf.fresh_first_seq() < 2**63  # fits a JetStream sequence


def test_origin_filters_name_the_writer_and_never_overlap():
    msg = leaf.REPLICAS[0]
    filters = leaf.origin_filters(msg, ["codex", "aider", "codex"])
    assert filters == [
        "cpeer.msg.*.*.aider.*",
        "cpeer.msg.*.*.aider",
        "cpeer.msg.*.*.codex.*",
        "cpeer.msg.*.*.codex",
    ]
    assert len(set(filters)) == len(filters)


def test_the_leaf_identity_carries_no_mailbox_bucket_or_foreign_subject():
    codex = block("codex", AGENT_PUBLISH)
    observer = block("tiamos", ["$JS.API.STREAM.INFO.CPEER_MSG"])
    publish, subscribe = leaf.leaf_user_permissions("leaf-a", [codex, observer])
    for subject in publish + subscribe:
        assert subject not in (">", "*") and not subject.startswith(
            ("cpeer.msg", "$KV.", "$JS.API.", "$JS.ACK.")
        )
        assert "leaf-b" not in subject
        if subject.startswith("$JS.hub.API."):
            assert (
                ".CONSUMER.RESET." in subject
                and subject.endswith((".repl-leaf-a-down", ".repl-leaf-a-hist"))
                or (subject == "$JS.hub.API.$KV.CPEER_CTX.*.environment")
            )
        if subject.startswith("$JS.leaf-a.API."):
            assert ".CONSUMER.RESET." in subject and subject.endswith(".repl-leaf-a-up")
    assert "$JS.hub.API.$KV.CPEER_CTX.*.environment" in publish
    assert "_INBOX_codex.>" in subscribe and "_INBOX_tiamos.>" not in subscribe
    assert f"{leaf.REPL_PREFIX}.leaf-a.up.>" in publish and f"{leaf.REPL_PREFIX}.leaf-a.down.>" in subscribe


def test_an_observer_only_leaf_forwards_no_write_and_feeds_nothing():
    publish, subscribe = leaf.leaf_user_permissions("leaf-o", [block("tiamos", ["$JS.API.STREAM.INFO.*"])])
    assert not [s for s in publish if "$KV" in s]
    assert not [s for s in subscribe if s.startswith(("$JS.leaf-o.API", "_INBOX_"))]


def test_local_permissions_are_the_hub_permissions_plus_the_same_writes_through_the_hub():
    codex = block("codex", AGENT_PUBLISH)
    publish, subscribe = leaf.local_permissions(codex)
    assert publish == AGENT_PUBLISH + ["$JS.hub.API.$KV.CPEER_CTX.*.environment"]
    assert subscribe == ["_INBOX_codex.>"]
    human_like = block("human", ["$KV.CPEER_CTX.*.context"])
    assert leaf.local_permissions(human_like)[0][-1] == "$JS.hub.API.$KV.CPEER_CTX.*.context"


def test_the_hub_operator_gets_only_this_leafs_feeds_and_ingress():
    extra = leaf.hub_operator_extra("leaf-a")
    assert "$JS.API.STREAM.CREATE.IN_leaf-a_CPEER_MSG" in extra
    assert "$JS.API.CONSUMER.DURABLE.CREATE.KV_CPEER_LOG.repl-leaf-a-hist" in extra
    assert not [s for s in extra if "leaf-b" in s or s.endswith((".>", ".*"))]
    assert not [s for s in extra if ".DELETE." in s and "STREAM" in s]
    assert not [s for s in extra if "KV_CPEER_PRESENCE.repl-leaf-a-hist" in s]  # no presence history


def test_the_operator_can_configure_streams_but_not_write_items():
    codex = block("codex", AGENT_PUBLISH)
    publish, subscribe = leaf.operator_permissions("leaf-a", [codex, block("tiamos", ["x"])])
    assert subscribe == ["_INBOX.>"]
    assert not [s for s in publish if s.startswith(("cpeer.", "$KV.", "$JS.hub."))]
    assert "$JS.API.CONSUMER.DURABLE.CREATE.CPEER_MSG.inbox-codex" in publish
    assert not [s for s in publish if "inbox-tiamos" in s]
    assert [s for s in publish if ".DELETE." in s and "STREAM" in s] == ["$JS.API.STREAM.DELETE.KV_CPEER_CTX"]


def test_names_and_local_urls_are_checked():
    for bad in ("hub", "operator", "Bad", "-x", "a" * 33, "a.b"):
        with pytest.raises(ConfigError):
            leaf.check_name(bad)
    assert leaf.check_name("wsl") == "wsl"
    for bad in ("tls://127.0.0.1:4222", "nats://192.168.1.2:4222", "nats://u:p@127.0.0.1:4222"):
        with pytest.raises(ConfigError):
            leaf.check_local_url(bad)
    assert leaf.check_local_url("nats://127.0.0.1:4223") == "nats://127.0.0.1:4223"


def test_the_httpd_image_matches_gen_auth():
    assert f'HTTPD_IMAGE="{leaf.HTTPD_IMAGE}"' in (DEPLOY / "gen-auth.sh").read_text()


def test_parse_auth_refuses_settings_it_cannot_carry():
    text = (
        'authorization {\n  users = [\n    {\n      user: "codex"\n      password: "h"\n'
        '      permissions: {\n        publish: { allow: ["a"], deny: ["b"] }\n'
        '        subscribe: { allow: ["_INBOX_codex.>"] }\n      }\n    }\n  ]\n}\n'
    )
    with pytest.raises(ConfigError, match="cannot carry"):
        leaf.parse_auth(text)
    allow = '      permissions: {{\n        publish: {{ allow: ["a"] }}\n{extra}'
    base = '        subscribe: {{ allow: ["_INBOX_codex.>"] }}\n      }}\n    }}\n  ]\n}}\n'
    head = 'authorization {{\n  users = [\n    {{\n      user: "codex"\n      password: "h"\n{top}'
    for top, extra in (
        ("", "        allow_responses: true\n"),  # inside permissions, next to valid allow lists
        ('      account: "other"\n', ""),  # an unknown key next to user and password
        ('      allowed_connection_types: ["STANDARD"]\n      bearer_token: true\n', ""),
    ):
        text = (head + allow + base).format(top=top, extra=extra)
        with pytest.raises(ConfigError, match="cannot carry"):
            leaf.parse_auth(text)
    ok = (head + allow + base).format(top='      allowed_connection_types: ["STANDARD"]\n', extra="")
    assert leaf.parse_auth(ok)["codex"].connection_types == ("STANDARD",)


def test_gen_auth_flags_keep_the_hub_without_legacy_subjects():
    legacy = block("codex", ["cpeer.msg.*.*.codex.*", "cpeer.msg.*.*.codex"])
    current = block("codex", ["cpeer.msg.*.*.codex.*"])
    human = block("human", ["cpeer.msg.*.*.human.*"])
    assert leaf.gen_auth_flags({"codex": legacy, "human": human}) == []
    assert leaf.gen_auth_flags({"codex": current, "human": human}) == ["--no-legacy-subjects"]
    assert leaf.gen_auth_flags({"human": human}) == []  # nothing to tell: keep the default


def test_hub_domain_setting_and_init_leaf(tmp_path, monkeypatch):
    monkeypatch.setenv("CPEER_HUB_DOMAIN", "hub")
    assert load(tmp_path / "none.toml").hub_domain == "hub"
    monkeypatch.setenv("CPEER_HUB_DOMAIN", "bad.domain")
    with pytest.raises(ConfigError, match="hub_domain"):
        load(tmp_path / "none.toml")
    monkeypatch.delenv("CPEER_HUB_DOMAIN")
    path = tmp_path / "config.toml"
    path.write_text('server = "tls://hub:4222"\nagent = "codex"\ntls_ca = "/x/ca.pem"\n')
    assert cli.main(["--config", str(path), "init", "--leaf", "--no-connect"]) == 0
    cfg = load(path)
    assert (cfg.server, cfg.hub_domain, cfg.tls_ca) == (leaf.LOCAL_URL, "hub", None)
    assert cli.main(["--config", str(path), "init", "--server", "nats://127.0.0.1:5222", "--no-connect"]) == 0
    assert load(path).hub_domain is None  # back to a direct connection
    assert cli.main(["--config", str(path), "init", "--leaf", "nats://10.0.0.1:4222", "--no-connect"]) == 1


async def test_writes_to_the_context_go_through_the_hub_domain_behind_a_leaf():
    import nats

    class FakeJS:
        async def key_value(self, bucket):
            return nats.NATS().jetstream().__class__  # never used for writes below

    peer = Peer(Config(agent="codex", hub_domain="hub"))
    peer.nc = nats.NATS()

    async def key_value(bucket):
        return "local"

    peer.js = type("J", (), {"key_value": staticmethod(key_value)})()
    kv = await peer._kv("CPEER_CTX", write=True)
    assert kv._mutation_pre == "$JS.hub.API.$KV.CPEER_CTX."
    assert await peer._kv("CPEER_LOG", write=True) == "local"
    assert await peer._kv("CPEER_CTX") == "local"
    peer.cfg.hub_domain = None
    assert await peer._kv("CPEER_CTX", write=True) == "local"


async def test_status_flags_stale_and_failing_links():
    class FakeNC:
        async def request(self, subject, payload, timeout):
            if subject == "$JS.API.INFO":
                body = {"domain": "leaf-a"}
            elif subject.endswith("KV_CPEER_CTX"):
                body = {"state": {"messages": 1}, "mirror": {"name": "x", "lag": 0, "active": 2_000_000_000}}
            elif subject.endswith("KV_CPEER_LOG"):
                body = {"state": {"messages": 0}, "sources": [{"name": "x", "lag": 3, "active": -1}]}
            elif subject.endswith("KV_CPEER_PRESENCE"):
                body = {"error": {"description": "stream not found"}}
            else:
                body = {
                    "state": {"messages": 5},
                    "sources": [{"name": "x", "lag": 0, "active": 1, "external": {"api": "$JS.hub.API"}}],
                }
            return type("M", (), {"data": json.dumps(body).encode()})()

    domain, report = await leaf.status(FakeNC(), samples=1)
    assert domain == "leaf-a"
    ok = {item.stream: item.ok for item in report}
    assert ok == {"CPEER_MSG": True, "KV_CPEER_LOG": False, "KV_CPEER_PRESENCE": False, "KV_CPEER_CTX": True}
    assert report[0].links == [("source $JS.hub.API", "ok: lag 0, active 0.0s ago")]


async def test_status_flags_a_stalled_source_and_looks_behind_the_ingress():
    """A source retrying an item its stream refuses stays active, but its lag never shrinks."""

    def reply(body):
        return type("M", (), {"data": json.dumps(body).encode()})()

    class FakeNC:
        sample = 0

        async def request(self, subject, payload, timeout):
            name = subject.rsplit(".", 1)[-1]
            if subject == "$JS.API.INFO":
                return reply({"domain": "hub"})
            if name == "CPEER_MSG":  # catching up: the lag shrinks
                self.sample += 1
                src = {"name": "IN_leaf-a_CPEER_MSG", "lag": 5 if self.sample == 1 else 1, "active": 1}
            elif name == "KV_CPEER_LOG":  # stalled: the same lag, and always active
                src = {"name": "IN_leaf-a_KV_CPEER_LOG", "lag": 3, "active": 1}
            elif name.startswith("IN_leaf-a"):
                src = {"name": "x", "lag": 0, "active": 1, "external": {"api": "$JS.leaf-a.API"}}
            else:
                return reply({"state": {"messages": 0}})
            return reply({"state": {"messages": 9}, "sources": [src]})

    _, report = await leaf.status(FakeNC(), samples=2, interval=0)
    by = {item.stream: item for item in report}
    assert by["CPEER_MSG"].ok, by["CPEER_MSG"].links
    assert not by["KV_CPEER_LOG"].ok
    assert any("STALLED" in state for _, state in by["KV_CPEER_LOG"].links)
    assert any("$JS.leaf-a.API" in what for what, _ in by["CPEER_MSG"].links)  # behind the ingress


async def test_status_reports_ingress_an_observer_cannot_read_without_failing():
    """An observer may read the main streams, not the ingress streams or the domain: unknown, not broken."""
    asked: list[str] = []

    class FakeNC:
        async def request(self, subject, payload, timeout):
            asked.append(subject)
            name = subject.rsplit(".", 1)[-1]
            if subject == "$JS.API.INFO" or name.startswith("IN_"):
                raise TimeoutError
            src = {"name": f"IN_leaf-a_{name}", "lag": 0, "active": 1}
            return type(
                "M", (), {"data": json.dumps({"state": {"messages": 1}, "sources": [src]}).encode()}
            )()

    domain, report = await leaf.status(FakeNC(), samples=2, interval=0)
    assert domain is None
    assert all(item.ok for item in report), [item.links for item in report]
    assert any(state == leaf.UNREADABLE for _, state in report[0].links)
    assert asked.count("$JS.API.STREAM.INFO.IN_leaf-a_CPEER_MSG") == 1  # not asked again

    class DownNC:
        async def request(self, subject, payload, timeout):
            raise TimeoutError

    _, report = await leaf.status(DownNC(), samples=1)
    assert not any(item.ok for item in report)


@pytest.fixture
def hub(tmp_path):
    """A throwaway hub directory: a copy of deploy/ with gen-auth.sh and gen-tls.sh run."""
    hub = tmp_path / "deploy"
    shutil.copytree(DEPLOY, hub, ignore=shutil.ignore_patterns("*.pem", "auth.conf", "secrets", "leaves"))
    env = {k: v for k, v in os.environ.items() if k != "CPEER_HUMAN_DIR"}
    for args in (
        ["./gen-auth.sh", "claude", "codex", "aider", "--observer", "tiamos"],
        ["./gen-tls.sh", "--ip", "127.0.0.1", "human", "claude"],
    ):
        out = subprocess.run(args, cwd=hub, env=env, capture_output=True, text=True, timeout=600)
        assert out.returncode == 0, out.stderr
    return hub


@needs_tools
def test_create_writes_the_hub_side_and_a_complete_bundle(hub, tmp_path, monkeypatch):
    monkeypatch.delenv("CPEER_HUMAN_DIR", raising=False)
    out = tmp_path / "a.tar"
    created = leaf.create("a", ["codex", "tiamos"], "tls://192.0.2.1:7422", hub, output=out)
    assert created.domain == "leaf-a" and out.stat().st_mode & 0o777 == 0o600
    auth = (hub / "auth.conf").read_text()
    assert 'user: "leaf.a"' in auth and 'allowed_connection_types: ["LEAFNODE"]' in auth
    human = leaf.parse_auth(auth)["human"]
    assert set(leaf.hub_operator_extra("leaf-a")) <= set(human.publish)
    assert "leaf.a" not in leaf.parse_auth(auth)  # leaf identities are never homed users
    for f in ("a.toml", "a.conf", "a.operator"):
        assert (hub / "leaves" / f).stat().st_mode & 0o777 == 0o600
    with tarfile.open(out) as tar:
        members = {m.name: m for m in tar.getmembers()}
        assert set(members) == {
            "tls",
            "leaf.toml",
            "leaf.conf",
            "operator.toml",
            "tls/ca.pem",
            "tls/leaf-cert.pem",
            "tls/leaf-key.pem",
            "nats-leaf.conf",
            "compose.yaml",
        }
        for secret in ("leaf.conf", "operator.toml", "tls/leaf-key.pem"):
            assert members[secret].mode == 0o600
        conf = tar.extractfile("leaf.conf").read().decode()
        manifest = tomllib.loads(tar.extractfile("leaf.toml").read().decode())
    assert manifest["writers"] == ["codex"] and manifest["inboxes"] == ["codex"]
    assert manifest["users"] == ["codex", "tiamos"] and "password" not in json.dumps(manifest)
    local = leaf.parse_auth(
        conf.split("leafnodes {")[0].replace(f'user: "{leaf.OPERATOR_USER}"', 'user: "leaf.op"')
    )
    hub_blocks = leaf.parse_auth(auth)
    assert sorted(local) == ["codex", "tiamos"]
    for user in local:  # the hub permissions, plus only the same writes through the hub domain
        assert local[user].publish[: len(hub_blocks[user].publish)] == hub_blocks[user].publish
        assert set(local[user].publish) - set(hub_blocks[user].publish) == set(hub_blocks[user].hub_writes)
        assert local[user].subscribe == hub_blocks[user].subscribe
    assert re.search(r'urls: \["tls://leaf\.a:[^@"]+@192\.0\.2\.1:7422"\]', conf)
    assert 'CPEER_LEAF_DOMAIN: "leaf-a"' in conf

    # Re-running keeps the leaf's passwords; an identity has exactly one home.
    record = (hub / "leaves" / "a.toml").read_text()
    leaf.create("a", ["codex", "tiamos"], "tls://192.0.2.1:7422", hub, output=tmp_path / "a2.tar")
    password = re.compile(r"^(?:operator_)?password = .*$", re.M)
    assert password.findall((hub / "leaves" / "a.toml").read_text()) == password.findall(record)
    with pytest.raises(ConfigError, match="already homed"):
        leaf.create("b", ["codex"], "tls://192.0.2.1:7422", hub, output=tmp_path / "b.tar")
    with pytest.raises(ConfigError, match="stays on the hub"):
        leaf.create("b", ["human"], "tls://192.0.2.1:7422", hub, output=tmp_path / "b.tar")
    with pytest.raises(ConfigError, match="no hub user"):
        leaf.create("b", ["nobody"], "tls://192.0.2.1:7422", hub, output=tmp_path / "b.tar")
    with pytest.raises(ConfigError, match="hub-url"):
        leaf.create("b", ["aider"], "nats://192.0.2.1:7422", hub, output=tmp_path / "b.tar")
    assert local["codex"].connection_types == ("STANDARD",)  # no leaf or websocket logins on the leaf


@needs_tools
def test_create_keeps_the_hub_without_legacy_subjects(hub, tmp_path, monkeypatch):
    """Rerunning gen-auth.sh without the hub's --no-legacy-subjects would widen every agent again."""
    monkeypatch.delenv("CPEER_HUMAN_DIR", raising=False)
    env = {k: v for k, v in os.environ.items() if k != "CPEER_HUMAN_DIR"}
    out = subprocess.run(
        ["./gen-auth.sh", "codex", "--no-legacy-subjects"],
        cwd=hub,
        env=env,
        capture_output=True,
        text=True,
        timeout=600,
    )
    assert out.returncode == 0, out.stderr
    leaf.create("a", ["codex"], "tls://192.0.2.1:7422", hub, output=tmp_path / "a.tar")
    blocks = leaf.parse_auth((hub / "auth.conf").read_text())
    for name in ("claude", "codex", "aider"):
        assert f"cpeer.msg.*.*.{name}" not in blocks[name].publish, name
        assert blocks[name].connection_types == ("STANDARD",)


@needs_tools
def test_leaf_files_are_git_ignored(hub, tmp_path, monkeypatch):
    git = shutil.which("git")
    if git is None or not (ROOT / ".git").exists():
        pytest.skip("needs git and the repository checkout")
    monkeypatch.chdir(hub)
    leaf.create("a", ["codex"], "tls://192.0.2.1:7422", hub)
    generated = [f"deploy/{p.relative_to(hub)}" for p in hub.rglob("*") if p.is_file()]
    generated = [p for p in generated if p.startswith(("deploy/leaves/", "deploy/a.cpeer-leaf.tar"))]
    assert len(generated) == 4
    check = subprocess.run(
        [git, "-C", str(ROOT), "check-ignore", "--no-index", "--verbose", "--non-matching", *generated],
        capture_output=True,
        text=True,
    )
    assert [ln for ln in check.stdout.splitlines() if ln.startswith("::")] == []


def test_the_work_queue_stays_on_the_hub():
    """CPEER_DONE (write-once), CPEER_TASKS (work queue with discard-new caps), its DLQ and the
    claims keep their guarantees only on the copy that enforces them: never replicated."""
    assert not set(leaf.NOT_REPLICATED) & {r.stream for r in leaf.REPLICAS}
    assert {"CPEER_TASKS", "CPEER_TASKS_DLQ", "KV_CPEER_DONE", "KV_CPEER_CLAIMS"} <= set(leaf.NOT_REPLICATED)


async def test_work_queue_commands_refuse_behind_a_leaf_and_claims_degrade():
    from context_peer import records, tasks
    from context_peer.claims import Claims, ClaimsUnavailable

    peer = Peer(Config(agent="codex", hub_domain="hub"))
    with pytest.raises(ConfigError, match="leaf node"):
        await tasks.submit(peer, project="p", role="developer", issue="o/r#1")
    with pytest.raises(ConfigError, match="leaf node"):
        await tasks.status(peer)
    with pytest.raises(ConfigError, match="leaf node"):
        await records.TaskRecords(peer, "p", "developer", set())._kv()
    with pytest.raises(ClaimsUnavailable, match="leaf node"):
        await Claims(peer)._kv()
