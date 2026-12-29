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
from nats.js import api
from nats.js import errors as js_errors

from context_peer import cli, client, leaf, mwctx, signing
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
        "KV_CPEER_CTXV",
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
                or (".CONSUMER.INFO." in subject and subject.endswith(".repl-leaf-a-hist"))  # backfill
                or (subject == "$JS.hub.API.$KV.CPEER_CTX.*.environment")
            )
        if subject.startswith("$JS.leaf-a.API."):
            assert ".CONSUMER.RESET." in subject and subject.endswith(".repl-leaf-a-up")
    assert "$JS.hub.API.$KV.CPEER_CTX.*.environment" in publish
    assert "_INBOX_codex.>" in subscribe and "_INBOX_tiamos.>" not in subscribe
    # The backfill reads its own history consumer's state on the hub (and nothing else's).
    assert "$JS.hub.API.CONSUMER.INFO.CPEER_MSG.repl-leaf-a-hist" in publish
    assert "$JS.hub.API.CONSUMER.INFO.KV_CPEER_LOG.repl-leaf-a-hist" in publish
    assert [s for s in subscribe if s.startswith("_INBOX_") and not s.startswith("_INBOX_codex.")] == [
        "_INBOX_LEAF_leaf-a.>"  # answers to the leaf operator's backfill requests, nothing else
    ]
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
    # On its leaf, also read-only state of the leaf's feeds to the hub (for status), nothing else.
    publish, _ = leaf.local_permissions(codex, "leaf-a")
    extra = publish[len(AGENT_PUBLISH) + 1 :]
    assert extra == [
        f"$JS.API.CONSUMER.INFO.{r.stream}.repl-leaf-a-up" for r in leaf.REPLICAS if r.mode == "source"
    ]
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
    assert subscribe == ["_INBOX.>", "_INBOX_LEAF_leaf-a.>"]
    assert not [s for s in publish if s.startswith(("cpeer.", "$KV."))]
    hub = [s for s in publish if s.startswith("$JS.hub.")]  # only start and follow its own backfill
    assert "$JS.hub.API.CONSUMER.INFO.CPEER_MSG.repl-leaf-a-hist" in hub
    assert hub and all(s.endswith(".repl-leaf-a-hist") and (".RESET." in s or ".INFO." in s) for s in hub)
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
            elif ".CONSUMER.INFO." in subject:
                body = {"error": {"code": 404, "description": "consumer not found"}}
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
    assert ok == {
        "CPEER_MSG": True,
        "KV_CPEER_LOG": False,
        "KV_CPEER_PRESENCE": False,
        "KV_CPEER_CTX": True,
        "KV_CPEER_CTXV": True,
    }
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
    # Never copy a local deployment's material (grants, identities, leaf records).
    ignore = shutil.ignore_patterns(
        "*.pem", "auth.conf", "secrets", "leaves", "human", "observers", "roles.conf"
    )
    shutil.copytree(DEPLOY, hub, ignore=ignore)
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
        feeds = {
            f"$JS.API.CONSUMER.INFO.{r.stream}.repl-leaf-a-up" for r in leaf.REPLICAS if r.mode == "source"
        }
        assert (
            set(local[user].publish) - set(hub_blocks[user].publish)
            == set(hub_blocks[user].hub_writes) | feeds
        )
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
    monkeypatch.delenv("CPEER_HUMAN_DIR", raising=False)  # gen-auth.sh would write there instead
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


# -- re-audit round 2 ----------------------------------------------------------------------------


def test_every_hop_accepts_what_the_previous_one_stored():
    """N1: sourcing adds a header; a stream as strict as its origin refuses the copy and stalls."""
    for r in leaf.REPLICAS:
        if r.mode != leaf.SOURCE:
            continue
        cfg, changes = leaf.replicable_config(r, api.StreamConfig(name=r.stream, max_msg_size=64 * 1024))
        assert cfg.max_msg_size == leaf.repl_max_msg_size() and changes
        filters = leaf.origin_filters(r, ["codex", "aider"])
        hub, _ = leaf.replicable_config(r, api.StreamConfig(name=r.stream, max_msg_size=64 * 1024), filters)
        # The hub's copy from an ingress stream lists every filter in its header.
        assert hub.max_msg_size >= leaf.REPL_PAYLOAD_MAX + leaf.REPL_HEADER_ROOM + sum(
            len(f) for f in filters
        )
        unlimited, _ = leaf.replicable_config(r, api.StreamConfig(name=r.stream, max_msg_size=-1))
        assert unlimited.max_msg_size == -1
    main = api.StreamConfig(name="CPEER_MSG", max_msg_size=64 * 1024, max_age=10.0, max_bytes=-1)
    ingress = leaf._ingress_config(main, "IN_leaf-a_CPEER_MSG", leaf._source("CPEER_MSG", "leaf-a", "c", "d"))
    assert ingress.max_msg_size >= leaf.REPL_PAYLOAD_MAX + leaf.REPL_HEADER_ROOM
    assert leaf.REPL_HEADER_ROOM >= 4096 + 1024  # the subject (max_control_line) and the names
    assert client.MESSAGE_MAX_SIZE < leaf.REPL_PAYLOAD_MAX

    class NC:
        max_payload = leaf.REPL_PAYLOAD_MAX + 1

    with pytest.raises(ConfigError, match="max_payload"):
        leaf.check_max_payload(NC())
    NC.max_payload = 256 * 1024
    leaf.check_max_payload(NC())


def test_ingress_streams_are_bounded_and_filtered_by_the_hub():
    """LOW: a compromised leaf cannot fill the hub; the ingress filter is the leaf's writers only."""
    for max_bytes, max_age in ((-1, None), (10 * leaf.INGRESS_MAX_BYTES, 0.0), (1000, 5.0)):
        main = api.StreamConfig(name="KV_CPEER_LOG", max_msg_size=1, max_age=max_age, max_bytes=max_bytes)
        cfg = leaf._ingress_config(
            main, "IN_leaf-a_KV_CPEER_LOG", leaf._source("KV_CPEER_LOG", "leaf-a", "c", "d")
        )
        assert 0 < cfg.max_bytes <= leaf.INGRESS_MAX_BYTES and cfg.max_bytes <= (
            max_bytes if max_bytes > 0 else cfg.max_bytes
        )
        assert cfg.max_age and cfg.max_age > 0 and cfg.discard == api.DiscardPolicy.OLD
    log = leaf.REPLICAS[1]
    src = leaf.ingress_source("IN_leaf-a_KV_CPEER_LOG", log, ["codex"])
    assert src.name == "IN_leaf-a_KV_CPEER_LOG" and src.external is None
    assert [(t.src, t.dest) for t in src.subject_transforms] == [
        (f, "") for f in leaf.origin_filters(log, ["codex"])
    ]


def test_the_new_hub_and_restored_volume_guards():
    """N5: an empty hub stream at sequence 1, and a leaf stream the hub has read beyond its end."""
    with pytest.raises(CpeerError, match="--new-hub"):
        leaf.check_new_hub("CPEER_MSG", 1, 0, new_hub=False)
    leaf.check_new_hub("CPEER_MSG", 1, 0, new_hub=True)
    leaf.check_new_hub("CPEER_MSG", leaf.fresh_first_seq(), 0, new_hub=False)  # created by attach
    leaf.check_new_hub("CPEER_MSG", 1, 5, new_hub=False)  # an existing hub with data
    with pytest.raises(CpeerError, match="restored"):
        leaf.check_not_rewound("CPEER_MSG", delivered=11, last_seq=10)
    leaf.check_not_rewound("CPEER_MSG", delivered=10, last_seq=10)
    leaf.check_not_rewound("CPEER_MSG", delivered=0, last_seq=0)


def test_a_feed_is_stalled_when_the_other_side_confirms_nothing():
    """N1: judged on the consumer (pending, unacknowledged, ack floor), not on the source's lag."""

    def c(pending, ackp, floor, delivered=None):
        return {
            "num_pending": pending,
            "num_ack_pending": ackp,
            "ack_floor": {"stream_seq": floor},
            "delivered": {"stream_seq": delivered if delivered is not None else floor + ackp},
        }

    assert (
        leaf._feed_state("repl-leaf-a-down", [c(0, 1, 10), c(0, 1, 10)], None)[1] is False
    )  # the real stall
    assert leaf._feed_state("repl-leaf-a-down", [c(0, 2, 10), c(0, 0, 12)], None)[1] is True  # confirmed
    # Busy but moving: items wait in both readings, yet the other side confirms more each time.
    assert leaf._feed_state("repl-leaf-a-down", [c(3, 2, 10), c(4, 2, 12)], None)[1] is True
    assert leaf._feed_state("repl-leaf-a-down", [c(0, 0, 10), c(0, 0, 10)], None)[1] is True  # idle
    assert leaf._feed_state("repl-leaf-a-down", [c(5, 0, 10), c(5, 0, 10)], None)[1] is False  # not taken
    assert leaf._feed_state("repl-leaf-a-down", [c(0, 1, 10)], None)[1] is True  # one reading: no verdict
    state, ok = leaf._feed_state("repl-leaf-a-up", [c(0, 0, 20)], 10)
    assert not ok and state.startswith("REWOUND")


async def test_status_checks_the_hub_feeds_of_every_leaf_behind_an_ingress():
    def reply(body):
        return type("M", (), {"data": json.dumps(body).encode()})()

    class FakeNC:
        async def request(self, subject, payload, timeout):
            name = subject.rsplit(".", 1)[-1]
            if subject == "$JS.API.INFO":
                return reply({"domain": "hub"})
            if ".CONSUMER.INFO." in subject:
                if name == "repl-leaf-b-down":
                    raise TimeoutError  # not readable: reported, not a failure
                stuck = subject.split(".")[-2] == "CPEER_MSG"
                return reply(
                    {"num_pending": 0, "num_ack_pending": int(stuck), "ack_floor": {"stream_seq": 7}}
                )
            src = {"name": f"IN_leaf-a_{name}", "lag": 0, "active": 1}
            if name.startswith("IN_"):
                src = {"name": "x", "lag": 0, "active": 1, "external": {"api": "$JS.leaf-a.API"}}
            return reply({"state": {"messages": 1, "last_seq": 9}, "sources": [src]})

    _, report = await leaf.status(FakeNC(), samples=2, interval=0)
    by = {item.stream: item for item in report}
    assert not by["CPEER_MSG"].ok
    assert ("feed repl-leaf-a-down" in dict(by["CPEER_MSG"].links)) and any(
        st.startswith("STALLED") for _, st in by["CPEER_MSG"].links
    )
    assert by["KV_CPEER_LOG"].ok, by["KV_CPEER_LOG"].links


async def test_backfill_resets_the_hub_consumer_and_waits_for_its_own_count():
    """N2: a source still retrying its setup looks idle; only the hub's consumer state says done."""
    sent: list[tuple[str, bytes]] = []
    pending = iter([4, 1, 0])

    class Sub:
        def __init__(self, subject):
            self.subject, self.data = subject, None

        async def next_msg(self, timeout):
            return type("M", (), {"data": self.data})()

        async def unsubscribe(self):
            pass

    class FakeNC:
        subs: dict[str, Sub] = {}

        async def subscribe(self, subject, max_msgs):
            assert subject.startswith("_INBOX_LEAF_leaf-a.")
            self.subs[subject] = Sub(subject)
            return self.subs[subject]

        async def publish(self, subject, payload, reply):
            sent.append((subject, payload))
            body = (
                {"num_pending": next(pending), "num_ack_pending": 0}
                if ".INFO." in subject
                else {"reset_seq": 1}
            )
            self.subs[reply].data = json.dumps(body).encode()

    await leaf._backfill(FakeNC(), ["CPEER_MSG"], "leaf-a")
    assert sent[0] == ("$JS.hub.API.CONSUMER.RESET.CPEER_MSG.repl-leaf-a-hist", b'{"seq": 1}')
    assert [s for s, _ in sent[1:]] == ["$JS.hub.API.CONSUMER.INFO.CPEER_MSG.repl-leaf-a-hist"] * 3


async def test_attach_refuses_a_legacy_format_hub_and_unupgraded_log_readers(tmp_path):
    """N3 and N4: leaf inboxes filter format 2 only; lifting the log's write-once needs new readers."""
    (tmp_path / "trusted_keys.toml").write_text("")
    (tmp_path / "auth.conf").write_text("")

    class Info:
        def __init__(self, name):
            log = name == "KV_CPEER_LOG"
            self.config = api.StreamConfig(name=name, discard_new_per_subject=log, max_msgs_per_subject=1)
            self.state = type("S", (), {"first_seq": leaf.TIME_SEQ_FLOOR, "last_seq": 3, "messages": 3})()

    class JS:
        async def account_info(self):
            return type("A", (), {"domain": "hub"})()

        async def stream_info(self, name):
            return Info(name)

        async def update_stream(self, config):
            return config

    class FakePeer:
        js, nc = JS(), type("N", (), {"max_payload": 256 * 1024})()
        fmt = "2-transition"

        async def provision(self, agents, first_seq=None, multi_writer_ctx=False):
            return {}

        async def subject_format(self):
            return self.fmt

    peer = FakePeer()
    with pytest.raises(CpeerError, match="subject format"):
        await leaf.attach(peer, tmp_path)
    peer.fmt = "2"
    with pytest.raises(CpeerError, match="--clients-upgraded"):
        await leaf.attach(peer, tmp_path)
    await leaf.attach(peer, tmp_path, clients_upgraded=True)


def test_readers_and_senders_keep_the_mailbox_size_limit():
    """N1 side effect: replicated streams accept larger items, the clients keep the old limit."""
    p = client.Peer(Config(agent="codex"))
    subject = "cpeer.msg.p.t.claude.codex"
    assert p._check_msg(b"x" * (client.MESSAGE_MAX_SIZE + 1), subject, fresh=True) is None
    assert p._ingest(b"x" * (client.MESSAGE_MAX_SIZE + 1), subject) is None
    assert p._open_doc("CPEER_LOG", "k", b"x" * (client.MAX_DOC_BYTES + 1), None) is None
    assert p.rejected == {"message too large": 2, "document too large": 1}


def test_url_checks_never_echo_credentials_and_refuse_port_zero():
    secret = "s3cr3t-pass"
    for check, url in (
        (leaf.check_local_url, f"nats://u:{secret}@127.0.0.1:4222"),
        (leaf._check_hub_url, f"tls://leaf.a:{secret}@192.0.2.1:7422"),
    ):
        with pytest.raises(ConfigError) as exc:
            check(url)
        assert secret not in str(exc.value)
    for bad in ("tls://hub:0", "tls://hub", "tls://hub:70000"):
        with pytest.raises(ConfigError):
            leaf._check_hub_url(bad)
    assert leaf._check_hub_url("tls://hub:7422") == "tls://hub:7422"
    with pytest.raises(ConfigError):
        leaf.check_local_url("nats://127.0.0.1:0")


def test_provision_refuses_an_empty_server_url(tmp_path):
    (tmp_path / leaf.MANIFEST).write_text(
        'name = "a"\ndomain = "leaf-a"\nhub_domain = "hub"\nusers = ["codex"]\nwriters = ["codex"]\n'
        'inboxes = ["codex"]\nlocal_url = "nats://127.0.0.1:4222"\n'
    )
    assert cli.main(["admin", "leaf", "provision", "--leaf-dir", str(tmp_path), "--server", ""]) != 0


async def test_handoff_latest_keeps_nanosecond_precision(monkeypatch):
    p = Peer(Config(agent="codex"))
    older = ("p.handoff.b.codex", {"ts": "2026-12-18T00:00:00.123456001Z", "content": "older"})
    newer = ("p.handoff.a.codex", {"ts": "2026-12-18T00:00:00.123456002Z", "content": "newer"})

    async def entries(project, kind):
        return [(1, older[0], older[1]), (2, newer[0], newer[1])]

    monkeypatch.setattr(p, "_log_entries", entries)
    assert await p.handoff_latest("p") == ("p.handoff.a.codex", "newer")  # not the greater key


async def test_status_rereads_the_stream_before_calling_a_feed_rewound():
    """A write between the stream reading and the consumer reading is not a restored volume."""

    def reply(body):
        return type("M", (), {"data": json.dumps(body).encode()})()

    class FakeNC:
        reads = 0

        async def request(self, subject, payload, timeout):
            if subject == "$JS.API.INFO":
                return reply({"domain": "leaf-a"})
            if ".CONSUMER.INFO." in subject:
                return reply(
                    {
                        "num_pending": 0,
                        "num_ack_pending": 0,
                        "ack_floor": {"stream_seq": 11},
                        "delivered": {"stream_seq": 11},
                    }
                )
            if subject.endswith(".CPEER_MSG"):
                self.reads += 1
                last = 10 if self.reads == 1 else 11  # the item was written in between
            else:
                last = 20
            src = {"name": "x", "lag": 0, "active": 1, "external": {"api": "$JS.hub.API"}}
            return reply({"state": {"messages": 1, "last_seq": last}, "sources": [src]})

    _, report = await leaf.status(FakeNC(), samples=1)
    msg = report[0]
    assert msg.ok, msg.links


# -- re-audit round 3: pin the remaining branches ----------------------------------------------


class _HubNC:
    """A leaf connection whose hub answers the backfill's requests from a script of INFO replies."""

    def __init__(self, infos):
        self.infos, self.sent, self.subs = iter(infos), [], {}

    async def subscribe(self, subject, max_msgs):
        nc = self

        class Sub:
            data = None

            async def next_msg(self, timeout):
                return type("M", (), {"data": self.data})()

            async def unsubscribe(self):
                pass

        nc.subs[subject] = Sub()
        return nc.subs[subject]

    async def publish(self, subject, payload, reply):
        self.sent.append(subject)
        body = next(self.infos) if ".INFO." in subject else {"reset_seq": 1}
        self.subs[reply].data = json.dumps(body).encode()


async def test_backfill_waits_for_unconfirmed_items_and_through_errors(monkeypatch):
    """Delivered is not stored: items the leaf has not confirmed keep the backfill waiting, and a
    failed request is never taken for done."""

    async def no_sleep(_):
        return None

    monkeypatch.setattr(leaf.asyncio, "sleep", no_sleep)
    nc = _HubNC([{"num_pending": 0, "num_ack_pending": 2}, {"num_pending": 0, "num_ack_pending": 0}])
    await leaf._backfill(nc, ["CPEER_MSG"], "leaf-a")
    assert nc.sent.count("$JS.hub.API.CONSUMER.INFO.CPEER_MSG.repl-leaf-a-hist") == 2
    nc = _HubNC([{"error": {"description": "consumer not found"}}, {"num_pending": 0, "num_ack_pending": 0}])
    await leaf._backfill(nc, ["CPEER_MSG"], "leaf-a")
    assert nc.sent.count("$JS.hub.API.CONSUMER.INFO.CPEER_MSG.repl-leaf-a-hist") == 2
    monkeypatch.setattr(leaf, "BACKFILL_SECONDS", -1.0)
    nc = _HubNC([{"error": {"description": "consumer not found"}}] * 3)
    with pytest.raises(CpeerError, match="consumer not found"):
        await leaf._backfill(nc, ["CPEER_MSG"], "leaf-a")


async def test_send_refuses_a_message_above_the_mailbox_limit(monkeypatch):
    p = Peer(Config(agent="codex", project="p"))
    published = []

    async def fmt():
        return client.FORMAT_V2

    async def thread(project, thread):
        return []

    class JS:
        async def publish(self, *args, **kwargs):
            published.append(args)
            return type("Ack", (), {"seq": 1, "duplicate": False, "stream": "CPEER_MSG"})()

    monkeypatch.setattr(p, "_require_writer", lambda what: None)
    signer, _ = signing.Signer.generate("codex")  # throwaway key
    monkeypatch.setattr(p, "_require_signer", lambda: signer)
    monkeypatch.setattr(p, "subject_format", fmt)
    monkeypatch.setattr(p, "thread", thread)
    p.js = JS()
    # The schema caps the body and refs, so lower the limit to reach the check with a valid envelope.
    monkeypatch.setattr(client, "MESSAGE_MAX_SIZE", 300)
    with pytest.raises(client.ValidationError, match="too large"):
        await p.send(to="claude", thread="t", type="note", body="x" * 400)
    assert published == []
    await p.send(to="claude", thread="t", type="note", body="short")  # below the limit: published
    assert len(published) == 1


class _Info:
    def __init__(self, name, last_seq=3, config=None):
        self.config = config or api.StreamConfig(name=name, max_msg_size=64 * 1024)
        self.state = type("S", (), {"first_seq": leaf.TIME_SEQ_FLOOR, "last_seq": last_seq, "messages": 3})()


class _JS:
    def __init__(self, domain):
        self.domain, self.updated, self.reads = domain, [], {}

    async def account_info(self):
        return type("A", (), {"domain": self.domain})()

    async def stream_info(self, name):
        self.reads[name] = self.reads.get(name, 0) + 1
        return self.info(name, self.reads[name])

    def info(self, name, n):
        return _Info(name)

    async def update_stream(self, config):
        self.updated.append(config)
        return config

    async def add_consumer(self, stream, config):
        return config


class _Peer:
    def __init__(self, js, max_payload=256 * 1024):
        self.js, self.nc = js, type("N", (), {"max_payload": max_payload})()

    async def provision(
        self, agents, first_seq=None, claims_bucket=True, multi_writer_ctx=False, multi_writer_ctx_ready=True
    ):
        self.provisioned = {"multi_writer_ctx": multi_writer_ctx, "ready": multi_writer_ctx_ready}
        return {}

    async def subject_format(self):
        return "2"


MANIFEST = {"domain": "leaf-a", "hub_domain": "hub", "inboxes": ["codex"], "writers": ["codex"]}


async def test_attach_and_provision_refuse_a_server_with_a_larger_payload_limit(tmp_path):
    (tmp_path / "trusted_keys.toml").write_text("")
    (tmp_path / "auth.conf").write_text("")
    big = leaf.REPL_PAYLOAD_MAX + 1
    with pytest.raises(ConfigError, match="max_payload"):
        await leaf.attach(_Peer(_JS("hub"), big), tmp_path)
    with pytest.raises(ConfigError, match="max_payload"):
        await leaf.provision(_Peer(_JS("leaf-a"), big), MANIFEST)


async def test_attach_upgrades_an_existing_ingress_stream(tmp_path, monkeypatch):
    """The upgrade path: an ingress stream made by an earlier version gets the new size and bounds."""
    (tmp_path / "trusted_keys.toml").write_text("")
    (tmp_path / "auth.conf").write_text("")
    monkeypatch.setattr(leaf, "load_hub_leaves", lambda d: {"a": {"users": ["codex"]}})
    monkeypatch.setattr(leaf, "trusted_identities", lambda d: ["claude", "codex"])
    monkeypatch.setattr(leaf, "parse_auth", lambda text: {"codex": type("B", (), {"signs": True})()})

    class JS(_JS):
        def info(self, name, n):
            if name.startswith("IN_"):  # as an earlier version made it
                return _Info(name, config=api.StreamConfig(name=name, max_msg_size=64 * 1024, max_bytes=-1))
            return _Info(name, config=api.StreamConfig(name=name, max_msg_size=64 * 1024, max_age=10.0))

    js = JS("hub")
    await leaf.attach(_Peer(js), tmp_path)
    ingress = [c for c in js.updated if c.name.startswith("IN_leaf-a_")]
    assert {c.name for c in ingress} == {f"IN_leaf-a_{r.stream}" for r in leaf.REPLICAS if r.mode == "source"}
    for c in ingress:
        assert c.max_msg_size == leaf.repl_max_msg_size()
        assert 0 < c.max_bytes <= leaf.INGRESS_MAX_BYTES and c.max_age


async def test_provision_reads_the_stream_again_before_calling_it_restored():
    """An item written between the stream reading and the consumer reading is not a restore."""

    class JS(_JS):
        def info(self, name, n):
            if name == "KV_CPEER_CTX":
                src = leaf._source(name, "hub", leaf.down_consumer("leaf-a"), "d")
                return _Info(name, config=api.StreamConfig(name=name, mirror=src))
            return _Info(name, last_seq=10 if n == 1 else 11)

        async def consumer_info(self, stream, name):
            return type(
                "C",
                (),
                {
                    "delivered": type("D", (), {"stream_seq": 11})(),
                    "config": api.ConsumerConfig(durable_name=name),
                },
            )()

    result = await leaf.provision(_Peer(JS("leaf-a")), MANIFEST)
    assert result["CPEER_MSG"].startswith("sourced from the hub")


async def test_provision_activates_the_multi_writer_context_only_after_the_feed():
    """Audit P2-C: the bucket is created without the readiness marker, and the marker is the last
    change provision makes, after every feeding consumer exists (clients keep the legacy path until
    then, so no write lands above the feed's start)."""
    ops: list[tuple[str, str]] = []

    class JS(_JS):
        def info(self, name, n):
            if name == "KV_CPEER_CTX":
                src = leaf._source(name, "hub", leaf.down_consumer("leaf-a"), "d")
                return _Info(name, config=api.StreamConfig(name=name, mirror=src))
            return _Info(name, last_seq=10)

        async def consumer_info(self, stream, name):
            raise js_errors.NotFoundError

        async def update_stream(self, config):
            ready = (config.metadata or {}).get(mwctx.READY_KEY) == "1"
            ops.append(("ready" if ready else "update", config.name))
            return config

        async def add_consumer(self, stream, config):
            ops.append(("consumer", stream))
            return config

    peer = _Peer(JS("leaf-a"))
    manifest = {**MANIFEST, "writers": ["codex"]}

    async def no_backfill(nc, streams, domain):
        ops.append(("backfill", ",".join(streams)))

    import unittest.mock

    with unittest.mock.patch.object(leaf, "_backfill", no_backfill):
        result = await leaf.provision(peer, manifest)
    assert peer.provisioned == {"multi_writer_ctx": True, "ready": False}
    assert ops[-1] == ("ready", "KV_CPEER_CTXV")
    assert [o for o in ops if o[0] == "ready"] == [("ready", "KV_CPEER_CTXV")]
    assert ("consumer", "KV_CPEER_CTXV") in ops[:-1]
    assert result["KV_CPEER_CTXV"].endswith("multi-writer context active")


async def test_a_first_writer_on_a_leaf_that_had_the_bucket_clears_the_marker_until_the_feed():
    """A leaf provisioned earlier with observers only already has the marker. Adding its first
    writer creates the context feed: the marker is cleared before the backfill and set again last."""
    ops: list[tuple[str, str]] = []
    marked = {"ready": True}

    class JS(_JS):
        def info(self, name, n):
            if name == "KV_CPEER_CTX":
                src = leaf._source(name, "hub", leaf.down_consumer("leaf-a"), "d")
                return _Info(name, config=api.StreamConfig(name=name, mirror=src))
            md = {mwctx.READY_KEY: "1"} if name == "KV_CPEER_CTXV" and marked["ready"] else None
            return _Info(name, last_seq=10, config=api.StreamConfig(name=name, metadata=md))

        async def consumer_info(self, stream, name):
            raise js_errors.NotFoundError

        async def update_stream(self, config):
            if config.name == "KV_CPEER_CTXV":
                ready = (config.metadata or {}).get(mwctx.READY_KEY) == "1"
                if ready != marked["ready"]:
                    ops.append(("ready" if ready else "cleared", config.name))
                marked["ready"] = ready
            return config

        async def add_consumer(self, stream, config):
            ops.append(("consumer", stream))
            return config

    async def no_backfill(nc, streams, domain):
        ops.append(("backfill", "KV_CPEER_CTXV" if "KV_CPEER_CTXV" in streams else "other"))

    import unittest.mock

    with unittest.mock.patch.object(leaf, "_backfill", no_backfill):
        await leaf.provision(_Peer(JS("leaf-a")), MANIFEST)
    assert ("cleared", "KV_CPEER_CTXV") in ops, ops
    assert ops.index(("cleared", "KV_CPEER_CTXV")) < ops.index(("backfill", "KV_CPEER_CTXV"))
    assert ops[-1] == ("ready", "KV_CPEER_CTXV") and marked["ready"]


async def test_status_waits_longer_than_a_heartbeat_between_readings(monkeypatch):
    """A healthy feed confirms within a heartbeat: shorter readings could call it stalled."""
    slept = []

    async def sleep(seconds):
        slept.append(seconds)

    class NC:
        async def request(self, subject, payload, timeout):
            return type("M", (), {"data": json.dumps({"domain": "x", "state": {}}).encode()})()

    monkeypatch.setattr(leaf.asyncio, "sleep", sleep)
    await leaf.status(NC())
    assert slept and min(slept) > leaf.HEARTBEAT_SECONDS


def test_url_checks_turn_parse_errors_into_config_errors():
    with pytest.raises(ConfigError):
        leaf.check_local_url("nats://[::1:4222")
    with pytest.raises(ConfigError):
        leaf._check_hub_url("tls://[2001:db8::1:7422")


async def test_handoff_latest_follows_the_topology(monkeypatch):
    """Without leaves: the last stored wins (a clock running ahead cannot pin an old handoff). With
    leaves: the newest signed time, the same on every node."""
    p = Peer(Config(agent="codex"))
    ahead = ("p.handoff.a.codex", {"ts": "2026-12-18T00:00:02Z", "content": "older, clock ahead"})
    later = ("p.handoff.b.claude", {"ts": "2026-12-18T00:00:01Z", "content": "stored later"})

    async def entries(project, kind):
        return [(1, ahead[0], ahead[1]), (2, later[0], later[1])]

    sources: list = []

    class JS:
        async def stream_info(self, name):
            assert name == "KV_CPEER_LOG"
            return type("I", (), {"config": api.StreamConfig(name=name, sources=sources or None)})()

    monkeypatch.setattr(p, "_log_entries", entries)
    p.js = JS()
    assert (await p.handoff_latest("p"))[1] == "stored later"
    sources.append(api.StreamSource(name="IN_leaf-a_KV_CPEER_LOG"))
    assert (await p.handoff_latest("p"))[1] == "older, clock ahead"
    future = ("p.handoff.c.codex", {"ts": "2099-01-01T00:00:00Z", "content": "far future"})

    async def with_future(project, kind):
        return [*(await entries(project, kind)), (3, future[0], future[1])]

    monkeypatch.setattr(p, "_log_entries", with_future)
    assert (await p.handoff_latest("p"))[1] == "older, clock ahead"  # beyond the skew: not ranked


async def test_status_reports_a_feed_that_stopped_answering():
    """A transient failure is asked again; a feed that answered before but not in the last reading
    is a problem, not a silent omission."""

    def reply(body):
        return type("M", (), {"data": json.dumps(body).encode()})()

    class FakeNC:
        consumer_calls = 0

        async def request(self, subject, payload, timeout):
            if subject == "$JS.API.INFO":
                return reply({"domain": "leaf-a"})
            if ".CONSUMER.INFO." in subject:
                if subject.endswith("CPEER_MSG.repl-leaf-a-up"):
                    self.consumer_calls += 1
                    if self.consumer_calls == 2:
                        raise TimeoutError
                return reply(
                    {
                        "num_pending": 0,
                        "num_ack_pending": 0,
                        "ack_floor": {"stream_seq": 5},
                        "delivered": {"stream_seq": 5},
                    }
                )
            src = {"name": "x", "lag": 0, "active": 1, "external": {"api": "$JS.hub.API"}}
            return reply({"state": {"messages": 1, "last_seq": 9}, "sources": [src]})

    nc = FakeNC()
    _, report = await leaf.status(nc, samples=2, interval=0)
    msg = report[0]
    assert not msg.ok and ("feed repl-leaf-a-up", "UNVERIFIED: no answer in the last reading") in msg.links
    nc.consumer_calls = 1  # fails in the first reading only: asked again, and ok
    _, report = await leaf.status(nc, samples=2, interval=0)
    assert report[0].ok, report[0].links


def test_the_multi_writer_context_replicates_by_writer_like_the_log():
    """docs/adr/0001-multi-writer-context.md: written on every node, one subject per writer, so the
    homes and ingress filters carry each writer's entries one way only, and a new leaf gets its
    homed writers' entries back (backfill)."""
    (ctxv,) = [r for r in leaf.REPLICAS if r.stream == "KV_CPEER_CTXV"]
    assert ctxv.mode == leaf.SOURCE and ctxv.backfill and not ctxv.keyed_once
    assert leaf.origin_filters(ctxv, ["codex"]) == ["$KV.CPEER_CTXV.*.*.codex"]
    assert leaf.down_filters(ctxv, ["human", "claude", "codex"], ["codex"]) == [
        "$KV.CPEER_CTXV.*.*.claude",
        "$KV.CPEER_CTXV.*.*.human",
    ]
    assert "CPEER_CTXV" not in leaf.HUB_WRITTEN_BUCKETS  # written locally, never through the hub
    assert leaf.hub_write_subject("$KV.CPEER_CTXV.p.environment.codex") is None
    publish, subscribe = leaf.leaf_user_permissions("leaf-a", [block("codex", AGENT_PUBLISH)])
    assert "$JS.hub.API.CONSUMER.RESET.KV_CPEER_CTXV.repl-leaf-a-down" in publish
    assert "$JS.hub.API.CONSUMER.INFO.KV_CPEER_CTXV.repl-leaf-a-hist" in publish
    assert "$JS.leaf-a.API.CONSUMER.RESET.KV_CPEER_CTXV.repl-leaf-a-up" in subscribe
    assert not any(p.startswith("$KV.CPEER_CTXV") for p in publish + subscribe)  # no bucket subject crosses


def test_a_kv_bucket_with_history_is_replicable_as_a_source():
    """The multi-writer bucket keeps 64 entries per subject and discards the oldest: nothing refuses
    a sourced copy, so replication can never stall on it."""
    (ctxv,) = [r for r in leaf.REPLICAS if r.stream == "KV_CPEER_CTXV"]
    config = api.StreamConfig(
        name="KV_CPEER_CTXV",
        subjects=["$KV.CPEER_CTXV.>"],
        max_msgs_per_subject=64,
        max_msg_size=200_000,
        discard=api.DiscardPolicy.NEW,
        discard_new_per_subject=False,
    )
    out, changes = leaf.replicable_config(ctxv, config)
    assert out.max_msg_size == leaf.repl_max_msg_size()
    assert out.max_msgs_per_subject == 64 and not out.discard_new_per_subject
    assert changes == ["accepts sourced copies with their replication header"]
