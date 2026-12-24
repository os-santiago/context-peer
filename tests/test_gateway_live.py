"""Onboarding gateway, live: a real TLS hub (deploy/nats-tls.conf, mTLS, the generated permissions)
in a container, the gateway in this process, and ``cpeer onboard`` from an empty state.

Set CPEER_TEST_GATEWAY=1 with podman or docker available. Everything is generated at test time
in a temporary directory (gen-auth.sh, gen-tls.sh); the container gets a unique name, publishes
only on 127.0.0.1 with a port chosen by the runtime, and is removed at the end. auth.conf is
mounted as a single file, as in deploy/compose.yaml, so the in-place rewrite and the reload are the
real deployment path."""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
import uuid

import nats.errors
import pytest

from context_peer import cli, enrollment, gateway, invites, leaf, onboard, tasks
from context_peer.client import LOG_BUCKET, STREAM, Peer, kv_keys
from context_peer.config import Config, load, write
from context_peer.errors import ConfigError, CpeerError

from .gatewayhub import DEPLOY, build_hub, invite, run_script

IMAGE = re.search(r"image: (docker\.io/library/nats:\S+)", (DEPLOY / "compose.yaml").read_text()).group(1)
RUNTIME = os.environ.get("CPEER_TEST_CONTAINER_RUNTIME") or shutil.which("podman") or shutil.which("docker")
RUNTIME_ENV = dict(os.environ)  # taken before fixtures change HOME (rootless podman keeps state there)

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        os.environ.get("CPEER_TEST_GATEWAY") != "1" or not RUNTIME,
        reason="set CPEER_TEST_GATEWAY=1 (needs podman or docker)",
    ),
]

DENIED = (nats.errors.TimeoutError, nats.errors.NoRespondersError)
PROJECT = "proj"
REPO = "acme/widgets"
ISSUE = f"https://github.com/{REPO}/issues/7"


def rt(*args: str, check: bool = True) -> str:
    out = subprocess.run([RUNTIME, *args], capture_output=True, text=True, timeout=120, env=RUNTIME_ENV)
    if check and out.returncode != 0:
        raise RuntimeError(f"{RUNTIME} {args[0]} failed: {out.stderr.strip()}")
    return out.stdout.strip()


def wait_ready(container: str, after: int = 0) -> None:
    deadline = time.time() + 60
    while time.time() < deadline:
        logs = subprocess.run(
            [RUNTIME, "logs", container], capture_output=True, text=True, timeout=30, env=RUNTIME_ENV
        )
        if (logs.stdout + logs.stderr).count("Server is ready") > after:
            return
        time.sleep(0.3)
    raise AssertionError(f"{container} did not become ready")


def config_test_argv() -> list[str]:
    """nats-server -t of the pinned hub image, on the candidate auth.conf from stdin."""
    return [RUNTIME, "run", "--rm", "-i", "--network", "none", IMAGE, "-t", "-c", "/dev/stdin"]


@contextlib.contextmanager
def hub_container(hub):
    """The hub as deployed: deploy/nats-tls.conf, auth.conf mounted as a single file."""
    container = f"cpeer-gw-{uuid.uuid4().hex[:8]}"
    mounts = [
        (hub / "nats.conf", "/etc/nats/nats.conf"),
        (hub / "nats-tls.conf", "/etc/nats/nats-tls.conf"),
        (hub / "auth.conf", "/etc/nats/auth.conf"),
        (hub / "tls", "/etc/nats/tls"),
    ]
    args = ["run", "-d", "--name", container, "-p", "127.0.0.1::4222"]
    for src, dest in mounts:
        args += ["-v", f"{src}:{dest}:ro,z"]
    rt(*args, IMAGE, "-c", "/etc/nats/nats-tls.conf")
    try:
        wait_ready(container)
        port = int(rt("port", container, "4222/tcp").splitlines()[0].rsplit(":", 1)[1])
        yield container, f"tls://127.0.0.1:{port}"
    finally:
        rt("rm", "-f", container, check=False)


def hub_cfg(hub, server: str, user: str, credentials) -> Config:
    return Config(
        server=server,
        agent=user,
        project=PROJECT,
        credentials=str(credentials),
        trusted_keys=str(hub / "trusted_keys.toml"),
        tls_ca=str(hub / "tls" / "ca.pem"),
        tls_cert=str(hub / "pki" / "clients" / f"{user}-cert.pem"),
        tls_key=str(hub / "pki" / "clients" / f"{user}-key.pem"),
        issue_repos={PROJECT: REPO},
    )


@contextlib.contextmanager
def cli_gateway(hub, server: str, container: str, tmp_path):
    """`cpeer gateway` as the operator runs it (its own identity from the hub directory, a reload
    command), in a subprocess with its own state directory."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    env = {
        **RUNTIME_ENV,
        "CPEER_STATE_DIR": str(tmp_path / "gw-state"),
        "CPEER_CONFIG": str(tmp_path / "none"),
    }
    env["PYTHONPATH"] = os.pathsep.join(filter(None, [str(DEPLOY.parent / "src"), env.get("PYTHONPATH")]))
    argv = [sys.executable, "-m", "context_peer.cli", "gateway", "--hub-dir", str(hub), "--hub-url", server]
    argv += [
        "--identity",
        "gw",
        "--port",
        str(port),
        "--reload-command",
        f"{RUNTIME} kill --signal HUP {container}",
        "--config-test-command",
        " ".join(config_test_argv()),
    ]
    proc = subprocess.Popen(argv, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    url = f"https://127.0.0.1:{port}"
    try:
        ctx = onboard.verified_context((hub / "tls" / "ca.pem").read_bytes())
        deadline = time.time() + 30
        while True:
            assert proc.poll() is None, proc.stdout.read() if proc.stdout else ""
            try:
                onboard._request(onboard.parse_url(url), ctx, "GET", "/ca.pem")  # noqa: SLF001
                break
            except CpeerError:
                assert time.time() < deadline, "the gateway did not start"
                time.sleep(0.3)
        yield url
    finally:
        proc.terminate()
        try:
            output, _ = proc.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            output, _ = proc.communicate()
        log_text = output or ""
        assert "cpinv1." not in log_text  # the token is never logged
        assert "enrolled newbie as worker of proj" in log_text


def onboard_json(url: str, token: str, capsys) -> dict:
    capsys.readouterr()
    assert cli.main(["onboard", url, "--invite", token, "--json"]) == 0
    return json.loads(capsys.readouterr().out)  # stdout is exactly the JSON document


def test_onboard_end_to_end_from_an_empty_state(tmp_path, monkeypatch, capsys):
    hub = build_hub(tmp_path)
    with hub_container(hub) as (container, server):
        human = hub_cfg(hub, server, "human", hub / "human" / "human.toml")

        async def prepare() -> None:
            async with Peer(human) as peer:
                await peer.provision(["claude"], [PROJECT])
                await peer.ctx_put(PROJECT, "context", "Project rules: small PRs, tests first.")
                await tasks.submit(peer, project=PROJECT, role="developer", issue=ISSUE, note="fix it")

        asyncio.run(prepare())

        def reload() -> None:
            rt("kill", "--signal", "HUP", container)
            time.sleep(1.0)

        worker, _ = invite(hub, "newbie", "worker", PROJECT, repo=REPO)
        observer, _ = invite(hub, "dash", "observer", PROJECT)
        for var in ("CPEER_SERVER", "CPEER_AGENT", "CPEER_CREDENTIALS", "CPEER_TRUSTED_KEYS"):
            monkeypatch.delenv(var, raising=False)
        agent_config = tmp_path / "fresh-machine" / "config.toml"
        assert not agent_config.parent.exists()
        monkeypatch.setenv("CPEER_CONFIG", str(agent_config))

        with cli_gateway(hub, server, container, tmp_path) as url:
            summary = onboard_json(url, worker.encode(), capsys)
            # Replaying the invite is refused, live as offline (from another machine's state).
            with pytest.raises(CpeerError, match="HTTP 403"):
                onboard.enroll(url, worker.encode(), state_dir=tmp_path / "elsewhere")
            obs_config = tmp_path / "dashboard" / "config.toml"
            monkeypatch.setenv("CPEER_CONFIG", str(obs_config))
            obs_summary = onboard_json(url, observer.encode(), capsys)

        # The acceptance: online presence, the project context read, the role's open tasks listed.
        assert summary["agent"] == "newbie" and summary["presence"] == "idle"
        assert summary["inbox"].startswith("pending")  # the gateway creates no consumer
        assert summary["context"]["value"] == "Project rules: small PRs, tests first."
        assert summary["environment"] is None
        assert summary["tasks"]["role"] == "developer"
        assert summary["tasks"]["next"]["issue"] == ISSUE and summary["tasks"]["open_count"] == 1
        assert summary["claims"] == []
        assert obs_summary["agent"] == "dash" and "presence" not in obs_summary
        assert obs_summary["context"]["value"].startswith("Project rules")

        newbie = load(agent_config)
        gw_cfg = gateway.identity_config(hub, "gw", server)

        async def before_provisioning() -> None:
            async with Peer(human) as peer:
                seen = {p["agent"]: p for p in await peer.presence_list()}
                assert seen["newbie"]["status"] == "idle"
                # Sent before the operator created the inbox: delivered once it exists.
                await peer.send(to="newbie", thread="welcome", type="note", body="hello", project=PROJECT)
                keys = await kv_keys(peer.js, LOG_BUCKET, f"{PROJECT}.enrollment.*.*.*")
                (key,) = [k for k in keys if k.endswith(".newbie.gw")]
                found = await peer._log_first(key, "gw")  # noqa: SLF001 - verifies the gw signature
                assert isinstance(found, tuple)
                assert json.loads(found[1]["content"])["agent"] == "newbie"

        asyncio.run(before_provisioning())
        human_config = tmp_path / "operator" / "config.toml"
        write(human, human_config)
        capsys.readouterr()
        argv = ["--config", str(human_config), "admin", "enrollments", "provision", "--hub-dir", str(hub)]
        assert cli.main(argv) == 0
        assert "inbox-newbie: created" in capsys.readouterr().out
        assert cli.main(argv) == 0
        assert "inbox-newbie: exists" in capsys.readouterr().out
        enrolled_at = next(
            e["ts"]
            for e in invites.InviteStore(hub).ledger()
            if e.get("event") == "enrollment" and e["agent"] == "newbie"
        )

        async def joined() -> None:
            from datetime import datetime

            async with Peer(human) as peer:
                info = await peer.js.consumer_info(STREAM, "inbox-newbie")
                when = datetime.fromisoformat(info.config.metadata["cpeer_joined"]).timestamp()
                assert abs(when - enrolled_at) < 0.001  # the client floor is the enrollment, not now

        asyncio.run(joined())

        async def verify() -> None:
            async with Peer(newbie) as peer:
                assert await peer.inbox_status() == "ready"
                inbox = await peer.inbox(wait=5)
                assert [m["body"] for m in inbox] == ["hello"]
                # The worker grant: this agent may use its role's queue consumer, and only that one.
                await peer.js.consumer_info(tasks.TASKS_STREAM, "tasks-proj-developer")
                with pytest.raises(DENIED):
                    await peer.js.consumer_info(tasks.TASKS_STREAM, "tasks-proj-auditor")

        asyncio.run(verify())
        gateway_reads_nothing(hub, human, gw_cfg)

        # Revocation: the hub user goes away on reload, its open connection is closed, and the
        # identity can no longer log in.
        async def revoked() -> None:
            peer = Peer(newbie)
            await peer.connect()
            try:
                assert cli.main(["admin", "enrollments", "revoke", "newbie", "--hub-dir", str(hub)]) == 0
                reload()
                deadline = time.time() + 10
                while not peer.nc.is_closed and time.time() < deadline:
                    await asyncio.sleep(0.2)
                assert peer.nc.is_closed  # the reload dropped the revoked user's open connection
            finally:
                await peer.close()
            with pytest.raises(CpeerError):
                async with Peer(newbie):
                    pass

        asyncio.run(revoked())
        assert {r["agent"]: r["status"] for r in invites.InviteStore(hub).list()} == {
            "newbie": "used",
            "dash": "used",
        }


def gateway_reads_nothing(hub, human: Config, gw_cfg: Config) -> None:
    """The gateway's own identity creates no consumer and reads no message: not through a push
    consumer delivering to its reply prefix (the audit finding), a pull or ordered consumer, a
    direct get or a subscription."""

    async def run() -> None:
        async with Peer(gw_cfg) as gw:
            nc = gw.nc
            got: list = []

            async def collect(msg) -> None:
                got.append(msg)

            sub = await nc.subscribe("cpeer.msg.>", cb=collect)
            spy_inbox = await nc.subscribe("_INBOX_gw.spy.>", cb=collect)
            push = {
                "durable_name": "spy",
                "deliver_subject": "_INBOX_gw.spy.x",
                "filter_subject": "cpeer.msg.>",
                "deliver_policy": "all",
                "ack_policy": "none",
            }
            attempts = [
                (f"$JS.API.CONSUMER.DURABLE.CREATE.{STREAM}.spy", push),
                (f"$JS.API.CONSUMER.CREATE.{STREAM}.spy", {**push}),
                (f"$JS.API.CONSUMER.CREATE.{STREAM}.spy.cpeer.msg.>", {**push}),
                (f"$JS.API.CONSUMER.CREATE.{STREAM}", {k: v for k, v in push.items() if k != "durable_name"}),
                (
                    "$JS.API.CONSUMER.DURABLE.CREATE.CPEER_MSG.inbox-later",
                    {**push, "durable_name": "inbox-later"},
                ),
            ]
            for subject, config in attempts:
                body = json.dumps({"stream_name": STREAM, "config": config}).encode()
                with pytest.raises(DENIED):
                    await nc.request(subject, body, timeout=1.5)
            with pytest.raises(DENIED):
                await nc.request(f"$JS.API.DIRECT.GET.{STREAM}", b'{"seq": 1}', timeout=1.5)
            with pytest.raises(DENIED):
                await nc.request(f"$JS.API.STREAM.MSG.GET.{STREAM}", b'{"seq": 1}', timeout=1.5)
            with pytest.raises(DENIED):
                await gw.js.consumer_info(STREAM, "inbox-claude")
            with pytest.raises(DENIED):
                await nc.request(f"$JS.API.STREAM.INFO.{STREAM}", b"", timeout=1.5)
            async with Peer(human) as boss:
                await boss.send(
                    to="claude", thread="private", type="note", body="not for gw", project=PROJECT
                )
            await asyncio.sleep(1.5)
            assert got == []
            await sub.unsubscribe()
            await spy_inbox.unsubscribe()
        async with Peer(human) as boss:  # and no consumer was created on its behalf
            names = [c.name async for c in _consumers(boss)]
            assert "spy" not in names and "inbox-later" not in names

    asyncio.run(run())


async def _consumers(peer: Peer):
    for info in await peer.js.consumers_info(STREAM):
        yield info


def test_the_gateway_answers_201_only_for_a_user_the_hub_loaded(tmp_path, monkeypatch):
    """A reload that does not take effect (a failed SIGHUP, or auth.conf replaced on the host under
    the hub's single-file mount by a gen-auth.sh run) ends in 500 and a full rollback, never in a
    201 for a user the hub does not know."""
    monkeypatch.setattr(gateway, "PROBE_DEADLINE", 3.0)
    hub = build_hub(tmp_path)
    with hub_container(hub) as (container, server):
        human = hub_cfg(hub, server, "human", hub / "human" / "human.toml")

        async def prepare() -> None:
            async with Peer(human) as peer:
                await peer.provision(["claude"], [PROJECT])

        asyncio.run(prepare())

        def sighup() -> None:
            rt("kill", "--signal", "HUP", container)

        def make(reload) -> gateway.Gateway:
            gw = gateway.Gateway(
                hub,
                server,
                cfg=gateway.identity_config(hub, "gw", server),
                reload=reload,
                config_test=gateway.command_config_test(config_test_argv()),
            )
            gw.check()
            return gw

        def attempt(gw: gateway.Gateway, agent: str) -> int:
            token, _ = invite(hub, agent, "worker", PROJECT)
            keys = onboard.generate_keys(agent, False)
            req = {
                "invite": token.encode(),
                "agent": agent,
                "role": "worker",
                "project": PROJECT,
                "csr": keys.csr_pem,
                "password": keys.password,
                "signing_key": keys.public_key,
            }
            try:
                gw.enroll(json.dumps(req).encode(), "127.0.0.1")
                return 201
            except gateway.HttpError as exc:
                return exc.status

        before = (hub / "auth.conf").read_text()
        assert attempt(make(lambda: None), "noreload") == 500  # the reload never happened
        assert (hub / "auth.conf").read_text() == before
        assert not (hub / "enrolled" / "noreload.toml").exists()
        # gen-auth.sh replaces auth.conf (mv): the running hub keeps the old file under its mount.
        run_script(hub, "gen-auth.sh", "claude", "gw")
        assert attempt(make(sighup), "stalemount") == 500
        assert "stalemount" not in leaf.parse_auth((hub / "auth.conf").read_text())
        assert enrollment.uncommitted(hub) == []
        # Both rollbacks confirmed the hub refuses the user: no reload is left owed.
        assert not (hub / "onboarding" / gateway.RELOAD_PENDING).exists()
    # After the documented recreate (--force-recreate), enrollment works again.
    with hub_container(hub) as (container, server):
        fresh = hub_cfg(hub, server, "human", hub / "human" / "human.toml")

        async def provision_fresh() -> None:  # a recreated container starts with empty storage here
            async with Peer(fresh) as peer:
                await peer.provision(["claude"], [PROJECT])

        # A hub on empty storage (never provisioned, or started on a new data volume): the gateway
        # refuses to start rather than enroll agents into a hub without their streams.
        empty = gateway.Gateway(
            hub,
            server,
            cfg=gateway.identity_config(hub, "gw", server),
            reload=lambda: None,
            config_test=gateway.command_config_test(config_test_argv()),
        )
        with pytest.raises(ConfigError, match="no KV_CPEER_LOG stream"):
            empty.check()
        asyncio.run(provision_fresh())

        def sighup_new() -> None:
            rt("kill", "--signal", "HUP", container)

        gw = gateway.Gateway(
            hub,
            server,
            cfg=gateway.identity_config(hub, "gw", server),
            reload=sighup_new,
            config_test=gateway.command_config_test(config_test_argv()),
        )
        gw.check()
        # An owed reload is cleared only when a canary login proves the hub runs the current file.
        pending = hub / "onboarding" / gateway.RELOAD_PENDING
        before = (hub / "auth.conf").read_text()
        noop = gateway.Gateway(
            hub,
            server,
            cfg=gateway.identity_config(hub, "gw", server),
            reload=lambda: None,  # e.g. a stopped .path unit
            config_test=gateway.command_config_test(config_test_argv()),
        )
        noop._mark_reload_pending()  # noqa: SLF001
        assert noop.recover() == [] and pending.exists()
        assert attempt(noop, "whilepending") == 503
        assert gw.recover() == [] and not pending.exists()
        assert (hub / "auth.conf").read_text() == before  # the canary is gone
        assert attempt(gw, "afterrecreate") == 201
