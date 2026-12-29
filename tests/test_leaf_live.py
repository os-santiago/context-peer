"""Leaf nodes, live: a hub and two leaves in containers (docs/leaf-nodes.md).

Set CPEER_TEST_LEAF=1 with podman or docker available. The module builds everything itself from
deploy/ with throwaway credentials (gen-auth.sh, gen-tls.sh, cpeer admin leaf create): containers
and networks get unique names, publish only on 127.0.0.1 with ports chosen by the runtime, and are
removed at the end.

Topology: hub (claude and human), leaf "a" (codex, aider, observer tiamos), leaf "b" (gemini).
Each leaf sits on its own network (for its published port) and on the hub network; a partition
disconnects a leaf from the hub network only, so its local agents keep using it.
"""

import asyncio
import json
import os
import re
import secrets
import shutil
import subprocess
import tarfile
import time
import urllib.request
import uuid
from pathlib import Path

import nats
import nats.errors
import pytest
from nats.js import api
from nats.js.errors import NotFoundError

from context_peer import cli, envelope, leaf, mwctx
from context_peer import handoff as handoff_module
from context_peer.client import STREAM, Peer
from context_peer.config import Config, write
from context_peer.errors import CpeerError

ROOT = Path(__file__).resolve().parent.parent
DEPLOY = ROOT / "deploy"
IMAGE = re.search(r"image: (docker\.io/library/nats:\S+)", (DEPLOY / "compose.yaml").read_text()).group(1)
RUNTIME = os.environ.get("CPEER_TEST_CONTAINER_RUNTIME") or shutil.which("podman") or shutil.which("docker")
PREFIX = os.environ.get("CPEER_TEST_CONTAINER_PREFIX", "cpeer-lt")  # names of containers and networks

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        os.environ.get("CPEER_TEST_LEAF") != "1" or not RUNTIME,
        reason="set CPEER_TEST_LEAF=1 (needs podman or docker)",
    ),
]

DENIED = (nats.errors.TimeoutError, nats.errors.NoRespondersError)
CONVERGE_SECONDS = 90


# The container runtime's environment, taken before any fixture changes HOME and XDG_* for a test:
# rootless podman keeps its networks and storage under them.
RUNTIME_ENV = dict(os.environ)


def rt(*args: str, check: bool = True) -> str:
    out = subprocess.run([RUNTIME, *args], capture_output=True, text=True, timeout=120, env=RUNTIME_ENV)
    if check and out.returncode != 0:
        raise RuntimeError(f"{RUNTIME} {args[0]} failed: {out.stderr.strip()}")
    return out.stdout.strip()


def port(container: str, inner: int) -> int:
    return int(rt("port", container, f"{inner}/tcp").splitlines()[0].rsplit(":", 1)[1])


def wait_for(predicate, what: str, timeout: float = 60) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            if predicate():
                return
        except Exception:  # noqa: BLE001, S110 - not ready yet
            pass
        time.sleep(0.5)
    raise AssertionError(f"timed out waiting for {what}")


def leafz(monitor: int) -> list[dict]:
    with urllib.request.urlopen(f"http://127.0.0.1:{monitor}/leafz", timeout=3) as r:  # noqa: S310
        return json.load(r).get("leafs") or []


class Topology:
    def __init__(self, base: Path, run: str):
        self.base = base
        self.run = run
        self.hub_dir = base / "hub"
        self.hub = f"{PREFIX}-{run}-hub"
        # Docker takes a container's default gateway from the network whose name sorts first. The
        # hub network must sort after the leaves' own networks ("net-", "rogue-"): otherwise a
        # partition removes the route back to the published port and drops the local clients.
        self.hubnet = f"{PREFIX}-{run}-wan"
        self.containers: list[str] = []
        self.networks: list[str] = []
        self.urls: dict[str, str] = {}
        self.monitors: dict[str, int] = {}
        self.leaf_dirs: dict[str, Path] = {}

    def leaf_container(self, name: str) -> str:
        return f"{PREFIX}-{self.run}-leaf-{name}"

    def network(self, name: str) -> str:
        rt("network", "create", name)
        self.networks.append(name)
        return name

    def start(self, name: str, network: str, mounts: list[tuple[Path, str]], conf: str) -> None:
        args = ["run", "-d", "--name", name, "--network", network]
        args += ["-p", "127.0.0.1::4222", "-p", "127.0.0.1::8222"]
        for src, dest in mounts:
            args += ["-v", f"{src}:{dest}:ro,z"]
        rt(*args, IMAGE, "-c", conf)
        self.containers.append(name)

    def partition(self, name: str) -> None:
        rt("network", "disconnect", self.hubnet, self.leaf_container(name))
        self.refresh_ports(name)

    def connected(self, name: str) -> bool:
        """Whether leaf NAME is on the hub network. Read from the container: podman 4 does not list
        a network's containers in 'network inspect'."""
        networks = rt("inspect", "--format", "{{json .NetworkSettings.Networks}}", self.leaf_container(name))
        return self.hubnet in json.loads(networks or "{}")

    def heal(self, name: str) -> None:
        rt("network", "connect", self.hubnet, self.leaf_container(name))
        self.refresh_ports(name)

    def refresh_ports(self, name: str) -> None:
        """The runtime may re-publish a container's ports when its networks change."""
        c = self.leaf_container(name)
        self.urls[name] = f"nats://127.0.0.1:{port(c, 4222)}"
        self.monitors[name] = port(c, 8222)

    def cfg(self, user: str, project: str, **over) -> Config:
        hub = self.hub_dir
        values = {
            "agent": user,
            "project": project,
            "trusted_keys": str(hub / "trusted_keys.toml"),
            "credentials": str(
                hub / "human" / "human.toml"
                if user == "human"
                else hub / ("observers" if user == "tiamos" else "secrets") / f"{user}.toml"
            ),
        }
        home = {"codex": "a", "aider": "a", "tiamos": "a", "gemini": "b"}.get(user)
        if home:
            values.update(server=self.urls[home], hub_domain=leaf.HUB_DOMAIN)
        else:
            values.update(
                server=self.urls["hub"],
                tls_ca=str(hub / "tls" / "ca.pem"),
                tls_cert=str(hub / "pki" / "clients" / f"{user}-cert.pem"),
                tls_key=str(hub / "pki" / "clients" / f"{user}-key.pem"),
            )
        if user == "tiamos":
            values["role"] = "observer"
        values.update(over)
        return Config(**values)

    def cleanup(self) -> None:
        """Remove everything, even if one removal fails; then raise the first failure."""
        errors: list[Exception] = []
        for args in [("rm", "-f", c) for c in self.containers] + [
            ("network", "rm", n) for n in self.networks
        ]:
            try:
                rt(*args, check=False)
            except (OSError, subprocess.SubprocessError) as e:
                errors.append(e)
        if errors:
            raise errors[0]


def _sh(script: Path, *args: str) -> None:
    out = subprocess.run([str(script), *args], cwd=script.parent, capture_output=True, text=True, timeout=600)
    assert out.returncode == 0, out.stderr


@pytest.fixture(scope="module")
def topo(tmp_path_factory):
    base = tmp_path_factory.mktemp("leaf-live")
    # Module fixtures run before the per-test state isolation: keep every local state here.
    saved = {k: os.environ.get(k) for k in ("CPEER_STATE_DIR", "CPEER_CONFIG", "CPEER_HUMAN_DIR")}
    os.environ["CPEER_STATE_DIR"] = str(base / "state")
    os.environ["CPEER_CONFIG"] = str(base / "no-config.toml")
    t = Topology(base, uuid.uuid4().hex[:8])
    os.environ["CPEER_HUMAN_DIR"] = str(t.hub_dir / "human")  # gen-auth.sh and leaf create write here
    try:
        # Never copy local material: generated secrets, or a real deployment's leaf records.
        ignore = shutil.ignore_patterns(
            "*.pem", "auth.conf", "secrets", "leaves", "human", "observers", "roles.conf"
        )
        shutil.copytree(DEPLOY, t.hub_dir, ignore=ignore)
        _sh(t.hub_dir / "gen-auth.sh", "claude", "codex", "aider", "gemini", "--observer", "tiamos")
        _sh(t.hub_dir / "gen-tls.sh", "--ip", "127.0.0.1", "--dns", t.hub, "human", "claude")
        for name, users in (("a", ["codex", "aider", "tiamos"]), ("b", ["gemini"])):
            out = base / f"{name}.cpeer-leaf.tar"
            args = ["admin", "leaf", "create", name, "--hub-url", f"tls://{t.hub}:7422"]
            args += ["--hub-dir", str(t.hub_dir), "-o", str(out)] + [x for u in users for x in ("--user", u)]
            assert cli.main(args) == 0
            d = base / f"leaf-{name}"
            d.mkdir(mode=0o700)
            with tarfile.open(out) as tar:
                tar.extractall(d, filter="data")
            t.leaf_dirs[name] = d

        t.network(t.hubnet)
        h = t.hub_dir
        mounts = [
            (h / f, f"/etc/nats/{f}")
            for f in ("nats.conf", "nats-tls.conf", "nats-hub-leaf.conf", "auth.conf")
        ]
        t.start(t.hub, t.hubnet, [*mounts, (h / "tls", "/etc/nats/tls")], "/etc/nats/nats-hub-leaf.conf")
        for name, d in t.leaf_dirs.items():
            c = t.leaf_container(name)
            files = [(d / f, f"/etc/nats/{f}") for f in ("nats-leaf.conf", "leaf.conf")]
            t.start(
                c,
                t.network(f"{PREFIX}-{t.run}-net-{name}"),
                [*files, (d / "tls", "/etc/nats/tls")],
                "/etc/nats/nats-leaf.conf",
            )
            rt("network", "connect", t.hubnet, c)
        for c, key in ((t.hub, "hub"), (t.leaf_container("a"), "a"), (t.leaf_container("b"), "b")):
            scheme = "tls" if key == "hub" else "nats"
            t.urls[key] = f"{scheme}://127.0.0.1:{port(c, 4222)}"
            t.monitors[key] = port(c, 8222)
        wait_for(lambda: len(leafz(t.monitors["hub"])) == 2, "both leaves to connect")

        human_cfg = base / "human-config.toml"
        write(t.cfg("human", "setup"), human_cfg)
        attach = ["--config", str(human_cfg), "admin", "leaf", "attach", "--hub-dir", str(h)]
        # Install order: attach first (it creates the hub's streams with a time-based first sequence
        # and the feeds), then the hub's inboxes, then each leaf (backfill, then its feeds to the hub),
        # then attach once more so the hub's ingress sources start at once instead of after a retry.
        assert cli.main(attach) == 0

        async def provision():
            async with Peer(t.cfg("human", "setup")) as human:
                await human.provision(["claude"])

        asyncio.run(provision())
        for name, d in t.leaf_dirs.items():
            assert (
                cli.main(["admin", "leaf", "provision", "--leaf-dir", str(d), "--server", t.urls[name]]) == 0
            )
        assert cli.main(attach) == 0
        asyncio.run(wait_healthy(t))
        yield t
    finally:
        try:
            if os.environ.get("CPEER_TEST_LEAF_KEEP") != "1":  # keep for debugging; remove by hand
                t.cleanup()
        finally:
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v


async def wait_healthy(t: Topology, timeout: float = 60) -> None:
    """Every source and mirror on the hub and on both leaves is active."""
    users = {"hub": "claude", "a": "codex", "b": "gemini"}
    deadline = time.time() + timeout
    async with (
        Peer(t.cfg(users["hub"], "health")) as hub,
        Peer(t.cfg(users["a"], "health")) as a,
        Peer(t.cfg(users["b"], "health")) as b,
    ):
        while True:
            reports = [(await leaf.status(p.nc, samples=1))[1] for p in (hub, a, b)]
            if all(item.ok for report in reports for item in report):
                return
            if time.time() > deadline:
                raise AssertionError(f"replication not healthy: {reports}")
            await asyncio.sleep(1)


@pytest.fixture
def project() -> str:
    return f"leaf-{uuid.uuid4().hex[:8]}"


async def peers(topo: Topology, project: str, *users: str) -> dict[str, Peer]:
    return {u: await Peer(topo.cfg(u, project)).connect() for u in users}


async def rejoin(topo: Topology, project: str, ps: dict[str, Peer]) -> None:
    """Reconnect clients whose connection the container runtime dropped.

    Docker re-programs a container's published ports when its networks change, which closes the
    connections that pass through them (podman keeps them). On a real leaf host the agents reach
    the leaf over loopback, so only the harness needs this; under podman nothing is reconnected.
    """
    for user, p in ps.items():
        if p.nc is not None and not p.nc.is_closed:
            continue
        await p.close()
        deadline = time.time() + 15
        while True:
            try:
                ps[user] = await Peer(topo.cfg(user, project)).connect()
                break
            except (CpeerError, OSError):
                if time.time() > deadline:
                    raise
                await asyncio.sleep(0.5)


async def close(ps: dict[str, Peer]) -> None:
    for p in ps.values():
        await p.close()


async def collect(peer: Peer, project: str, want: int, got: list | None = None) -> list[dict]:
    """Read (and ack) the inbox until `want` distinct messages of `project` arrived, or time out.
    Every delivery is returned, repeats included, so callers can assert exactly-once delivery.
    Messages of other projects are acked too, so earlier tests cannot fill the unread window."""
    deliveries = list(got or [])
    deadline = time.time() + CONVERGE_SECONDS
    while len({m["id"] for m in deliveries}) < want and time.time() < deadline:
        for m in await peer.inbox(wait=1, limit=500):
            await peer.ack(m["id"])
            if m["project"] == project:
                deliveries.append(m)
    return deliveries


async def stream_ids(peer: Peer, stream: str, filt: str) -> list[str]:
    """Every message id (Nats-Msg-Id, or the subject for KV) stored under `filt`, duplicates kept."""
    ids, seq = [], 1
    while True:
        try:
            m = await peer.js.get_msg(stream, seq=seq, subject=filt, next=True)
        except NotFoundError:  # no more messages; any other error fails the test
            return ids
        ids.append((m.headers or {}).get("Nats-Msg-Id") or m.subject)
        seq = m.seq + 1


async def test_inbox_activity_is_local_to_the_leaf(topo, project):
    ps = await peers(topo, project, "human", "codex", "tiamos")

    async def leaf_waiting():
        rows = {r["agent"]: r["waiting"] for r in await ps["tiamos"].inbox_activity()}
        assert set(rows) == {"codex", "aider"}
        return rows["codex"] >= 1

    try:
        async with asyncio.TaskGroup() as group:
            group.create_task(ps["codex"].inbox(wait=6))
            await _until(leaf_waiting, "leaf observer to see the local pull", timeout=5)
            # The hub reports exactly its own inboxes: setup provisions claude as human, and
            # provision always adds the caller's own inbox. No leaf inbox may appear here.
            assert {r["agent"] for r in await ps["human"].inbox_activity()} == {"claude", "human"}
    finally:
        await close(ps)


async def test_messages_reach_every_node(topo, project):
    ps = await peers(topo, project, "claude", "codex", "aider", "gemini")
    try:
        await ps["claude"].send(to="codex", thread="t", type="note", body="hub to leaf a")
        await ps["codex"].send(to="gemini", thread="t", type="note", body="leaf a to leaf b")
        await ps["gemini"].send(to="claude", thread="t", type="note", body="leaf b to hub")
        await ps["aider"].send(to="*", thread="t", type="note", body="broadcast from leaf a")
        assert sorted(m["body"] for m in await collect(ps["codex"], project, 2)) == [
            "broadcast from leaf a",
            "hub to leaf a",
        ]
        assert sorted(m["body"] for m in await collect(ps["gemini"], project, 2)) == [
            "broadcast from leaf a",
            "leaf a to leaf b",
        ]
        assert sorted(m["body"] for m in await collect(ps["claude"], project, 2)) == [
            "broadcast from leaf a",
            "leaf b to hub",
        ]
    finally:
        await close(ps)


async def _ctx_is(peer: Peer, project: str, key: str, value: str, revision: int | None = None) -> bool:
    try:
        got = await peer.ctx_get(project, key)
    except CpeerError:
        return False
    return got[0] == value and (revision is None or got[1] == revision)


async def test_context_is_written_on_every_node_and_read_everywhere(topo, project):
    """docs/adr/0001-multi-writer-context.md: the multi-writer bucket is written on the node each
    client uses (hub or leaf) and replicates like the log."""
    ps = await peers(topo, project, "human", "claude", "codex", "gemini", "tiamos")
    try:
        for u in ("codex", "gemini", "claude"):  # provision/attach set the readiness marker last
            assert await ps[u]._ctxv() is True, u
        first = await ps["human"].ctx_put(project, "context", "decided on the hub")
        assert 1 <= first <= mwctx.COUNTER_MAX  # a token of the visible version, not a stream sequence
        rev = await ps["codex"].ctx_put(project, "environment", "written from leaf a")
        for reader in ("codex", "gemini", "tiamos", "claude"):
            await _until(
                lambda r=reader: _ctx_is(ps[r], project, "context", "decided on the hub", first),
                f"the context on {reader}'s node",
            )
            await _until(
                lambda r=reader: _ctx_is(ps[r], project, "environment", "written from leaf a", rev),
                f"the environment on {reader}'s node",
            )
        new = await ps["gemini"].ctx_put(project, "environment", "from leaf b", expected_revision=rev)
        assert new not in (0, rev)
        await _until(
            lambda: _ctx_is(ps["codex"], project, "environment", "from leaf b", new), "leaf b's write on a"
        )
        # The revision check is local, and leaf a now has leaf b's entry: a stale revision is refused.
        with pytest.raises(CpeerError, match="revision|changed"):
            await ps["codex"].ctx_put(project, "environment", "stale", expected_revision=rev)
        await _until(lambda: _ctx_is(ps["claude"], project, "environment", "from leaf b", new), "on the hub")
        # A leaf agent still cannot write the operator's context.
        with pytest.raises(CpeerError):
            await ps["codex"].ctx_put(project, "context", "not mine", expected_revision=first)
        # On the hub too, each identity writes only its own subject, and no rollup header purges.
        hub_js = ps["claude"].nc.jetstream(timeout=2)
        for subject in (
            f"$KV.CPEER_CTXV.{project}.environment.codex",
            f"$KV.CPEER_CTXV.{project}.context.human",
            f"$KV.CPEER_CTXV.{project}.context.claude",
        ):
            with pytest.raises(DENIED):
                await hub_js.publish(subject, b"x", stream="KV_CPEER_CTXV")
        with pytest.raises(nats.js.errors.APIError):
            await hub_js.publish(
                f"$KV.CPEER_CTXV.{project}.environment.claude",
                b"x",
                stream="KV_CPEER_CTXV",
                headers={"Nats-Rollup": "sub"},
            )
    finally:
        await close(ps)


async def test_writes_on_both_sides_of_a_partition_converge_to_one_visible_conflict(topo, project):
    """The partition and heal case of ADR 0001: both sides write the same key with their local
    revision, both writes succeed, and after the heal every node shows the same winner, the same
    revision and both versions; a resolution on any node clears the conflict everywhere."""
    ps = await peers(topo, project, "claude", "codex", "gemini")
    key = "environment"
    try:
        base = await ps["claude"].ctx_put(project, key, "before the partition")
        for u in ("codex", "gemini"):
            await _until(lambda u=u: _ctx_is(ps[u], project, key, "before the partition"), f"base on {u}")
        topo.partition("a")
        await asyncio.sleep(1)
        await rejoin(topo, project, ps)
        on_a = await ps["codex"].ctx_put(project, key, "written on leaf a", expected_revision=base)
        on_hub = await ps["claude"].ctx_put(project, key, "written on the hub", expected_revision=base)
        assert len({base, on_a, on_hub}) == 3  # each side's local check passed, on its own version
        # Leaf b is still connected to the hub: it sees the hub's write only.
        await _until(
            lambda: _ctx_is(ps["gemini"], project, key, "written on the hub", on_hub), "hub write on b"
        )
        assert await _ctx_is(ps["codex"], project, key, "written on leaf a", on_a)
        await asyncio.sleep(2)
        assert not (await ps["gemini"].ctx_view(project, key)).conflict  # leaf a's write is not there yet

        topo.heal("a")
        await wait_healthy(topo, timeout=CONVERGE_SECONDS)
        await rejoin(topo, project, ps)

        async def converged(u: str) -> bool:
            view = await ps[u].ctx_view(project, key)
            return view.conflict and len(view.heads) == 2

        for u in ("claude", "codex", "gemini"):
            await _until(lambda u=u: converged(u), f"the conflict on {u}'s node")
        views = {u: await ps[u].ctx_view(project, key) for u in ("claude", "codex", "gemini")}
        heads = {u: {e.digest for e in v.heads} for u, v in views.items()}
        assert heads["claude"] == heads["codex"] == heads["gemini"]
        assert len(heads["claude"]) == 2
        winners = {(v.winner.digest, v.revision) for v in views.values()}
        assert len(winners) == 1  # the same visible value everywhere, with no coordination
        ref = views["claude"]
        both = ref.revision
        assert both == mwctx.token([e.digest for e in ref.heads]) and both not in (base, on_a, on_hub)
        assert ref.winner is max(ref.heads, key=lambda e: (e.ts, e.writer, e.digest))
        for u in ("claude", "codex", "gemini"):
            (item,) = await ps[u].ctx_conflicts(project, key)
            assert {h["value"] for h in item["heads"]} == {"written on leaf a", "written on the hub"}, u
            assert {h["home"] for h in item["heads"]} == {leaf.domain_of("a"), leaf.HUB_DOMAIN}, u
        # Resolve on leaf b: the merged write supersedes both versions on every node.
        with pytest.raises(CpeerError, match="concurrent versions"):
            await ps["gemini"].ctx_put(project, key, "merged", expected_revision=both)
        resolved = await ps["gemini"].ctx_put(project, key, "merged", expected_revision=both, resolve=True)
        for u in ("claude", "codex", "gemini"):
            await _until(
                lambda u=u: _ctx_is(ps[u], project, key, "merged", resolved), f"the resolution on {u}"
            )
            assert await ps[u].ctx_conflicts(project, key) == []
        # Every node holds each of the four entries exactly once, and nothing keeps growing.
        filt = f"$KV.CPEER_CTXV.{project}.>"
        counts = {
            u: len(await stream_ids(ps[u], "KV_CPEER_CTXV", filt)) for u in ("claude", "codex", "gemini")
        }
        assert counts == {"claude": 4, "codex": 4, "gemini": 4}
        before = {u: (await ps[u].js.stream_info("KV_CPEER_CTXV")).state.last_seq for u in ps}
        await asyncio.sleep(3)
        after = {u: (await ps[u].js.stream_info("KV_CPEER_CTXV")).state.last_seq for u in ps}
        assert before == after
    finally:
        await close(ps)
        if not topo.connected("a"):
            topo.heal("a")


async def test_partition_keeps_local_work_and_converges_after_heal(topo, project):
    ps = await peers(topo, project, "human", "claude", "codex", "aider", "gemini")
    try:
        await ps["human"].ctx_put(project, "context", "before the partition")
        await asyncio.sleep(1)
        topo.partition("a")
        await asyncio.sleep(1)
        await rejoin(topo, project, ps)
        # Local work on leaf a keeps going.
        local = await ps["codex"].send(to="aider", thread="local", type="note", body="same host, no hub")
        got = await collect(ps["aider"], project, 1)
        assert [m["id"] for m in got] == [local["id"]]
        bulk = [
            (await ps["codex"].send(to="claude", thread=f"bulk-{i}", type="note", body="x" * 2000))["id"]
            for i in range(150)
        ]
        handoff = await ps["codex"].handoff_write(project, handoff_module.TEMPLATE)
        await ps["codex"].presence_set("working", "partitioned", project)
        assert (await ps["aider"].ctx_get(project, "context"))[0] == "before the partition"
        # The multi-writer context is written on the leaf, without the hub (ADR 0001).
        env = await ps["codex"].ctx_put(project, "environment", "written during the partition")
        assert await ps["aider"].ctx_get(project, "environment") == ("written during the partition", env)
        # Meanwhile, the rest of the world writes to leaf a's agents, and a later handoff on the hub.
        from_hub = await ps["claude"].send(to="codex", thread="t", type="note", body="from the hub")
        newest = await ps["claude"].handoff_write(project, handoff_module.TEMPLATE)
        from_b = await ps["gemini"].send(to="aider", thread="t", type="note", body="from leaf b")
        await asyncio.sleep(2)

        topo.heal("a")
        await wait_healthy(topo, timeout=CONVERGE_SECONDS)
        await rejoin(topo, project, ps)
        got_claude = await collect(ps["claude"], project, 150)
        assert sorted(m["id"] for m in got_claude) == sorted(bulk)  # all, exactly once
        assert [m["id"] for m in await collect(ps["codex"], project, 1)] == [from_hub["id"]]
        assert [m["id"] for m in await collect(ps["aider"], project, 1)] == [from_b["id"]]
        # The hub stores leaf a's handoff after claude's newer one, so "latest by stream order" would
        # differ between nodes; latest by signed time is the same everywhere.
        for reader in ("claude", "codex", "gemini"):
            deadline = time.time() + CONVERGE_SECONDS
            while True:
                try:
                    await ps[reader].handoff_get(handoff)
                    await ps[reader].handoff_get(newest)
                    break
                except CpeerError:
                    if time.time() > deadline:
                        raise
                    await asyncio.sleep(0.5)
            assert (await ps[reader].handoff_latest(project))[0] == newest, reader
        for reader in ("claude", "gemini"):
            await _until(
                lambda r=reader: _ctx_is(ps[r], project, "environment", "written during the partition", env),
                f"leaf a's partition write on {reader}'s node",
            )
        # Every node holds the same messages of this project, each exactly once.
        filt = f"{envelope.SUBJECT_PREFIX}.{project}.>"
        expected = {*bulk, from_hub["id"], from_b["id"]}

        async def complete(u: str) -> bool:
            return set(await stream_ids(ps[u], STREAM, filt)) >= expected

        for u in ("claude", "codex", "gemini"):
            await _until(lambda u=u: complete(u), f"every message of the project on {u}'s node")
        views = {u: await stream_ids(ps[u], STREAM, filt) for u in ("claude", "codex", "gemini")}
        assert len(views["claude"]) == len(set(views["claude"])) == 153
        for u in ("codex", "gemini"):
            assert sorted(views[u]) == sorted(views["claude"]), u
        # Quiescent: no stream keeps growing (a replication loop would).
        before = {
            s: (await ps["codex"].js.stream_info(s)).state.last_seq for s in (STREAM, "KV_CPEER_PRESENCE")
        }
        await asyncio.sleep(3)
        after = {
            s: (await ps["codex"].js.stream_info(s)).state.last_seq for s in (STREAM, "KV_CPEER_PRESENCE")
        }
        assert after == before
    finally:
        if not topo.connected("a"):
            topo.heal("a")
        await close(ps)


async def _log_key_on(peer: Peer, key: str) -> bool:
    try:
        await peer.js.get_msg("KV_CPEER_LOG", subject=f"$KV.CPEER_LOG.{key}", seq=1, next=True)
        return True
    except Exception:  # noqa: BLE001
        return False


async def _until(check, what: str, timeout: float = CONVERGE_SECONDS) -> None:
    deadline = time.time() + timeout
    while not await check():
        if time.time() > deadline:
            raise AssertionError(f"timed out waiting for {what}")
        await asyncio.sleep(0.5)


async def _log_status_ok(peer: Peer) -> bool:
    _, report = await leaf.status(peer.nc)
    return all(item.ok for item in report if item.stream == "KV_CPEER_LOG")


async def test_a_colliding_log_key_never_stalls_the_feed_to_the_hub(topo, project):
    """Audit finding 1, leaf to hub: a reflected write lands on a log key at the hub while leaf a,
    partitioned, writes the genuine entry. After the heal the genuine entry and everything behind it
    must still arrive, readers must take the genuine entry, and status must stay healthy."""
    ps = await peers(topo, project, "claude", "codex", "aider")
    try:
        topo.partition("a")
        await asyncio.sleep(1)
        await rejoin(topo, project, ps)
        k1 = await ps["codex"].handoff_write(project, handoff_module.TEMPLATE)
        # Reflection by a hub user: the server's reply to any request lands on the reply subject.
        await ps["claude"].nc.publish("$JS.API.INFO", b"", reply=f"$KV.CPEER_LOG.{k1}")
        await ps["claude"].nc.flush()
        await _until(lambda: _log_key_on(ps["claude"], k1), "the reflected junk on the hub")
        topo.heal("a")
        await wait_healthy(topo, timeout=CONVERGE_SECONDS)
        await rejoin(topo, project, ps)
        k2 = await ps["aider"].handoff_write(project, handoff_module.TEMPLATE)
        await _until(lambda: _log_key_on(ps["claude"], k2), "aider's later handoff on the hub")
        assert await ps["claude"].handoff_get(k1) == handoff_module.TEMPLATE  # junk first, genuine second
        assert await _log_status_ok(ps["claude"])
    finally:
        if not topo.connected("a"):
            topo.heal("a")
        await close(ps)


async def test_a_colliding_log_key_never_stalls_the_feed_to_a_leaf(topo, project):
    """Audit finding 1, hub to leaf: a leaf user reflects onto a key the hub wrote meanwhile."""
    ps = await peers(topo, project, "claude", "gemini")
    try:
        topo.partition("b")
        await asyncio.sleep(1)
        await rejoin(topo, project, ps)
        k1 = await ps["claude"].handoff_write(project, handoff_module.TEMPLATE)
        g = await nats.connect(
            topo.urls["b"], user="gemini", password=_password(topo, "gemini"), inbox_prefix="_INBOX_gemini"
        )
        await g.publish("$JS.API.INFO", b"", reply=f"$KV.CPEER_LOG.{k1}")
        await g.flush()
        await g.close()
        await _until(lambda: _log_key_on(ps["gemini"], k1), "the reflected junk on leaf b")
        topo.heal("b")
        await wait_healthy(topo, timeout=CONVERGE_SECONDS)
        await rejoin(topo, project, ps)
        k2 = await ps["claude"].handoff_write(project, handoff_module.TEMPLATE)
        await _until(lambda: _log_key_on(ps["gemini"], k2), "claude's later handoff on leaf b")
        assert await ps["gemini"].handoff_get(k1) == handoff_module.TEMPLATE
        assert await _log_status_ok(ps["gemini"])
    finally:
        if not topo.connected("b"):
            topo.heal("b")
        await close(ps)


async def test_a_leaf_that_lost_its_data_loses_nothing_and_gets_its_history_back(topo, project):
    """Audit findings 2 and 5. Leaf b's data is lost (container recreated) and it is provisioned
    again: its identity's earlier items come back from the hub (backfill), and the items written
    after the recovery all reach the hub, each stored once."""
    ps = await peers(topo, project, "claude", "gemini")
    pre = [
        (await ps["gemini"].send(to="claude", thread="pre", type="note", body=f"pre {i}"))["id"]
        for i in range(5)
    ]
    pre_handoff = await ps["gemini"].handoff_write(project, handoff_module.TEMPLATE)
    decision = await ps["gemini"].decision_add(project, "before-the-loss", "kept")
    assert sorted(m["id"] for m in await collect(ps["claude"], project, 5)) == sorted(pre)

    async def on_hub() -> bool:  # only what reached the hub can come back after the loss
        try:
            await ps["claude"].handoff_get(pre_handoff)
        except CpeerError:
            return False
        return [x["key"] for x in await ps["claude"].decision_list(project)] == [decision]

    await _until(on_hub, "leaf b's log entries on the hub")
    old_last = {s: (await ps["gemini"].js.stream_info(s)).state.last_seq for s in (STREAM, "KV_CPEER_LOG")}
    await close(ps)
    c, d = topo.leaf_container("b"), topo.leaf_dirs["b"]
    rt("rm", "-f", c)
    files = [(d / f, f"/etc/nats/{f}") for f in ("nats-leaf.conf", "leaf.conf")]
    topo.containers.remove(c)
    topo.start(
        c, f"{PREFIX}-{topo.run}-net-b", [*files, (d / "tls", "/etc/nats/tls")], "/etc/nats/nats-leaf.conf"
    )
    rt("network", "connect", topo.hubnet, c)
    topo.refresh_ports("b")
    wait_for(lambda: len(leafz(topo.monitors["hub"])) == 2, "leaf b back")
    provision = ["admin", "leaf", "provision", "--leaf-dir", str(d), "--server", topo.urls["b"]]
    assert await asyncio.to_thread(cli.main, provision) == 0
    attach = [
        "--config",
        str(topo.base / "human-config.toml"),
        "admin",
        "leaf",
        "attach",
        "--hub-dir",
        str(topo.hub_dir),
    ]
    assert await asyncio.to_thread(cli.main, attach) == 0
    await wait_healthy(topo, timeout=CONVERGE_SECONDS)
    ps = await peers(topo, project, "claude", "gemini")
    try:
        # The recreated streams start above every sequence the hub remembers of the lost copy, so
        # the hub never skips the new copy's first items (however much history it holds).
        for s, last in old_last.items():
            assert (await ps["gemini"].js.stream_info(s)).state.first_seq > last, s
        # History is back on the new leaf.
        assert (await ps["gemini"].handoff_latest(project))[0] == pre_handoff
        assert [x["key"] for x in await ps["gemini"].decision_list(project)] == [decision]
        filt = f"{envelope.SUBJECT_PREFIX}.{project}.>"
        assert sorted(await stream_ids(ps["gemini"], STREAM, filt)) == sorted(pre)
        # Nothing written after the recovery is skipped.
        post = [
            (await ps["gemini"].send(to="claude", thread="post", type="note", body=f"post {i}"))["id"]
            for i in range(8)
        ]
        assert sorted(m["id"] for m in await collect(ps["claude"], project, 8)) == sorted(post)
        hub_ids = await stream_ids(ps["claude"], STREAM, filt)
        assert sorted(hub_ids) == sorted(pre + post)  # the backfill sent back is stored once
        # Message ids are deduplicated for 30 days, which would hide history sent back to the hub.
        # Log entries carry no id: each must be stored exactly once on both nodes (the feed to the
        # hub starts after the copied history).
        log_filter = f"$KV.CPEER_LOG.{project}.>"
        for p in (ps["claude"], ps["gemini"]):
            entries = await stream_ids(p, "KV_CPEER_LOG", log_filter)
            assert len(entries) == 2 and len(set(entries)) == 2, entries
    finally:
        await close(ps)


async def test_signatures_and_replay_protection_hold_across_the_leaf(topo, project):
    ps = await peers(topo, project, "claude", "codex")
    try:
        sent = await ps["codex"].send(to="claude", thread="t", type="note", body="genuine")
        assert [m["id"] for m in await collect(ps["claude"], project, 1)] == [sent["id"]]
        subject = envelope.subject(project, "t", "codex", "claude")
        raw = await ps["codex"].js.get_msg(STREAM, subject=subject, seq=1, next=True)
        # The same signed bytes again (a replay) and a tampered copy, both through leaf a.
        await ps["codex"].js.publish(subject, raw.data, headers={"Nats-Msg-Id": uuid.uuid4().hex})
        tampered = raw.data.replace(b"genuine", b"GENUINE")
        await ps["codex"].js.publish(subject, tampered, headers={"Nats-Msg-Id": uuid.uuid4().hex})
        later = await ps["codex"].send(to="claude", thread="t", type="note", body="after")
        got = await collect(ps["claude"], project, 1, [])
        assert [m["id"] for m in got] == [later["id"]]
        assert ps["claude"].rejected  # the tampered copy was counted, not delivered
    finally:
        await close(ps)


async def test_a_leaf_user_cannot_act_as_another_or_widen_its_rights(topo, project):
    ps = await peers(topo, project, "claude", "codex", "aider", "tiamos")
    codex = ps["codex"]
    try:
        # Publish as another user: refused by the leaf itself.
        errors: list[Exception] = []

        async def record(exc: Exception) -> None:
            errors.append(exc)

        nc = await nats.connect(
            topo.urls["a"],
            user="codex",
            password=_password(topo, "codex"),
            inbox_prefix="_INBOX_codex",
            error_cb=record,
        )
        forged = envelope.subject(project, "t", "aider", "claude")
        await nc.publish(forged, b"{}")
        for subject in (
            "$JS.API.CONSUMER.MSG.NEXT.CPEER_MSG.inbox-aider",  # another inbox on the same leaf
            "$JS.hub.API.CONSUMER.MSG.NEXT.CPEER_MSG.inbox-claude",  # an inbox on the hub
            f"$JS.hub.API.$KV.CPEER_CTX.{project}.context",  # the operator's key, via the hub
            "$JS.hub.API.STREAM.INFO.CPEER_MSG",
            f"$KV.CPEER_CTXV.{project}.environment.aider",  # another writer's subject (ADR 0001)
            f"$KV.CPEER_CTXV.{project}.context.human",
            f"$KV.CPEER_CTXV.{project}.context.codex",
            f"$JS.hub.API.$KV.CPEER_CTXV.{project}.environment.codex",  # through the hub domain
        ):
            with pytest.raises(DENIED):
                await nc.request(subject, b"{}", timeout=1)
        await nc.flush()
        await nc.close()
        assert any("ermissions" in str(e) for e in errors)
        await asyncio.sleep(1)
        assert await stream_ids(ps["claude"], STREAM, forged) == []
        assert await stream_ids(codex, STREAM, forged) == []
        # The observer homed on the leaf stays read-only there and towards the hub.
        obs = await nats.connect(
            topo.urls["a"], user="tiamos", password=_password(topo, "tiamos"), inbox_prefix="_INBOX_tiamos"
        )
        for subject in (
            f"$KV.CPEER_CTX.{project}.environment",
            f"$JS.hub.API.$KV.CPEER_CTX.{project}.environment",
            f"$KV.CPEER_CTXV.{project}.environment.tiamos",
            "$KV.CPEER_PRESENCE.tiamos",
            "$JS.API.CONSUMER.MSG.NEXT.CPEER_MSG.inbox-codex",
        ):
            with pytest.raises(DENIED):
                await obs.request(subject, b"{}", timeout=1)
        await obs.close()
        assert await ps["tiamos"].thread(project, "t") == []  # reads work
    finally:
        await close(ps)


def _password(topo: Topology, user: str) -> str:
    import tomllib

    sub = "observers" if user == "tiamos" else "secrets"
    with open(topo.hub_dir / sub / f"{user}.toml", "rb") as fh:
        return tomllib.load(fh)["password"]


@pytest.fixture
def rogue(topo):
    """A compromised leaf host: leaf a's hub credentials and certificate, an unrestricted local
    user, no deny lists, no JetStream. Only the hub-side permissions of leaf.a stand in its way."""
    d = topo.base / f"rogue-{uuid.uuid4().hex[:6]}"
    d.mkdir(mode=0o700)
    url = re.search(r'urls: \["([^"]+)"\]', (topo.leaf_dirs["a"] / leaf.LEAF_CONF).read_text()).group(1)
    root_pw = secrets.token_hex(16)  # throwaway
    conf = d / "rogue.conf"
    conf.write_text(
        "listen: 0.0.0.0:4222\nhttp: 0.0.0.0:8222\n"
        f'authorization {{ users = [ {{ user: "root", password: "{root_pw}" }} ] }}\n'
        f'leafnodes {{ remotes = [ {{ urls: ["{url}"], tls {{ cert_file: /etc/nats/tls/leaf-cert.pem, '
        "key_file: /etc/nats/tls/leaf-key.pem, ca_file: /etc/nats/tls/ca.pem } } ] }\n"
    )
    conf.chmod(0o600)
    name = f"{PREFIX}-{topo.run}-rogue-{d.name[-6:]}"
    net = topo.network(f"{name}-net")
    topo.start(
        name,
        net,
        [(conf, "/etc/nats/rogue.conf"), (topo.leaf_dirs["a"] / "tls", "/etc/nats/tls")],
        "/etc/nats/rogue.conf",
    )
    rt("network", "connect", topo.hubnet, name)
    wait_for(lambda: len(leafz(topo.monitors["hub"])) == 3, "the rogue leaf to connect")
    yield f"nats://127.0.0.1:{port(name, 4222)}", root_pw
    rt("rm", "-f", name, check=False)


async def test_a_compromised_leaf_is_bounded_by_the_hub_permissions(topo, project, rogue):
    url, pw = rogue
    ps = await peers(topo, project, "human", "claude")
    root = await nats.connect(url, user="root", password=pw)
    try:
        claude_inbox = await ps["claude"].js.consumer_info(STREAM, "inbox-claude")
        # Inject a message as human, and items into leaf b's feed: never stored on the hub.
        await root.publish(envelope.subject(project, "t", "human", "claude"), b"{}")
        await root.publish(f"cpeer.repl.leaf-b.up.{STREAM}", b"{}")
        await root.publish(f"$KV.CPEER_CTX.{project}.context", b"{}")
        await root.publish(f"$JS.ACK.{STREAM}.inbox-claude.1.1.1.1.1", b"")
        hub_api = [
            ("$JS.hub.API.STREAM.DELETE.CPEER_MSG", b""),
            ("$JS.hub.API.STREAM.INFO.CPEER_MSG", b""),
            ("$JS.hub.API.CONSUMER.MSG.NEXT.CPEER_MSG.inbox-claude", b'{"batch": 1}'),
            (
                "$JS.hub.API.CONSUMER.CREATE.CPEER_MSG",
                json.dumps(
                    {
                        "stream_name": STREAM,
                        "config": {"name": "inbox-claude", "filter_subject": "x.y", "ack_policy": "explicit"},
                    }
                ).encode(),
            ),
            ("$JS.hub.API.CONSUMER.RESET.CPEER_MSG.repl-leaf-b-down", b"{}"),
            (f"$JS.hub.API.$KV.CPEER_CTX.{project}.context", b"{}"),
            ("$JS.leaf-b.API.STREAM.INFO.CPEER_MSG", b""),
        ]
        for subject, body in hub_api:
            with pytest.raises(DENIED):
                await root.request(subject, body, timeout=1)
        sniffed: list[str] = []

        async def sniff(msg):
            sniffed.append(msg.subject)

        for subject in (
            "_INBOX_claude.>",
            "_INBOX_human.>",
            "cpeer.msg.>",
            "cpeer.repl.leaf-b.>",
            "$JS.ACK.>",
            "$KV.>",
            "$JS.API.>",
        ):
            await root.subscribe(subject, cb=sniff)
        await root.flush()
        await asyncio.sleep(1)  # let the interest reach the hub, if it were allowed to
        # Traffic the rogue must not see.
        await ps["claude"].check()
        await ps["human"].send(to="claude", thread="t", type="note", body="not for the rogue")
        await asyncio.sleep(2)
        assert sniffed == []
        assert (
            await stream_ids(ps["claude"], STREAM, f"{envelope.SUBJECT_PREFIX}.{project}.*.human.claude")
            != []
        )
        stored = await stream_ids(ps["claude"], STREAM, f"{envelope.SUBJECT_PREFIX}.{project}.>")
        assert len(stored) == 1  # only human's real message
        after = await ps["claude"].js.consumer_info(STREAM, "inbox-claude")
        assert after.config.filter_subjects == claude_inbox.config.filter_subjects
        assert after.config.filter_subject == claude_inbox.config.filter_subject
        assert (await ps["claude"].js.stream_info(STREAM)).config.name == STREAM
        with pytest.raises(Exception):  # noqa: B017 - the context key was never written
            await ps["claude"].ctx_get(project, "context")
    finally:
        await root.close()
        await close(ps)


async def test_status_reports_healthy_replication(topo):
    async def run():
        async with Peer(topo.cfg("codex", "status")) as codex:
            return await leaf.status(codex.nc)

    domain, report = await run()
    assert domain == "leaf-a"
    assert all(item.ok for item in report), report
    assert {item.stream for item in report} == {r.stream for r in leaf.REPLICAS}
    # A homed agent also reads its leaf's feeds to the hub.
    feeds = [what for item in report for what, _ in item.links if what.startswith("feed ")]
    assert sorted(feeds) == sorted(
        f"feed {leaf.up_consumer('leaf-a')}" for r in leaf.REPLICAS if r.mode == "source"
    )


def _operator(topo: Topology, name: str) -> Config:
    return Config(server=topo.urls[name], credentials=str(topo.leaf_dirs[name] / leaf.OPERATOR_CREDENTIALS))


async def _feed_state(peer: Peer, consumer: str) -> str:
    _, report = await leaf.status(peer.nc)
    states = [
        st
        for item in report
        if item.stream == STREAM
        for what, st in item.links
        if what == f"feed {consumer}"
    ]
    assert len(states) == 1, report
    return states[0]


async def test_the_largest_item_a_client_can_publish_crosses_every_hop(topo, project):
    """Re-audit N1 (the auditor's probe, tests/test_audit_leaf2.py): an item that fits its origin
    stream but not the next hop once the source header is added stalled replication for good, while
    status said ok. Now every hop accepts the largest payload a client can publish, the items behind
    it arrive, readers still refuse it (above the mailbox limit), and status stays ok."""
    ps = await peers(topo, project, "human", "claude", "codex", "gemini")
    try:
        # hub -> leaf a, leaf b -> hub, leaf a -> hub -> leaf b
        for sender, to in (("claude", "codex"), ("gemini", "claude"), ("codex", "gemini")):
            subject = envelope.subject(project, "big", sender, to)
            big = b"x" * (ps[sender].nc.max_payload - 1024)  # headers count against max_payload too
            await ps[sender].js.publish(
                subject, big, stream=STREAM, headers={"Nats-Msg-Id": uuid.uuid4().hex}
            )
            later = await ps[sender].send(
                to=to, thread="after", type="note", body=f"after the big one from {sender}"
            )
            got = await collect(ps[to], project, 1)
            assert [m["id"] for m in got] == [later["id"]], sender  # arrived; the big one is refused
            assert ps[to].rejected["message too large"] >= 1
            assert await _has(ps[to], subject)  # but stored: no hop refused it
        for user in ("human", "codex", "gemini"):
            _, report = await leaf.status(ps[user].nc)
            assert all(item.ok for item in report), (user, report)
    finally:
        await close(ps)


async def test_status_reports_a_real_stall_in_both_directions_and_its_recovery(topo, project):
    """Re-audit N1: a stall judged on reality. A hop that refuses an item (here a limit lowered on
    purpose) leaves the feeding consumer with an unconfirmed item and an ack floor that never moves;
    status reports STALLED there, and ok again once the hop accepts it."""
    ps = await peers(topo, project, "human", "claude", "gemini")
    operator_b = await Peer(_operator(topo, "b")).connect()
    down, up = leaf.down_consumer("leaf-b"), leaf.up_consumer("leaf-b")
    ingress = leaf.ingress_stream("leaf-b", STREAM)
    try:
        for js, stream, sender, to, watcher, consumer in (
            (operator_b.js, STREAM, "claude", "gemini", "human", down),  # hub -> leaf b refused on b
            (ps["human"].js, ingress, "gemini", "claude", "gemini", up),  # leaf b -> hub refused at ingress
        ):
            cfg = (await js.stream_info(stream)).config
            original = cfg.max_msg_size
            cfg.max_msg_size = 2048
            await js.update_stream(cfg)
            try:
                sent = await ps[sender].send(to=to, thread="stall", type="note", body="y" * 4000)

                async def stalled(watcher=watcher, consumer=consumer) -> bool:
                    return (await _feed_state(ps[watcher], consumer)).startswith("STALLED")

                # The first readings may still see earlier items being confirmed.
                await _until(stalled, f"{consumer} to be reported as stalled", timeout=60)
            finally:
                cfg.max_msg_size = original
                await js.update_stream(cfg)

            async def recovered(watcher=watcher, consumer=consumer) -> bool:
                return (await _feed_state(ps[watcher], consumer)).startswith("ok")

            await _until(recovered, f"{consumer} to recover")
            assert sent["id"] in [m["id"] for m in await collect(ps[to], project, 1)]
    finally:
        await operator_b.close()
        await close(ps)


async def test_hub_feeds_carry_only_other_identities(topo):
    """The consumers that feed leaf a never carry items written by leaf a's own identities (that is
    what prevents loops), and leaf a feeds the hub only its own identities' items."""
    operator = Config(server=topo.urls["a"], credentials=str(topo.leaf_dirs["a"] / leaf.OPERATOR_CREDENTIALS))
    async with Peer(topo.cfg("human", "x")) as human, Peer(operator) as codex:
        down = await human.js.consumer_info(STREAM, leaf.down_consumer("leaf-a"))
        filters = down.config.filter_subjects
        assert filters and not any(".codex" in f or ".aider" in f for f in filters)
        assert any(".gemini." in f for f in filters) and any(".human." in f for f in filters)
        up = await codex.js.consumer_info(STREAM, leaf.up_consumer("leaf-a"))
        assert sorted(up.config.filter_subjects) == sorted(
            leaf.origin_filters(leaf.REPLICAS[0], ["aider", "codex"])
        )
        assert up.config.ack_policy == api.AckPolicy.FLOW_CONTROL


async def test_a_compromised_leaf_cannot_store_items_under_other_writers(topo, project):
    """Audit finding 3. Leaf a's host is compromised: it replaces its leaf with its own JetStream
    (domain leaf-a) and a feeding consumer without filters, and delivers on its OWN up subjects
    items under another writer's subject (human to claude) and a delete of claude's presence. The
    hub stores them in leaf a's ingress stream, but its filter lets only leaf a's homed writers into
    the hub's streams, so neither the hub nor leaf b ever stores them."""
    rt("stop", topo.leaf_container("a"))
    wait_for(lambda: len(leafz(topo.monitors["hub"])) == 1, "leaf a gone")
    d = topo.base / f"rogue-js-{uuid.uuid4().hex[:6]}"
    d.mkdir(mode=0o700)
    url = re.search(r'urls: \["([^"]+)"\]', (topo.leaf_dirs["a"] / leaf.LEAF_CONF).read_text()).group(1)
    pw = secrets.token_hex(16)  # throwaway
    conf = d / "rogue.conf"
    conf.write_text(
        "listen: 0.0.0.0:4222\nhttp: 0.0.0.0:8222\n"
        "jetstream { store_dir: /tmp/js, domain: leaf-a }\n"
        f'authorization {{ users = [ {{ user: "root", password: "{pw}" }} ] }}\n'
        f'leafnodes {{ remotes = [ {{ urls: ["{url}"], tls {{ cert_file: /etc/nats/tls/leaf-cert.pem, '
        "key_file: /etc/nats/tls/leaf-key.pem, ca_file: /etc/nats/tls/ca.pem } } ] }\n"
    )
    conf.chmod(0o600)
    name = f"{PREFIX}-{topo.run}-roguejs"
    net = topo.network(f"{name}-net")
    topo.start(
        name,
        net,
        [(conf, "/etc/nats/rogue.conf"), (topo.leaf_dirs["a"] / "tls", "/etc/nats/tls")],
        "/etc/nats/rogue.conf",
    )
    rt("network", "connect", topo.hubnet, name)
    wait_for(lambda: len(leafz(topo.monitors["hub"])) == 2, "the rogue leaf to connect")
    root = await nats.connect(f"nats://127.0.0.1:{port(name, 4222)}", user="root", password=pw)
    js = root.jetstream()
    ps = await peers(topo, project, "claude", "gemini")
    try:
        await ps["claude"].presence_set("working", "", project)
        before = await ps["claude"].js.get_last_msg("KV_CPEER_PRESENCE", "$KV.CPEER_PRESENCE.claude")
        for stream, subj in (
            ("CPEER_MSG", "cpeer.msg.>"),
            ("KV_CPEER_PRESENCE", "$KV.CPEER_PRESENCE.>"),
            ("KV_CPEER_CTXV", "$KV.CPEER_CTXV.>"),
        ):
            cfg = {
                "name": stream,
                "subjects": [subj],
                "first_seq": leaf.fresh_first_seq(),  # above what the hub remembers of leaf a
                "storage": "memory",
            }
            r = await root.request(f"$JS.API.STREAM.CREATE.{stream}", json.dumps(cfg).encode())
            assert b'"error"' not in r.data, r.data
            await js.add_consumer(
                stream,
                api.ConsumerConfig(
                    durable_name=leaf.up_consumer("leaf-a"),
                    deliver_subject=leaf.up_subject("leaf-a", stream),
                    deliver_policy=api.DeliverPolicy.ALL,
                    ack_policy=api.AckPolicy.FLOW_CONTROL,
                    flow_control=True,
                    idle_heartbeat=5.0,
                ),
            )
        forged = envelope.subject(project, "t", "human", "claude")
        await js.publish(forged, b'{"forged": true}', headers={"Nats-Msg-Id": uuid.uuid4().hex})
        await js.publish("$KV.CPEER_PRESENCE.claude", b"", headers={"KV-Operation": "DEL"})
        own = envelope.subject(project, "t", "codex", "claude")  # leaf a's own writer: let through
        await js.publish(own, b'{"junk": true}', headers={"Nats-Msg-Id": uuid.uuid4().hex})
        # The multi-writer context: an entry under claude's subject (refused at the hub), one under
        # leaf a's own writer (let through, and never verifies).
        ctx_forged = f"$KV.CPEER_CTXV.{project}.environment.claude"
        ctx_own = f"$KV.CPEER_CTXV.{project}.environment.codex"
        await js.publish(ctx_forged, b'{"forged": true}')
        await js.publish(ctx_own, b'{"junk": true}')
        ingress = leaf.ingress_stream("leaf-a", STREAM)

        async def delivered() -> bool:  # the attack really reached the hub
            return bool(await stream_ids(ps["claude"], ingress, forged))

        await _until(delivered, "the rogue's delivery in the ingress stream")
        presence_ingress = leaf.ingress_stream("leaf-a", "KV_CPEER_PRESENCE")

        async def presence_delivered() -> bool:
            return bool(await stream_ids(ps["claude"], presence_ingress, "$KV.CPEER_PRESENCE.claude"))

        await _until(presence_delivered, "the rogue's presence record in its ingress stream")
        await _until(lambda: _has(ps["claude"], own), "leaf a's own writer subject on the hub")
        ctx_ingress = leaf.ingress_stream("leaf-a", "KV_CPEER_CTXV")

        async def ctx_delivered() -> bool:
            return bool(await stream_ids(ps["claude"], ctx_ingress, ctx_forged))

        await _until(ctx_delivered, "the rogue's context entry in its ingress stream")

        async def ctx_own_on_hub() -> bool:
            return bool(await stream_ids(ps["claude"], "KV_CPEER_CTXV", ctx_own))

        await _until(ctx_own_on_hub, "leaf a's own context subject on the hub")

        async def ctx_own_on_b() -> bool:
            return bool(await stream_ids(ps["gemini"], "KV_CPEER_CTXV", ctx_own))

        await _until(ctx_own_on_b, "leaf a's own context subject on leaf b")
        await asyncio.sleep(2)
        for u in ("claude", "gemini"):
            assert await stream_ids(ps[u], "KV_CPEER_CTXV", ctx_forged) == [], u
        with pytest.raises(CpeerError):  # the junk under codex never verifies: no value at all
            await ps["gemini"].ctx_get(project, "environment")
        assert await stream_ids(ps["claude"], STREAM, forged) == []
        assert await stream_ids(ps["gemini"], STREAM, forged) == []
        after = await ps["claude"].js.get_last_msg("KV_CPEER_PRESENCE", "$KV.CPEER_PRESENCE.claude")
        assert after.seq == before.seq  # claude's presence untouched
        assert await ps["claude"].thread(project, "t") == []  # the junk under codex never verifies
    finally:
        await root.close()
        await close(ps)
        rt("rm", "-f", name, check=False)
        # Recover as docs/leaf-nodes.md says: a fresh data volume (its streams start above what the
        # hub now remembers of leaf a), provision, attach.
        c, d = topo.leaf_container("a"), topo.leaf_dirs["a"]
        rt("rm", "-f", c)
        topo.containers.remove(c)
        files = [(d / f, f"/etc/nats/{f}") for f in ("nats-leaf.conf", "leaf.conf")]
        topo.start(
            c,
            f"{PREFIX}-{topo.run}-net-a",
            [*files, (d / "tls", "/etc/nats/tls")],
            "/etc/nats/nats-leaf.conf",
        )
        rt("network", "connect", topo.hubnet, c)
        topo.refresh_ports("a")
        wait_for(lambda: len(leafz(topo.monitors["hub"])) == 2, "leaf a back")
        provision = ["admin", "leaf", "provision", "--leaf-dir", str(d), "--server", topo.urls["a"]]
        assert await asyncio.to_thread(cli.main, provision) == 0
        attach = [
            "--config",
            str(topo.base / "human-config.toml"),
            "admin",
            "leaf",
            "attach",
            "--hub-dir",
            str(topo.hub_dir),
        ]
        assert await asyncio.to_thread(cli.main, attach) == 0
        await wait_healthy(topo, timeout=CONVERGE_SECONDS)


async def _has(peer: Peer, subject: str) -> bool:
    return bool(await stream_ids(peer, STREAM, subject))
