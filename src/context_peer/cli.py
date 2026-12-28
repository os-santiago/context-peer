"""cpeer: command-line interface for context-peer."""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import math
import os
import random
import shlex
import shutil
import sys
import time
from collections.abc import Awaitable, Callable
from contextlib import suppress
from datetime import datetime
from pathlib import Path
from typing import Any

from . import __version__, bundle, handoff, leaf, rest, tlsinfo
from .claims import CLAIM_TTL_DEFAULT, new_instance
from .client import (
    HUMAN,
    MAX_WAIT_SECONDS,
    PRESENCE_STATUSES,
    UNTRUSTED_NOTICE,
    Peer,
    check_presence_note,
    to_json,
)
from .config import Config, default_config_path, load, write
from .envelope import MESSAGE_TYPES, VERDICTS, check_agent
from .errors import ConfigError, CpeerError, StateError
from .state import LocalState
from .tasks import ROLES
from .textsafe import neutralize, neutralize_obj


def _read_text(file: str | None, inline: str | None, what: str) -> str:
    if file and inline is not None:
        raise CpeerError(f"give either a file or an inline {what}, not both")
    if file == "-":
        return sys.stdin.read()
    if file:
        try:
            return Path(file).read_text(encoding="utf-8")
        except OSError as exc:
            raise CpeerError(f"cannot read {file}: {exc.strerror}") from None
    if inline is not None:
        return inline
    raise CpeerError(f"missing {what}: pass --file PATH (or '-' for stdin)")


def _format_message(env: dict[str, Any]) -> str:
    """Header fields are schema-validated tokens; body and refs are untrusted and are neutralised
    (control characters and ANSI escapes shown as visible escapes) and indented, so nothing a peer
    sends can render at column 0 or look like a header."""
    lines = [
        f"[{env['id']}] {env['ts']} {env['from']} -> {env['to']} {env['type']} "
        f"{env['project']}/{env['thread']}"
    ]
    if env.get("reply_to"):
        lines.append(f"  reply_to: {env['reply_to']}")
    if env.get("verdict"):  # schema-validated enum value
        lines.append(f"  verdict: {env['verdict']}")
    lines.extend("  | " + line for line in neutralize(env["body"]).split("\n"))
    for ref in env["refs"]:
        lines.append("  ref: " + neutralize(ref, multiline=False))
    return "\n".join(lines)


def _print_doc(text: str) -> None:
    text = neutralize(text)
    print(text, end="" if text.endswith("\n") else "\n")


def _print_messages(messages: list[dict[str, Any]], as_json: bool, empty: str) -> None:
    if as_json:
        print(to_json({"notice": UNTRUSTED_NOTICE, "messages": neutralize_obj(messages)}))
        return
    if not messages:
        print(empty)
        return
    print(f"# {UNTRUSTED_NOTICE}")
    for env in messages:
        print(_format_message(env))


def _warn(peer: Peer) -> None:
    for w in peer.warnings:
        print(f"warning: {w}", file=sys.stderr)


async def _with_peer(cfg: Config, fn: Callable[[Peer], Awaitable[int]]) -> int:
    async with Peer(cfg) as peer:
        _warn(peer)
        try:
            return await fn(peer)
        finally:
            if summary := peer.rejected_summary():
                print(f"warning: {summary}", file=sys.stderr)


# -- commands -------------------------------------------------------------------------


def cmd_init(args: argparse.Namespace) -> int:
    path = Path(args.config).expanduser() if args.config else default_config_path()
    overrides = {
        "server": args.server,
        "agent": args.agent,
        "credentials": args.credentials,
        "project": args.project,
        "max_thread_messages": args.max_thread_messages,
        "tls_ca": args.tls_ca,
        "tls_cert": args.tls_cert,
        "tls_key": args.tls_key,
        "trusted_keys": args.trusted_keys,
        "mesh_config": args.mesh_config,
    }
    dropped: tuple[str, ...] = ()
    if args.leaf is not None:
        # A local leaf node: plain nats:// on loopback, writes to the hub's buckets via its domain.
        if clash := [k for k in ("server", "tls_ca", "tls_cert", "tls_key") if overrides[k]]:
            raise CpeerError(f"--leaf sets the connection; do not pass {', '.join(clash)} as well")
        if env := [v for v in ("CPEER_TLS_CA", "CPEER_TLS_CERT", "CPEER_TLS_KEY") if os.environ.get(v)]:
            raise CpeerError(f"--leaf sets the connection: unset {', '.join(env)} in this environment first")
        overrides.update(server=leaf.check_local_url(args.leaf), hub_domain=leaf.HUB_DOMAIN)
        dropped = ("tls_ca", "tls_cert", "tls_key")
    elif args.server or args.bundle:
        dropped = ("hub_domain",)  # a new connection that is not a leaf: writes go to it directly
        if os.environ.get("CPEER_HUB_DOMAIN"):
            raise CpeerError(
                "CPEER_HUB_DOMAIN is set but this is a direct connection: unset it (or use --leaf)"
            )
    if args.bundle:
        clash = [
            k
            for k in ("agent", "credentials", "tls_ca", "tls_cert", "tls_key", "trusted_keys")
            if overrides[k]
        ]
        if clash:
            raise CpeerError(f"--bundle provides {', '.join(clash)}; do not pass them as well")
        bundle_path = Path(args.bundle).expanduser()
        found, warnings = bundle.read(bundle_path)
        for w in warnings:
            print(f"warning: {w}", file=sys.stderr)
        digest = found.sha256  # of the bytes parsed and installed, never a second read of the file
        print(f"bundle sha256: {digest}")
        if found.tls:
            print(f"CA sha256 fingerprint: {bundle.ca_fingerprint(found.files[bundle.CA])}")
        print(f"pinned identities: {', '.join(found.pinned)}")
        if args.bundle_sha256:
            if args.bundle_sha256.strip().lower() != digest:
                raise CpeerError("the bundle's sha256 does not match --bundle-sha256; do not install it")
            print("bundle sha256 matches --bundle-sha256")
        else:
            print(
                "warning: compare these values with the operator over a second channel before relying on "
                "this setup (or pass --bundle-sha256)",
                file=sys.stderr,
            )
        settings = bundle.settings_for(found, path.parent)
        overrides.update({k: v for k, v in settings.items() if overrides.get(k) is None and k not in dropped})
        cfg = load(path, overrides, drop_from_file=bundle.CONNECTION_SETTINGS + dropped)  # validate first
        notes: list[str] = []
        bundle.install(found, path.parent, force=args.force, report=notes)
        for note in notes:
            print(f"note: {note}", file=sys.stderr)
        role = " (observer, read-only)" if found.observer else ""
        print(f"installed the bundle for '{found.agent}'{role} in {path.parent.expanduser().absolute()}")
    elif args.force or args.bundle_sha256:
        raise CpeerError("--force and --bundle-sha256 only apply to --bundle")
    else:
        cfg = load(path, overrides, drop_from_file=dropped)
    if any(v is not None for v in overrides.values()) or not path.exists():
        cfg.require_agent()
        write(cfg, path)
        print(f"wrote {path}")
    else:
        print(f"using {path}")
    for key, value in cfg.public_dict().items():
        print(f"  {key} = {value}")
    if args.bundle:
        print(f"the bundle {args.bundle} holds your credentials: delete it once this works", file=sys.stderr)
    if args.no_connect:
        return 0

    async def run(peer: Peer) -> int:
        for name, state in (await peer.check()).items():
            print(f"ok {name}: {state}")
        print(f"connected to {cfg.server} as {cfg.agent}")
        return 0

    return asyncio.run(_with_peer(cfg, run))


def cmd_bundle(args: argparse.Namespace) -> int:
    created = bundle.create_bundle(
        args.agent,
        args.server,
        Path(args.hub_dir).expanduser(),
        output=Path(args.output).expanduser() if args.output else None,
        project=args.project,
        credentials=Path(args.credentials).expanduser() if args.credentials else None,
        tls=not args.no_tls,
        observer=args.observer,
    )
    # Both values come from the bytes written and the ca.pem bytes put in the bundle, not a re-read.
    out = created.path
    print(f"wrote {out} (mode 600). Move it to {args.agent}'s machine over a secure channel, then run there:")
    print(f"  cpeer init --bundle {out.name} --bundle-sha256 {created.sha256}")
    print(
        "Confirm these values with the agent's owner over a second channel (phone, chat), not with the file:"
    )
    print(f"  bundle sha256:         {created.sha256}")
    if created.ca_fingerprint:
        print(f"  CA sha256 fingerprint: {created.ca_fingerprint}")
    return 0


def cmd_admin(args: argparse.Namespace, cfg: Config) -> int:
    if cfg.agent != HUMAN:
        print(
            f"warning: admin commands are meant for the '{HUMAN}' identity (current: {cfg.agent}); "
            "a hub generated by gen-auth.sh will refuse them",
            file=sys.stderr,
        )

    async def run(peer: Peer) -> int:
        if args.admin_cmd == "provision":
            ack_wait = args.queue_ack_wait
            if ack_wait is not None and not 1 <= ack_wait <= 3600:
                raise CpeerError("--queue-ack-wait must be between 1 and 3600 seconds")
            for name, state in (await peer.provision(args.agents, args.queue, ack_wait)).items():
                print(f"ok {name}: {state}")
        elif args.admin_cmd == "migrate":
            for name, state in (await peer.migrate(finish=args.finish)).items():
                print(f"ok {name}: {state}")
        else:
            print(f"ok inbox-{args.agent}: {await peer.reset_inbox(args.agent)}")
        return 0

    return asyncio.run(_with_peer(cfg, run))


def cmd_leaf(args: argparse.Namespace) -> int:
    """cpeer admin leaf: leaf nodes (docs/leaf-nodes.md)."""
    if args.leaf_cmd == "create":
        output = Path(args.output).expanduser() if args.output else None
        created = leaf.create(args.name, args.user, args.hub_url, Path(args.hub_dir), output=output)
        print(f"wrote {created.path} (mode 600) for leaf {args.name} (JetStream domain {created.domain}).")
        print(f"  bundle sha256: {created.sha256}  (confirm it with the leaf host's owner out of band)")
        print("Next: restart the hub with nats-hub-leaf.conf, run 'cpeer admin leaf attach' as human, then")
        print("on the leaf host extract the bundle, start the leaf and run 'cpeer admin leaf provision'.")
        return 0
    if args.leaf_cmd == "provision":
        leaf_dir = Path(args.leaf_dir).expanduser()
        manifest = leaf.read_manifest(leaf_dir)
        given = args.server if args.server is not None else manifest.get("local_url", leaf.LOCAL_URL)
        server = leaf.check_local_url(given)
        cfg = Config(server=server, credentials=str(leaf_dir / leaf.OPERATOR_CREDENTIALS))
    else:
        cfg = load(Path(args.config).expanduser() if args.config else None)

    async def run(peer: Peer) -> int:
        if args.leaf_cmd == "status":
            domain, report = await leaf.status(peer.nc)
            print(f"JetStream domain: {domain or 'none (or not readable with this identity)'}")
            for item in report:
                print(f"{'ok' if item.ok else 'PROBLEM'} {item.stream}: {item.messages} messages")
                for what, state in item.links:
                    print(f"  {what}: {state}")
            return 0 if all(item.ok for item in report) else 1
        if args.leaf_cmd == "provision":
            result = await leaf.provision(peer, manifest)
        else:
            result = await leaf.attach(
                peer,
                Path(args.hub_dir).expanduser().absolute(),
                new_hub=args.new_hub,
                clients_upgraded=args.clients_upgraded,
            )
        for name, state in result.items():
            print(f"ok {name}: {state}")
        return 0

    return asyncio.run(_with_peer(cfg, run))


def cmd_config(args: argparse.Namespace, cfg: Config) -> int:
    print(f"# source: {cfg.source}")
    print(cfg.to_toml(), end="")
    for key, what in (("tls_ca", "CA"), ("tls_cert", "client certificate")):
        if path := getattr(cfg, key):
            try:
                certs = tlsinfo.read_certs(path, what)
            except CpeerError as exc:
                print(f"# {key}: {exc}")
                continue
            for info in certs if key == "tls_ca" else certs[:1]:
                print(f"# {key}: {what} {info.describe()}")
    return 0


def cmd_send(args: argparse.Namespace, cfg: Config) -> int:
    if args.verdict and args.type != "review-result":
        raise CpeerError("--verdict only applies to --type review-result")
    body = _read_text(args.file, args.body, "message body").strip()

    async def run(peer: Peer) -> int:
        env = await peer.send(
            to=args.to,
            thread=args.thread,
            type=args.type,
            body=body,
            refs=args.ref,
            reply_to=args.reply_to,
            project=args.project,
            verdict=args.verdict,
        )
        print(to_json(env) if args.json else f"sent {env['id']} to {env['project']}/{env['thread']}")
        return 0

    return asyncio.run(_with_peer(cfg, run))


def cmd_inbox(args: argparse.Namespace, cfg: Config) -> int:
    if args.wait < 0 or args.wait > MAX_WAIT_SECONDS:
        raise CpeerError(f"--wait must be between 0 and {MAX_WAIT_SECONDS} seconds")

    async def run(peer: Peer) -> int:
        messages = await peer.inbox(wait=args.wait, limit=args.limit)
        _print_messages(messages, args.json, "no unread messages")
        if peer.more_pending:
            print("warning: more deliveries are pending; run 'cpeer inbox' again", file=sys.stderr)
        return 0

    return asyncio.run(_with_peer(cfg, run))


LISTEN_BACKOFF_MAX = 60.0
EXEC_TIMEOUT_SECONDS = 300
EXEC_SPAWN_TIMEOUT = 5


class _ListenTimeout(Exception):
    pass


def _notify(notify_send: str, env: dict[str, Any]) -> None:
    """Desktop notification. Title fields are schema-validated tokens; the body is neutralised,
    shortened and markup-escaped, and passed as one argv item after '--' (no shell)."""
    import subprocess

    body = neutralize(env["body"], multiline=False)[:200]
    body = body.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    title = f"cpeer: {env['from']} {env['type']} ({env['project']}/{env['thread']})"
    try:
        subprocess.run(  # noqa: S603 - fixed program, argv list, no shell
            [notify_send, "--app-name=cpeer", "--", title, body], timeout=10, check=False, capture_output=True
        )
    except (OSError, subprocess.SubprocessError) as exc:
        print(f"warning: notify-send failed: {type(exc).__name__}", file=sys.stderr)


async def _exec(
    argv: list[str],
    env: dict[str, Any],
    timeout: float,
    state: LocalState,
    owner: str,
    output: bytearray | None = None,
    child: rest.Child | None = None,
) -> int | None:
    """Run the handler with the verified message as JSON on stdin. Message content never reaches
    argv, the environment or a shell."""
    payload = json.dumps({"notice": UNTRUSTED_NOTICE, "message": env}, ensure_ascii=False).encode() + b"\n"
    proc = None
    try:
        with state.exec_launch(env["id"], owner, timeout) as current:
            if not current:
                return None
            async with asyncio.timeout(EXEC_SPAWN_TIMEOUT):
                pipes = (
                    dict(
                        stdout=asyncio.subprocess.PIPE,
                        stderr=asyncio.subprocess.STDOUT,
                        start_new_session=True,
                    )
                    if output is not None
                    else {}
                )
                proc = await asyncio.create_subprocess_exec(*argv, stdin=asyncio.subprocess.PIPE, **pipes)
                if child is not None:
                    child.proc = proc
    except (OSError, TimeoutError, StateError) as exc:
        # Committing the launch transaction can fail after the child starts.
        if proc is not None:
            if output is not None:
                reader = asyncio.create_task(rest.capture(proc.stdout, output))
                await rest.finish_group(proc, reader, child)
            else:
                with suppress(ProcessLookupError):
                    proc.kill()
                await proc.wait()
        print(f"warning: --exec spawn failed for {env['id']}: {type(exc).__name__}", file=sys.stderr)
        return -1
    try:
        if output is None:
            async with asyncio.timeout(timeout):
                await proc.communicate(payload)
        else:
            reader = asyncio.create_task(rest.capture(proc.stdout, output))
            feeder = asyncio.create_task(rest.feed(proc, payload))
            try:
                async with asyncio.timeout(timeout):
                    await rest.leader_exit(proc)
            finally:
                feeder.cancel()
                await rest.finish_group(proc, reader, child)
    except (TimeoutError, asyncio.CancelledError) as exc:
        if output is None:
            with suppress(ProcessLookupError):
                proc.kill()
            await proc.wait()
        if isinstance(exc, asyncio.CancelledError):
            raise
        print(f"warning: --exec handler timed out after {timeout:.0f}s for {env['id']}", file=sys.stderr)
        return -1
    return proc.returncode or 0


def cmd_listen(args: argparse.Namespace, cfg: Config) -> int:
    """Block on this agent's inbox and react the moment a verified message arrives."""
    argv = shlex.split(args.exec) if args.exec else None
    if argv is not None and (not argv or shutil.which(argv[0]) is None):
        raise CpeerError(f"--exec: command not found: {argv[0] if argv else '(empty)'}")
    if argv and (not math.isfinite(args.exec_timeout) or args.exec_timeout <= 0):
        raise CpeerError("--exec-timeout must be finite and positive")
    instance = new_instance() if argv else None
    notify_send = shutil.which("notify-send") if args.notify else None
    if args.notify and notify_send is None:
        print("warning: notify-send not found; --notify is ignored", file=sys.stderr)
    if args.timeout is not None and not args.once:
        raise CpeerError("--timeout only applies to --once")
    deadline = time.monotonic() + args.timeout if args.timeout is not None else None

    async def handle(peer: Peer, batch: list[dict[str, Any]]) -> None:
        if not argv:
            if args.json:
                for env in neutralize_obj(batch):
                    print(json.dumps(env, ensure_ascii=False), flush=True)
            else:
                _print_messages(batch, False, "")
                sys.stdout.flush()
        for env in batch:
            if argv:
                assert peer.state is not None
                if rest.current(peer):
                    return
                owner = peer.state.claim_exec(env["id"], args.exec_timeout)
                if not owner:
                    continue
                print(f"listener {instance} executing {env['id']}", file=sys.stderr, flush=True)
            if notify_send:
                await asyncio.to_thread(_notify, notify_send, env)
            if argv:
                if not peer.state.renew_exec(env["id"], owner, args.exec_timeout):
                    continue
                with rest.probe(peer) as ready:
                    if not ready:
                        peer.state.release_exec(env["id"], owner, unstarted=True)
                        return
                    work = dict(thread=env["thread"], started=rest.iso(rest.now()), project=env["project"])
                    await rest.publish(peer, "working", **work)
                    output = bytearray()
                    if rest.current(peer):
                        peer.state.release_exec(env["id"], owner, unstarted=True)
                        return
                    async with rest.guard_child(peer, env, owner) as child, rest.refresh_work(peer, work):
                        code = await _exec(argv, env, args.exec_timeout, peer.state, owner, output, child)
                    if code is None:
                        await rest.publish(peer)
                        continue
                    outcome, until = rest.classify(cfg, code, output)
                    rest.update(peer, outcome, until, probe=ready)
                    if outcome == "usage-limit":
                        peer.state.release_exec(env["id"], owner)
                    elif code == 0:
                        if not peer.state.complete_exec(env["id"], owner, args.ack):
                            print(f"warning: lost lease for {env['id']}; completion ignored", file=sys.stderr)
                    else:
                        print(
                            f"warning: --exec handler exited {code} for {env['id']}; not acked",
                            file=sys.stderr,
                        )
                    await rest.publish(peer)
            elif args.ack:
                await peer.ack(env["id"])
            else:
                peer.mark_notified([env])

    async def session(peer: Peer) -> int:
        print(f"listening as {cfg.agent} on {cfg.server}", file=sys.stderr, flush=True)
        stream = peer.listen(executing=bool(argv))
        while True:
            remaining = None if deadline is None else deadline - time.monotonic()
            if remaining is not None and remaining <= 0:
                raise _ListenTimeout
            try:
                batch = await asyncio.wait_for(anext(stream), timeout=remaining)
            except TimeoutError:
                raise _ListenTimeout from None
            await handle(peer, batch)
            if args.once:
                await stream.aclose()
                return 0

    try:
        return _run_reconnecting(cfg, session, deadline)
    except _ListenTimeout:
        print("no message before --timeout", file=sys.stderr)
        return 3


def _run_reconnecting(
    cfg: Config, session: Callable[[Peer], Awaitable[int]], deadline: float | None = None
) -> int:
    """Run ``session`` on a fresh connection, reconnecting with jittered exponential backoff when
    the hub fails. The backoff starts over only after a session pulled successfully at least once,
    so a failure right after connecting (each attempt a bcrypt login on the hub) keeps backing off.
    A wrong setup (ConfigError) is never retried. Raises _ListenTimeout once ``deadline`` (a
    time.monotonic() value) would pass while waiting."""
    delay = 1.0
    peers: list[Peer] = []

    async def attempt() -> int:
        async def tracked(peer: Peer) -> int:
            # The session bounds its own wait. Do not interrupt a running handler.
            setup.reschedule(None)
            peers.append(peer)
            return await session(peer)

        remaining = None if deadline is None else deadline - time.monotonic()
        if remaining is not None and remaining <= 0:
            raise _ListenTimeout
        try:
            async with asyncio.timeout(remaining) as setup:
                return await _with_peer(cfg, tracked)
        except TimeoutError:
            if setup.expired():
                raise _ListenTimeout from None
            raise

    while True:
        peers.clear()
        try:
            return asyncio.run(attempt())
        except ConfigError:
            raise  # wrong setup: retrying will not help
        except CpeerError as exc:
            if peers and getattr(peers[0], "unsafe_pid", None) is not None:
                return 1
            if peers and peers[0].pulls_ok:
                delay = 1.0  # the connection worked: start the backoff again
            wait = min(delay, LISTEN_BACKOFF_MAX) * random.uniform(0.8, 1.2)  # noqa: S311 - jitter
            if deadline is not None and time.monotonic() + wait >= deadline:
                raise _ListenTimeout from None
            print(f"warning: {exc}; reconnecting in {wait:.1f}s", file=sys.stderr, flush=True)
            time.sleep(wait)
            delay = min(delay * 2, LISTEN_BACKOFF_MAX)


def cmd_worker(args: argparse.Namespace, cfg: Config) -> int:
    """Take tasks of one (project, role) from the shared work queue, one at a time."""
    import signal

    from . import tasks, work, worker

    project = tasks.check_project(cfg.resolve_project(args.project))
    tasks.check_role(args.role)
    argv = shlex.split(args.exec)
    if not argv or shutil.which(argv[0]) is None:
        raise CpeerError(f"--exec: command not found: {argv[0] if argv else '(empty)'}")
    pinned = work.resolve_repo(cfg.issue_repos, project, args.repo)
    if not pinned:
        raise ConfigError(
            f"no repository is pinned for project {project}: run 'cpeer issue pin OWNER/REPO --project "
            f"{project}' or pass --repo OWNER/REPO"
        )
    for name in args.submitter:
        check_agent(name, "submitter")
    for name in args.peer_worker:
        check_agent(name, "worker")
    if args.exec_timeout <= 0:
        raise CpeerError("--exec-timeout must be positive")
    if args.workdir and not Path(args.workdir).expanduser().is_dir():
        raise CpeerError(f"--workdir {args.workdir} is not a directory")
    opts = worker.WorkerOptions(
        project=project,
        role=args.role,
        argv=argv,
        pinned=pinned,
        submitters={HUMAN, *args.submitter},
        workers={cfg.agent, *args.peer_worker},
        env=worker.build_env(args.env),
        cwd=str(Path(args.workdir).expanduser()) if args.workdir else None,
        permanent_exit=set(args.permanent_exit),
        exec_timeout=args.exec_timeout,
        once=args.once,
        exec_user=worker.resolve_exec_user(args.exec_user) if args.exec_user else None,
    )
    if opts.exec_user is None and Path(argv[0]).name != "bwrap":
        print(
            "cpeer worker: warning: --exec runs as this user and can read this identity's credentials "
            "and state; run it in a sandbox that hides them, such as bwrap, or under --exec-user "
            "(README, 'Isolating "
            "the command')",
            file=sys.stderr,
        )
    instance = new_instance()
    stopping = [False]

    async def session(peer: Peer) -> int:
        stop = asyncio.Event()
        loop = asyncio.get_running_loop()

        def on_signal() -> None:
            stopping[0] = True
            stop.set()

        for sig in (signal.SIGTERM, signal.SIGINT):
            loop.add_signal_handler(sig, on_signal)
        if stopping[0]:
            return 0
        return await worker.Worker(peer, opts, instance, stop).run()

    return _run_reconnecting(cfg, session)


def _issue_url(value: str, repo: str | None) -> str:
    """An issue URL from a URL or a bare number of the pinned repository."""
    value = value.strip()
    if value.isdigit():
        if not repo:
            raise ConfigError("a bare issue number needs a pinned repository (cpeer issue pin) or --repo")
        return f"https://github.com/{repo}/issues/{int(value)}"
    return value


def _exit_code(value: str) -> int:
    code = int(value)
    if not 1 <= code <= 255:
        raise argparse.ArgumentTypeError("must be between 1 and 255")
    return code


def _positive_int(value: str) -> int:
    n = int(value)
    if n < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return n


def cmd_task(args: argparse.Namespace, cfg: Config) -> int:
    from . import tasks, work

    if args.task_cmd == "submit":
        project = tasks.check_project(cfg.resolve_project(args.project))
        tasks.check_role(args.role)
        repo = work.resolve_repo(cfg.issue_repos, project, args.repo)
        issue = _issue_url(args.issue, repo)
        work.issue_in_repo(issue, repo)
        note = _read_text(args.file, args.note, "note") if (args.file or args.note is not None) else ""

        async def submit(peer: Peer) -> int:
            task = await tasks.submit(
                peer, project=project, role=args.role, issue=issue, note=note, repo=repo
            )
            if args.json:
                print(to_json(task))
            else:
                print(f"queued {args.role} task {task['id']} for {issue} (stream sequence {task['seq']})")
            return 0

        return asyncio.run(_with_peer(cfg, submit))
    if args.task_cmd == "next":
        project = tasks.check_project(cfg.resolve_project(args.project))
        role = tasks.check_role(args.role or cfg.task_role or "")
        for name in args.submitter:
            check_agent(name, "submitter")

        async def nxt(peer: Peer) -> int:
            found = await tasks.next_tasks(peer, project, role, set(args.submitter))
            if args.json:
                print(to_json({"notice": UNTRUSTED_NOTICE, **neutralize_obj(found)}))
                return 0
            if found["next"] is None:
                print(
                    f"no open {role} task in {project} "
                    f"({found['claimed']} claimed, {found['unverified']} unverified)"
                )
                if not found["pinned_repo"]:
                    print(
                        f"note: no repository is pinned for {project}: "
                        "tasks cannot be verified (cpeer issue pin)"
                    )
                return 0
            print(f"# {UNTRUSTED_NOTICE}")
            for t in found["open"]:
                note = f" - {neutralize(t['note'], multiline=False)[:120]}" if t["note"] else ""
                print(
                    f"#{t['seq']} {neutralize(t['issue'], multiline=False)} "
                    f"from {t['from']} at {t['ts']}{note}"
                )
            print(
                f"next: {neutralize(found['next']['issue'], multiline=False)}; "
                f"take it with: {found['take_with']}"
            )
            return 0

        return asyncio.run(_with_peer(cfg, nxt))
    project = tasks.check_project(args.project) if args.project else None

    async def show(peer: Peer) -> int:
        if args.task_cmd == "status":
            state = await tasks.status(peer, project)
            if args.json:
                print(to_json(neutralize_obj(state)))
                return 0
            if not state["queues"]:
                print("no work queues" + (f" for {project}" if project else ""))
            else:
                print(
                    f"{'PROJECT':<20} {'ROLE':<10} {'QUEUED':>6} {'IN-FLIGHT':>9} {'REDELIVERED':>11} "
                    f"{'WAITING':>7} {'DLQ':>5}"
                )
                for q in state["queues"]:

                    def n(v: Any) -> str:
                        return "-" if v is None else str(v)

                    print(
                        f"{q['project']:<20} {q['role']:<10} {n(q['pending']):>6} {n(q['in_flight']):>9} "
                        f"{n(q['redelivered']):>11} {n(q['waiting_workers']):>7} {q['dead_letters']:>5}"
                    )
            if state["advisories"]:
                print(
                    f"{state['advisories']} max-deliveries advisory(ies) in {tasks.DLQ_STREAM}: "
                    "cpeer task dlq"
                )
            for c in state["working"]:
                inst = neutralize(c["instance"] or "-", multiline=False)
                print(
                    f"working: {c['project']}#{c['issue']} {c['holder']} ({inst}) "
                    f"task {c['task']} for {_age(c['age_seconds'])}"
                )
            if state["working_unread_keys"]:
                print(
                    f"warning: {state['working_unread_keys']} claim keys were not read (flooded bucket?); "
                    "the working list may be partial",
                    file=sys.stderr,
                )
            return 0
        for name in args.submitter:
            check_agent(name, "submitter")
        submitters = {HUMAN, *args.submitter} if args.submitter else None
        entries = await tasks.dlq_entries(peer, project, args.limit, submitters)
        if args.json:
            print(to_json({"notice": UNTRUSTED_NOTICE, "dead_letters": neutralize_obj(entries)}))
            return 0
        if not entries:
            print("no dead-lettered tasks" + (f" for {project}" if project else ""))
        for e in entries:
            print(
                f"#{e['seq']} {e['ts'] or '-'} {e['project']}/{e['role']} by {e['by']} "
                f"attempts {e['attempts']}: {neutralize(e['reason'], multiline=False)}"
            )
            if e["task"]:
                t = e["task"]
                print(
                    f"  task {neutralize(str(t.get('id')), multiline=False)} from {e['task_from']}: "
                    f"{neutralize(str(t.get('issue')), multiline=False)}"
                )
            elif e["preview"] is not None:
                text = neutralize(e["preview"], multiline=False)
                print(f"  unverified content ({e['sha256'][:16]}...): {text}")
        return 0

    return asyncio.run(_with_peer(cfg, show))


def _age(seconds: int) -> str:
    from .claims import age_text

    return age_text(seconds)


def cmd_ack(args: argparse.Namespace, cfg: Config) -> int:
    async def run(peer: Peer) -> int:
        status = 0
        for msg_id in args.ids:
            if await peer.ack(msg_id):
                print(f"read {msg_id}")
            else:
                print(f"not unread: {msg_id}", file=sys.stderr)
                status = 1
        return status

    return asyncio.run(_with_peer(cfg, run))


def cmd_thread(args: argparse.Namespace, cfg: Config) -> int:
    async def run(peer: Peer) -> int:
        messages = await peer.thread(args.project, args.thread)
        _print_messages(messages, args.json, "thread is empty")
        return 0

    return asyncio.run(_with_peer(cfg, run))


def cmd_ctx(args: argparse.Namespace, cfg: Config) -> int:
    async def run(peer: Peer) -> int:
        if args.ctx_cmd == "get":
            value, rev = await peer.ctx_get(args.project, args.key)
            print(f"# revision: {rev}", file=sys.stderr)
            _print_doc(value)
        else:
            value = _read_text(args.file, args.value, "value")
            rev = await peer.ctx_put(args.project, args.key, value, args.expected_revision)
            print(f"stored {args.project}.{args.key} revision {rev}")
        return 0

    return asyncio.run(_with_peer(cfg, run))


def cmd_handoff(args: argparse.Namespace, cfg: Config) -> int:
    if args.handoff_cmd == "template":
        print(handoff.TEMPLATE, end="")
        return 0
    if args.handoff_cmd == "write":
        text = _read_text(args.file, None, "handoff")
        handoff.validate(text)  # fail fast before connecting

    async def run(peer: Peer) -> int:
        if args.handoff_cmd == "write":
            key = await peer.handoff_write(args.project, text)
            print(f"stored {key}")
        else:
            if args.handoff_cmd == "get":
                key, value = args.key, await peer.handoff_get(args.key)
            else:
                key, value = await peer.handoff_latest(args.project)
            print(f"# {key}", file=sys.stderr)
            print(f"# {UNTRUSTED_NOTICE}", file=sys.stderr)
            _print_doc(value)
        return 0

    return asyncio.run(_with_peer(cfg, run))


def cmd_decision(args: argparse.Namespace, cfg: Config) -> int:
    if args.decision_cmd == "list":

        async def show(peer: Peer) -> int:
            entries = await peer.decision_list(args.project)
            if args.json:
                print(to_json({"notice": UNTRUSTED_NOTICE, "decisions": neutralize_obj(entries)}))
                return 0
            if not entries:
                print("no verified decisions")
            for e in entries:
                print(f"{e['key']}  ({e['author']}, {e['ts']})")
                for line in neutralize(e["text"]).split("\n"):
                    print("  | " + line)
            return 0

        return asyncio.run(_with_peer(cfg, show))
    text = _read_text(args.file, args.text, "decision text")

    async def run(peer: Peer) -> int:
        key = await peer.decision_add(args.project, args.slug, text)
        print(f"stored {key}")
        return 0

    return asyncio.run(_with_peer(cfg, run))


def cmd_rest(args: argparse.Namespace, cfg: Config) -> int:
    until = None
    if not args.clear:
        try:
            until = datetime.fromisoformat(args.until)
            if not until.tzinfo or until <= rest.now():
                raise ValueError
            rest.iso(until)
        except (ValueError, OverflowError):
            raise CpeerError("--until needs a future ISO timestamp with timezone") from None

    async def run(peer):
        peer._require_writer("set rest")
        peer._require_signer()
        rest.update(peer, "clear" if args.clear else args.reason, until)
        info = rest.current(peer)
        await peer.presence_set("resting" if info else "idle", **info)
        return 0

    return asyncio.run(_with_peer(cfg, run))


def cmd_presence(args: argparse.Namespace, cfg: Config) -> int:
    async def run(peer: Peer) -> int:
        if args.presence_cmd == "set":
            entry = await peer.presence_set(args.status, args.note or "", args.project)
            print(f"presence {entry['agent']}: {entry['status']}")
            return 0
        entries = await peer.presence_list()
        if args.json:
            print(to_json({"presence": neutralize_obj(entries)}))
        elif not entries:
            print("no agent reported presence in the last 15 minutes")
        else:
            for e in entries:
                note = f" - {neutralize(e['note'], multiline=False)}" if e.get("note") else ""
                if e.get("until"):
                    note += f" until {e['until']} ({e['reason']})"
                if e.get("started"):
                    note += f" {e['thread']} since {e['started']}"
                print(f"{e['agent']:<16} {e['status']:<15} {e.get('project') or '-':<20} {e['ts']}{note}")
        return 0

    return asyncio.run(_with_peer(cfg, run))


ISSUE_ACTIONS = {
    # action: (message type, presence status, default note)
    "claim": ("claim", "working", "claimed"),
    "review": ("review-request", "waiting-review", "review requested"),
    "review-result": ("review-result", None, "review"),  # the reviewer's presence is left alone
    "release": ("release", "idle", "released"),
}


BODY_MAX = 4000  # envelope.schema.json body maxLength
STEAL_PREFIX_MAX = len("claim stolen from  by the operator: ") + 128  # identities are at most 128 chars


def cmd_issue(args: argparse.Namespace, cfg: Config) -> int:
    """Issue-driven coordination: deterministic wrappers around send and presence."""
    from . import work  # imported here: keeps this command's dependency local

    if args.issue_cmd == "claims":
        return _issue_claims(args, cfg)
    project = cfg.resolve_project(args.project)
    if args.issue_cmd == "pin":
        return _issue_pin(args, cfg, project)
    repo = work.resolve_repo(cfg.issue_repos, project, args.repo)
    thread = work.thread_for(project, args.issue, repo)
    if args.issue_cmd == "thread":
        print(thread)
        return 0
    msg_type, status, default = ISSUE_ACTIONS[args.issue_cmd]
    refs = [args.issue.strip()]
    about_pr = args.issue_cmd in ("review", "review-result")
    if about_pr:
        work.pr_in_repo(args.pr, repo)
        refs.insert(0, args.pr.strip())
    verdict = getattr(args, "verdict", None)
    if verdict:
        default = f"{default} {verdict}"
    subject = refs[0] if about_pr else args.issue.strip()
    body = (args.note or "").strip() or f"{default}: {subject}"  # a blank note gets the default
    skip_presence = status is None or args.no_presence
    # Validate everything before sending, so a bad note cannot leave a message without its presence.
    note = None if skip_presence else check_presence_note(work.presence_note(thread, args.note, default))

    if args.issue_cmd in ("claim", "release"):
        # Checked before anything is written: the claim note is stored in the claims bucket first.
        from . import secret_guard, textsafe
        from .envelope import recipient_token

        if args.to != "*":
            recipient_token(args.to)
        textsafe.check(body, "message body", multiline=True)
        secret_guard.ensure_clean(body, "message")
        # The announcement must fit even with the steal prefix, or the claim would change unannounced.
        if len(body) + (STEAL_PREFIX_MAX if getattr(args, "steal", False) else 0) > BODY_MAX:
            raise CpeerError(f"--note is too long for the announcement (at most {BODY_MAX} characters)")
    steal = getattr(args, "steal", False)
    if steal and cfg.agent != HUMAN:
        raise CpeerError(f"only the operator ('{HUMAN}') may steal a claim")
    _, _, number = work.parse_issue(args.issue)

    async def run(peer: Peer) -> int:
        nonlocal body
        from .claims import Claims, ClaimsUnavailable

        if args.issue_cmd in ("claim", "release"):
            claims = Claims(peer)
            try:
                if args.issue_cmd == "claim":
                    held = await claims.claim(
                        project, number, ttl=args.ttl, note=args.note or "", steal=steal
                    )
                    left = _age(held["expires_in_seconds"])
                    print(f"claimed {held['key']} (expires in {left} unless renewed)")
                    if held["stolen_from"]:
                        body = f"claim stolen from {held['stolen_from']} by the operator: {body}"
                elif await claims.release(project, number, note=args.note or ""):
                    print(f"released the claim on {project}.{number}")
                else:
                    print(f"note: {project}.{number} had no live claim of yours", file=sys.stderr)
            except ClaimsUnavailable as exc:
                print(f"warning: {exc}; the {args.issue_cmd} is only announced, not atomic", file=sys.stderr)
        extra = {"reply_to": getattr(args, "reply_to", None), "verdict": verdict}
        extra = {k: v for k, v in extra.items() if v is not None}  # review-result only
        env = await peer.send(
            to=args.to, thread=thread, type=msg_type, body=body, refs=refs, project=project, **extra
        )
        print(f"sent {msg_type} {env['id']} to {project}/{thread}" + (f" ({verdict})" if verdict else ""))
        if not skip_presence:
            await peer.presence_set(status, note, project)
            print(f"presence {status}")
        return 0

    return asyncio.run(_with_peer(cfg, run))


def _issue_claims(args: argparse.Namespace, cfg: Config) -> int:
    """Live verified claims (read-only: observers too)."""
    from .claims import Claims
    from .envelope import check_token

    project = check_token(args.project, "project") if args.project else None

    async def run(peer: Peer) -> int:
        claims = Claims(peer)
        live = await claims.list_live(project)
        if claims.truncated:
            print(f"warning: {claims.truncated} claim keys were not read (flooded bucket?)", file=sys.stderr)
        if args.json:
            print(to_json({"claims": neutralize_obj(live), "unread_keys": claims.truncated}))
            return 0
        if not live:
            print("no live claims" + (f" in {project}" if project else ""))
        for c in live:
            inst = f" ({neutralize(c['instance'], multiline=False)})" if c["instance"] else ""
            task = f" task {c['task']}" if c["task"] else ""
            stolen = f" stolen from {c['stolen_from']}" if c["stolen_from"] else ""
            note = f" - {neutralize(c['note'], multiline=False)}" if c["note"] else ""
            print(
                f"{c['project']}#{c['issue']:<8} {c['holder']}{inst} for {_age(c['age_seconds'])}, "
                f"expires in {_age(c['expires_in_seconds'])}{task}{stolen}{note}"
            )
        return 0

    return asyncio.run(_with_peer(cfg, run))


def _issue_pin(args: argparse.Namespace, cfg: Config, project: str) -> int:
    """Show or set the repository a project follows. Writes only the config file's own settings."""
    import tomllib

    from . import work
    from .config import _coerce

    if args.repo_pin is None:
        pins = cfg.issue_repos or {}
        for proj, repo in sorted(pins.items()):
            print(f"{proj} = {repo}")
        if not pins:
            print("no repositories pinned")
        return 0
    repo = work.check_repo(args.repo_pin, "OWNER/REPO")
    path = Path(args.config).expanduser() if args.config else default_config_path()
    values: dict[str, Any] = {}
    if path.is_file():
        try:
            values = _coerce(tomllib.loads(path.read_text("utf-8")), str(path))
        except tomllib.TOMLDecodeError as exc:
            raise CpeerError(f"{path}: invalid TOML: {exc}") from None
    pins = dict(values.get("issue_repos") or {})
    current = pins.get(project)
    if current and current.lower() != repo.lower() and not args.replace:
        raise CpeerError(f"project {project} is pinned to {current}; pass --replace to change it")
    pins[project] = repo
    values["issue_repos"] = pins
    write(Config(**values), path)
    print(f"pinned {project} to {repo} in {path}. Every agent of this project must pin the same repository.")
    return 0


def cmd_mcp(args: argparse.Namespace, cfg: Config) -> int:
    from .mcp_server import serve

    serve(cfg)
    return 0


def cmd_mesh(args: argparse.Namespace, cfg: Config) -> int:
    from . import mesh

    async def run() -> int:
        node = mesh.from_config(cfg)
        try:
            if args.mesh_cmd == "listen":
                host, port = await node.start()
                print(f"mesh node {node.identity} listening on {host}:{port}", flush=True)
                await asyncio.Event().wait()
            if args.mesh_cmd == "send":
                env = await node.send(
                    to=args.to,
                    thread=args.thread,
                    type=args.type,
                    body=args.body,
                    refs=args.ref,
                    reply_to=args.reply_to,
                    project=args.project,
                )
                print(f"sent {env['id']} to {env['to']} on {env['project']}")
            elif args.mesh_cmd == "inbox":
                messages = node.inbox(args.limit)
                _print_messages(messages, args.json, "no unread mesh messages")
                if args.ack:
                    print(f"acknowledged {args.ack}" if node.ack(args.ack) else f"not pending {args.ack}")
            elif args.mesh_cmd == "context":
                print(to_json({"project": node.project, "context": node.context()}))
            elif args.mesh_cmd == "context-put":
                try:
                    value = json.loads(args.value)
                except json.JSONDecodeError:
                    raise CpeerError("--value must be valid JSON") from None
                print(to_json(await node.put_context(to=args.to, key=args.key, value=value)))
            elif args.mesh_cmd == "sync-context":
                print(f"synced {await node.sync_context(args.to)} context record(s) to {args.to}")
            elif args.mesh_cmd == "retry":
                print(to_json(await node.retry_outbox()))
            elif args.mesh_cmd == "outbox":
                print(to_json({"messages": node.outbox()}))
            return 0
        finally:
            if summary := node.rejected_summary():
                print(f"warning: {summary}", file=sys.stderr)
            if node.handler_failures:
                print(
                    f"warning: {node.handler_failures} mesh listener handler(s) failed locally; "
                    "inspect local state before retrying",
                    file=sys.stderr,
                )
            await node.close()

    return asyncio.run(run())


# -- onboarding gateway (docs/onboarding.md) ------------------------------------------------------


def _hub_dir(args: argparse.Namespace) -> Path:
    return Path(args.hub_dir).expanduser().absolute()


def cmd_invite(args: argparse.Namespace) -> int:
    """cpeer admin invite / invites / enrollments: local to the hub directory, no connection."""
    from . import enrollment, invites

    hub_dir = _hub_dir(args)
    store = invites.InviteStore(hub_dir)
    if args.admin_cmd == "invite":
        ca_pem = enrollment.ca_certificate(hub_dir)
        token, record = store.create(
            args.agent,
            args.role,
            args.project,
            invites.parse_ttl(args.ttl),
            bundle.ca_fingerprint(ca_pem),
            enrollment.existing_identities(hub_dir),
            repo=args.repo,
        )
        text = token.encode()
        expires = datetime.fromtimestamp(record["expires"]).astimezone().isoformat(timespec="seconds")
        if args.output:
            out = Path(args.output).expanduser()
            try:
                fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            except FileExistsError:
                raise CpeerError(f"{out} already exists; move it away first") from None
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(text + "\n")
            print(f"wrote the invite to {out} (mode 600)", file=sys.stderr)
        else:
            print(text)
        print(
            f"invite {record['id']} for '{args.agent}' ({args.role} of {args.project}), single use, "
            f"expires {expires}. It is shown once: hand it to the agent's owner over a private channel.",
            file=sys.stderr,
        )
        print(
            f"On the agent's machine: cpeer onboard {args.url or 'https://HUB:4223'} --invite TOKEN",
            file=sys.stderr,
        )
        return 0
    if args.admin_cmd == "invites":
        if args.invites_cmd == "revoke":
            rec = store.revoke(args.invite_id)
            print(f"revoked invite {rec['id']} for '{rec['agent']}'")
            return 0
        rows = store.list()
        if args.json:
            print(to_json(rows))
            return 0
        if not rows:
            print("no invites")
        for r in rows:
            expires = datetime.fromtimestamp(r["expires"]).astimezone().isoformat(timespec="seconds")
            print(f"{r['id']} {r['status']:<8} {r['agent']} {r['role']} {r['project']} expires {expires}")
        return 0
    # enrollments
    if args.enrollments_cmd == "revoke":
        check_agent(args.agent)
        with store.locked():
            if not enrollment.remove(hub_dir, args.agent):
                raise CpeerError(f"'{args.agent}' was not enrolled through the gateway (nothing changed)")
            store.record({"event": "revoked", "ts": int(time.time()), "agent": args.agent})
        print(f"revoked '{args.agent}': hub user, pinned key and work-queue grant removed")
        if args.reload_command:
            from .gateway import command_reload, parse_reload_command

            command_reload(parse_reload_command(args.reload_command))()
            print("the hub reloaded its users")
        else:
            print(
                "reload the hub now (e.g. podman kill --signal HUP cpeer-hub) so the user is gone",
                file=sys.stderr,
            )
        print(
            "Its certificate stays valid for TLS until it expires but logs in as nobody. Hand the updated "
            "trusted_keys.toml to the other agents, and delete its inbox as human if you wish.",
            file=sys.stderr,
        )
        return 0
    entries = store.ledger()
    if args.json:
        print(to_json(entries))
        return 0
    if not entries:
        print("no enrollments")
    for e in entries:
        when = datetime.fromtimestamp(e.get("ts", 0)).astimezone().isoformat(timespec="seconds")
        if e.get("event") == "enrollment":
            print(
                f"{when} enrolled {e['agent']} {e['role']} {e['project']} invite {e['invite']} "
                f"cert {e['cert_serial']} from {e.get('source', '-')}"
            )
        elif e.get("event") == "revoked":
            print(f"{when} revoked  {e['agent']}")
        else:
            print(
                f"{when} {e.get('event')} invite {e.get('invite') or '-'} "
                f"from {e.get('source', '-')}: {e.get('reason')}"
            )
    return 0


def cmd_enrollments_provision(args: argparse.Namespace, cfg: Config) -> int:
    """cpeer admin enrollments provision: as human, the inboxes of enrolled agents (the gateway's
    own identity may not create consumers)."""
    from . import enrollment, invites

    hub_dir = _hub_dir(args)
    when: dict[str, float] = {}
    for e in invites.InviteStore(hub_dir).ledger():
        if e.get("event") == "enrollment" and e.get("role") != "observer":
            when[e["agent"]] = float(e.get("ts", 0))
    agents: dict[str, float] = {}
    for path in sorted((hub_dir / enrollment.ENROLLED_DIR).glob("*.toml")):
        identity = enrollment.read_identity(hub_dir, path.stem)
        if identity is not None and identity.kind == "agent":
            agents[identity.name] = when.get(identity.name, path.stat().st_mtime)
    if not agents:
        print("no enrolled agents")
        return 0

    async def run() -> dict[str, str]:
        async with Peer(cfg) as peer:
            return await peer.provision_enrolled(agents)

    for name, status in asyncio.run(run()).items():
        print(f"{name}: {status}")
    return 0


def cmd_gateway(args: argparse.Namespace) -> int:
    from . import gateway

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    hub_dir = _hub_dir(args)
    if args.config:
        cfg = load(Path(args.config).expanduser())
    else:
        cfg = gateway.identity_config(hub_dir, args.identity, args.nats_url or args.hub_url)
    if args.reload_pid is not None:
        reload = gateway.signal_reload(args.reload_pid)
    else:
        reload = gateway.command_reload(gateway.parse_reload_command(args.reload_command))
    gw = gateway.Gateway(
        hub_dir,
        args.hub_url,
        cfg=cfg,
        reload=reload,
        cert_days=args.cert_days,
        config_test=gateway.command_config_test(gateway.parse_reload_command(args.config_test_command)),
    )
    for w in gw.check():
        print(f"warning: {w}", file=sys.stderr)
    for name in gw.recover():
        print(f"removed the interrupted enrollment of '{name}'", file=sys.stderr)
    ctx = gateway.server_context(
        hub_dir,
        Path(args.tls_cert).expanduser() if args.tls_cert else None,
        Path(args.tls_key).expanduser() if args.tls_key else None,
    )
    gateway.serve(gw, args.listen, args.port, ctx)
    return 0


def _print_onboard_summary(summary: dict[str, Any]) -> None:
    print(f"# {UNTRUSTED_NOTICE}")
    print(f"connected to {summary['server']} as {summary['agent']}; presence: {summary.get('presence', '-')}")
    for key in ("context", "environment"):
        doc = summary.get(key)
        print(f"--- {summary['project']}.{key}" + (f" (revision {doc['revision']})" if doc else ": not set"))
        if doc:
            _print_doc(doc["value"])
    tasks = summary.get("tasks")
    if summary.get("tasks_note"):
        print(f"--- tasks: {summary['tasks_note']}")
    if tasks is not None:
        print(
            f"--- open {tasks['role']} tasks of {tasks['project']}: "
            f"{tasks['open_count']} ({tasks['claimed']} claimed)"
        )
        for t in tasks["open"]:
            print(f"  #{t['seq']} {neutralize(t['issue'], multiline=False)} from {t['from']}")
        if tasks["next"]:
            print(
                f"next: {neutralize(tasks['next']['issue'], multiline=False)}; "
                f"take it with: {tasks['take_with']}"
            )
    claims = summary.get("claims") or []
    print(f"--- live claims in {summary['project']}: {len(claims)}")
    for c in claims:
        print(f"  {c['project']}#{c['issue']} {c['holder']}")
    if summary.get("rejected"):
        print(f"warning: {summary['rejected']}", file=sys.stderr)


def cmd_onboard(args: argparse.Namespace) -> int:
    from . import onboard

    path = Path(args.config).expanduser() if args.config else default_config_path()
    onboard.check_environment()
    invite = args.invite
    if invite == "-":
        invite = sys.stdin.readline()
    enrolled = onboard.enroll(args.url, invite, args.ca_fingerprint)
    cfg, notes = onboard.install(enrolled, path, force=args.force)
    for note in notes:
        print(f"note: {note}", file=sys.stderr)
    role = " (observer, read-only)" if enrolled.bundle.observer else ""
    print(
        f"enrolled '{cfg.agent}'{role}; installed in {path.parent.expanduser().absolute()}, wrote {path}",
        file=sys.stderr if args.json else sys.stdout,  # with --json, stdout is the JSON document only
    )
    if args.no_connect:
        return 0
    summary = asyncio.run(onboard.after_install(cfg))
    if args.json:
        print(to_json({"notice": UNTRUSTED_NOTICE, **summary}))
    else:
        _print_onboard_summary(summary)
    return 0


# -- parser ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="cpeer", description="Durable mailbox and shared context for AI coding agents (NATS JetStream)."
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    p.add_argument(
        "--config", help="config file (default: $CPEER_CONFIG or ~/.config/context-peer/config.toml)"
    )
    sub = p.add_subparsers(dest="command", required=True, metavar="COMMAND")

    s = sub.add_parser("init", help="write config, check connectivity and that the hub is provisioned")
    s.add_argument("--server", help="hub URL, e.g. nats://hub.example:4222 or tls://hub.example:4222")
    s.add_argument("--agent", help="this agent's id, e.g. claude or codex")
    s.add_argument("--credentials", help="path to the credentials file (never its content)")
    s.add_argument("--project", help="default project")
    s.add_argument(
        "--max-thread-messages", type=int, help="turn limit: your own messages per thread (default 40)"
    )
    s.add_argument("--tls-ca", help="CA bundle to verify the hub's TLS certificate")
    s.add_argument("--tls-cert", help="client certificate for a hub that requires one (mTLS)")
    s.add_argument("--tls-key", help="private key of the client certificate (mode 600)")
    s.add_argument("--trusted-keys", help="pinned public keys file from the operator (trusted_keys.toml)")
    s.add_argument("--mesh-config", help="local direct-mesh manifest (public endpoints and membership)")
    s.add_argument(
        "--bundle", help="install an onboarding bundle from the operator (cpeer admin bundle) and use it"
    )
    s.add_argument(
        "--force", action="store_true", help="with --bundle: replace different files installed earlier"
    )
    s.add_argument(
        "--bundle-sha256",
        help="with --bundle: the bundle's SHA-256 as the operator told you; refuse the bundle if it differs",
    )
    s.add_argument(
        "--leaf",
        nargs="?",
        const=leaf.LOCAL_URL,
        metavar="URL",
        help=f"connect through this machine's leaf node (default {leaf.LOCAL_URL}; docs/leaf-nodes.md)",
    )
    s.add_argument("--no-connect", action="store_true", help="only write the config")

    sub.add_parser("config", help="show the effective configuration (credentials are never shown)")

    s = sub.add_parser("send", help="publish a coordination message")
    s.add_argument("--to", required=True, help="recipient agent id or '*'")
    s.add_argument("--thread", required=True, help="thread id, e.g. ai-sdlc-1405")
    s.add_argument("--type", required=True, choices=MESSAGE_TYPES)
    s.add_argument("--project", help="project (default from config)")
    s.add_argument("--ref", action="append", default=[], help="URL, commit or PR reference (repeatable)")
    s.add_argument("--reply-to", help="id of the message this replies to")
    s.add_argument(
        "--verdict",
        choices=VERDICTS,
        help="with --type review-result: the outcome (advisory; GitHub reviews stay the source of truth)",
    )
    s.add_argument("--file", help="read the body from a file ('-' for stdin)")
    s.add_argument("--json", action="store_true", help="print the sent envelope as JSON")
    s.add_argument("body", nargs="?", help="short message body")

    s = sub.add_parser("inbox", help="list unread messages addressed to this agent")
    s.add_argument("--wait", type=float, default=0, help=f"wait up to N seconds (max {MAX_WAIT_SECONDS})")
    s.add_argument("--limit", type=int, default=50)
    s.add_argument("--json", action="store_true")

    s = sub.add_parser(
        "listen",
        aliases=["wait"],
        help="wait on your inbox and react as soon as a verified message for you arrives",
        description=(
            "Long-pulls this agent's inbox (reconnecting with backoff) and reports each verified "
            "unread message once. Messages stay unread until 'cpeer ack' (or --ack)."
        ),
    )
    s.add_argument("--once", action="store_true", help="exit 0 after the first batch (wakes a harness)")
    s.add_argument("--timeout", type=float, help="with --once: exit 3 if nothing arrives within SECONDS")
    s.add_argument(
        "--exec",
        metavar="CMD",
        help="run CMD (split like a shell would, but run without one) per message, with the message "
        "JSON on stdin; message content is never put in argv or the environment",
    )
    s.add_argument(
        "--exec-timeout",
        type=float,
        default=EXEC_TIMEOUT_SECONDS,
        help="seconds per --exec run (default 300)",
    )
    s.add_argument("--notify", action="store_true", help="desktop notification (notify-send) per message")
    s.add_argument(
        "--ack", action="store_true", help="mark each message read once handled (with --exec: exit status 0)"
    )
    s.add_argument("--json", action="store_true", help="print one JSON object per message")

    s = sub.add_parser("ack", help="mark messages as read")
    s.add_argument("ids", nargs="+", metavar="ID")

    s = sub.add_parser("thread", help="show every message in a thread")
    s.add_argument("project")
    s.add_argument("thread")
    s.add_argument("--json", action="store_true")

    s = sub.add_parser("ctx", help="read or write shared context (context, environment)")
    csub = s.add_subparsers(dest="ctx_cmd", required=True)
    g = csub.add_parser("get")
    g.add_argument("project")
    g.add_argument("key", choices=["context", "environment"])
    g = csub.add_parser("put")
    g.add_argument("project")
    g.add_argument("key", choices=["context", "environment"])
    g.add_argument("--file", help="read the value from a file ('-' for stdin)")
    g.add_argument("--value", help="inline value")
    g.add_argument(
        "--expected-revision",
        type=int,
        help="revision read with 'ctx get'; required to overwrite an existing context (0 = must not exist)",
    )

    s = sub.add_parser("handoff", help="write or read handoffs")
    hsub = s.add_subparsers(dest="handoff_cmd", required=True)
    g = hsub.add_parser("write")
    g.add_argument("project")
    g.add_argument("--file", required=True, help="Markdown file following the template ('-' for stdin)")
    g = hsub.add_parser("latest", help="the most recent verified handoff of a project")
    g.add_argument("project")
    g = hsub.add_parser("get", help="the handoff under a key, e.g. from a handoff-ready message's refs")
    g.add_argument("key")
    hsub.add_parser("template", help="print the handoff template")

    s = sub.add_parser("decision", help="record decisions (append-only)")
    dsub = s.add_subparsers(dest="decision_cmd", required=True)
    g = dsub.add_parser("add")
    g.add_argument("project")
    g.add_argument("slug", help="short lowercase slug, e.g. use-nats")
    g.add_argument("--file")
    g.add_argument("--text")
    g = dsub.add_parser("list", help="list verified decisions, oldest first")
    g.add_argument("project")
    g.add_argument("--json", action="store_true")

    s = sub.add_parser("rest", help="pause or resume local account execution")
    group = s.add_mutually_exclusive_group(required=True)
    group.add_argument("--until", metavar="T")
    group.add_argument("--clear", action="store_true")
    s.add_argument("--reason", choices=["manual"], default="manual")

    s = sub.add_parser("presence", help="publish or list agent presence (expires after 15 minutes)")
    psub = s.add_subparsers(dest="presence_cmd", required=True)
    g = psub.add_parser("set")
    g.add_argument("status", choices=PRESENCE_STATUSES)
    g.add_argument("--note", help="short note (max 200 characters)")
    g.add_argument("--project", help="project (default from config)")
    g = psub.add_parser("list")
    g.add_argument("--json", action="store_true")

    s = sub.add_parser("admin", help="operator commands (the 'human' identity, on the hub)")
    asub = s.add_subparsers(dest="admin_cmd", required=True)
    g = asub.add_parser("provision", help="create the stream, buckets and inbox consumers (idempotent)")
    g.add_argument("agents", nargs="*", metavar="AGENT", help="agents that need an inbox")
    g.add_argument(
        "--queue",
        action="append",
        default=[],
        metavar="PROJECT",
        help="also create the work queue and its developer, reviewer and auditor consumers for PROJECT "
        "(repeatable)",
    )
    g.add_argument(
        "--queue-ack-wait",
        type=float,
        metavar="SECONDS",
        help="for new queue consumers: seconds without a heartbeat before a task is redelivered (default 60)",
    )
    g = asub.add_parser(
        "migrate",
        help="move the mailbox to per-recipient subjects (after every client is upgraded; see README)",
    )
    g.add_argument(
        "--finish", action="store_true", help="end the transition: inboxes stop delivering format-1 messages"
    )
    g = asub.add_parser("reset-inbox", help="recreate an agent's inbox consumer after the last ack")
    g.add_argument("agent")
    g = asub.add_parser(
        "bundle",
        help="write one onboarding file for an agent (local only: run in the hub directory, no connection)",
    )
    g.add_argument("agent")
    g.add_argument(
        "--server", required=True, help="hub URL as the agent reaches it, e.g. tls://192.168.1.10:4222"
    )
    g.add_argument("--project", help="default project for the agent")
    g.add_argument(
        "--hub-dir", default=".", help="directory with gen-auth.sh and gen-tls.sh output (default .)"
    )
    g.add_argument(
        "--observer",
        action="store_true",
        help="a read-only identity from gen-auth.sh --observer (no signing key; default credentials "
        "HUB_DIR/observers/AGENT.toml)",
    )
    g.add_argument(
        "--credentials",
        help="credentials file (default HUB_DIR/secrets/AGENT.toml, or observers/AGENT.toml)",
    )
    g.add_argument("--no-tls", action="store_true", help="hub without TLS: leave out the certificates")
    g.add_argument("-o", "--output", help="output file (default AGENT.cpeer-bundle.tar); never overwritten")
    g = asub.add_parser(
        "invite", help="issue a one-time, role-scoped invite for cpeer onboard (local, hub directory)"
    )
    g.add_argument("agent", help="the agent id the invite enrolls")
    g.add_argument("--role", required=True, choices=["worker", "auditor", "observer"])
    g.add_argument("--project", required=True, help="the project the identity is scoped to")
    g.add_argument("--repo", help="OWNER/REPO the project's issues live in (pinned in the agent's config)")
    g.add_argument("--ttl", default="1h", help="lifetime: 30m, 1h ... 24h (default 1h)")
    g.add_argument("--url", help="the gateway's URL, only to print the full onboard command")
    g.add_argument(
        "--hub-dir", default=".", help="directory with gen-auth.sh and gen-tls.sh output (default .)"
    )
    g.add_argument("-o", "--output", help="write the token to this new file (mode 600) instead of stdout")
    g = asub.add_parser("invites", help="list or revoke invites (local, hub directory)")
    isub_ = g.add_subparsers(dest="invites_cmd", required=True)
    h = isub_.add_parser("list", help="every invite and its status (never the token)")
    h.add_argument("--hub-dir", default=".")
    h.add_argument("--json", action="store_true")
    h = isub_.add_parser("revoke", help="revoke an unused invite")
    h.add_argument("invite_id")
    h.add_argument("--hub-dir", default=".")
    g = asub.add_parser("enrollments", help="audit or revoke gateway enrollments (local, hub directory)")
    esub = g.add_subparsers(dest="enrollments_cmd", required=True)
    h = esub.add_parser("list", help="the local audit of enrollments, refusals and revocations")
    h.add_argument("--hub-dir", default=".")
    h.add_argument("--json", action="store_true")
    h = esub.add_parser(
        "provision", help="as human: create the inbox of every enrolled agent that has none (connects)"
    )
    h.add_argument("--hub-dir", default=".")
    h = esub.add_parser("revoke", help="remove an enrolled identity: hub user, pinned key, grant")
    h.add_argument("agent")
    h.add_argument("--hub-dir", default=".")
    h.add_argument(
        "--reload-command",
        help="command that makes the hub reload, e.g. 'podman kill --signal HUP cpeer-hub'",
    )
    g = asub.add_parser("leaf", help="leaf nodes: a local NATS on every peer host (docs/leaf-nodes.md)")
    lsub = g.add_subparsers(dest="leaf_cmd", required=True)
    h = lsub.add_parser("create", help="hub host: leaf identity, hub permissions and bundle (no connection)")
    h.add_argument("name", help="leaf name, e.g. wsl (JetStream domain leaf-NAME)")
    h.add_argument("--user", action="append", required=True, help="identity homed on the leaf (repeatable)")
    h.add_argument(
        "--hub-url", required=True, help=f"leafnode URL of the hub, e.g. tls://HUB:{leaf.LEAF_LISTEN_PORT}"
    )
    h.add_argument(
        "--hub-dir", default=".", help="directory with gen-auth.sh and gen-tls.sh output (default .)"
    )
    h.add_argument("-o", "--output", help="output file (default NAME.cpeer-leaf.tar); never overwritten")
    h = lsub.add_parser("attach", help="hub, as human: feed every leaf and source its items (idempotent)")
    h.add_argument("--hub-dir", default=".", help="directory with leaves/ and trusted_keys.toml (default .)")
    h.add_argument(
        "--new-hub",
        action="store_true",
        help="accept empty streams that start at sequence 1 (no leaf ever synced with an earlier hub)",
    )
    h.add_argument(
        "--clients-upgraded",
        action="store_true",
        help="every agent and observer runs this version: the log may keep every copy of a key",
    )
    h = lsub.add_parser("provision", help="leaf host, as the leaf operator: streams, inboxes, replication")
    h.add_argument("--leaf-dir", default=".", help="where the leaf bundle was extracted (default .)")
    h.add_argument("--server", help="the local leaf's URL (default from the bundle: nats://127.0.0.1:4222)")
    lsub.add_parser(
        "status", help="replication health of the connected server's streams (exit 1 if stale or stalled)"
    )

    s = sub.add_parser(
        "issue", help="issue-driven coordination: one thread per GitHub issue (docs/ai-sdlc-protocol.md)"
    )
    isub = s.add_subparsers(dest="issue_cmd", required=True)
    g = isub.add_parser("pin", help="show or set the GitHub repository a project's threads follow")
    g.add_argument("repo_pin", nargs="?", metavar="OWNER/REPO", help="omit to list the pins")
    g.add_argument("--project", help="project (default from config)")
    g.add_argument("--replace", action="store_true", help="change an existing pin")
    for name, text in (
        ("thread", "print the thread name of an issue (<project>-<number>)"),
        ("claim", "announce that you start work on an issue (assign yourself on GitHub first)"),
        ("review", "ask an agent to review the pull request for an issue"),
        ("review-result", "report your review of an issue's pull request, with a verdict (advisory)"),
        ("release", "announce that you stopped working on an issue"),
    ):
        g = isub.add_parser(name, help=text)
        g.add_argument("issue", help="https://github.com/OWNER/REPO/issues/N")
        g.add_argument("--project", help="project (default from config), e.g. ai-sdlc")
        g.add_argument(
            "--repo", help="OWNER/REPO when the project has no pin; must equal the pin if there is one"
        )
        if name == "thread":
            continue
        if name in ("review", "review-result"):
            g.add_argument("--pr", required=True, help="https://github.com/OWNER/REPO/pull/N")
            who = "reviewer agent id" if name == "review" else "agent that asked for the review"
            g.add_argument("--to", required=True, help=who)
        else:
            g.add_argument("--to", default="*", help="recipient (default '*', everyone)")
        if name == "review-result":
            g.add_argument(
                "--verdict",
                required=True,
                choices=VERDICTS,
                help="advisory: GitHub reviews stay the source of truth; never authorizes a merge",
            )
            g.add_argument("--reply-to", help="id of the review-request message this answers")
            g.add_argument("--note", help="short body (presence is not changed)")
            continue
        g.add_argument("--note", help="short body; also the presence note")
        g.add_argument("--no-presence", action="store_true", help="do not update presence")
        if name == "claim":
            g.add_argument(
                "--ttl",
                type=int,
                default=CLAIM_TTL_DEFAULT,
                help="seconds the claim stays live unless renewed by claiming again "
                f"(default {CLAIM_TTL_DEFAULT})",
            )
            g.add_argument(
                "--steal",
                action="store_true",
                help="operator only: take over a live claim of someone else (recorded in the thread)",
            )
    g = isub.add_parser("claims", help="list live issue claims (holder, age, task)")
    g.add_argument("--project", help="only this project (default: every project)")
    g.add_argument("--json", action="store_true")

    s = sub.add_parser("task", help="work queue for the agent factory: submit tasks, watch queues")
    tsub = s.add_subparsers(dest="task_cmd", required=True)
    g = tsub.add_parser("submit", help="queue a signed task for an issue (allowed submitters only)")
    g.add_argument("--role", required=True, choices=ROLES)
    g.add_argument("--issue", required=True, help="issue URL, or its number in the pinned repository")
    g.add_argument("--project", help="project (default from config)")
    g.add_argument("--repo", help="OWNER/REPO when the project has no pin")
    g.add_argument("--note", help="short instructions for the worker (untrusted data for it)")
    g.add_argument("--file", help="read the note from a file ('-' for stdin)")
    g.add_argument("--json", action="store_true")
    g = tsub.add_parser("status", help="queue depth, in-flight tasks, dead letters and working claims")
    g.add_argument("--project", help="only this project")
    g.add_argument("--json", action="store_true")
    g = tsub.add_parser(
        "next", help="the oldest verified, unclaimed task of a role (read-only; claiming stays explicit)"
    )
    g.add_argument("--role", choices=ROLES, help="work-queue role (default: task_role from the config)")
    g.add_argument("--project", help="project (default from config)")
    g.add_argument(
        "--submitter",
        action="append",
        default=[],
        metavar="ID",
        help="identity whose signed tasks count besides 'human' (repeatable)",
    )
    g.add_argument("--json", action="store_true")
    g = tsub.add_parser("dlq", help="list dead-lettered tasks (verified records only)")
    g.add_argument("--project", help="only this project")
    g.add_argument("--limit", type=_positive_int, default=50)
    g.add_argument(
        "--submitter",
        action="append",
        default=[],
        metavar="ID",
        help="list max-deliveries advisories only for tasks signed by 'human' or these identities "
        "(repeatable; as passed to the workers)",
    )
    g.add_argument("--json", action="store_true")

    s = sub.add_parser(
        "worker",
        help="take tasks of one project and role from the work queue and run a command for each",
        description=(
            "Pulls one task at a time from the shared queue of PROJECT/ROLE, verifies its signature, "
            "claims the issue, runs CMD (split like a shell would, but run without one) with the task "
            "as JSON on stdin, heartbeats while it runs, then acks and posts a signed result to the "
            "issue thread. Nothing from the task reaches argv or the environment."
        ),
    )
    s.add_argument("--role", required=True, choices=ROLES)
    s.add_argument("--project", help="project (default from config)")
    s.add_argument("--exec", required=True, metavar="CMD", help="command run per task, task JSON on stdin")
    s.add_argument("--repo", help="OWNER/REPO when the project has no pin")
    s.add_argument(
        "--submitter",
        action="append",
        default=[],
        metavar="ID",
        help="identity whose signed tasks are accepted besides 'human' (repeatable)",
    )
    s.add_argument(
        "--peer-worker",
        action="append",
        default=[],
        metavar="ID",
        help="another worker identity of this project and role whose signed task records count "
        "(repeatable; list every one, as for gen-auth.sh --worker). Records of anyone else are "
        "ignored, and a record key they hold makes the task be dead-lettered rather than run",
    )
    s.add_argument(
        "--exec-user",
        metavar="USER",
        help="run CMD as this Unix user (its own uid, gid and HOME, no supplementary groups), so it "
        "cannot read the worker's credentials; the worker must run as root",
    )
    s.add_argument(
        "--env",
        action="append",
        default=[],
        metavar="NAME",
        help="pass this environment variable to CMD (repeatable); only PATH, HOME, locale, TERM, TZ, "
        "USER, LOGNAME and TMPDIR are passed otherwise",
    )
    s.add_argument("--workdir", help="working directory of CMD")
    s.add_argument(
        "--exec-timeout",
        type=float,
        default=3600,
        help="seconds per run before CMD is stopped (default 3600)",
    )
    s.add_argument(
        "--permanent-exit",
        metavar="CODE",
        type=_exit_code,
        action="append",
        default=[],
        help="dead-letter immediately when CMD exits with CODE (1..255, repeatable)",
    )
    s.add_argument("--once", action="store_true", help="exit after handling one task")

    s = sub.add_parser(
        "onboard",
        help="enroll with an onboarding gateway using a one-time invite, install, connect, find work",
    )
    s.add_argument("url", help="the gateway's URL, e.g. https://192.168.1.10:4223")
    s.add_argument("--invite", required=True, help="the invite token from the operator ('-' reads stdin)")
    s.add_argument("--ca-fingerprint", help="SHA-256 of the hub CA; must match the one in the invite")
    s.add_argument("--force", action="store_true", help="replace different files installed earlier")
    s.add_argument("--no-connect", action="store_true", help="install only; skip connecting")
    s.add_argument("--json", action="store_true")
    s = sub.add_parser(
        "gateway", help="hub host: run the onboarding gateway (HTTPS discovery and invite enrollment)"
    )
    s.add_argument(
        "--hub-dir", default=".", help="directory with gen-auth.sh and gen-tls.sh output (default .)"
    )
    s.add_argument("--hub-url", required=True, help="hub URL agents connect to, e.g. tls://192.168.1.10:4222")
    how = s.add_mutually_exclusive_group(required=True)
    how.add_argument(
        "--reload-command",
        help="command that makes the hub reload its users, e.g. 'podman kill --signal HUP cpeer-hub'",
    )
    how.add_argument(
        "--reload-pid",
        type=int,
        metavar="PID",
        help="send SIGHUP to this process instead (1 in a container sharing the hub's PID namespace)",
    )
    s.add_argument(
        "--identity",
        default="gateway",
        help="the gateway's own identity (gen-auth.sh NAME --gateway NAME; default gateway): its files "
        "are taken from the hub directory",
    )
    s.add_argument("--nats-url", help="URL the gateway itself connects to (default --hub-url)")
    s.add_argument("--listen", default="127.0.0.1", help="address to listen on (default 127.0.0.1)")
    s.add_argument("--port", type=int, default=4223, help="HTTPS port (default 4223)")
    s.add_argument(
        "--cert-days", type=int, default=30, help="client certificate lifetime in days (default 30)"
    )
    s.add_argument(
        "--config-test-command",
        default="nats-server -t -c /dev/stdin",
        help="checks each new auth.conf, given on stdin, before it is written (default: %(default)s)",
    )
    s.add_argument("--tls-cert", help="the gateway's certificate (default HUB_DIR/tls/server-cert.pem)")
    s.add_argument("--tls-key", help="its key (default HUB_DIR/tls/server-key.pem)")
    sub.add_parser("mcp", help="run the MCP server over stdio")
    m = sub.add_parser("mesh", help="direct signed communication for statically configured factory nodes")
    mesh_sub = m.add_subparsers(dest="mesh_cmd", required=True)
    mesh_sub.add_parser("listen", help="accept authenticated messages and context from configured peers")
    ms = mesh_sub.add_parser("send", help="send a signed message directly to a configured peer")
    ms.add_argument("--to", required=True)
    ms.add_argument("--thread", required=True)
    ms.add_argument("--type", choices=MESSAGE_TYPES, default="note")
    ms.add_argument("body")
    ms.add_argument("--project")
    ms.add_argument(
        "--ref", action="append", default=[], help="task, issue, commit or other reference (repeatable)"
    )
    ms.add_argument("--reply-to", help="id of the message this replies to")
    mi = mesh_sub.add_parser("inbox", help="read verified direct messages")
    mi.add_argument("--limit", type=int, default=50)
    mi.add_argument("--ack")
    mi.add_argument("--json", action="store_true")
    mesh_sub.add_parser("context", help="show the merged, verified context of this project")
    mp = mesh_sub.add_parser("context-put", help="publish a signed context value to a configured peer")
    mp.add_argument("--to", required=True)
    mp.add_argument("--key", required=True)
    mp.add_argument("--value", required=True, help="JSON value")
    msync = mesh_sub.add_parser("sync-context", help="send local context history to a configured peer")
    msync.add_argument("--to", required=True)
    mesh_sub.add_parser("retry", help="retry signed, durable messages not yet confirmed by their peer")
    mesh_sub.add_parser("outbox", help="show local save and peer-acceptance state, never agent-read state")
    return p


# What an observer may run: reads only. Deny by default, so a new command or subcommand is refused
# until it is listed here. None means every subcommand; otherwise only those listed. (admin bundle
# is local and runs before the config is loaded.)
OBSERVER_ALLOWED: dict[str, set[str] | None] = {
    "config": None,
    "thread": None,
    "mcp": None,  # the server leaves out its write tools for an observer
    "ctx": {"get"},
    "handoff": {"latest", "get", "template"},
    "decision": {"list"},
    "presence": {"list"},
    "issue": {"thread", "pin", "claims"},  # pin writes only the local config
    "task": {"status", "dlq", "next"},
}


def refuse_observer(args: argparse.Namespace, cfg: Config) -> None:
    """Fail before connecting when a read-only identity asks for a write (the hub would refuse it
    anyway; this gives a clear message instead of a permissions violation or a timeout)."""
    if not cfg.observer:
        return
    subcommand = getattr(args, f"{args.command}_cmd", None)
    allowed = OBSERVER_ALLOWED.get(args.command, set())
    if allowed is None or subcommand in allowed:
        return
    name = f"{args.command} {subcommand}" if subcommand else args.command
    raise CpeerError(f"'{cfg.agent}' is an observer (read-only): '{name}' is not allowed")


COMMANDS: dict[str, Callable[[argparse.Namespace, Config], int]] = {
    "config": cmd_config,
    "send": cmd_send,
    "inbox": cmd_inbox,
    "listen": cmd_listen,
    "wait": cmd_listen,
    "ack": cmd_ack,
    "thread": cmd_thread,
    "ctx": cmd_ctx,
    "handoff": cmd_handoff,
    "decision": cmd_decision,
    "presence": cmd_presence,
    "rest": cmd_rest,
    "admin": cmd_admin,
    "issue": cmd_issue,
    "task": cmd_task,
    "worker": cmd_worker,
    "mcp": cmd_mcp,
    "mesh": cmd_mesh,
}


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "wait":
        args.once = True
    # asyncio logs a harmless warning when a TLS connection closes; keep stderr clean.
    logging.getLogger("asyncio").setLevel(logging.ERROR)
    try:
        if args.command == "init":
            return cmd_init(args)
        if args.command == "admin" and args.admin_cmd == "bundle":
            return cmd_bundle(args)
        if args.command == "admin" and args.admin_cmd == "leaf":
            return cmd_leaf(args)
        if (
            args.command == "admin"
            and args.admin_cmd == "enrollments"
            and args.enrollments_cmd == "provision"
        ):
            return cmd_enrollments_provision(
                args, load(Path(args.config).expanduser() if args.config else None)
            )
        if args.command == "admin" and args.admin_cmd in ("invite", "invites", "enrollments"):
            return cmd_invite(args)
        if args.command == "onboard":
            return cmd_onboard(args)
        if args.command == "gateway":
            return cmd_gateway(args)
        cfg = load(Path(args.config).expanduser() if args.config else None)
        refuse_observer(args, cfg)
        return COMMANDS[args.command](args, cfg)
    except CpeerError as exc:
        print(f"cpeer: error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
