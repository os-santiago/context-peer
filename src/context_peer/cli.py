"""cpeer: command-line interface for context-peer."""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import random
import shlex
import shutil
import sys
import time
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

from . import __version__, bundle, handoff, leaf, tlsinfo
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
from .envelope import MESSAGE_TYPES, VERDICTS
from .errors import ConfigError, CpeerError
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
    }
    dropped: tuple[str, ...] = ()
    if args.leaf:
        # A local leaf node: plain nats:// on loopback, writes to the hub's buckets via its domain.
        if clash := [k for k in ("server", "tls_ca", "tls_cert", "tls_key") if overrides[k]]:
            raise CpeerError(f"--leaf sets the connection; do not pass {', '.join(clash)} as well")
        overrides.update(server=leaf.check_local_url(args.leaf), hub_domain=leaf.HUB_DOMAIN)
        dropped = ("tls_ca", "tls_cert", "tls_key")
    elif args.server or args.bundle:
        dropped = ("hub_domain",)  # a new connection that is not a leaf: writes go to it directly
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
            for name, state in (await peer.provision(args.agents)).items():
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
        server = leaf.check_local_url(args.server or manifest.get("local_url", leaf.LOCAL_URL))
        cfg = Config(server=server, credentials=str(leaf_dir / leaf.OPERATOR_CREDENTIALS))
    else:
        cfg = load(Path(args.config).expanduser() if args.config else None)

    async def run(peer: Peer) -> int:
        if args.leaf_cmd == "status":
            domain, report = await leaf.status(peer.nc)
            print(f"JetStream domain: {domain or 'none'}")
            for item in report:
                print(f"{'ok' if item.ok else 'PROBLEM'} {item.stream}: {item.messages} messages")
                for what, state in item.links:
                    print(f"  {what}: {state}")
            return 0 if all(item.ok for item in report) else 1
        if args.leaf_cmd == "provision":
            result = await leaf.provision(peer, manifest)
        else:
            result = await leaf.attach(peer, Path(args.hub_dir).expanduser().absolute(), new_hub=args.new_hub)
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


async def _exec(argv: list[str], env: dict[str, Any], timeout: float) -> int:
    """Run the handler with the verified message as JSON on stdin. Message content never reaches
    argv, the environment or a shell."""
    payload = json.dumps({"notice": UNTRUSTED_NOTICE, "message": env}, ensure_ascii=False).encode() + b"\n"
    proc = await asyncio.create_subprocess_exec(*argv, stdin=asyncio.subprocess.PIPE)
    try:
        await asyncio.wait_for(proc.communicate(payload), timeout=timeout)
    except TimeoutError:
        proc.kill()
        await proc.wait()
        print(f"warning: --exec handler timed out after {timeout:.0f}s for {env['id']}", file=sys.stderr)
        return -1
    return proc.returncode or 0


def cmd_listen(args: argparse.Namespace, cfg: Config) -> int:
    """Block on this agent's inbox and react the moment a verified message arrives."""
    argv = shlex.split(args.exec) if args.exec else None
    if argv is not None and (not argv or shutil.which(argv[0]) is None):
        raise CpeerError(f"--exec: command not found: {argv[0] if argv else '(empty)'}")
    notify_send = shutil.which("notify-send") if args.notify else None
    if args.notify and notify_send is None:
        print("warning: notify-send not found; --notify is ignored", file=sys.stderr)
    if args.timeout is not None and not args.once:
        raise CpeerError("--timeout only applies to --once")
    deadline = time.monotonic() + args.timeout if args.timeout is not None else None
    connected = [False]

    async def handle(peer: Peer, batch: list[dict[str, Any]]) -> None:
        if not argv:
            if args.json:
                for env in neutralize_obj(batch):
                    print(json.dumps(env, ensure_ascii=False), flush=True)
            else:
                _print_messages(batch, False, "")
                sys.stdout.flush()
        for env in batch:
            if notify_send:
                await asyncio.to_thread(_notify, notify_send, env)
            ok = True
            if argv:
                code = await _exec(argv, env, args.exec_timeout)
                ok = code == 0
                if not ok:
                    print(
                        f"warning: --exec handler exited {code} for {env['id']}; not acked", file=sys.stderr
                    )
            if args.ack and ok:
                await peer.ack(env["id"])
        peer.mark_notified(batch)

    async def session(peer: Peer) -> int:
        connected[0] = True
        print(f"listening as {cfg.agent} on {cfg.server}", file=sys.stderr, flush=True)
        stream = peer.listen()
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

    delay = 1.0
    while True:
        connected[0] = False
        try:
            return asyncio.run(_with_peer(cfg, session))
        except _ListenTimeout:
            print("no message before --timeout", file=sys.stderr)
            return 3
        except ConfigError:
            raise  # wrong setup: retrying will not help
        except CpeerError as exc:
            if connected[0]:
                delay = 1.0  # the connection worked: start the backoff again
            wait = min(delay, LISTEN_BACKOFF_MAX) * random.uniform(0.8, 1.2)  # noqa: S311 - jitter
            if deadline is not None and time.monotonic() + wait >= deadline:
                print("no message before --timeout", file=sys.stderr)
                return 3
            print(f"warning: {exc}; reconnecting in {wait:.1f}s", file=sys.stderr, flush=True)
            time.sleep(wait)
            delay = min(delay * 2, LISTEN_BACKOFF_MAX)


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


def cmd_issue(args: argparse.Namespace, cfg: Config) -> int:
    """Issue-driven coordination: deterministic wrappers around send and presence."""
    from . import work  # imported here: keeps this command's dependency local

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
    body = (args.note or f"{default}: {subject}").strip()
    skip_presence = status is None or args.no_presence
    # Validate everything before sending, so a bad note cannot leave a message without its presence.
    note = None if skip_presence else check_presence_note(work.presence_note(thread, args.note, default))

    async def run(peer: Peer) -> int:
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

    sub.add_parser("mcp", help="run the MCP server over stdio")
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
    "issue": {"thread", "pin"},  # pin writes only the local config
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
    "ack": cmd_ack,
    "thread": cmd_thread,
    "ctx": cmd_ctx,
    "handoff": cmd_handoff,
    "decision": cmd_decision,
    "presence": cmd_presence,
    "admin": cmd_admin,
    "issue": cmd_issue,
    "mcp": cmd_mcp,
}


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    # asyncio logs a harmless warning when a TLS connection closes; keep stderr clean.
    logging.getLogger("asyncio").setLevel(logging.ERROR)
    try:
        if args.command == "init":
            return cmd_init(args)
        if args.command == "admin" and args.admin_cmd == "bundle":
            return cmd_bundle(args)
        if args.command == "admin" and args.admin_cmd == "leaf":
            return cmd_leaf(args)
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
