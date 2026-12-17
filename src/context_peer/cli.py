"""cpeer: command-line interface for context-peer."""

from __future__ import annotations

import argparse
import asyncio
import logging
import sys
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

from . import __version__, bundle, handoff, tlsinfo
from .client import (
    HUMAN,
    MAX_WAIT_SECONDS,
    PRESENCE_STATUSES,
    UNTRUSTED_NOTICE,
    Peer,
    to_json,
)
from .config import Config, default_config_path, load, write
from .envelope import MESSAGE_TYPES
from .errors import CpeerError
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
        overrides.update({k: v for k, v in settings.items() if overrides.get(k) is None})
        cfg = load(path, overrides, drop_from_file=bundle.CONNECTION_SETTINGS)  # validate before writing
        notes: list[str] = []
        bundle.install(found, path.parent, force=args.force, report=notes)
        for note in notes:
            print(f"note: {note}", file=sys.stderr)
        print(f"installed the bundle for '{found.agent}' in {path.parent.expanduser().absolute()}")
    elif args.force or args.bundle_sha256:
        raise CpeerError("--force and --bundle-sha256 only apply to --bundle")
    else:
        cfg = load(path, overrides)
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
        else:
            print(f"ok inbox-{args.agent}: {await peer.reset_inbox(args.agent)}")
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
    s.add_argument("--no-connect", action="store_true", help="only write the config")

    sub.add_parser("config", help="show the effective configuration (credentials are never shown)")

    s = sub.add_parser("send", help="publish a coordination message")
    s.add_argument("--to", required=True, help="recipient agent id or '*'")
    s.add_argument("--thread", required=True, help="thread id, e.g. ai-sdlc-1405")
    s.add_argument("--type", required=True, choices=MESSAGE_TYPES)
    s.add_argument("--project", help="project (default from config)")
    s.add_argument("--ref", action="append", default=[], help="URL, commit or PR reference (repeatable)")
    s.add_argument("--reply-to", help="id of the message this replies to")
    s.add_argument("--file", help="read the body from a file ('-' for stdin)")
    s.add_argument("--json", action="store_true", help="print the sent envelope as JSON")
    s.add_argument("body", nargs="?", help="short message body")

    s = sub.add_parser("inbox", help="list unread messages addressed to this agent")
    s.add_argument("--wait", type=float, default=0, help=f"wait up to N seconds (max {MAX_WAIT_SECONDS})")
    s.add_argument("--limit", type=int, default=50)
    s.add_argument("--json", action="store_true")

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
    g.add_argument("--credentials", help="credentials file (default HUB_DIR/secrets/AGENT.toml)")
    g.add_argument("--no-tls", action="store_true", help="hub without TLS: leave out the certificates")
    g.add_argument("-o", "--output", help="output file (default AGENT.cpeer-bundle.tar); never overwritten")

    sub.add_parser("mcp", help="run the MCP server over stdio")
    return p


COMMANDS: dict[str, Callable[[argparse.Namespace, Config], int]] = {
    "config": cmd_config,
    "send": cmd_send,
    "inbox": cmd_inbox,
    "ack": cmd_ack,
    "thread": cmd_thread,
    "ctx": cmd_ctx,
    "handoff": cmd_handoff,
    "decision": cmd_decision,
    "presence": cmd_presence,
    "admin": cmd_admin,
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
        cfg = load(Path(args.config).expanduser() if args.config else None)
        return COMMANDS[args.command](args, cfg)
    except CpeerError as exc:
        print(f"cpeer: error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
