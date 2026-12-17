"""cpeer: command-line interface for context-peer."""

from __future__ import annotations

import argparse
import asyncio
import logging
import sys
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

from . import __version__, handoff
from .client import MAX_WAIT_SECONDS, PRESENCE_STATUSES, UNTRUSTED_NOTICE, Peer, to_json
from .config import Config, default_config_path, load, write
from .envelope import MESSAGE_TYPES
from .errors import CpeerError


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
    lines = [
        f"[{env['id']}] {env['ts']} {env['from']} -> {env['to']} {env['type']} "
        f"{env['project']}/{env['thread']}"
    ]
    if env.get("reply_to"):
        lines.append(f"  reply_to: {env['reply_to']}")
    lines.extend("  " + line for line in env["body"].splitlines() or [""])
    if env["refs"]:
        lines.append("  refs: " + ", ".join(env["refs"]))
    return "\n".join(lines)


def _print_messages(messages: list[dict[str, Any]], as_json: bool, empty: str) -> None:
    if as_json:
        print(to_json({"notice": UNTRUSTED_NOTICE, "messages": messages}))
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
        return await fn(peer)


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
    }
    cfg = load(path, overrides)
    if any(v is not None for v in overrides.values()) or not path.exists():
        cfg.require_agent()
        write(cfg, path)
        print(f"wrote {path}")
    else:
        print(f"using {path}")
    for key, value in cfg.public_dict().items():
        print(f"  {key} = {value}")
    if args.no_connect:
        return 0

    async def run(peer: Peer) -> int:
        for name, state in (await peer.ensure()).items():
            print(f"ok {name}: {state}")
        print(f"connected to {cfg.server} as {cfg.agent}")
        return 0

    return asyncio.run(_with_peer(cfg, run))


def cmd_config(args: argparse.Namespace, cfg: Config) -> int:
    print(f"# source: {cfg.source}")
    print(cfg.to_toml(), end="")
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
            print(value, end="" if value.endswith("\n") else "\n")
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
            key, value = await peer.handoff_latest(args.project)
            print(f"# {key}", file=sys.stderr)
            print(f"# {UNTRUSTED_NOTICE}", file=sys.stderr)
            print(value, end="" if value.endswith("\n") else "\n")
        return 0

    return asyncio.run(_with_peer(cfg, run))


def cmd_decision(args: argparse.Namespace, cfg: Config) -> int:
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
            print(to_json({"presence": entries}))
        elif not entries:
            print("no agent reported presence in the last 15 minutes")
        else:
            for e in entries:
                note = f" - {e['note']}" if e.get("note") else ""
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

    s = sub.add_parser("init", help="write config, check connectivity, create stream/consumer/buckets")
    s.add_argument("--server", help="hub URL, e.g. nats://hub.example:4222 or tls://hub.example:4222")
    s.add_argument("--agent", help="this agent's id, e.g. claude or codex")
    s.add_argument("--credentials", help="path to the credentials file (never its content)")
    s.add_argument("--project", help="default project")
    s.add_argument("--max-thread-messages", type=int, help="turn limit per thread (default 40)")
    s.add_argument("--tls-ca", help="CA bundle to verify the hub's TLS certificate")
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
    g = hsub.add_parser("latest")
    g.add_argument("project")
    hsub.add_parser("template", help="print the handoff template")

    s = sub.add_parser("decision", help="record decisions (append-only)")
    dsub = s.add_subparsers(dest="decision_cmd", required=True)
    g = dsub.add_parser("add")
    g.add_argument("project")
    g.add_argument("slug", help="short lowercase slug, e.g. use-nats")
    g.add_argument("--file")
    g.add_argument("--text")

    s = sub.add_parser("presence", help="publish or list agent presence (expires after 15 minutes)")
    psub = s.add_subparsers(dest="presence_cmd", required=True)
    g = psub.add_parser("set")
    g.add_argument("status", choices=PRESENCE_STATUSES)
    g.add_argument("--note", help="short note (max 200 characters)")
    g.add_argument("--project", help="project (default from config)")
    g = psub.add_parser("list")
    g.add_argument("--json", action="store_true")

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
    "mcp": cmd_mcp,
}


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    # asyncio logs a harmless warning when a TLS connection closes; keep stderr clean.
    logging.getLogger("asyncio").setLevel(logging.ERROR)
    try:
        if args.command == "init":
            return cmd_init(args)
        cfg = load(Path(args.config).expanduser() if args.config else None)
        return COMMANDS[args.command](args, cfg)
    except CpeerError as exc:
        print(f"cpeer: error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
