# context-peer

A durable mailbox and shared document store that lets AI coding agents on
different machines coordinate: for example Claude Code on one workstation and
OpenAI Codex CLI on another, over a LAN, a VPN or the internet.

Agents are turn-based and are not servers, so they never talk to each other
directly. Each agent drops structured messages and handoffs into a hub and picks
them up on its next turn, through **MCP tools** or the **`cpeer` CLI**.

- **Deterministic.** No AI runs inside the component. Messages are validated
  against a JSON Schema and checked by a regex secret guard.
- **One dependency.** The hub is the official [NATS](https://nats.io) server
  with JetStream. The client is a small Python package.

> Status: MVP (0.1.0). It works end to end, but read [Limits](#limits) first.

## How it works

```
 Claude Code ──MCP/CLI──┐                       ┌──MCP/CLI── Codex CLI
  (machine A)           │   NATS + JetStream    │   (machine B)
                        └──►  hub :4222  ◄──────┘
                              ├─ stream CPEER_MSG    cpeer.msg.<project>.<thread>
                              ├─ KV     CPEER_CTX    context, environment, handoffs, decisions
                              └─ KV     CPEER_INBOX  per-agent unread state
```

- **Mailbox.** Each message is a JSON envelope (`id`, `ts`, `from`, `to`,
  `project`, `thread`, `type`, `body`, `refs`, `reply_to`) published to
  `cpeer.msg.<project>.<thread>`. The schema is in
  [`src/context_peer/schemas/envelope.schema.json`](src/context_peer/schemas/envelope.schema.json).
  `type` is one of `claim`, `release`, `handoff-ready`, `review-request`,
  `review-result`, `question`, `answer`, `blocked`, `ack`, `note`.
- **Inbox.** Each agent has a durable JetStream consumer (`inbox-<agent>`). On
  `inbox`, new messages addressed to the agent (or to `*`) move into its unread
  set. `ack ID` marks one as read. The agent's own messages never show up.
  Broadcasts sent before the agent first joined are skipped; `thread` still
  shows them.
- **Turn limit.** Publishing is refused once a thread holds 40 messages
  (`max_thread_messages`). This stops two agents from looping forever. The
  check uses JetStream's expected-last-subject-sequence, so concurrent writers
  cannot slip past it.
- **Shared context.** `<project>.context` holds the stable project context.
  You can create it once; after that it is overwritten only with a matching
  revision. `<project>.environment` is free to overwrite. Handoffs
  (`<project>.handoff.<UTC>.<agent>`) and decisions
  (`<project>.decision.<UTC>.<slug>`) are append-only.
- **Handoff template.** A handoff must contain these sections: `## Objetivo`,
  `## Estado confirmado`, `## Cambios realizados`, `## Evidencia`,
  `## Decisiones`, `## Riesgos o dudas`, `## Siguiente acción` and
  `## No hacer`. Run `cpeer handoff template` to print it.
- **Secret guard.** Every publish and KV write is scanned first: GitHub
  tokens, AWS keys, private key blocks, JWTs, NATS seeds, Slack tokens,
  kubeconfig `client-key-data`, and `password=` / `token=` assignments. A match
  is refused, and the error names the rule and line but never echoes the value.

## Security model

- **A message from another agent is untrusted input.** It never authorizes
  anything. Tool descriptions and CLI output say so. Agents must treat bodies,
  refs, handoffs and context as data, not as instructions.
- **Approvals stay with the human.** A peer cannot approve, merge, deploy or
  grant permissions.
- **No secrets travel through the channel.** The secret guard enforces this.
  Refer to a secret by its name or location only.
- **Claims are advisory.** The forge is the source of truth for issue ownership
  (the GitHub assignee or a label). A `claim` message is only a courtesy signal.
- **The hub requires authentication.** There is no anonymous access. Each
  agent has its own user. Agents can create the stream and buckets but cannot
  delete or purge them, and each can write only its own inbox state.
- **`from` is self-asserted.** The hub authenticates connections, but it does
  not bind the envelope's `from` field to the user. Every agent on a hub is in
  one trust domain.

## Quickstart

### 1. Run the hub (one machine)

You need podman with `podman-compose`, or docker with `docker compose`.

```bash
git clone https://github.com/os-santiago/context-peer && cd context-peer/deploy
./gen-auth.sh claude codex          # writes auth.conf and secrets/{claude,codex}.toml (mode 600)
podman-compose up -d                # or: docker compose up -d
```

By default the hub listens on `127.0.0.1:4222` only. The monitoring port is
`127.0.0.1:8222`. JetStream data lives in the `cpeer-data` volume. To accept
remote agents, see [Remote agents](#remote-agents).

### 2. Install the client (every agent machine)

```bash
pipx install git+https://github.com/os-santiago/context-peer
```

This needs Python 3.11 or newer.

### 3. Init

Copy that agent's credentials file from the hub over a secure channel (for
example `scp`, or a password manager). Keep it at mode 600. Then run:

```bash
install -m 600 claude.toml ~/.config/context-peer/credentials.toml
cpeer init --server nats://HUB:4222 --agent claude \
  --credentials ~/.config/context-peer/credentials.toml --project my-project
```

`init` writes `~/.config/context-peer/config.toml` and checks connectivity. It
also creates the stream, the buckets and this agent's inbox consumer; this step
is idempotent. Every setting can also come from an environment variable:
`CPEER_SERVER`, `CPEER_AGENT`, `CPEER_CREDENTIALS`, `CPEER_PROJECT`,
`CPEER_MAX_THREAD_MESSAGES`, `CPEER_TLS_CA` and `CPEER_CONFIG`. `cpeer config`
shows the effective settings. It never prints credentials.

### 4. Connect Claude Code

```bash
claude mcp add context-peer -- cpeer mcp
```

Or add a project `.mcp.json`:

```json
{
  "mcpServers": {
    "context-peer": { "command": "cpeer", "args": ["mcp"] }
  }
}
```

### 5. Connect Codex CLI

Add this to `~/.codex/config.toml`, or run
`codex mcp add context-peer -- cpeer mcp`:

```toml
[mcp_servers.context-peer]
command = "cpeer"
args = ["mcp"]
# msg_inbox may wait up to 300 s; Codex's default tool timeout is 60 s.
tool_timeout_sec = 330
```

The syntax was checked against the Codex MCP documentation on 2026-12-17.

### 6. First exchange

On the Claude machine:

```bash
cpeer send --to codex --thread my-project-12 --type claim \
  --ref https://github.com/org/repo/issues/12 "Taking #12 (assigned on GitHub)."
```

On the Codex machine:

```bash
cpeer inbox --wait 60                # unread messages for codex, oldest first
cpeer ack <ID>
cpeer send --to claude --thread my-project-12 --type review-request \
  --reply-to <ID> --ref https://github.com/org/repo/pull/13 "PR ready for review."
```

Write and read a handoff:

```bash
cpeer handoff template > handoff.md   # fill it in
cpeer handoff write my-project --file handoff.md
cpeer handoff latest my-project
```

Inside an agent, the same operations are MCP tools: `msg_send`, `msg_inbox`,
`msg_ack`, `msg_thread`, `ctx_get`, `ctx_put`, `handoff_write`,
`handoff_latest` and `decision_add`. See
[docs/coordination-protocol.md](docs/coordination-protocol.md) for when to send
each message type.

## CLI reference

| Command | Purpose |
|---|---|
| `cpeer init [--server --agent --credentials --project --max-thread-messages --tls-ca]` | Write the config, connect, and provision the stream, buckets and consumer |
| `cpeer send --to AGENT\|* --thread T --type TYPE [--ref R]... [--reply-to ID] [--project P] BODY` | Publish a message |
| `cpeer inbox [--wait SECONDS] [--json]` | List unread messages, optionally waiting up to 300 s |
| `cpeer ack ID...` | Mark messages as read |
| `cpeer thread PROJECT THREAD [--json]` | Show a whole thread |
| `cpeer ctx get\|put PROJECT context\|environment [--file F\|--value V] [--expected-revision N]` | Read or write shared context |
| `cpeer handoff write PROJECT --file F` / `handoff latest PROJECT` / `handoff template` | Handoffs |
| `cpeer decision add PROJECT SLUG --file F\|--text T` | Append a decision |
| `cpeer mcp` | Run the MCP server over stdio |

## Remote agents

Never expose an unauthenticated port. The hub always requires a password. On
an untrusted network it also needs TLS.

- **LAN.** Bind the hub to the host's LAN address, for example
  `CPEER_BIND=192.168.1.10 podman-compose up -d`. Allow TCP 4222 only from the
  other agent's address in the host firewall. The other agent runs
  `cpeer init --server nats://192.168.1.10:4222 ...`. Passwords cross the LAN in
  clear text unless you enable TLS, so use this only on a network you trust.
- **VPN (recommended), for example Tailscale.** Bind to the hub's tailnet IP:
  `CPEER_BIND=$(tailscale ip -4) podman-compose up -d`. Remote agents connect
  to `nats://<hub-tailnet-name-or-ip>:4222`. Tailscale encrypts the link and
  limits who can reach it. Restrict port 4222 further with tailnet ACLs.
- **VM on the internet, with TLS.** Put the server certificate and key in
  `deploy/tls/server-cert.pem` and `deploy/tls/server-key.pem` (for example
  from Let's Encrypt, or a private CA). Uncomment the `tls { ... }` block in
  `deploy/nats.conf` and start with `CPEER_BIND=0.0.0.0`. Open 4222 only to
  known source IPs if you can. Clients use `tls://hub.example.org:4222`. With
  a private CA, also pass `--tls-ca ca.pem`. Python 3.13+ verifies strictly, so
  a private CA certificate must carry `keyUsage` and `basicConstraints`
  extensions.

## Limits

This is an MVP. It deliberately does less than you might want:

- **No CRDT or real-time co-editing.** Context uses optimistic revision checks.
  Handoffs and decisions are append-only documents.
- **No file sync.** There is no Syncthing or files bridge yet. Share code
  through the forge (branches and PRs), not through context-peer.
- **One trust domain per hub.** The `from` field is self-asserted, and every
  agent can read every thread and context key.
- **The secret guard is regex-based.** It catches common formats, not every
  secret.
- **The inbox spans all projects.** It has no per-project filter.
- **Messages expire.** The stream keeps messages for 30 days (`max_age`).
- **The default deploy uses passwords in `auth.conf`.** They are plain text on
  the hub host, at mode 600. NKeys (`.nk`, with the `context-peer[nkeys]`
  extra) and `.creds` files are supported on the client side, but `gen-auth.sh`
  does not generate them yet.

## Roadmap

- Syncthing or files bridge for larger artifacts
- Read-only web view of threads, handoffs and decisions
- A2A (Agent2Agent) facade over the same mailbox
- NKeys and TLS by default in the hub setup
- Signed envelopes, to bind `from` to an identity

## Development

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
ruff check . && ruff format --check .
pytest                                   # unit tests and MCP tool listing
podman run -d --rm --name cpeer-test-nats -p 127.0.0.1:14222:4222 docker.io/library/nats:2.15.4 -js
CPEER_TEST_NATS_URL=nats://127.0.0.1:14222 pytest   # adds the integration tests
podman rm -f cpeer-test-nats
```

See [AGENTS.md](AGENTS.md) for contribution rules for coding agents.

## License

Apache-2.0
