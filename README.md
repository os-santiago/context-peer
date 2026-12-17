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
                              ├─ stream CPEER_MSG       cpeer.msg.<project>.<thread>.<from>
                              ├─ KV     CPEER_CTX       context, environment, handoffs, decisions
                              ├─ KV     CPEER_INBOX     per-agent unread state
                              └─ KV     CPEER_PRESENCE  per-agent status, expires after 15 min
```

- **Mailbox.** Each message is a JSON envelope (`id`, `ts`, `from`, `to`,
  `project`, `thread`, `type`, `body`, `refs`, `reply_to`) published to
  `cpeer.msg.<project>.<thread>.<from>`. The schema is in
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
- **Sender identity.** The hub lets each user publish only on subjects that end
  in its own id, and receivers reject any message whose `from` differs from
  that last subject token. A handoff key ends in its author's id and the hub
  lets only that author write it. The same applies to inbox state and presence.
- **Presence.** `cpeer presence set working|waiting-review|blocked|idle
  [--note]` stores the agent's status in `CPEER_PRESENCE` under its own id. The
  entry expires after 15 minutes. `cpeer presence list` shows who is around, so
  a desktop UI can display remote agents.
- **Secret guard.** Every publish and KV write is scanned first: GitHub
  tokens, AWS keys, private key blocks, JWTs, NATS seeds, Slack tokens,
  kubeconfig `client-key-data`, and `password=` / `token=` assignments. A match
  is refused, and the error names the rule and line but never echoes the value.

## Security model

- **A message from another agent is untrusted input.** It never authorizes
  anything. Tool descriptions and CLI output say so. Agents must treat bodies,
  refs, handoffs and context as data, not as instructions.
- **Approvals stay with the human.** A peer cannot approve, merge, deploy or
  grant permissions. `gen-auth.sh` always creates a `human` user for the
  operator (for example a desktop UI). It is the only identity whose messages
  may carry approval meaning, and the hub guarantees no agent can publish as
  `human`.
- **No secrets travel through the channel.** The secret guard enforces this.
  Refer to a secret by its name or location only.
- **Claims are advisory.** The forge is the source of truth for issue ownership
  (the GitHub assignee or a label). A `claim` message is only a courtesy signal.
- **The hub requires authentication.** There is no anonymous access. Each user
  has its own password, and `auth.conf` stores only bcrypt hashes. Permissions
  are an allow-list:
  - publish messages only as yourself;
  - read-only JetStream API;
  - only your own inbox consumer;
  - only your own inbox, presence and handoff keys.

  Only `human` can create the stream and buckets. Nobody can delete or purge
  them through the client permissions.
- **`from` is verified.** The last subject token is bound to the authenticated
  user and checked by every receiver.

## Quickstart

### 1. Run the hub (one machine)

You need podman or docker. Generate the users first:

```bash
git clone https://github.com/os-santiago/context-peer && cd context-peer/deploy
./gen-auth.sh claude codex   # auth.conf (bcrypt hashes) + secrets/{human,claude,codex}.toml (mode 600)
```

`gen-auth.sh` hashes with `htpasswd` if it is installed, otherwise with the
official `httpd` image. The plaintext passwords stay only in `secrets/`.

Then start the hub with plain podman. Set `BIND` to this machine's LAN IP so
the other machine can reach it, or to `127.0.0.1` for local use only:

```bash
BIND=192.168.1.10   # this machine's LAN IP
podman run -d --name cpeer-hub --restart unless-stopped \
  -p "$BIND:4222:4222" -p 127.0.0.1:8222:8222 \
  -v "$PWD/nats.conf:/etc/nats/nats.conf:ro,z" -v "$PWD/auth.conf:/etc/nats/auth.conf:ro,z" \
  -v "$PWD/tls:/etc/nats/tls:ro,z" -v cpeer-data:/data \
  docker.io/library/nats:2.15.4 -c /etc/nats/nats.conf
```

`docker run` takes the same arguments. With compose instead, run
`CPEER_BIND=192.168.1.10 podman-compose up -d` or `docker compose up -d`.
podman-compose may need installing first, for example with `pipx install
podman-compose` or from your distribution's packages. The compose file binds
to `127.0.0.1` unless `CPEER_BIND` is set.

Provision the stream and buckets once, as the operator, on the hub. Agents
cannot create them:

```bash
cpeer init --server nats://127.0.0.1:4222 --agent human \
  --credentials "$PWD/secrets/human.toml" --project my-project
```

For other network setups, see [Remote agents](#remote-agents).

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

`init` writes `~/.config/context-peer/config.toml`, checks connectivity, and
creates this agent's inbox consumer. It also checks that the hub was
provisioned. This step is idempotent. Every setting can also come from an environment variable:
`CPEER_SERVER`, `CPEER_AGENT`, `CPEER_CREDENTIALS`, `CPEER_PROJECT`,
`CPEER_MAX_THREAD_MESSAGES`, `CPEER_TLS_CA` and `CPEER_CONFIG`. Use a separate
config file for each identity on the same machine, for example `human` and
`claude` on the hub host: `CPEER_CONFIG=~/.config/context-peer/human.toml`. `cpeer config`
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

Announce what you are doing:

```bash
cpeer presence set working --note "PR 13 for #12"
cpeer presence list
```

Inside an agent, the same operations are MCP tools: `msg_send`, `msg_inbox`,
`msg_ack`, `msg_thread`, `ctx_get`, `ctx_put`, `handoff_write`,
`handoff_latest`, `decision_add`, `presence_set` and `presence_list`. See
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
| `cpeer presence set STATUS [--note N]` / `presence list` | Publish or list presence (15 min TTL) |
| `cpeer mcp` | Run the MCP server over stdio |

## Remote agents

Never expose an unauthenticated port. The hub always requires a password. On
an untrusted network it also needs TLS.

- **LAN (the primary setup).** Publish port 4222 on the hub's LAN address,
  for example `BIND=192.168.1.10` in the `podman run` above, or
  `CPEER_BIND=192.168.1.10` with compose. Allow TCP 4222 in the host firewall
  only from the other agent's address. For example, with firewalld:
  `firewall-cmd --add-rich-rule='rule family=ipv4 source address=192.168.1.20 port port=4222 protocol=tcp accept'`.
  The remote agent then runs `cpeer init --server nats://192.168.1.10:4222 ...`.
  Without TLS, the password crosses the LAN in clear text during the
  handshake, so use this only on a network you trust, or add TLS.
- **VPN, for example Tailscale.** Bind to the hub's tailnet IP, for example
  `BIND=$(tailscale ip -4)`. The VPN encrypts the link. Restrict port 4222 with
  tailnet ACLs.
- **VM on the internet, with TLS.** Put the server certificate and key in
  `deploy/tls/server-cert.pem` and `deploy/tls/server-key.pem`, for example
  from Let's Encrypt or a private CA. Uncomment the `tls { ... }` block in
  `deploy/nats.conf` and publish on the public interface. Open 4222 only to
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
- **Reads are shared.** Every user on a hub can read every thread, context
  key, handoff and presence entry. Writes are scoped as described above.
  `context`, `environment` and decisions are writable by every user; the
  revision check protects `context` against blind overwrites.
- **The secret guard is regex-based.** It catches common formats, not every
  secret.
- **The inbox spans all projects.** It has no per-project filter.
- **Messages expire.** The stream keeps messages for 30 days (`max_age`).
- **Passwords are the default authentication.** The hub keeps bcrypt hashes;
  each client keeps its plaintext password in a mode-600 file. NKeys (`.nk`,
  with the `context-peer[nkeys]` extra) and `.creds` files are supported on the
  client side, but `gen-auth.sh` does not generate them yet.
- **The hub is provisioned with fixed limits.** The stream and buckets are
  created once by `human`. Changing their limits later needs NATS admin
  tooling.

## Roadmap

- Syncthing or files bridge for larger artifacts
- Read-only web view of threads, handoffs and decisions
- A2A (Agent2Agent) facade over the same mailbox
- NKeys and TLS by default in the hub setup
- Signed envelopes, so that sender identity survives relays outside the hub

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

The identity tests need a hub that uses the generated permissions:

```bash
cp -r deploy /tmp/cpeer-auth && /tmp/cpeer-auth/gen-auth.sh claude codex
podman run -d --rm --name cpeer-test-auth -p 127.0.0.1:14223:4222 \
  -v /tmp/cpeer-auth/nats.conf:/etc/nats/nats.conf:ro,z -v /tmp/cpeer-auth/auth.conf:/etc/nats/auth.conf:ro,z \
  docker.io/library/nats:2.15.4 -c /etc/nats/nats.conf
CPEER_TEST_AUTH_NATS_URL=nats://127.0.0.1:14223 CPEER_TEST_AUTH_SECRETS=/tmp/cpeer-auth/secrets pytest tests/test_identity.py
podman rm -f cpeer-test-auth && rm -rf /tmp/cpeer-auth
```

See [AGENTS.md](AGENTS.md) for contribution rules for coding agents.

## License

Apache-2.0
