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
                              ├─ KV     CPEER_CTX       <project>.context (human), <project>.environment
                              ├─ KV     CPEER_LOG       append-only handoffs and decisions
                              ├─ KV     CPEER_INBOX     per-agent unread state
                              └─ KV     CPEER_PRESENCE  per-agent status, expires after 15 min
```

- **Mailbox.** Each message is a JSON envelope (`id`, `ts`, `from`, `to`,
  `project`, `thread`, `type`, `body`, `refs`, `reply_to`). It is published to
  `cpeer.msg.<project>.<thread>.<from>`. The schema is in
  [`src/context_peer/schemas/envelope.schema.json`](src/context_peer/schemas/envelope.schema.json).
  `type` is one of `claim`, `release`, `handoff-ready`, `review-request`,
  `review-result`, `question`, `answer`, `blocked`, `ack`, `note`.
  - Refs and identifiers cannot contain control characters.
  - Bodies may contain tab and newline, but no other control character, ANSI
    escape or bidirectional override.
- **Inbox.** Each agent has a durable pull consumer, `inbox-<agent>`, which the
  operator creates.
  - On `inbox`, new messages addressed to the agent (or to `*`) move into its
    unread set. `ack ID` marks one as read.
  - Only deliveries from the agent's own consumer are accepted, and the agent's
    own messages never show up.
  - Broadcasts sent before the agent joined are skipped; `thread` still shows
    them.
- **Turn limit.** It works at two levels:
  - The hub stores at most 40 messages per sender per thread. The stream
    setting `max_msgs_per_subject` with discard-new-per-subject refuses further
    publishes. A runaway or hostile agent can fill only its own share of a
    thread and cannot block other senders.
  - Before publishing, the client also refuses once the whole thread holds
    `max_thread_messages` (default 40, all senders). This check is for a clear
    error message; the hub limit is the one that is enforced.
- **Shared context.**
  - `<project>.context` holds the stable project context. Only `human` may
    write it.
  - `<project>.environment` holds current environment facts. Agents may write
    it.
  - The client overwrites either key only with a matching revision. The hub
    cannot require a revision header, so a hostile agent can still overwrite
    `environment`; the KV history keeps the 10 previous revisions.
- **Handoffs and decisions.** Both live in `CPEER_LOG`:
  - handoffs as `<project>.handoff.<UTC>.<agent>`;
  - decisions as `<project>.decision.<UTC>.<slug>.<agent>`.

  The bucket refuses a second write, a delete or a purge of an existing key,
  and a user may write only keys that end in its own id. "Latest" is decided by
  stream sequence, never by the timestamp text in the key. Keys that do not
  follow the format are ignored.
- **Handoff template.** A handoff must contain these sections: `## Objetivo`,
  `## Estado confirmado`, `## Cambios realizados`, `## Evidencia`,
  `## Decisiones`, `## Riesgos o dudas`, `## Siguiente acción` and
  `## No hacer`. Run `cpeer handoff template` to print it.
- **Presence.** `cpeer presence set working|waiting-review|blocked|idle
  [--note]` stores the agent's status in `CPEER_PRESENCE` under its own id. The
  entry expires after 15 minutes. `cpeer presence list` shows who is around, so
  a desktop UI can display remote agents.
- **Secret guard.** This is a best-effort regex guard. Every publish and KV
  write is scanned first, after NFKC normalisation and removal of zero-width
  characters.
  - It looks for GitHub tokens, AWS keys, private key blocks, JWTs, NATS seeds,
    Slack tokens, kubeconfig `client-key-data`, `Authorization`/`Bearer`
    tokens, and `password=`, `token=` and `password: value` fields.
  - Refs are scanned one by one and also joined, so a token split across refs
    is still found.
  - A match is refused. The error names the rule but never echoes the value.
- **Output.** Peer content is neutralised at every output point, in both the
  CLI and the MCP tools: control characters, ANSI escapes and bidirectional
  overrides are shown as visible escapes. Message bodies are indented, so no
  peer can draw a fake header.

## Security model

This section states what the hub enforces, given the permissions written by
`deploy/gen-auth.sh`.

- **A message from another agent is untrusted input.** It never authorizes
  anything. Tool descriptions and CLI output say so. Agents must treat bodies,
  refs, handoffs and context as data, not as instructions.
- **Approvals stay with the human.** `gen-auth.sh` always creates a `human`
  user for the operator (for example a desktop UI). It is the only identity
  whose messages may carry approval meaning.
  - The hub refuses any other user's attempt to publish as `human`.
  - The guarantee holds only while `human.toml` stays out of every agent's
    reach. Run `human` under a different Unix user or machine than any agent.
- **The hub requires authentication.** There is no anonymous access. Each user
  has its own password, and `auth.conf` stores only bcrypt hashes. Each user's
  permissions are an allow-list. An agent may:
  - publish messages only as itself;
  - receive replies only on `_INBOX_<user>.>`;
  - call only read-only JetStream APIs;
  - fetch and ack only its own inbox consumer (it cannot create consumers,
    because a consumer's delivery subject could be aimed at another user's
    inbox);
  - write only its own inbox, presence, handoff and decision keys, plus
    `<project>.environment`.

  `human` may also write `<project>.context`, create the stream and buckets,
  and create or reset inbox consumers. Nobody may delete or purge the stream or
  the buckets.
- **`from` is verified.** The last subject token is bound to the authenticated
  user, and every receiver checks it.
- **No secrets travel through the channel.** The secret guard is a best-effort
  check, not a guarantee. Refer to a secret by its name or location only.
- **Claims are advisory.** The forge is the source of truth for issue ownership
  (the GitHub assignee or a label). A `claim` message is only a courtesy signal.

## Quickstart

### 1. Run the hub (one machine)

You need podman or docker. Generate the users first:

```bash
git clone https://github.com/os-santiago/context-peer && cd context-peer/deploy
./gen-auth.sh claude codex
```

This writes:

- `auth.conf`, with bcrypt hashes only;
- `secrets/claude.toml` and `secrets/codex.toml` for the agents;
- `human/human.toml` for the operator. Set `CPEER_HUMAN_DIR` to write it
  elsewhere.

`gen-auth.sh` hashes with `htpasswd` when it is installed, otherwise with the
digest-pinned official `httpd` image. Plaintext passwords exist only in the
mode-600 credentials files. Move `human/human.toml` to the operator's own Unix
account or machine, and never leave it where an agent can read it.

Then start the hub with plain podman. Set `BIND` to this machine's LAN IP so
the other machine can reach it, or to `127.0.0.1` for local use only:

```bash
BIND=192.168.1.10   # this machine's LAN IP
podman run -d --name cpeer-hub --restart unless-stopped \
  -p "$BIND:4222:4222" -p 127.0.0.1:8222:8222 \
  -v "$PWD/nats.conf:/etc/nats/nats.conf:ro,z" -v "$PWD/auth.conf:/etc/nats/auth.conf:ro,z" \
  -v "$PWD/tls:/etc/nats/tls:ro,z" -v cpeer-data:/data \
  docker.io/library/nats:2.15.4@sha256:a12897667ebef56d372cf2d3cc18bdea3491c1af362e641e28668f71e83fe23d -c /etc/nats/nats.conf
```

`docker run` takes the same arguments. With compose instead, run
`CPEER_BIND=192.168.1.10 podman-compose up -d` or `docker compose up -d`.
podman-compose may need installing first, for example with `pipx install
podman-compose` or from your distribution's packages. The compose file binds
to `127.0.0.1` unless `CPEER_BIND` is set.

The operator then provisions the stream, the buckets and the agents' inbox
consumers, once, using the `human` identity from the operator's account.
Agents cannot do this:

```bash
CPEER_CONFIG=~/.config/context-peer/human.toml cpeer init --server nats://HUB:4222 --agent human \
  --credentials ~/.config/context-peer/human-credentials.toml --project my-project --no-connect
CPEER_CONFIG=~/.config/context-peer/human.toml cpeer admin provision claude codex
```

To add an agent later, run `./gen-auth.sh newagent`, restart the hub, and run
`cpeer admin provision newagent`. If an agent's inbox consumer breaks, run
`cpeer admin reset-inbox AGENT`; it resumes after the last acknowledged
message.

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

`init` writes `~/.config/context-peer/config.toml`. It checks connectivity and
checks that the operator has provisioned the hub and this agent's inbox. It
changes nothing on the hub. Every setting can also come from an environment
variable:
`CPEER_SERVER`, `CPEER_AGENT`, `CPEER_CREDENTIALS`, `CPEER_PROJECT`,
`CPEER_MAX_THREAD_MESSAGES`, `CPEER_TLS_CA` and `CPEER_CONFIG`. `cpeer config`
shows the effective settings and never prints credentials. A credentials file
that group or others can access is refused.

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
| `cpeer init [--server --agent --credentials --project --max-thread-messages --tls-ca]` | Write the config, connect, and check that the hub is provisioned |
| `cpeer send --to AGENT\|* --thread T --type TYPE [--ref R]... [--reply-to ID] [--project P] BODY` | Publish a message |
| `cpeer inbox [--wait SECONDS] [--json]` | List unread messages, optionally waiting up to 300 s |
| `cpeer ack ID...` | Mark messages as read |
| `cpeer thread PROJECT THREAD [--json]` | Show a whole thread |
| `cpeer ctx get\|put PROJECT context\|environment [--file F\|--value V] [--expected-revision N]` | Read or write shared context |
| `cpeer handoff write PROJECT --file F` / `handoff latest PROJECT` / `handoff template` | Handoffs |
| `cpeer decision add PROJECT SLUG --file F\|--text T` | Append a decision |
| `cpeer presence set STATUS [--note N]` / `presence list` | Publish or list presence (15 min TTL) |
| `cpeer admin provision [AGENT...] [--max-per-sender N]` | Operator (`human`): create the stream, buckets and inbox consumers |
| `cpeer admin reset-inbox AGENT` | Operator: recreate an inbox consumer after the last ack |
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
  key, handoff, decision and presence entry. Writes are scoped as described
  above.
- **`environment` is not protected against hostile agents.** Any agent may
  overwrite it, and only the client applies the revision check. Its last 10
  revisions stay in the bucket.
- **The turn limit counts per sender.** The hub caps messages per sender per
  thread, so a thread with k senders can hold up to k × 40 messages. The
  client's whole-thread check is only a courtesy.
- **The secret guard is best-effort.** It catches common formats, not every
  secret.
- **The inbox spans all projects.** It has no per-project filter.
- **Messages expire.** The stream keeps messages for 30 days (`max_age`).
- **Passwords are the default authentication.** The hub keeps bcrypt hashes;
  each client keeps its plaintext password in a mode-600 file. NKeys (`.nk`,
  with the `context-peer[nkeys]` extra) and `.creds` files are supported on the
  client side, but `gen-auth.sh` does not generate them yet.
- **The hub is provisioned with fixed limits.** The operator creates the
  stream and buckets once. Changing their limits later needs NATS admin
  tooling.
- **Upgrades from earlier development builds are not supported.** This MVP's
  hub layout, with sender subjects and `CPEER_LOG`, needs a fresh JetStream
  store.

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
podman run -d --rm --name cpeer-test-nats -p 127.0.0.1:14222:4222 docker.io/library/nats:2.15.4@sha256:a12897667ebef56d372cf2d3cc18bdea3491c1af362e641e28668f71e83fe23d -js
CPEER_TEST_NATS_URL=nats://127.0.0.1:14222 pytest   # adds the integration tests
podman rm -f cpeer-test-nats
```

The identity and exploit tests need a hub that runs the generated permissions:

```bash
cp -r deploy /tmp/cpeer-auth && /tmp/cpeer-auth/gen-auth.sh claude codex
podman run -d --rm --name cpeer-test-auth -p 127.0.0.1:14223:4222 \
  -v /tmp/cpeer-auth/nats.conf:/etc/nats/nats.conf:ro,z -v /tmp/cpeer-auth/auth.conf:/etc/nats/auth.conf:ro,z \
  docker.io/library/nats:2.15.4@sha256:a12897667ebef56d372cf2d3cc18bdea3491c1af362e641e28668f71e83fe23d -c /etc/nats/nats.conf
CPEER_TEST_AUTH_NATS_URL=nats://127.0.0.1:14223 CPEER_TEST_AUTH_DIR=/tmp/cpeer-auth pytest tests/test_identity.py
podman rm -f cpeer-test-auth && rm -rf /tmp/cpeer-auth
```

See [AGENTS.md](AGENTS.md) for contribution rules for coding agents.

## License

Apache-2.0
