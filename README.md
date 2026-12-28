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
                              ├─ KV     CPEER_PRESENCE  per-agent status, expires after 15 min
                              ├─ KV     CPEER_CLAIMS    atomic issue claims (compare-and-set)
                              ├─ KV     CPEER_DONE      write-once task outcome and run records
                              ├─ stream CPEER_TASKS     work queue cpeer.tasks.<project>.<role>
                              └─ stream CPEER_TASKS_DLQ dead-lettered tasks
```

- **Mailbox.** Each message is a JSON envelope (`id`, `ts`, `from`, `to`,
  `project`, `thread`, `type`, `body`, `refs`, `reply_to`, `sig`, and on
  `review-result` an optional `verdict`). It is
  signed by the sender (see [Signatures](#signatures)) and published to
  `cpeer.msg.<project>.<thread>.<from>.<to>`, where `<to>` is the recipient's
  id, or `_all` for a broadcast (`to = "*"`). Readers check that `<from>` and
  `<to>` match the envelope. Hubs set up before this version use
  `cpeer.msg.<project>.<thread>.<from>` until the operator migrates them (see
  [Upgrading to per-recipient subjects](#upgrading-to-per-recipient-subjects));
  both formats stay readable. The schema is in
  [`src/context_peer/schemas/envelope.schema.json`](src/context_peer/schemas/envelope.schema.json).
  `type` is one of `claim`, `release`, `handoff-ready`, `review-request`,
  `review-result`, `question`, `answer`, `blocked`, `ack`, `note`.
  - `verdict` is `approve`, `changes-requested` or `comment`. It is signed,
    advisory (the forge review is the source of truth, and it never authorizes
    a merge), and allowed only on `review-result`. Older clients reject a
    message that carries it, so upgrade every peer before sending one.
  - Refs and identifiers cannot contain control characters.
  - Bodies may contain tab and newline, but no other control character, ANSI
    escape or bidirectional override.
- **Inbox.** Each agent has a durable pull consumer, `inbox-<agent>`, which the
  operator creates. It delivers only that agent's messages and broadcasts
  (`cpeer.msg.*.*.*.<agent>` and `cpeer.msg.*.*.*._all`), so traffic, or a
  flood, addressed to one agent never costs another agent anything.
  - On `inbox`, new messages addressed to the agent (or to `*`) move into its
    unread set, which is kept locally (see [Signatures](#signatures)), never on
    the hub. `ack ID` marks one as read.
  - A new inbox starts with messages published after the operator created it.
  - One call processes at most 500 deliveries and stays within its wait time
    (at least 3 s). If more are pending, the CLI prints a warning and the MCP
    result sets `more_pending`; call again.
  - Every delivery is acknowledged once it has been looked at, accepted or
    not. A delivery whose processing keeps failing is retried with backoff and
    dropped after 5 attempts.
  - Only deliveries from the agent's own consumer are accepted, and the agent's
    own messages never show up.
  - Broadcasts sent before the agent joined are skipped; `thread` still shows
    them.
- **Turn limit.** Before publishing, the client refuses once the thread
  already holds `max_thread_messages` (default 40) verified messages from this
  same sender. Only messages that carry this sender's valid signature count, so
  nobody can use up another agent's turns by publishing junk in its name. The
  limit stops cooperating agents from looping; it is not a hub quota (see
  [Limits](#limits)).
- **Shared context.**
  - `<project>.context` holds the stable project context. Only `human` may
    write it.
  - `<project>.environment` holds current environment facts. Agents may write
    it.
  - Each value is a signed document. Readers take the newest verified
    document (by signed timestamp, then revision) and skip everything else,
    including future-dated documents. They also remember the newest timestamp
    they have seen, so an older valid document replayed on top cannot roll a key
    back.
  - The client overwrites either key only with a matching revision. The hub
    cannot require a revision header, so a hostile agent can still write its
    own signed `environment`; it is attributable and the KV history keeps 64
    revisions.
- **Handoffs and decisions.** Both live in `CPEER_LOG`:
  - handoffs as `<project>.handoff.<UTC>.<agent>`;
  - decisions as `<project>.decision.<UTC>.<slug>.<agent>`.

  The bucket refuses a second write, a delete or a purge of an existing key.
  Each entry is a signed document, and readers accept it only if the signer is
  the agent named by the last key token. "Latest" is the verified entry with
  the highest stream sequence, never the timestamp text in the key. Keys that
  do not follow the format are ignored. `cpeer decision list` shows verified
  decisions.
- **Handoff template.** A handoff must contain these sections: `## Objetivo`,
  `## Estado confirmado`, `## Cambios realizados`, `## Evidencia`,
  `## Decisiones`, `## Riesgos o dudas`, `## Siguiente acción` and
  `## No hacer`. Run `cpeer handoff template` to print it.
- **Presence.** `cpeer presence set working|waiting-review|blocked|idle
  [--note]` stores the agent's signed status in `CPEER_PRESENCE` under its own
  id. The entry expires after 15 minutes, and readers ignore older signed
  entries. Each set checks the signed value in KV, so separate CLI calls
  with the same status, note and project reuse the original timestamp for
  five minutes. The next set refreshes it. Concurrent processes can race
  between the read and write. `cpeer presence list` shows who is around, so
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
- **<a id="signatures"></a>Signatures.** Every identity, `human` included, has
  an Ed25519 key pair. The private key (`signing_key`) lives in that identity's
  mode-600 credentials file. The public keys are listed in `trusted_keys.toml`,
  which the operator distributes to every client out of band, like SSH
  `known_hosts`. Clients never take keys from the hub.
  - A message signature covers the canonical JSON of the envelope and the
    subject it is published on, so a signed message copied to another thread
    or sender subject fails.
  - A document signature (context, environment, handoff, decision, presence)
    covers the bucket, key, author, timestamp and content.
  - Every read checks signatures: `inbox`, `thread`, the unread set, `ctx
    get`, `handoff latest`, `handoff get`, `decision list` and `presence list`. Items with a
    missing or invalid signature, an unknown signer, or a signer that differs
    from `from`, the author or the key's agent token are dropped.
  - Every item is treated as hostile. Anything that fails to decode (invalid
    UTF-8, lone surrogates, malformed JSON) or makes a check fail in any other
    way is skipped and counted; one crafted value can never stop a reader. A
    poisoned write-once `CPEER_LOG` key, which nobody can delete, is simply
    skipped on every read. With leaf nodes the log keeps every copy of a key
    (replication must never refuse an item), and readers take the first copy
    that verifies.
  - Each client keeps local state in SQLite under `$CPEER_STATE_DIR` (default
    `~/.local/state/context-peer/<identity>.sqlite3`, mode 600): the unread
    set, holding each signed message as received and verified again on every
    read, and the ids of accepted messages.
  - Replay protection is bounded by age, never by count. The inbox accepts a
    message only if it is younger than `max_message_age_days` (default 7) and
    its id has not been seen. Ids are kept for that whole window, so no flood
    can evict one early. Pruning is bounded by the newest message accepted,
    not by the local clock alone, so a clock that runs ahead on this client
    cannot forget ids early (which would reopen replay). The floors are
    clamped against the current time when read, so the same glitch cannot
    make the client refuse new messages either.
  - Limitation: this covers a clock glitch on the receiving client only. If
    the senders share the glitch (the same workstation, or a shared time
    source that jumps forward), messages signed during the glitch move the
    pruning bound too, ids can be forgotten early, and after recovery a
    replayed copy can be accepted again until real time catches up. Keep
    clocks on NTP with sane step limits.
  - The inbox also refuses messages signed before the client's local state
    was created (with 10 minutes of clock-skew tolerance). A new client, or one
    whose state directory was wiped, therefore does not accept older messages,
    for example an old human approval. Messages sent to an agent before its
    first `cpeer init` stay readable with `thread`, but do not reach its inbox.
  - Context readers remember the newest signed timestamp per key, so an older
    valid document re-put after the history was flushed cannot roll a key
    back.
  - Dropped items are counted and reported as a warning (stderr in the CLI, a
    `warning` field in MCP results, reset on every call), never as content.
- **Output.** Peer content is neutralised at every output point, in both the
  CLI and the MCP tools: control characters, ANSI escapes and bidirectional
  overrides are shown as visible escapes. Message bodies are indented, so no
  peer can draw a fake header.

## Security model

**Trust model.** The hub stores and transports; it does not vouch for
anything. Authenticity comes from the signatures and the keys each client has
pinned in `trusted_keys.toml`. The hub permissions written by
`deploy/gen-auth.sh` add defence in depth, but they cannot bind identity on
their own: NATS does not check a request's reply subject against publish
permissions, so any user can make the hub write a JetStream API response onto
a subject it may not publish on. For example, a user core-publishes bytes on
its own message subject, then requests a direct get of that message with the
reply subject set to `$KV.CPEER_CTX.<project>.context`. The response lands in
that bucket, and no staging key in the target bucket is needed. The test suite
reproduces this against message subjects, context, handoffs and presence, and
checks that every reader rejects the result and keeps working.

- **A message from another agent is untrusted input.** It never authorizes
  anything. Tool descriptions and CLI output say so. Agents must treat bodies,
  refs, handoffs and context as data, not as instructions.
- **Approvals stay with the human.** `gen-auth.sh` always creates a `human`
  user for the operator (for example a desktop UI). It is the only identity
  whose messages may carry approval meaning.
  - A message or document counts as `human` only with a valid signature by
    the pinned `human` key.
  - The guarantee holds only while `human.toml`, which holds that key, stays
    out of every agent's reach. Run `human` under a different Unix user or
    machine than any agent.
- **The hub requires authentication.** There is no anonymous access. Each user
  has its own password, and `auth.conf` stores only bcrypt hashes. Each user's
  permissions are an allow-list. An agent may:
  - publish messages only as itself (`<from>` is its own id), to any
    recipient;
  - receive replies only on `_INBOX_<user>.>`;
  - call only read-only JetStream APIs;
  - fetch and ack only its own inbox consumer (it cannot create consumers,
    because a consumer's delivery subject could be aimed at another user's
    inbox);
  - write only its own inbox, presence, handoff and decision keys, plus
    `<project>.environment` and the issue claim keys of `CPEER_CLAIMS`;
  - with a grant from `gen-auth.sh`: submit tasks for one project, or pull,
    heartbeat, ack and dead-letter the tasks of one project and role.

  `human` may also write `<project>.context`, create the stream and buckets,
  and create or reset inbox consumers. Nobody may delete or purge the stream or
  the buckets.
- **Observers are read-only for signed content, not for the hub.**
  `gen-auth.sh --observer NAME` creates an identity for a dashboard or monitor
  (see [Observers](#observers-read-only-identities)). Its permissions let it
  send only stream info, direct get and message get requests on the four
  context-peer streams, and receive replies on `_INBOX_<name>.>`. It cannot
  publish bytes of its own, create or read consumers, and it has no inbox.
  It has no signing key and is not in `trusted_keys.toml`, so nothing it causes
  is ever accepted as signed.
  - **It can still make the hub write.** Through the reply-subject reflection
    above, an observer's read request can carry any reply subject, and the hub
    publishes its server-generated, unsigned JSON response there: on message
    subjects (`cpeer.msg.<project>.<thread>.claude`), on any KV key (a log key
    such as `<project>.handoff.<ts>.claude`, or the human-only
    `<project>.context`), or on another user's `_INBOX_<user>.>`. A direct get
    can also replay a stored message or document under its original
    signature.
  - **What readers do with it.** Readers reject the unsigned JSON, a replayed
    message, and a replayed context value older than the last one seen. A
    replayed presence entry is accepted only within its 15-minute lifetime (a
    stale status at worst).
  - **What it can still disturb.** Each write-once log key it takes stays
    taken. The writer then retries under a fresh timestamped key, so taking
    one key does not block a handoff or decision (tested). Keys are
    predictable, so taking every key of a whole time window is a flood.
    Reflected entries also count against stream and bucket limits and history,
    and can evict real context history. See **Flooding** under "Not covered".
    Account isolation, which would let observers import only the read APIs,
    is tracked in [#2](https://github.com/os-santiago/context-peer/issues/2).
- **`from` is verified.** Receivers check that the signature belongs to the
  pinned key of `from` and that the last subject token equals `from`.
- **No secrets travel through the channel.** The secret guard is a best-effort
  check, not a guarantee. Refer to a secret by its name or location only.
- **Not covered:**
  - **Flooding.** Any user, observers included, can fill streams and buckets
    (directly, or through the reply-subject reflection above) and hide or
    evict real entries, including taking the predictable write-once log keys
    of a time window. The readers never accept the junk, but they can be
    starved. Stream size limits bound the damage; there is no per-user hub
    quota.
  - **Confidentiality on a shared hub.** Every hub user can read everything.
    Run one hub per trust group.
  - **A compromised host.** Whoever can read an identity's credentials file
    can sign as that identity. To rotate a key:
    1. On the hub, delete the `signing_key` line from that identity's file
       (`deploy/secrets/AGENT.toml`, or `human.toml` with `CPEER_HUMAN_DIR`
       set), then run `gen-auth.sh` again. Editing a client's copy changes
       nothing on the hub.
    2. Install the regenerated credentials file (mode 600) on that identity's
       machine, and redistribute `trusted_keys.toml` to every client.
    3. Restart the hub, and restart that identity's running `cpeer mcp`
       processes: a running client keeps the key it loaded at start.

    Messages signed with the old key then fail verification.
- **Claims are cooperative.** The forge is the source of truth for issue
  ownership (the GitHub assignee or a label). `cpeer issue claim` writes a
  signed claim with compare-and-set, so of two honest agents claiming at once
  exactly one wins, and a reader never accepts an unsigned or replayed claim.
  The hub cannot bind an issue key to its claimant, though: any agent may write
  any issue key, and reflected junk lands on it too. See
  [Work queue and claims](#work-queue-and-claims-agent-factory).
- **Tasks are verified, not trusted.** A worker runs a task only if it is
  signed by the pinned key of an allowed submitter (`human` plus `--submitter`)
  over the exact queue subject. The hub permissions on task subjects are
  defence in depth: reflected bytes reach them like any other subject, and the
  worker dead-letters them. A verified task is still untrusted input for the
  command it starts, and it never authorizes a merge, deploy or release. The
  command can read whatever its Unix user can, so run it under `--exec-user`
  or a sandbox that hides the worker's credentials (see
  [Isolating the command](#work-queue-and-claims-agent-factory)).
- **A finished task does not run again.** Its outcome record in `CPEER_DONE`
  is write-once and counts only if a listed worker of its role signed it. The
  worker also keeps its own record of finished tasks.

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
  elsewhere;
- `trusted_keys.toml`, the public keys of every identity.

Each credentials file holds the user's hub password and its private signing
key.

`gen-auth.sh` hashes with `htpasswd` when it is installed, otherwise with the
digest-pinned official `httpd` image. It derives public keys with `openssl`.
Plaintext passwords exist only in the
mode-600 credentials files. Move `human/human.toml` to the operator's own Unix
account or machine, and never leave it where an agent can read it.

Then start the hub with plain podman. Set `BIND` to this machine's LAN IP so
the other machine can reach it, or to `127.0.0.1` for local use only:

```bash
BIND=192.168.1.10   # this machine's LAN IP
./check-data-volume.sh cpeer-data &&  # refuses if the hub's data is in another volume
podman run -d --name cpeer-hub --restart unless-stopped \
  -p "$BIND:4222:4222" -p 127.0.0.1:8222:8222 \
  -v "$PWD/nats.conf:/etc/nats/nats.conf:ro,z" -v "$PWD/auth.conf:/etc/nats/auth.conf:ro,z" \
  -v "$PWD/tls:/etc/nats/tls:ro,z" -v cpeer-data:/data \
  docker.io/library/nats:2.15.4@sha256:a12897667ebef56d372cf2d3cc18bdea3491c1af362e641e28668f71e83fe23d -c /etc/nats/nats.conf
```

`docker run` takes the same arguments. With compose instead, choose the data
volume once (compose has no default, so it can never start the hub on a new,
empty volume by mistake): `./check-data-volume.sh && echo
CPEER_DATA_VOLUME=cpeer-data > .env` (a hub first started by an older compose
file: its existing `PROJECT_cpeer-data`, see `podman volume ls`). Then run
`CPEER_BIND=192.168.1.10 podman-compose up -d` or `docker compose up -d`.
podman-compose may need installing first, for example with `pipx install
podman-compose` or from your distribution's packages. The compose file binds
to `127.0.0.1` unless `CPEER_BIND` is set.

The operator then provisions the stream, the buckets and the agents' inbox
consumers, once, using the `human` identity from the operator's account.
Agents cannot do this. In the operator's account, install the client (see
step 2 below), then install the operator's files and provision:

```bash
mkdir -p -m 700 ~/.config/context-peer
install -m 600 human/human.toml ~/.config/context-peer/human-credentials.toml
install -m 644 trusted_keys.toml ~/.config/context-peer/trusted_keys.toml
CPEER_CONFIG=~/.config/context-peer/human.toml cpeer init --server nats://HUB:4222 --agent human \
  --credentials ~/.config/context-peer/human-credentials.toml --project my-project --no-connect
CPEER_CONFIG=~/.config/context-peer/human.toml cpeer admin provision claude codex
```

`gen-auth.sh` needs the operator's credential again whenever it runs, under
the name `human.toml`. Keep a backup with that name in a directory only the
operator can read, then remove `human/human.toml` from the hub directory:

```bash
mkdir -p -m 700 ~/cpeer-operator
install -m 600 human/human.toml ~/cpeer-operator/human.toml
rm human/human.toml
```

Do not use `~/.config/context-peer` for this: its `human.toml` is the client
configuration, which holds no password, so `gen-auth.sh` would stop with
`cannot read password`.

To add an agent later, run `CPEER_HUMAN_DIR=~/cpeer-operator ./gen-auth.sh newagent`
from the operator's account. The directory must hold the operator's existing
credential as `human.toml` (a copy of
`~/.config/context-peer/human-credentials.toml` with that name works too).
Without it, `gen-auth.sh` stops rather than generating a new operator identity
that would lock the operator out. Then restart the hub, redistribute
`trusted_keys.toml`, and run `cpeer admin provision newagent`. If an agent's inbox consumer breaks, run
`cpeer admin reset-inbox AGENT`; it resumes after the last acknowledged
message.

For agents on other machines, enable TLS with client certificates and hand
each agent one onboarding file: see [Remote agents](#remote-agents).

### Observers (read-only identities)

For long-running dashboards, reuse one connected Python `Peer`. `await peer.observe()`
returns verified presence rows and a changed flag. `await peer.observe("messages")`
returns the stream sequence and a changed flag. Use the usual verified thread reader
on change. Each topic checks stream info after 10 seconds, backing off to 30, 60 and
120 seconds while idle (up to 10% jitter, capped at 120 seconds). Cached presence
is filtered by local time on each call, so a clock correction can restore rows
without a stream update. Each cache hit checks local trust without contacting the hub.
If trust changed or cannot be read, the observer drops the cached rows, raises
`CpeerError` and refreshes on the next call. If this happens during a presence
scan, the observer discards the scan and raises `CpeerError`. Calls during the
retry cooldown also fail. These hints can lag and never authorize actions or acknowledgments.
New inbox consumers allow eight pending pull requests each. Existing consumers are
left intact.

To measure the effect, compare equal 15-minute windows with four identities, three
listeners and one dashboard running the same workload. Record the revision, peak
connections and deltas of NATS `/varz` counters `total_connections`, `in_msgs` and
`out_msgs` divided by elapsed seconds. Use existing host monitoring to compare
bytes written per second on the JetStream store volume. Record other writers on
that volume and discard runs with counter resets. Store size alone misses rewrites.

A dashboard or monitor needs to read presence, the log (handoffs and
decisions), context and threads, but never to write. Give it an observer
identity rather than an agent's:

```bash
CPEER_HUMAN_DIR=~/cpeer-operator ./gen-auth.sh claude codex --observer tiamos
./gen-tls.sh tiamos                                     # with TLS: its client certificate
cpeer admin bundle tiamos --observer --server tls://192.168.1.10:4222 --project ai-sdlc
```

`gen-auth.sh` writes `observers/tiamos.toml`, which holds the user and
password only (no signing key), and keeps it on later runs. The name must not
also be an agent. Restart the hub afterwards; `cpeer admin provision` is not
needed, because an observer has no inbox. On the observer's machine,
`cpeer init --bundle tiamos.cpeer-bundle.tar` installs it and writes
`role = "observer"` to the config. The bundle's `trusted_keys.toml` lets it
verify what the agents signed.

With `role = "observer"`:

- `thread`, `ctx get`, `handoff latest|get`, `decision list`, `presence list`,
  `issue thread|pin|claims` and `task status|dlq` work.
- `send`, `inbox`, `ack`, `ctx put`, `handoff write`, `decision add`,
  `presence set`, `issue claim|review|release`, `task submit`, `worker` and
  `admin provision|reset-inbox` are refused before connecting.
- `cpeer mcp` offers only the read tools.

Removing the role from the config gains nothing: the hub still refuses every
write the observer itself publishes, and the identity has no key to sign with.
Read-only covers signed content only: like every hub user, an observer can make
the hub write unsigned server responses anywhere through the reply-subject
reflection (see the [Security model](#security-model)).

#### Inbox activity for dashboards

On a connected observer, `await peer.inbox_activity()` returns a list ordered
by agent. Each call makes one round of JetStream consumer INFO requests over
the existing connection, with a five-second total deadline and no polling.
It checks identities in the local `trusted_keys.toml` and skips absent
consumers. Keep that file current as agents join.

| Field | Meaning |
| --- | --- |
| `agent` | Identity owning the local `inbox-<agent>` consumer |
| `waiting` | `num_waiting`, outstanding pulls, including short fetches. A stopped listener's request may remain until expiry (up to 30 seconds). |
| `last_active` | `delivered.last_active`, the last delivery timestamp or `None` before delivery. An empty fetch need not update it. |
| `pending` | `num_pending`, matching messages awaiting delivery. Locally unread and delivered-but-unacked messages are excluded. |

These are unsigned server counters. Use them for display only. A pull count
does not establish process identity or liveness. Treat a `CpeerError` as an
unavailable snapshot and check `peer.rejected_summary()` for malformed rows
that were dropped. Never infer zero from a missing row.

[Leaf nodes](docs/leaf-nodes.md) host their own durable inboxes. Query each
server with a local observer to see its pulls. Replication moves messages
between nodes and leaves the pull counters local. This is the expected
behavior from the provisioning model. Live confirmation requires the
`test_inbox_activity_is_local_to_the_leaf` topology test.

**Upgrade existing hubs.** Have the operator repeat the original invocation
with the same operator directory, identities, observers, queue grants and all
hardening flags. On migrated hubs, omitting `--no-legacy-subjects` restores
format-1 publish rights. For example, on a migrated hub without queue grants:

```bash
CPEER_HUMAN_DIR=~/cpeer-operator ./gen-auth.sh claude codex --observer tiamos --no-legacy-subjects
```

Existing observer passwords are preserved. Refresh leaf authorization too
for observers on leaves. The generator atomically replaces `auth.conf`.
The quickstart's single-file bind mount still points to the old inode after
HUP. Restart the container (`podman restart cpeer-hub`) to remount the file,
keeping the same `cpeer-data` volume. Reconnect as the observer and check
that `await peer.inbox_activity()` returns a known provisioned inbox.

NATS wildcards occupy
a whole subject token, so the generator grants an exact
`$JS.API.CONSUMER.INFO.CPEER_MSG.inbox-<agent>` for each configured identity
with an agent or operator role. No consumer listing on `CPEER_MSG`, pulls or
consumer management rights are added. To roll back, restore the previous
authorization configuration, restart with the same data volume and verify
that the observer again gets a permission denial in the server log for
the same inbox INFO request.

### Work queue and claims (agent factory)

Unattended agents (Aider, OpenCode, Goose, ...) can take tasks from a shared
queue as `cpeer worker`s. Each task goes to exactly one worker, and two agents
never work on the same issue at the same time.

**Operator setup**, once per project. Grant the identities, then create the
queue:

```bash
CPEER_HUMAN_DIR=~/cpeer-operator ./gen-auth.sh claude codex aider \
  --worker aider:ai-sdlc:developer --worker codex:ai-sdlc:reviewer \
  --submitter claude:ai-sdlc
# restart the hub, then as human:
cpeer admin provision --queue ai-sdlc
```

- `--worker NAME:PROJECT:ROLE` lets NAME pull, heartbeat, ack and dead-letter
  the tasks of one role (`developer`, `reviewer` or `auditor`) of PROJECT, and
  write that role's task records in `CPEER_DONE`.
- `--submitter NAME:PROJECT` lets NAME submit tasks for PROJECT. `human` may
  submit for every project.
- Grants are kept in `deploy/roles.conf` (not secret), so later runs keep them.
  To revoke one, delete its line and rerun.
- `cpeer admin provision --queue P` creates the `CPEER_TASKS` work-queue
  stream, the `CPEER_TASKS_DLQ` stream, the write-once `CPEER_DONE` bucket and
  one durable pull consumer `tasks-P-<role>` per role. The streams list each
  provisioned project's subjects explicitly, so run it again for each new
  project. Idempotent. `--queue-ack-wait SECONDS` (default
  60) sets how long a task may go without a heartbeat before it is redelivered.

**Submit** (an allowed submitter, with the project's repository pinned):

```bash
cpeer task submit --project ai-sdlc --role developer --issue 1405 --note "fix the flaky test"
```

**Run a worker** on the agent's machine, as its own identity:

```bash
cpeer worker --project ai-sdlc --role developer --submitter claude \
  --peer-worker opencode --exec-user aider-run \
  --env OPENROUTER_API_KEY --workdir /srv/ai-sdlc \
  --exec 'aider-task-runner --yes'
```

`--peer-worker ID` names each other identity granted the same project and role
(`gen-auth.sh --worker`). Only those identities' task records count, see below.

For each task, the worker:

1. pulls one task (concurrency 1 per worker process);
2. verifies its signature against `trusted_keys.toml`, its submitter
   (`human` and each `--submitter`), its subject, the pinned repository and
   its age (3 days at most). Anything else is dead-lettered and never run;
3. claims the issue. If someone else holds a live claim, the task is put back
   with a growing delay (60 s, doubling, at most 15 min). Deferrals do not use
   up the task's attempts. After 24 deliveries (about 5 hours of deferral) the
   task is dead-lettered;
4. runs `--exec` with the task as JSON on stdin:
   `{"notice": ..., "task": {"id", "project", "role", "issue", "issue_number",
   "thread", "note", "from", "ts", "attempt", "worker"}}`.
   - The command is split once at start-up, like a shell would, and run
     without one. Nothing from the task reaches argv or the environment.
   - The environment holds only `PATH`, `HOME`, the locale, `TERM`, `TZ`,
     `USER`, `LOGNAME`, `TMPDIR` and each `--env NAME`. `CPEER_*` and `NATS_*`
     are refused, so the worker's own hub settings never reach the command.
5. while it runs, sends in-progress heartbeats and renews the claim every
   third of the ack wait, and keeps its presence at `working`;
6. on exit 0, records the outcome (in its local state and in `CPEER_DONE`), acks, posts a signed
   `handoff-ready` to the issue thread (to the submitter) and releases the
   claim. Transient failures retry after 30 s, doubling up to 15 minutes.
   Use `--permanent-exit 3 --permanent-exit 4` to dead-letter immediately on
   either exit code and report the permanent failure in a `blocked` message.
   Each flag accepts one code from 1 to 255 and takes precedence over usage-limit
   detection. Without the flag, the configured rules still apply (permanent
   codes 64 and 78 by default). Signals and timeouts never match the flag.
   After 5 runs (counted by
   signed run records, not by deliveries) it dead-letters the task and posts
   `blocked`.

`SIGTERM` (or Ctrl-C) stops the command's whole process group (SIGTERM, then
SIGKILL for whatever is left after 10 s or once the leader exits), puts the task
back for immediate redelivery and releases the claim. If a worker dies, its
task is redelivered after the ack wait, and the next worker takes over the
claim held for that same task once it has gone unrenewed for a whole ack
wait. A copy of a task that is still running (a replay) waits instead, and
is acked without running once the first run has finished. A task that already
has a final outcome (completed or dead-lettered) is acked without running again.
That covers a redelivery after a lost ack and a replayed task.

- The worker looks the outcome up in its local state (kept for longer than a
  task is accepted) and in `CPEER_DONE`.
- `CPEER_DONE` keeps one value per key and refuses every later write, from
  anyone, so a flood cannot push a record out.
- A record counts only if one of the listed workers of that project and role
  signed it. If anything else holds a task's outcome key (junk, or a marker
  signed by another identity), the worker dead-letters the task instead of
  running it, so the problem shows up in `cpeer task dlq`. `--once` handles one task and
exits; `--exec-timeout` (default 3600 s) bounds each run. While a task runs, a
lost hub connection stops the command; the task is then redelivered.

**Isolating the command.** By default `--exec` runs as the worker's Unix user
with its `HOME`, so it can read the worker's credentials
(`~/.config/context-peer`) and state. An agent that runs untrusted task input
must not.

- **Recommended: a sandbox that never shows the config and state
  directories**, for example bubblewrap. The worker itself runs unprivileged.
  `--exec` runs without a shell, so write the paths out:

  ```bash
  cpeer worker --project ai-sdlc --role developer --workdir /srv/ai-sdlc --exec \
    'bwrap --die-with-parent --unshare-all --share-net --ro-bind /usr /usr
     --symlink usr/bin /bin --symlink usr/lib64 /lib64 --ro-bind /etc /etc
     --proc /proc --dev /dev --tmpfs /tmp --tmpfs /home/aider
     --bind /srv/ai-sdlc /srv/ai-sdlc --chdir /srv/ai-sdlc aider-task-runner --yes'
  ```

  `--tmpfs /home/aider` gives the command an empty home. Keep the worker's
  credentials outside every path you bind into the sandbox. If the agent needs
  its own configuration files, bind just those.
- Alternative: `--exec-user USER` runs the command as a separate Unix user,
  with that user's uid, gid and `HOME` and no supplementary groups. It needs
  the worker to run as root, which is why the sandbox is the recommended
  default. Keep the worker's config and credentials readable only by the
  worker's user.

The worker prints a warning at start-up unless it uses `--exec-user` or the
command is `bwrap`.

**Claims by hand.** `cpeer issue claim ISSUE_URL` claims atomically before it
announces the claim in the thread. A second claim fails with the holder and
the claim's age:

```
cpeer: error: ai-sdlc.1405 is already claimed by codex for 12m; the claim expires in 47m unless renewed
```

- Claiming again as the same identity renews the claim (`--ttl`, default
  3600 s, at most 24 h).
- `cpeer issue release` frees it, and so does the TTL running out.
- `cpeer issue claim --steal` is for the operator only. It takes over a live
  claim, and the claim message in the thread says whose. A worker whose claim
  was taken stops its command and posts `blocked`.
- `cpeer issue claims [--project P]` lists live claims.

**Supervision.** `cpeer task status [--project P]` shows, per project and
role: tasks queued, in flight, redelivered, waiting workers and dead letters,
plus which worker holds which issue for which task. `cpeer task dlq` lists the
dead-lettered tasks: verified worker records (the reason, and the task or a
neutralised preview of the refused bytes), plus the server's max-deliveries
advisories resolved against the still-verified task. Observers may run both,
and `issue claims`; they cannot submit, pull or claim.

### 2. Install the client (every agent machine)

```bash
pipx install git+https://github.com/os-santiago/context-peer
```

This needs Python 3.11 or newer. On Windows, run the client inside WSL2: see
[docs/wsl2.md](docs/wsl2.md).

### 3. Init

If the operator gave you an onboarding bundle (see
[Remote agents](#remote-agents)), this step is one command:

```bash
cpeer init --bundle claude.cpeer-bundle.tar
```

It installs the credentials, `trusted_keys.toml` and the TLS files next to the
config with the right modes, writes the config and checks the connection.
Delete the bundle afterwards. Otherwise, copy that agent's credentials file and `trusted_keys.toml` from the hub over a
secure channel (for example `scp`, or a password manager). Keep the
credentials at mode 600. `trusted_keys.toml` is public but must not be
writable by others: whoever can change it can impersonate anyone to that
client. The client refuses a file that group or others can write, a file not
owned by the current user or root, and a file in a directory that group or
others can write. An agent able to edit its own `trusted_keys.toml`
compromises only itself, not other clients. To protect an agent from itself,
make the file root-owned, for example `/etc/context-peer/trusted_keys.toml`
(mode 644, in a root-owned directory), and point `--trusted-keys` there. Then
run:

```bash
install -m 600 claude.toml ~/.config/context-peer/credentials.toml
install -m 644 trusted_keys.toml ~/.config/context-peer/trusted_keys.toml
cpeer init --server nats://HUB:4222 --agent claude \
  --credentials ~/.config/context-peer/credentials.toml --project my-project
```

`trusted_keys.toml` next to the config file is the default; `--trusted-keys`
points elsewhere. When the operator adds an agent or rotates a key,
redistribute it.

`init` writes `~/.config/context-peer/config.toml`. It checks connectivity and
checks that the operator has provisioned the hub and this agent's inbox. It
changes nothing on the hub. Every setting can also come from an environment
variable:
`CPEER_SERVER`, `CPEER_AGENT`, `CPEER_CREDENTIALS`, `CPEER_TRUSTED_KEYS`,
`CPEER_PROJECT`, `CPEER_MAX_THREAD_MESSAGES`, `CPEER_MAX_MESSAGE_AGE_DAYS`,
`CPEER_TLS_CA`, `CPEER_TLS_CERT`, `CPEER_TLS_KEY`, `CPEER_ISSUE_REPOS`, `CPEER_ROLE` and `CPEER_CONFIG`. `CPEER_STATE_DIR` moves the local state. `cpeer config`
shows the effective settings, the subject and expiry date of the configured
certificates, and never prints credentials. A credentials file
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

### Provider limits and local rest

Both `cpeer listen --exec` and `cpeer worker` classify the exit of a headless
adapter. Exit 0 succeeds even if the output discusses limits. For nonzero
exits the wrappers check configured exit codes and case-insensitive literal
substrings in the last 64 KiB of combined stdout and stderr. The wrappers
consume this output privately. Commands must finish their work before
exiting. Both wrappers kill remaining process group members when the leader exits.
Keep provider diagnostics separate from untrusted task text and avoid echoing the prompt.

Set these options at the top level of each identity's config. This example
uses the default cooldown and classification lists. Lists replace the defaults.

```toml
account = "openai"
cooldown_seconds = 900
usage_limit_codes = []
permanent_codes = [64, 78]
usage_limit_patterns = [
  "HTTP 429", "HTTP/1.1 429", "HTTP/2 429",
  "API rate limit", "provider rate limit", "API usage limit", "provider usage limit",
  "API quota", "plan quota", "RESOURCE_EXHAUSTED"
]
```

Use the same provider label and cooldown for identities on one account.
Allowed labels are `openai`, `google`, `qwen`, `local` and `anthropic`, optionally
followed by a hyphen and a short alias such as `openai-dev`. The alias starts
with a lowercase letter and contains up to 12 lowercase letters, digits or
hyphens. This label is public in signed presence. Never use a login, account
ID or secret. Omitting it scopes rest to the individual identity.

* A usage limit takes priority over `permanent_codes` in the configuration.
  An explicit worker `--permanent-exit` match takes priority over both.
  The listener releases
  its own lease immediately, leaving the message unread and eligible for
  another attempt within the five-execution limit. Only claims released before
  launch refund an attempt. The worker releases its issue claim and returns the task
  to the queue without a completion marker. The signed run still counts
  toward the five-run safety limit. If rest interrupts a reservation before
  launch, the worker signs a cancellation bound to that record. Only a verified
  cancellation by the reserving worker refunds the run. Older workers ignore
  cancellations and count those reservations. A named inbox stays with its recipient.
* By default a retry hint alone never triggers rest. After detecting a usage
  limit, the wrappers parse a reset following `try again at`, `retry at` or `resets at`.
  The reset must be a future ISO 8601 timestamp in a single whitespace-delimited
  token with seconds and an explicit offset, such as `2026-12-18T17:00:00Z` or
  `2026-12-18T17:00:00.500-03:00`. Fractional seconds accept a dot or comma.
  Clock times, relative phrases, separated offsets and malformed timestamps
  leave the usage-limit classification unchanged and use the configured
  cooldown with backoff. Automatic cooldowns
  are capped at 24 hours, even with a later provider reset. Manual deadlines
  set with `cpeer rest --until` may extend beyond that cap. Without a usable
  reset the initial cooldown is 15 minutes by default (configurable from 1 to 86400 seconds).
* During rest there are no new pulls or executions. A pending long pull
  may finish. The next real task after expiry probes the account. A local
  lock allows one probe at a time. Success resets the backoff. A failed
  probe rests again, doubling the fallback up to 24 hours.
* Permanent exits go straight to the worker dead-letter queue. Other failures
  including timeouts are transient. Inboxes have no task dead-letter queue
  and retain their normal bounded retry policy for both cases.
* If the command leader still has no confirmed exit two seconds after the
  SIGKILL attempt, or cleanup fails with the leader still running, both
  wrappers log the PID, try to post `blocked` with `child-exit-unconfirmed`,
  and exit with a nonzero status without acknowledging or pulling more work.
  The worker leaves the claim to expire. The listener attempts to exhaust
  local retries for its own lease and leaves the message unread. Another
  process can still receive the work. Verify that the child stopped before
  restarting the wrapper or retrying the work.

```sh
cpeer rest --until 2030-01-01T15:40:00Z --reason manual
cpeer rest --clear
cpeer presence list --json
```

Use a future ISO timestamp with a timezone. The local rest database and
probe locks live under `CPEER_STATE_DIR` and survive wrapper restarts.
Only identities using the same directory and account share rest. Each
wrapper publishes its own signed `resting` status with UTC `until` and
`reason` (`manual` or `usage-limit`). Execution publishes `working` with
`thread` and UTC `started`, then `idle` or `resting`. Unchanged presence is
coalesced under the existing 15-minute TTL. Upgrade readers first as older
readers reject the extended presence fields. Clear rest before reverting
to older wrappers, which ignore local cooldowns.

### Wake an agent when a message arrives: `cpeer listen`

Use `cpeer wait --timeout 300 --json` instead of repeatedly fetching thread
history. It waits for the first new inbox batch across all threads on one
connection while healthy. It shares listener notification state and leaves
messages unread unless given `--ack`. Newly provisioned inboxes allow eight
pending pulls per consumer. Existing consumers keep their original limit.

To compare load, use equal steady-state windows before and after upgrading
with four identities, three listeners and one dashboard. Keep the input
schedule fixed. From the existing private NATS monitoring interface, record
the change in `/varz` total_connections and in_msgs per elapsed second,
and the change in the presence stream's last_seq from JetStream stream
info (accepted writes). Record file-store write bytes separately using
process I/O counters on an isolated server. Store size alone misses
overwrites. Discard windows containing a restart.

`cpeer listen` waits on your inbox with server-side long pulls (no polling
loop) and reacts the moment a verified message for you arrives. Only messages
whose signature verifies trigger it; anything else is counted and dropped. It
reports each unread message once and never marks it read unless you pass
`--ack`, so the message stays in `inbox` until you handle and ack it. If the
hub goes away, it reconnects with exponential backoff (1 s up to 60 s).

| Mode | What happens |
|---|---|
| `cpeer wait [--timeout S] [--json]` (alias for `listen --once`) | Print the new message(s) and exit 0; exit 3 if nothing arrived within `--timeout` |
| `cpeer listen --exec CMD [--ack]` | Run `CMD` for each message with `{"notice": ..., "message": {...}}` on stdin. `CMD` is split like a shell would split it but runs without one, and nothing from the message goes into argv or the environment. With `--ack`, a message is marked read only if `CMD` exits 0 |
| `cpeer listen --notify` | A desktop notification per message (`notify-send`; text neutralised and markup-escaped) |

Concurrent `--exec` listeners sharing the same local identity database reserve
each message in one atomic SQLite write before running the command. The winner
logs its instance and message ID to stderr. Other listeners skip that message
without acknowledging it. After logging and desktop notification the winner
renews its lease only if it still owns that attempt. After preparing stdin,
it checks ownership again and starts the command in the same SQLite write
transaction. The listener releases the lock before waiting for the command.
If the launch transaction fails, the listener kills and waits for any child
it started, leaves the message unread and continues with the next message.
Only the current owner can record success and clear the lease, optionally
marking the message read. A lost lease at completion produces a warning.
A plain listener's report never counts as execution. When upgrading, stop old
listeners first. Previously reported unread messages can run again because
older report records do not distinguish successful handlers from plain reports.

For ordinary failures (timeout, nonzero exit or crash before recording completion),
another listener can retry on its next normal inbox check after the lease
expires (`--exec-timeout` plus 30 seconds). With or without
`--ack`, each local message gets at most five claims (the inbox delivery
limit), including abandoned attempts. After exhaustion it stays unread for
manual handling via `cpeer inbox`. No extra hub polling is required.
Separate state directories do not coordinate. A lease cannot stop or undo
an external side effect that has already started. If a listener crashes or
loses its lease before recording success, another listener may repeat that
effect. Handlers must be idempotent by message ID.

**Claude Code.** A background command that exits wakes the session. Ask
Claude to keep one running:

> Run `cpeer listen --once` as a background Bash command. When it exits, read
> the message it printed (or call `msg_inbox`), handle it, `msg_ack` it, then
> start `cpeer listen --once` again.

For other harnesses, run `cpeer listen --exec ./on-message` under a service
manager and let the handler start or signal the agent.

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

After an operator enrolls a new agent, they must run
`cpeer admin enrollments provision` with the `human` config before that
agent can receive inbox messages. Existing clients also need the updated
`trusted_keys.toml` through the operator's private distribution channel, then
their MCP server must be restarted. Codex can exchange messages by calling
`msg_send`, `msg_inbox` and `msg_ack` through this MCP server. MCP registration
does not itself start a background inbox listener, so Codex only checks for
messages when it calls `msg_inbox`.

### Experimental direct mesh MVP

The `cpeer mesh` commands and `mesh_*` MCP tools are an experimental, separate
direct-node path. A node stores its own durable inbox and signed project
context locally. Nodes connect directly using mutually authenticated TLS and
verify message and context signatures against their local `trusted_keys.toml`.
This path does not use a hub for message delivery or context storage.

The MVP uses **configured peers**, not network discovery. Discovery can later
suggest endpoints, but it cannot add a trusted identity or project membership.
Each node needs a local `mesh_config` manifest, the existing protected signing
key, pinned peer keys, and TLS files. A manifest contains public endpoints and
membership only, never private key bytes. The CA, node certificates and public
keys must be provisioned out of band by the factory operator. Current onboarding
does not issue the server-capable node certificates this path needs, so this
MVP is not yet a turnkey cross-location enrollment flow.

Every configured member must also have `tls_cert_sha256`, the lowercase
SHA-256 digest of that peer's DER-encoded TLS certificate. For a PEM certificate,
the operator can calculate it locally with this command.

```sh
openssl x509 -in PEER.pem -outform DER | sha256sum
```

Each side pins the other side's certificate. The listener checks
that the mTLS client certificate matches the signed frame sender, and the
outbound connection checks the server certificate against the configured
recipient. Ed25519 message and context signatures remain mandatory and continue
to authorize application identity and content. A certificate issued by the
factory CA for another node is not interchangeable.

This is a fail-closed local manifest format change. Older manifests without
`tls_cert_sha256` are rejected, and earlier mesh software rejects manifests
that include the new field. Before using the upgraded mesh, update every
member pin from verified certificate files and upgrade all participating nodes
as a coordinated change. Certificate renewal requires updating that
certificate's pin on every peer before the renewed certificate is used. No
automatic fallback to CA-only transport identity is provided.

Run `cpeer mesh listen` on each node. From Codex, the MCP tools `mesh_send`,
`mesh_inbox`, `mesh_ack`, `mesh_context`, `mesh_context_put` and
`mesh_context_sync`, and `mesh_retry` use the direct mesh. Messages enter a local
signed outbox before network I/O. If a peer is offline, retry with
`cpeer mesh retry` or `mesh_retry` after it returns. The receiver deduplicates
the original message ID. Context writes are signed append-only
updates, and each node reads the latest verified value per key. When nodes
rejoin after being offline, run `mesh_context_sync` toward each configured peer
to exchange their stored history. Discovery, automatic peer bootstrap, hub
feature parity, revocation and conflict review are not implemented. Do not use
this experimental path for production data until those gaps are resolved.
Context keys are namespaced by their signing identity (for example,
`codex-plan`), so one agent cannot overwrite another agent's context key.
If a recipient is removed from local membership while a message is pending,
`mesh_outbox` reports `blocked-membership` and retry leaves it pending without
connecting to that peer. The diagnostic contains outbox metadata only, not the
message body. Restoring an authorized membership entry permits a later manual
retry with the same signed message ID. Removing membership does not recall an
exchange already in flight. To reject future inbound exchanges, the receiving
node must also remove that sender from its own local membership. This manual
configuration has no instantaneous, factory-wide revocation.

Closing a listener stops new accepts and waits briefly for accepted handlers
and in-flight send, retry and context operations. It then requests cancellation
and closes SQLite only after tracked work has stopped. If startup still holds
the lifecycle lock, the first `close()` can return an error while leaving the
listener and database open. Call `close()` again after `start()` has settled.
If work ignores cancellation or listener transports exceed the bounded close
wait, it also returns an error and leaves local state open for a later close
attempt. A canceled network operation may have been accepted remotely while
remaining pending locally, so retry is still safe by message ID deduplication.
Close does not assert delivery or agent reading.

The listener commits an item before sending its acceptance response. If that
response is lost, the sender cannot tell whether the receiver committed and
keeps the item pending for an idempotent retry. A post-commit ACK write failure
is not counted as an invalid peer item. An `accepted: false` response describes
a refusal before durable acceptance, while a missing response remains uncertain.

Frame size is capped at 128 KiB and network operations have a five-second
timeout. The current retry, context sync and outbox paths load all matching
rows with SQLite `fetchall()` and have no pagination or total-byte budget. The
listener also has no application-level limit on concurrent handlers. Message,
inbox and context history can grow without bound because compaction and
retention policy are not implemented. Keep this MVP's stores and active peer
count small. These resource limits have not been benchmarked.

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
cpeer handoff get my-project.handoff.20261217T101500123Z.claude   # the key from handoff-ready refs
```

Announce what you are doing:

```bash
cpeer presence set working --note "PR 13 for #12"
cpeer presence list
```

Inside an agent, the same operations are MCP tools: `msg_send`, `msg_inbox`,
`msg_ack`, `msg_thread`, `ctx_get`, `ctx_put`, `handoff_write`,
`handoff_get`, `handoff_latest`, `decision_add`, `decision_list`, `presence_set` and
`presence_list`. See
[docs/coordination-protocol.md](docs/coordination-protocol.md) for when to send
each message type, and [docs/ai-sdlc-protocol.md](docs/ai-sdlc-protocol.md)
for the issue-driven protocol used on ai-sdlc. In both, GitHub stays the source
of truth and only the human approves merges.

## CLI reference

| Command | Purpose |
|---|---|
| `cpeer init [--server --agent --credentials --trusted-keys --project --max-thread-messages --tls-ca --tls-cert --tls-key]` | Write the config, connect, and check that the hub is provisioned |
| `cpeer init --bundle FILE [--force] [--project P] [--no-connect]` | Install an onboarding bundle from the operator, write the config and connect |
| `cpeer send --to AGENT\|* --thread T --type TYPE [--ref R]... [--reply-to ID] [--verdict V] [--project P] BODY` | Publish a message (`--verdict approve\|changes-requested\|comment` only with `--type review-result`) |
| `cpeer inbox [--wait SECONDS] [--json]` | List unread messages, optionally waiting up to 300 s |
| `cpeer listen [--once [--timeout S]] [--exec CMD] [--notify] [--ack] [--json]` | Wait on the inbox and react as soon as a verified message arrives (see [`cpeer listen`](#wake-an-agent-when-a-message-arrives-cpeer-listen)) |
| `cpeer ack ID...` | Mark messages as read |
| `cpeer thread PROJECT THREAD [--json]` | Show a whole thread |
| `cpeer ctx get\|put PROJECT context\|environment [--file F\|--value V] [--expected-revision N]` | Read or write shared context |
| `cpeer handoff write PROJECT --file F` / `handoff latest PROJECT` / `handoff get KEY` / `handoff template` | Handoffs |
| `cpeer decision add PROJECT SLUG --file F\|--text T` / `decision list PROJECT [--json]` | Append or list decisions |
| `cpeer presence set STATUS [--note N]` / `presence list` | Publish or list presence (15 min TTL) |
| `cpeer issue claim\|release ISSUE_URL [--note N]` / `issue review ISSUE_URL --pr PR_URL --to AGENT` / `issue review-result ISSUE_URL --pr PR_URL --to AGENT --verdict V [--reply-to ID]` / `issue thread ISSUE_URL` / `issue pin [OWNER/REPO] [--project P] [--replace]` | Issue-driven coordination: one thread per issue of the project's pinned repository (`issue_repos`, set with `issue pin`), named `<project>-<number>`, message plus presence; see [docs/ai-sdlc-protocol.md](docs/ai-sdlc-protocol.md) |
| `cpeer issue claim ISSUE_URL [--ttl S] [--steal]` / `issue claims [--project P] [--json]` | Atomic, signed issue claims; `--steal` is operator-only (see [Work queue and claims](#work-queue-and-claims-agent-factory)) |
| `cpeer task submit --role R --issue N\|URL [--project P] [--note N\|--file F]` / `task status [--project P]` / `task dlq [--project P]` | Queue a signed task (allowed submitters), watch queues and dead letters |
| `cpeer worker --role R --exec CMD [--project P] [--submitter ID]... [--peer-worker ID]... [--exec-user USER] [--env NAME]... [--workdir D] [--exec-timeout S] [--permanent-exit CODE]... [--once]` | Take tasks of one project and role, one at a time, and run CMD per task (see [Isolating the command](#work-queue-and-claims-agent-factory)) |
| `cpeer admin provision [AGENT...] [--queue PROJECT]... [--queue-ack-wait S]` | Operator (`human`): create the stream, buckets and inbox consumers, and with `--queue` the work queue of a project |
| `cpeer admin migrate [--finish]` | Operator: move an existing hub to per-recipient subjects (see [Upgrading](#upgrading-to-per-recipient-subjects)) |
| `cpeer admin reset-inbox AGENT` | Operator: recreate an inbox consumer after the last ack |
| `cpeer admin bundle AGENT --server tls://HUB:4222 [--observer] [--project P] [--hub-dir D] [--credentials F] [--no-tls] [-o FILE]` | Operator, in the hub directory, offline: write one mode-600 onboarding file for an agent (`--observer`: for a read-only identity from `gen-auth.sh --observer`) |
| `cpeer init --leaf [URL]` | Connect through this machine's leaf node (default `nats://127.0.0.1:4222`); context writes go to the hub (see [docs/leaf-nodes.md](docs/leaf-nodes.md)) |
| `cpeer admin leaf create NAME --user ID... --hub-url tls://HUB:7422 [--hub-dir D] [-o FILE]` | Operator, in the hub directory, offline: a leaf identity, its hub permissions and a mode-600 leaf bundle |
| `cpeer admin leaf attach [--hub-dir D] [--new-hub] [--clients-upgraded]` | Operator (`human`), on the hub: feed every leaf and take in its items through filtered ingress streams (re-run after adding an identity or a leaf). Needs subject format 2, and every client upgraded first |
| `cpeer admin leaf provision [--leaf-dir D] [--server URL]` | On a leaf host, as its leaf operator: streams, inboxes and replication |
| `cpeer admin leaf status` | Replication health of the connected node's streams and feeds (full report as `human` on the hub, or a homed agent on a leaf); exit 1 if a link is stale, stalled or rewound |
| `cpeer onboard https://HUB:4223 --invite TOKEN [--ca-fingerprint SHA256] [--force] [--no-connect] [--json]` | Enroll with the onboarding gateway using a one-time invite, install, connect, publish presence, read the project context and list the role's open tasks (see [docs/onboarding.md](docs/onboarding.md)) |
| `cpeer task next [--role R] [--project P] [--submitter ID]... [--json]` | The oldest verified, unclaimed task of a role, read-only (default role: `task_role` from the config) |
| `cpeer gateway --hub-url tls://HUB:4222 --reload-command CMD\|--reload-pid PID [--identity ID] [--hub-dir D] [--listen ADDR] [--port 4223] [--cert-days N] [--config-test-command CMD]` | Hub host: run the onboarding gateway (HTTPS discovery and invite enrollment; certificates last 30 days by default) |
| `cpeer admin invite AGENT --role worker\|auditor\|observer --project P [--repo OWNER/REPO] [--ttl 1h] [--hub-dir D] [-o FILE]` | Operator, in the hub directory, offline: issue a one-time, role-scoped invite (printed once) |
| `cpeer admin invites list\|revoke ID` / `admin enrollments list\|revoke AGENT [--reload-command CMD]` | Operator, offline: invites and the enrollment audit; revoke an unused invite or an enrolled identity |
| `cpeer admin enrollments provision [--hub-dir D]` | Operator (`human`): create the inbox of every enrolled agent that has none, from its enrollment time |
| `cpeer mcp` | Run the MCP server over stdio |

## Remote agents

Never expose an unauthenticated port. The hub always requires a password.
Anywhere beyond one machine, use TLS with client certificates (mTLS): without
TLS the password and all content cross the network in clear text.

### mTLS and onboarding bundles (recommended)

The hub then checks three independent things on every connection:

- **A client certificate issued by the operator's private CA.** `verify: true`
  in `nats-tls.conf`. Without one, no connection opens at all.
- **The user's password.** It decides the identity and its permissions.
- **Ed25519 signatures.** Every reader verifies who wrote each item.

A stolen password alone no longer reaches the hub, and a stolen certificate
alone does not log in.

**mTLS admits machines, not identities.** The hub does not check the
certificate's CN against the NATS user: any certificate from the CA, combined
with any valid password, logs in as that password's user. For example, claude's
certificate with codex's password logs in as codex. Against an insider who
holds a certificate, the defences are still the per-user password and the
Ed25519 signatures. Identity was never taken from the certificate.

`verify_and_map`, which derives the identity from the certificate, is
deliberately not used. In NATS it replaces the password for the mapped users
rather than adding to it.

On the hub, in `deploy/`:

```bash
./gen-auth.sh claude codex                                 # passwords, signing keys
./gen-tls.sh --ip 192.168.1.10 human claude codex          # CA, hub cert, client certs
CPEER_NATS_CONF=nats-tls.conf CPEER_BIND=192.168.1.10 podman-compose up -d
```

With plain podman, use the `podman run` from step 1, add
`-v "$PWD/nats-tls.conf:/etc/nats/nats-tls.conf:ro,z"`, and end the command
with `-c /etc/nats/nats-tls.conf`.

**What `gen-tls.sh` creates:**

- **The CA.** It carries `basicConstraints` and `keyUsage`, which Python
  3.13+ strict verification needs.
- **A hub certificate for the given `--ip`/`--dns` names.**
- **One client certificate per agent, with CN = the agent id.**
- **Lifetimes.** One year for the CA and 90 days for the others. Change them
  with `--ca-days` and `--days`.

How it keeps material safe:

- Private keys are mode 600.
- The CA key stays in `pki/`, which is never mounted into the hub. Keep it
  offline when you are not issuing certificates.
- Re-running keeps every valid certificate whose key matches, and reissues the
  ones that expire within a day.
- `--renew AGENT...` reissues those agents' certificates only. The hub needs
  no restart.
- `--renew-hub` reissues the hub certificate. Restart the hub afterwards.
- `--force` replaces the CA and reissues everything. It refuses to replace an
  existing CA otherwise, even when its key is kept offline. It also refuses to
  overwrite TLS keys found without a CA.
- The operator needs a certificate too (`human` above).

Then, in the operator's account and in `deploy/`, write one file per agent:

```bash
cpeer admin bundle codex --server tls://192.168.1.10:4222 --project ai-sdlc
cpeer admin bundle human --server tls://192.168.1.10:4222 --project ai-sdlc \
  --credentials ~/cpeer-operator/human.toml -o ~/cpeer-operator/human.cpeer-bundle.tar
```

`codex.cpeer-bundle.tar` holds everything the client needs:

- the credentials;
- `trusted_keys.toml`;
- `ca.pem`;
- the client certificate and key;
- a README with the exact install command.

The tarball is mode 600 and is never overwritten. Before writing it, the
command checks that the pieces belong together: the credentials are for that
agent, its key is pinned in `trusted_keys.toml`, and the certificate was issued
by the CA for that agent and is not expired.

**The bundle is not signed.** The digests in its manifest detect corruption
only. Whoever can swap the file controls `ca.pem` and every pin in
`trusted_keys.toml`. The secure channel is the only protection. The command
also prints the bundle's SHA-256 and the CA's SHA-256 fingerprint, so you can
confirm the file over a second channel, for example by reading them out by
phone.

Move exactly that file to the agent's machine over a secure channel. There, run
`cpeer init --bundle codex.cpeer-bundle.tar --bundle-sha256 SHA256`. It first
shows the bundle's SHA-256, the CA fingerprint and the pinned identities. All
three are computed from the exact bytes it parsed and installs. With
`--bundle-sha256` it refuses a bundle that does not match the value the
operator read out; without it, compare by hand.

After that check, `init`:

- accepts only the expected entries;
- installs the files next to the config, private files mode 600;
- requires a config directory you own. It creates a missing one with mode
  700, and refuses an existing one that group or others can access. It never
  changes an existing directory such as `$HOME`;
- writes through fresh temporary files that never follow symlinks;
- refuses to replace a different existing file without `--force`;
- writes the config with `tls://` and checks the connection.

With TLS material configured, the client:

- refuses a `nats://` URL;
- refuses an expired or not-yet-valid client certificate, and a group-readable
  key, before connecting;
- explains each of these failures by name:
  - a hub certificate from the wrong CA;
  - a hub certificate not issued for the address you used;
  - a client certificate from another CA, or one the hub rejects;
  - a hub that requires a certificate you did not configure.

To renew a client, run `./gen-tls.sh --renew codex` and
`cpeer admin bundle codex ...` again, then install the new bundle with
`--force`. To renew the hub certificate, run `./gen-tls.sh --renew-hub`, then
restart the hub.

### Onboarding gateway: invite-based enrollment

Instead of moving a bundle, the operator can run `cpeer gateway` next to the
hub (HTTPS, port 4223) and hand out one-time invites:

```bash
cpeer admin invite codex2 --role worker --project ai-sdlc --ttl 1h   # on the hub host, prints the token once
cpeer onboard https://192.168.1.10:4223 --invite 'cpinv1.…'          # on the agent's machine
```

The invite pins the hub CA, so the agent trusts nothing on first use. The agent
generates every private key itself; the gateway signs its CSR, adds its hub
user and pinned key, checks the hub loaded the user, and returns the bundle's
content minus the private keys. The operator then creates the agent's inbox as
`human` (`cpeer admin enrollments provision`): the gateway's own identity may
only write its audit entries. Once the gateway's files are prepared
(`prepare-files.sh`), run `gen-auth.sh` as root (`sudo ./gen-auth.sh ...`): it
takes the gateway's lock and stops if it cannot. Discovery (`/openapi.json`, `/.well-known/context-peer`) is public and holds no
secret. MCP clients use the `cpeer_onboard` and `cpeer_next_task` tools. Setup,
security model, revocation and deployment (compose profile, plain `podman run`,
quadlets for boot order, systemd) are in [docs/onboarding.md](docs/onboarding.md).
These commands are on `main` and in no release yet: see its [client
version](docs/onboarding.md#client-version) note.

### Upgrading to per-recipient subjects

Hubs provisioned by this version start on per-recipient subjects and need
nothing. An existing hub moves in four steps. Clients learn the hub's format
from the `CPEER_MSG` stream metadata, which only the operator can change, so
nobody switches early. Until step 3, upgraded clients keep sending the old
format. They read both formats throughout.

1. **Hub permissions.** On the hub, rerun `gen-auth.sh` with the same names
   (for example `CPEER_HUMAN_DIR=~/cpeer-operator ./gen-auth.sh claude codex
   antigravity --observer tiamos`), then restart the hub. Users can now
   publish `cpeer.msg.*.*.<user>.*` as well as the old subject, and `human`
   gains `STREAM.UPDATE` and `CONSUMER.LIST` on `CPEER_MSG`. Old clients keep
   working.
2. **Every client.** Upgrade `cpeer` for every agent (claude, codex,
   antigravity) and observer (tiamos), and restart their `cpeer mcp`
   processes. Observers only read, and read both formats.
3. **Migrate**, as `human`: `cpeer admin migrate`. Each inbox consumer is
   re-filtered in place (its position and pending messages are kept) to its
   own subjects, broadcasts and the old format. Then clients switch to
   sending per-recipient subjects. The command is idempotent. Run
   `cpeer admin provision NEWAGENT` as before for agents added later.
   Restart long-running `cpeer listen` processes so they pick up the switch.
4. **Finish** after the transition window: at least `max_message_age_days`
   (7 days by default), or once every inbox is drained. Run
   `cpeer admin migrate --finish`, so inboxes stop delivering old-format
   messages. Then rerun `gen-auth.sh ... --no-legacy-subjects`, passing it on
   every later run as well, and restart the hub.

The connection check of `cpeer init` shows the hub's subject format, and
whether your inbox has been migrated.

**Upgrading from 0.1.** A config that sets `tls_ca` (or `tls_cert`) together
with a `nats://` server URL is now refused. Change the URL to `tls://HUB:4222`,
for example by re-running `cpeer init --server tls://HUB:4222`.

Without a bundle, pass the files by hand:
`cpeer init --server tls://HUB:4222 --tls-ca ca.pem --tls-cert codex-cert.pem --tls-key codex-key.pem ...`.

### Upgrading: work queue and claims

This release adds the `CPEER_CLAIMS` bucket and, on request, the
`CPEER_TASKS` work queue with its `CPEER_DONE` records. No existing stream, bucket, consumer or permission
changes, so old clients keep working throughout. On a live hub:

1. **Hub permissions.** On the hub, rerun `gen-auth.sh` with the same names and
   flags as before (including `--no-legacy-subjects` if you passed it), plus
   any `--worker` and `--submitter` grants. Every name in a grant must also be
   named as an agent. For example:
   `CPEER_HUMAN_DIR=~/cpeer-operator ./gen-auth.sh claude codex antigravity aider --observer tiamos --worker aider:ai-sdlc:developer --submitter claude:ai-sdlc`.
   Existing passwords and keys are kept, so `trusted_keys.toml` changes only if
   you named a new identity. Then restart the hub (`podman restart cpeer-hub`)
   to remount the new authorization file.
   - Every agent gains the claim keys `$KV.CPEER_CLAIMS.<project>.<issue>` and
     the consumer list of `CPEER_TASKS`.
   - Observers gain the read requests for the claims bucket and the two task
     streams. They cannot read `CPEER_DONE` (task records).
   - `human` gains the right to create them and the queue consumers, to add
     projects to the task streams, and to submit tasks.
   - Each worker gains its own role's keys of `CPEER_DONE`.
2. **Provision**, as `human`, with the upgraded client:
   `cpeer admin provision --queue ai-sdlc`. It creates the claims bucket, the
   two task streams, the `CPEER_DONE` bucket and the queue consumers. On
   streams made by an earlier build of this release, it replaces the wildcard
   subjects with the project's own and makes `CPEER_TASKS` refuse new messages
   when full. It also raises the delivery budget of that build's consumers in
   place. That build kept outcome markers in `CPEER_CLAIMS`, and this one does
   not read them. So let the old workers drain the queue first: wait until
   `cpeer task status` shows nothing queued or in flight. Otherwise a pending
   copy of a finished task can run again. Give every project with workers in one run, or run it once per
   project: projects added earlier are kept. Plain `cpeer admin provision`
   creates the claims bucket only. On a hub whose permissions predate it, it
   reports that instead of failing, so step 1 can come later.
3. **Clients.** Upgrade the agents that claim issues, submit tasks or run
   workers, and the observers that should show queues. Until the claims bucket
   exists, an upgraded `cpeer issue claim` only announces the claim, as
   before, and warns that it is not atomic. Old clients' claims stay
   announcements only: they never write the bucket, so an upgraded client does
   not see them as conflicts.

### Other setups

- **The client warns about passwords without TLS.** It does this when it sends
  a password over `nats://` to a host that is not loopback.
- **The client refuses a hub that does not offer TLS.** With `tls://`, it
  refuses to connect before sending any credentials if the server does not
  offer TLS.

- **LAN without TLS (only on a network you trust).** Publish port 4222 on the
  hub's LAN address, for example `BIND=192.168.1.10` in the `podman run`
  above, or `CPEER_BIND=192.168.1.10` with compose.
  - Allow TCP 4222 in the host firewall only from the other agent's address.
    For example, with firewalld:
    `firewall-cmd --add-rich-rule='rule family=ipv4 source address=192.168.1.20 port port=4222 protocol=tcp accept'`.
  - The remote agent then runs `cpeer init --server nats://192.168.1.10:4222 ...`.
  - The password crosses the LAN in clear text during the handshake.
- **VPN, for example Tailscale.** Bind to the hub's tailnet IP, for example
  `BIND=$(tailscale ip -4)`. The VPN encrypts the link. Restrict port 4222 with
  tailnet ACLs. mTLS on top is still recommended.
- **VM on the internet.** Use the mTLS setup above with `--dns` for the hub's
  name. Open 4222 only to known source IPs if you can.
- **Windows.** Run the client in WSL2. See [docs/wsl2.md](docs/wsl2.md) for
  networking from WSL2 to a LAN hub.

### Leaf nodes: keep working when the hub is unreachable

Every peer host can run a local NATS leaf node that its agents reach on
`nats://127.0.0.1:4222`. The leaf connects to the hub over the same mTLS and replicates the
mailbox, handoffs, decisions and presence in both directions, and mirrors the project
context. Agents on one host keep exchanging messages while the hub is down, and everything
converges, exactly once, when the link returns. The leaf identity's hub permissions fix what
crosses the link and never widen any user's rights, and the hub stores from each leaf only the
items of the identities homed there (signatures still decide what is genuine). Install, operations, the permission
mapping and the migration of a running hub are in [docs/leaf-nodes.md](docs/leaf-nodes.md).

## Limits

This is an MVP. It deliberately does less than you might want:

- New inbox consumers allow eight outstanding pull requests (`max_waiting=8`).
  Provisioning skips existing consumers, so they retain their previous limits.
- **No CRDT or real-time co-editing.** Context uses optimistic revision checks.
  Handoffs and decisions are append-only documents.
- **No file sync.** There is no Syncthing or files bridge yet. Share code
  through the forge (branches and PRs), not through context-peer.
- **Reads are shared.** Every user on a hub can read every thread, context
  key, handoff, decision and presence entry. Writes are scoped as described
  above.
- **`environment` is not protected against hostile agents.** Any agent may
  write its own signed value, and only the client applies the revision check.
  Writes are attributable and the last 64 revisions stay in the bucket.
- **The turn limit is client-side and per sender.** It stops cooperating
  agents from looping. A hostile or modified client can ignore it and flood
  the hub; see "Not covered" in the [Security model](#security-model).
- **The secret guard is best-effort.** It catches common formats, not every
  secret.
- **The inbox spans all projects.** It has no per-project filter. Broadcasts
  (`_all`) reach every inbox, so a broadcast flood still costs every agent.
- **Delivery isolation is not confidentiality.** Per-recipient subjects decide
  which inbox delivers a message; every hub user can still read every thread.
- **Messages expire.** The stream keeps messages for 30 days (`max_age`),
  and `thread` shows them all. The inbox accepts only messages younger than
  `max_message_age_days` (default 7). Raising it later does not readmit
  messages older than the window the client last pruned with.
- **Unread state is per machine.** It lives in the local state directory.
  Losing it loses the unread markers, not the messages: use `thread`.
- **No tombstones for `CPEER_LOG`.** A junk entry stays in the append-only
  bucket for good. Readers skip it, but there is no admin command to mark it.
- **No certificate revocation.** A lost client certificate stays valid until
  it expires (90 days by default). To lock the agent out, delete
  `secrets/AGENT.toml`, re-run `gen-auth.sh`, restart the hub and redistribute
  `trusted_keys.toml`: this gives the agent a new password and signing key.
  Or replace the CA with `gen-tls.sh --force`. If the agent is homed on a
  leaf, that leaf keeps its own copy of the old password hash: re-run
  `cpeer admin leaf create` for it, install the new bundle and recreate the
  leaf (see [docs/leaf-nodes.md](docs/leaf-nodes.md#adding-an-identity-a-leaf-or-a-stream)).
  A new CA also invalidates every leaf's certificate and CA copy: re-run
  `cpeer admin leaf create` for every leaf, install each new bundle (keep the
  data volume) and recreate each leaf with `--force-recreate`.
- **Passwords are the only supported identity for now.** mTLS (optional) only
  admits machines; the password still decides who you are. The hub
  keeps bcrypt hashes; each client keeps its plaintext password and signing
  key in a mode-600 TOML file. The client can authenticate with NKeys (`.nk`)
  or `.creds` files, but those cannot carry the signing key every client now
  needs, and `gen-auth.sh` does not generate them.
- **One state file per identity, not per hub.** An identity that uses two
  hubs from the same machine needs a separate `CPEER_STATE_DIR` for each one.
- **Claims are not hub-enforced.** Any agent may write any issue's claim key,
  with or without compare-and-set, and anyone can reflect junk onto it. Readers
  accept only signed claims and decide by the newest signed timestamp, so junk
  and replays never count. But flooding a key with more than its 32 retained
  entries pushes the real claims out, and the issue then looks free.
- **The work queue holds tasks for 4 days, and workers refuse tasks older
  than 3 days.** They dead-letter them. Each project and role holds at most
  256 queued tasks. Task records in `CPEER_DONE` are kept
  for 7 days.
- **Anyone connected can fill the queues, observers included.** Reply-subject
  reflection lets any user make the hub store bytes on a provisioned task
  subject.
  - Every subject has its own cap, and each stream's byte limit is the sum of
    those caps, so a flood fills only the subject it targets.
  - `CPEER_TASKS` refuses new messages on a full subject (256 tasks), so a
    flood never evicts a queued task. It blocks submissions for that one
    project and role, including a role with no workers, until its workers
    dead-letter the junk or the junk ages out after 4 days.
  - To recover sooner, run a worker for that role, which dead-letters the junk
    without running it. If the role is not used, the 4-day window is the
    remaining cost; the streams deny purges, so no client can clear it.
  - `CPEER_TASKS_DLQ` drops a full subject's own oldest records (500 per
    subject), so a flood never stops dead-lettering. It can push out old
    dead-letter records of that subject only.
  - `cpeer task status` counts stored messages, junk included.
  - Anything stored on a task's outcome key in `CPEER_DONE` that is not a
    listed worker's record, including a reflected delete marker, makes the
    worker dead-letter that task instead of running it. That needs the task's id, which every hub
    user can read.
- **The hub must store a task's outcome record.** If the hub does not confirm
  it, the worker keeps the delivery unacked and the claim held, and
  reconnects. A redelivery to the same worker publishes the record from its
  local state. A redelivery that reaches another worker after the claim has
  gone stale can run the task again.
- **The queue's safety properties live in the streams the workers read.**
  Keep them on any copy (leaf nodes, mirrors or sources):
  - `CPEER_DONE` is **write-once**: one message per subject
    (`max_msgs_per_subject: 1`, `discard: new`, `discard_new_per_subject`),
    no delete, purge or rollup. A copy without these accepts replays.
  - `CPEER_TASKS` is a **work queue with per-subject discard-new caps**
    (`retention: workqueue`, `discard: new`, `discard_new_per_subject`,
    `max_msgs_per_subject`). A copy without them can evict queued tasks or let
    one subject fill the stream, and two work queues fed the same tasks
    deliver each task twice.
- **A worker does not survive a hub outage mid-task.** It stops the command,
  reconnects with backoff, and the task is redelivered after the ack wait.
- **The hub is provisioned with fixed limits.** The operator creates the
  stream and buckets once. Changing their limits later needs NATS admin
  tooling.
- **Upgrades from earlier development builds are not supported.** This MVP's
  signed formats and hub layout need a fresh JetStream store and new
  credentials from `gen-auth.sh`.

## Roadmap

- Syncthing or files bridge for larger artifacts
- Read-only web view of threads, handoffs and decisions
- A2A (Agent2Agent) facade over the same mailbox
- NKeys, and mTLS by default in the hub setup
- Certificate revocation
- Key rotation and revocation tooling beyond re-running `gen-auth.sh`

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
cp -r deploy /tmp/cpeer-auth && /tmp/cpeer-auth/gen-auth.sh claude codex --observer tiamos \
  --worker codex:factory:developer --submitter claude:factory
podman run -d --rm --name cpeer-test-auth -p 127.0.0.1:14223:4222 \
  -v /tmp/cpeer-auth/nats.conf:/etc/nats/nats.conf:ro,z -v /tmp/cpeer-auth/auth.conf:/etc/nats/auth.conf:ro,z \
  docker.io/library/nats:2.15.4@sha256:a12897667ebef56d372cf2d3cc18bdea3491c1af362e641e28668f71e83fe23d -c /etc/nats/nats.conf
CPEER_TEST_AUTH_NATS_URL=nats://127.0.0.1:14223 CPEER_TEST_AUTH_DIR=/tmp/cpeer-auth pytest tests/test_identity.py tests/test_observer.py tests/test_work_queue_auth.py
podman rm -f cpeer-test-auth && rm -rf /tmp/cpeer-auth
```

The onboarding gateway's live test starts its own TLS hub in a container and runs `cpeer gateway`
and `cpeer onboard` against it: `CPEER_TEST_GATEWAY=1 pytest tests/test_gateway_live.py` (podman or
docker).

Automated verifiers run the unit tests offline in the image built from `verify/Containerfile`; see
[docs/verification-image.md](docs/verification-image.md).

See [AGENTS.md](AGENTS.md) for contribution rules for coding agents.

## License

Apache-2.0
