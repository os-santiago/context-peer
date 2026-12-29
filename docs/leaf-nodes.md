# Leaf nodes: a local NATS on every peer host

Without leaf nodes, context-peer is hub-and-spoke: if the hub host or the network fails, every
agent is isolated, even agents on the same machine. With a leaf node, each peer host runs its own
NATS server. Agents on that host connect to `nats://127.0.0.1:4222`, without a TLS hop. The leaf
connects to the hub over the existing mTLS and replicates the context-peer streams in both
directions:

- agents on the same host keep exchanging messages, handoffs, decisions and presence while the
  hub is unreachable;
- after the link comes back, everything written on either side converges, and each agent's inbox
  receives each message exactly once;
- the project context stays readable and writable on the leaf during a partition. Concurrent
  writes on both sides become a visible conflict with the same winner on every node (see
  [Context: every node writes](#context-every-node-writes)).

Signatures, replay protection and the per-user permissions are unchanged. A leaf never widens any
user's rights, and it adds no identity that can sign anything.

The hub host does not need a leaf. Its agents keep using the hub, which is already local to them.

## How it works

Each node runs JetStream in its own *domain*: `hub` for the hub, `leaf-NAME` for a leaf. Each node
has its own copy of every stream, and the copies are linked by JetStream sources and mirrors. The
list of replicated streams is data (`REPLICAS` in `src/context_peer/leaf.py`). Permissions,
consumers, ingress streams and stream sources are all derived from it, so a new stream is one entry
plus a re-run of the commands below (see [Adding a stream](#adding-an-identity-a-leaf-or-a-stream)
for which streams qualify).

| Stream | Mode | Written on | Crosses the link |
|---|---|---|---|
| `CPEER_MSG` (mailbox) | source | every node | the items each side's homed identities wrote |
| `KV_CPEER_LOG` (handoffs, decisions) | source | every node | the same |
| `KV_CPEER_PRESENCE` | source | every node | the same |
| `KV_CPEER_CTX` (legacy project context) | mirror | the hub only | hub to leaf, read-only on the leaf |
| `KV_CPEER_CTXV` (multi-writer project context) | source | every node | the entries each side's homed identities wrote |

### Homes, and why nothing loops or duplicates

Every identity is *homed* on exactly one node: an agent on a leaf host is homed on that leaf, and
everyone else (including `human`) is homed on the hub. Every item's subject names its writer
(`cpeer.msg.<p>.<t>.<from>.<to>`, `<p>.handoff.<ts>.<agent>`, `<p>.decision.<ts>.<slug>.<agent>`,
and the presence key is the agent). So each direction can filter on the writer:

- leaf A sources from the hub the items of every identity that is *not* homed on A. The hub owns
  that feed and its filter;
- the hub receives what leaf A delivers into an *ingress* stream for A (`IN_leaf-A_<stream>`, with
  no subjects, so nobody can publish to it directly). The hub then copies into its own stream only
  the subjects of A's homed identities. The hub's server applies that filter, whatever leaf A
  sends.

An item therefore enters each node's stream exactly once and never comes back to the node where it
was written. Even a long partition, beyond the duplicate window, cannot cause a loop.

Each link uses a durable push consumer that the sending side's operator creates in advance
(`repl-leaf-NAME-down` on the hub, `repl-leaf-NAME-up` on the leaf), with flow-control
acknowledgements (NATS ADR-60). After every reconnect, the receiving stream resets that consumer to
its own last received sequence. Replication then resumes where it stopped, with nothing lost and
nothing delivered twice. An agent's inbox is a durable consumer on its own leaf, so it keeps its
position across hub outages and reconnects.

### A source stream never refuses an item

When a stream refuses a sourced item, JetStream retries that same item forever, and nothing behind
it arrives. So no replicated source stream may refuse anything:

- on a hub without leaves, the handoff and decision log is append-only: a second write to a key is
  refused. Under replication, `attach` and `provision` lift that limit on every node, and readers
  take the *first copy that verifies* under each key instead. A key is written once by its author,
  and the signature binds the entry to the key, so readers skip junk stored before or after the
  genuine entry (a reflected write, for example). A client still refuses to write a key that
  exists;
- `CPEER_MSG` remembers message ids for its whole retention (30 days), so an item delivered twice
  is stored once;
- `attach` and `provision` refuse to replicate a source stream that has a write-once limit, or that
  discards new items when full, unless it is marked `keyed_once` like the log;
- **no hop is stricter than the one before it.** A sourced copy carries an extra header
  (`Nats-Stream-Source`: the stream, the sequence, the source's filters and the item's subject), and
  JetStream counts headers against `max_msg_size`. So `attach` and `provision` set every replicated
  stream (and every ingress stream) to accept the largest payload a server here may allow (1 MiB)
  plus room for that header; the hub adds the length of its ingress filters. They refuse a server
  whose `max_payload` is above 1 MiB (the shipped configs use 256 KiB). Clients still refuse to send
  a message above 64 KiB or a document above 224 KiB, and readers reject larger items, so the
  application limits do not change.

`cpeer admin leaf status` judges a link on the consumer that feeds it, not on the receiving
source: a source retrying a refused item stays active and can report a lag of 0. A feed is
**STALLED** when items wait in both of its readings (taken 6 seconds apart, longer than a
heartbeat) and the receiving side confirms nothing (the consumer's acknowledgement floor does not
move). See [Health and monitoring](#health-and-monitoring).

### Sequences survive the loss of a node

Every stream that `attach` or `provision` creates starts at a time-based sequence (milliseconds
since 1970, times 1000). Each side remembers, per link, the last sequence it received. If a node
loses its data and its streams are created again, they start above any sequence the other side
remembers, so nothing written after the recovery is skipped.

Never restore a leaf's or the hub's *data volume* from a backup. A restored copy is behind what the
other side remembers, so its next items would be skipped. Start with an empty volume instead: the
leaf copies its history back from the hub (see below), and the hub keeps its own copy of everything.

Detection on a leaf comes late, and the loss is not recoverable. The leaf's feeding consumer lives
on the restored volume too, so nothing is visible until the hub reconnects and moves that consumer
to the position it remembers. From then on, `status` on the leaf reports the feed as **REWOUND**,
and `provision` refuses to run. Items that the leaf's agents wrote between the restart and the
moment their sequence passes the hub's position are never sent. Each one is still in the leaf's
own stream.

### A new leaf gets its identities' history

The hub never feeds a leaf the items of its own homed identities, because that would loop. So the
first `provision` of a leaf (or of a leaf whose data was lost) starts by copying those identities'
existing messages, handoffs and decisions from the hub, through a separate hub consumer
(`repl-leaf-NAME-hist`), which is then the stream's only source. `provision` first resets that
consumer to the start of the stream (it may remember a position from a lost copy of this leaf). It
then waits until the *hub's* consumer reports nothing pending and nothing unconfirmed, so a source
that is still setting up is never taken for done. Only after that copy does it create the consumer
that feeds the hub. That consumer starts after the copied history, so the history is never sent
back. Presence is not copied: it expires within minutes.

### Context: every node writes

The multi-writer context bucket `KV_CPEER_CTXV` is a source stream like the log. Each write is a
signed entry under `<project>.<key>.<writer>` that carries a version vector, so it replicates by
writer through the same homes and ingress filters, and a new leaf gets its homed identities'
entries back with the history. A client writes it on its own node, also during a partition.

Readers merge every writer's entries, and the legacy value below, with one deterministic rule. Two
writes made on different sides of a partition are both kept: after the heal, every node shows the
same winner and the same revision, `ctx get` warns about the conflict, `ctx conflicts` lists both
versions, and a `ctx put --resolve` on any node supersedes them everywhere. `--expected-revision`
is checked atomically on the node the client uses: it prevents lost updates between writers on one
node, and turns concurrent writes across a partition into a visible conflict. The revision is an
opaque token of the visible version (equal only for the same state), not a counter.

If a node shows an older state of a key than the client has already seen (history evicted, or a
leaf that lost entries), `ctx get` reports the key as rolled back and a plain write is refused.
Check replication first (`cpeer admin leaf status`). `ctx conflicts` lists every version the node
holds and gives the revision; `ctx put --expected-revision REV --resolve` with it supersedes the
older state, with a warning. The design, its
security analysis and the migration are in
[ADR 0001](adr/0001-multi-writer-context.md).

`attach` and `provision` create the bucket and its replication. Upgrade every client first (see
[Upgrade order](#upgrade-order)): older clients read only the legacy bucket and do not see
multi-writer entries. On a leaf the bucket is created without its readiness marker; clients keep the legacy path
until `provision` sets the marker as its last step, after the feed to the hub exists.

### Context: the legacy single writer

The legacy bucket `KV_CPEER_CTX` stays. Clients merge its newest value into the multi-writer view,
and write it only where the multi-writer bucket does not exist, or with `ctx put --legacy`.

The legacy context supports compare-and-set (`ctx put --expected-revision`), and that cannot work
across two writable copies. So the hub's `KV_CPEER_CTX` stays the only writable copy. Each leaf
keeps a mirror of it, and a mirror keeps the hub's revision numbers. A client behind a leaf
(`hub_domain = "hub"` in its config, set by `cpeer init --leaf`) reads the local mirror and sends
writes to the hub through the JetStream domain prefix (`$JS.hub.API.$KV.CPEER_CTX.<key>`).

So the existing rules hold unchanged: compare-and-set is the hub's, `context` is written only by
`human`, and readers keep the newest verified value. During a partition, reads return the last
mirrored value, and a write fails with "the hub is unreachable from this leaf node". A write fails
as a conflict when it races another write, or when it is based on a mirror that lags behind the
hub.

### Work queue and claims

A leaf does not carry the work queue (`NOT_REPLICATED` in `src/context_peer/leaf.py`). These
streams keep their guarantees only on the hub copy that enforces them (see `tasks.py`):

| Hub stream | Why it stays on the hub |
|---|---|
| `CPEER_TASKS` | work queue: each task is delivered once, with per-subject discard-new caps |
| `CPEER_TASKS_DLQ` | dead letters written by workers on the hub |
| `KV_CPEER_DONE` | write-once task records (one message per key, discard new per key) |
| `KV_CPEER_CLAIMS` | issue claims, decided by compare-and-set in one place |

A source copy of one of them would stall replication or drop its limits. A mirror would let a leaf
answer from a stale copy. So behind a leaf (`hub_domain` set):

- `cpeer worker`, `cpeer task submit`, `cpeer task status` and `cpeer task dlq` refuse, with a
  pointer here. Run workers and submitters with a configuration that connects to the hub directly
  (an identity homed on the hub);
- `cpeer issue claim` and `release` still send their announcement, but print "only announced, not
  atomic", as on a hub without the claims bucket.

### Handoffs: the same "latest" everywhere

With leaf nodes, `handoff latest` picks the handoff with the newest *signed* timestamp (at full
precision); ties go to the greater key. Each node stores items in a different order, so the stream
order would give different answers on different nodes. A client uses this rule when it is behind
a leaf, or when the hub's log sources leaf ingress streams (or when it cannot tell).

The cost: an author whose clock runs a little ahead can keep an older handoff of theirs on top
until real time passes it. A handoff dated beyond the clock-skew allowance is left out of the
ranking (it stays readable with `handoff get`), as for the context. On a hub without
leaves, `handoff latest` keeps the last handoff stored, as before.

## Permissions across the leaf connection

Three sets of permissions are involved. All three are generated, and tests check them.

1. **Homed users on their leaf** (`leaf.conf`): each user gets exactly its hub permissions, copied
   from the hub's `auth.conf`. The only addition is the hub-domain form of its own writes to
   hub-written buckets: `$KV.CPEER_CTX.*.environment` is also allowed as
   `$JS.hub.API.$KV.CPEER_CTX.*.environment`, which reaches the same key through the hub.
   Observers stay read-only. Every homed user may also read the state of the leaf's consumers that
   feed the hub (`$JS.API.CONSUMER.INFO.<stream>.repl-leaf-NAME-up`), for `status`.
   `cpeer admin leaf create` refuses a user block that has anything it
   cannot copy faithfully (a deny list or `allow_responses`, for example), so a later change to
   `gen-auth.sh` cannot be dropped silently.
2. **The leaf identity on the hub** (`leaves/NAME.conf`, user `leaf.NAME`, allowed to connect only
   as a leaf node). From the hub's side:
   - publish (leaf to hub): `cpeer.repl.leaf-NAME.up.>` (its replication deliveries), the reset and
     flow-control replies of its own `repl-leaf-NAME-down` and `repl-leaf-NAME-hist` consumers,
     reading the state of its own `repl-leaf-NAME-hist` consumers (to know when the backfill is
     complete), `$JSC.R.*` (replies to the hub's reset requests), and the hub-domain writes of its
     homed users (`$JS.hub.API.$KV.CPEER_CTX.*.environment` when one of them is an agent);
   - subscribe (hub to leaf): `cpeer.repl.leaf-NAME.down.>`, the resets and flow-control replies of
     its own `repl-leaf-NAME-up` consumers, `$JSC.R.*`, `$LDS.>` (loop detection), the reply
     inboxes `_INBOX_<user>.>` of the homed users that write through the hub, and
     `_INBOX_LEAF_leaf-NAME.>` (answers to the leaf operator's backfill requests; upper case, so no
     agent's reply prefix overlaps it).

   Nothing else crosses. In particular:
   - no mailbox or bucket subject crosses, so no message is ever captured twice;
   - no JetStream API on the hub other than resetting the leaf's own feeding consumers: no deleting
     streams, reading or pulling an inbox, creating or changing consumers, or writing `context`;
   - nothing of another leaf.
3. **The leaf operator** (`leaf.operator`, local to the leaf): it can create and configure the
   replicated streams, the leaf's feeding consumers and the homed users' inboxes, and reset and
   read its own backfill consumers on the hub. It can write no item.

For each leaf, the hub operator (`human`) gets permission to create that leaf's feeding and history
consumers and its ingress streams, and to update the sources of the source-mode streams
(`leaves/NAME.operator`, added by `gen-auth.sh`).

Every user that `gen-auth.sh` writes may connect only as a standard client
(`allowed_connection_types: ["STANDARD"]`). An agent's password therefore cannot open a leaf
connection on port 7422, nor a websocket or MQTT session.

`$JSC.R.*` is not scoped per leaf. Replies to JetStream requests made while setting up sources use
that subject, so a leaf can also see the replies addressed to other leaves and to the hub's own
source setups. They carry consumer and stream sequence state, and no item. This version does not
use the `js_api_reply_v2` option of NATS 2.15 to scope them; that option was not evaluated.

### What a compromised leaf host can do

Treat the leaf host as compromised as soon as any process there can read the leaf bundle. In
practice, that is any agent on a single-user leaf host. Such a host holds the leaf identity's
password and certificate. It can:

- deliver arbitrary bytes on its own `up` subjects. The hub stores them in that leaf's ingress
  stream (at most 32 MiB and 30 days per stream, oldest dropped first, so it cannot fill the hub's
  disk), but copies into its own streams only the subjects of the leaf's homed identities. Those
  items can still be junk under a homed identity's subject. Every reader verifies each item's
  signature against the pinned keys, and checks freshness and replays, so junk is ignored. The
  host cannot forge another identity's signature, and readers drop a replay of a genuine message;
- disturb its own feed, and make the hub skip or re-read that leaf's items. This affects only the
  identities homed on that leaf, which the host controls anyway;
- read everything replicated to it. That is every message (which every hub user can already read),
  no inbox position, and no secret. It cannot consume, acknowledge or redirect anyone's inbox.

To keep agents from becoming that attacker:

- run the leaf under a **dedicated Unix user** that owns the bundle directory (mode 700) and the
  leaf container. Agents run as other users, and reach the leaf only on `127.0.0.1:4222` with their
  own credentials;
- **remove `operator.toml` from the leaf host after provisioning**, because it can reconfigure the
  leaf's streams. Keep it with the hub operator, and copy it back (to the dedicated user, mode 600)
  only to run `provision` again.

### What a homed identity can do on the hub (residual risk)

A homed agent can still log in to the hub directly. The work queue, the task records and the claims
exist only there (see [Work queue and claims](#work-queue-and-claims)), so blocking that login would
take those away. On the hub, an agent can do only what its hub permissions allow, under its own
name. One residual risk remains: JetStream drops a message whose `Nats-Msg-Id` it has already seen
within the duplicate window, whatever the subject. Under replication that window is 30 days. An
insider who learns a message's id before that message reaches the hub can publish junk with the
same id under their own name, and the genuine message is then dropped on the hub and on every other
leaf. A message id is random and is sent with the message, and every hub user can read every
message, so this needs only a message that is held on a leaf, for example during a partition. The
junk itself is ignored by every reader. Treat the identities homed on one leaf as trusting each
other, and give an untrusted agent its own leaf host.

## Install

### On the hub host (operator)

Two prerequisites on an existing hub:

- **Every client runs this version** (agents and observers, with their MCP servers and `cpeer
  listen` restarted). `attach` lifts the log's server-side write-once limit (see
  [A source stream never refuses an item](#a-source-stream-never-refuses-an-item)). Older clients read
  a log key with a plain KV get, so a reflected later copy would hide the genuine entry from them.
  On a hub whose log already holds entries, `attach` refuses unless you pass `--clients-upgraded`.
- **The mailbox is on subject format 2.** Inboxes on a leaf filter only per-recipient subjects, so
  format-1 messages would never be delivered there. Finish "Upgrading to per-recipient subjects" in
  the README (`cpeer admin migrate --finish`, then `gen-auth.sh ... --no-legacy-subjects`) first;
  `attach` refuses a hub on format `1` or `2-transition`.

Run these steps in the hub directory: a copy of `deploy/` where `gen-auth.sh` and `gen-tls.sh`
already ran, with TLS enabled. Upgrade `cpeer` first, and copy the new `deploy/` files into the hub
directory (`gen-auth.sh`, `nats-hub-leaf.conf`, `compose.yaml` and the `leaf/` directory). Never
overwrite `auth.conf`, `roles.conf`, `secrets/`, `human/`, `observers/`, `tls/` or `pki/`.

```bash
# 1. The identities that live on the leaf host must exist: ./gen-auth.sh codex (if new)
# 2. Leaf identity, certificate, hub permissions and the bundle (runs gen-tls.sh and gen-auth.sh,
#    keeping the hub's options such as --no-legacy-subjects):
CPEER_HUMAN_DIR=/path/to/operator cpeer admin leaf create wsl --user codex \
  --hub-url tls://192.168.4.24:7422
#    -> wsl.cpeer-leaf.tar (mode 600) and its sha256
# 3. Recreate the hub with the leaf listener, the JetStream domain and the new auth.conf:
CPEER_NATS_CONF=nats-hub-leaf.conf CPEER_BIND=192.168.4.24 CPEER_LEAF_BIND=192.168.4.24 \
  podman-compose up -d --force-recreate
# 4. As human: feeds, history consumers, ingress streams and filtered sources (re-run after any change):
cpeer admin leaf attach                     # first time on a hub with log entries: --clients-upgraded
```

`--user` takes the identities homed on the leaf (agents or observers, never `human`). Each
identity can have only one home. Allow TCP 7422 from the leaf hosts only, as you do for 4222.

On a brand-new hub, run `attach` before `cpeer admin provision`, because `attach` creates the
streams with a time-based first sequence. `attach` refuses an empty hub stream that starts at
sequence 1, because such a hub may be replacing one that leaves synced with. Pass `--new-hub` if no
leaf ever synced with an earlier hub.

Move the bundle to the leaf host over a secure channel, and confirm its sha256 with the host's
owner over a second channel.

### On the leaf host

As the dedicated leaf user. If the homed identities already use the hub, stop all their processes
(agents, MCP servers, `cpeer listen`) first, and keep them stopped until they run `cpeer init
--leaf` below: what they write to the hub after `provision` copied the history never reaches the
leaf.

```bash
mkdir -m 700 ~/cpeer-leaf && tar -xf wsl.cpeer-leaf.tar -C ~/cpeer-leaf && cd ~/cpeer-leaf
podman-compose up -d                  # or: docker compose up -d (ports on 127.0.0.1 only)
cpeer admin leaf provision --leaf-dir .
shred -u operator.toml                # keep the operator's copy off this host
```

`provision` refuses to run against a server whose JetStream domain is not this leaf's, so it can
never reconfigure the hub by mistake. It is idempotent. The first run needs the hub, because it
starts by copying the homed identities' history, which can take up to 2 minutes. If the hub is
unreachable, it stops with an error, and the next run continues where it stopped.

The hub starts taking in the leaf's items within about 2 minutes: its sources retry with a backoff
until the leaf's feeding consumers exist. To start at once, run `cpeer admin leaf attach` on the
hub once more.

Then point each homed agent at the leaf:

```bash
cpeer init --leaf                     # nats://127.0.0.1:4222, writes to the context via the hub
cpeer init --bundle codex.cpeer-bundle.tar --leaf   # same, while installing a bundle
```

`--leaf URL` takes another local port. The URL must be `nats://` on a loopback address. A homed
agent connects only through its leaf. If it connects to the hub directly, it has no inbox there,
and its messages sent there would not reach its own leaf.

## Operations

### Health and monitoring

```bash
cpeer admin leaf status        # on the hub as human; on a leaf as a homed agent; exit 1 on a problem
curl -s http://127.0.0.1:8222/leafz             # on the hub: connected leaves; on a leaf: its hub
curl -s 'http://127.0.0.1:8222/healthz?js-enabled-only=true'
```

`status` prints the JetStream domain and, for every replicated stream, each source or mirror with
its lag and how long ago it was last active. On the hub it also shows, under each ingress stream,
the link to the leaf behind it. It also shows the consumers on this server that feed the other
side: on the hub, `repl-leaf-NAME-down` for every leaf that has an ingress stream; on a leaf,
`repl-leaf-NAME-up`. It takes two readings 6 seconds apart.

Who can see what:

- the feeds on the hub are readable by the operator (`human`), and on a leaf by every homed
  identity;
- other identities see the feeds as "not readable with this identity". An observer also cannot
  read the ingress streams or the JetStream domain. None of this counts as a problem, but only the
  identities above get the whole picture.

- **STALE**: the link has an error, or has been silent for more than 30 seconds (the feeding
  consumers send a heartbeat every 5 seconds). On the hub, a partitioned leaf shows up as stale
  ingress links. On the leaf, a lost hub shows up as stale sources and a stale mirror.
- **STALLED**, on a feed: items wait in both readings, and the receiving side confirms nothing (the
  feed's acknowledgement floor does not move). That is what a stream refusing an item looks like
  (its source retries the same item forever and stays active, often with a lag of 0), and also a
  receiving side that takes nothing at all (a partitioned leaf). Look at the receiving server's log
  for "Error processing inbound source". Check that `attach` (on the hub) and `provision` (on the
  leaf) ran with this version, because they remove the limits that refuse items. On a source, the
  older check also applies: a lag that never shrinks.
- **REWOUND**, on a leaf's feed: the hub has read beyond the leaf stream's last sequence. The data
  volume was restored from a backup (see [Sequences survive the loss of a node](#sequences-survive-the-loss-of-a-node)).

Both server configs set `ping_interval: 10s` and `ping_max: 3`, so a dead link (a laptop asleep, a
dropped Wi-Fi) is detected in about 30 seconds. The leaf then reconnects, and replication catches
up by itself.

### Adding an identity, a leaf, or a stream

- **New identity anywhere:** after `gen-auth.sh NEW`, run `cpeer admin leaf attach` on the hub, so
  every leaf's feed also carries the new identity's items. Distribute `trusted_keys.toml` as
  usual.
- **New identity on a leaf host:** run `cpeer admin leaf create NAME --user ... --user NEW` with
  the full list. Then recreate the hub, run `attach`, install the new bundle on the leaf host (keep
  the data volume), recreate the leaf, and run `provision`.
- **Revoking or re-keying an identity homed on a leaf:** the leaf's `leaf.conf` holds its own copy
  of every homed identity's password hash, and `gen-auth.sh` on the hub never changes it. After the
  README's revocation steps, re-run `cpeer admin leaf create NAME` with the remaining `--user`
  list, then recreate the hub, run `attach`, install the new bundle on the leaf host (keep the data
  volume), recreate the leaf (`--force-recreate`) and run `provision`. Until then the leaf still
  accepts the old password. If the revoked identity was the leaf's only one, `create` cannot run
  with an empty list. Then:
  1. Stop the leaf at once; that is what stops it accepting the old password. Do not start it
     again with the same `leaf.conf`: that would accept the revoked password again.
  2. Check from the hub only, as `human`, that the identity's items you need are there:
     `cpeer handoff get KEY` for each handoff key (from its handoff-ready messages), `cpeer decision
     list`, and its messages with `cpeer thread`. If you need to see what the leaf holds, copy the
     data volume and inspect the copy with a plain NATS container that has no published port and
     no network (`--network none`), never with the leaf's configuration.
  3. If that check cannot be completed, keep the leaf stopped and keep its data volume.
     Otherwise remove the leaf as in [Removing a leaf](#removing-a-leaf), then its volume.
- **New replicated stream:** add a `Replica` to `REPLICAS`. Then run `create` for every leaf,
  `attach` on the hub, and `provision` on every leaf. These are the modes:
  - `source`: for streams that every node writes, where every item's subject names its writer, and
    that never refuse an item (no `discard_new_per_subject`, and no discard-new with a size limit).
    A write-once log whose readers take the first verified copy per key can be `keyed_once`;
  - `mirror`: for streams with one writer, written through the hub domain like the context;
  - not replicated: streams whose guarantees need the one copy that enforces them, such as the
    work queue, its task records and the claims (see [Work queue and claims](#work-queue-and-claims)).
    Never put a write-once or discard-new stream in `source` mode: a sourced copy would stall
    replication.

  `attach` and `provision` refuse a `source` stream whose configuration could refuse an item.

### Removing a leaf

1. Delete `leaves/NAME.*` in the hub directory.
2. Run `./gen-auth.sh` with any existing agent as argument and the hub's usual options.
3. Recreate the hub. It no longer accepts that leaf.
4. Run `cpeer admin leaf attach`, which drops the leaf's ingress sources.

The consumers `repl-leaf-NAME-down` and `repl-leaf-NAME-hist`, and the ingress streams
`IN_leaf-NAME_*`, stay on the hub until you delete them.

### Upgrade order

1. Every client first: upgrade `cpeer` for every agent and observer, on the hub host and on every
   leaf host, and restart their MCP servers and `cpeer listen`. A client of this version works with
   an older hub and leaf. Readers must be new before `attach` changes what the servers enforce.
2. Then the hub: upgrade the `deploy/` files, re-run `cpeer admin leaf create` for every leaf (the
   permissions follow `REPLICAS`), recreate the hub, and run `attach`.
3. Then each leaf: install the new bundle (keep the data volume), recreate the leaf
   (`podman-compose up -d --force-recreate`), and run `provision`.

`attach` creates the multi-writer context bucket on the hub, and `provision` creates it on each
leaf. Until a leaf is provisioned, its clients cannot read multi-writer entries written on the hub,
so do not write the context from the hub between `attach` and the last leaf's `provision` (see the
upgrade window in [ADR 0001](adr/0001-multi-writer-context.md#backward-compatibility-and-migration)).

A leaf on an older plan keeps working for the streams that both sides know. A stream that is new
on one side shows as stale in `status` until both sides have it.

`gen-auth.sh` and `create` write a new `auth.conf` or `leaf.conf` file (a new inode). The running
server keeps reading the file that was mounted when its container started, and a permission change
never applies to existing connections. So recreate the container
(`podman-compose up -d --force-recreate`) after every change to these files.

### Replacing a dead hub

The leaves keep their agents working. On the new hub host:

1. Restore the hub *directory* from backup: `auth.conf`, `roles.conf`, `trusted_keys.toml`, `tls/`,
   `pki/`, `leaves/` and the operator's `human.toml`. If the CA key is lost, follow "Replacing the
   CA" in the README and issue new bundles. Do not restore the data volume: start with an empty
   one.
2. Start the hub with `nats-hub-leaf.conf`. Run `cpeer admin leaf attach` first: it creates the
   streams with a time-based first sequence, above anything the leaves remember of the old hub.
   Then run `cpeer admin provision` as human, with the hub-homed inboxes.
3. If the hub's address changed, re-run `create` for every leaf with the new `--hub-url`, and
   install the new bundles.

Each leaf then sends its identities' items written since that leaf was first provisioned. Two kinds
of items existed only on the old hub and are lost: the items of the hub-homed identities, and each
leaf's items from before it was first provisioned. The project context starts empty, so `human`
writes it again. The automated tests do not cover this recovery path: check it with
`cpeer admin leaf status`.

With three or more hosts, a real 3-node JetStream cluster (R3) can replace this procedure. Two
nodes cannot form a quorum.

## Migrating the live hub

These steps are for the current setup: a hub at `tls://192.168.4.24:4222` with mTLS, peers on the
hub host, and peers on a Windows host under WSL2. Peers on the hub host need no change. The WSL2
host gets a leaf.

Before you start, two prerequisites must hold (see [On the hub host](#on-the-hub-host-operator)):

- **The live hub is on subject format `2-transition`, which is not enough.** Wait until the
  transition window is over (at least `max_message_age_days` after `cpeer admin migrate`, or until
  every inbox is drained). Then run `cpeer admin migrate --finish`, rerun `gen-auth.sh` with
  `--no-legacy-subjects` and restart the hub, as the README says. `attach` refuses to run before
  that.
- **Every client is upgraded**: every agent and observer on both hosts runs this version, and their
  MCP servers and `cpeer listen` processes were restarted. Step 5 depends on it.

1. On the hub host, back up the hub directory and the data volume:
   `podman volume export cpeer-data > cpeer-data.tar`. The volume backup is only for rolling back
   before any leaf syncs. Never restore it once a leaf has synced.
2. Upgrade `cpeer`, and copy the new `deploy/` files into the hub directory, without overwriting
   generated files (see [Install](#install)).
3. Run `cpeer admin leaf create wsl --user <each WSL2 identity> --hub-url tls://192.168.4.24:7422`,
   with `CPEER_HUMAN_DIR` pointing at the operator's directory. It reruns `gen-auth.sh` with the
   hub's current options (it keeps `--no-legacy-subjects` if the hub already dropped format-1
   subjects) and with the grants in `roles.conf`. It also restricts every user to standard client
   connections.
4. Recreate the hub with `CPEER_NATS_CONF=nats-hub-leaf.conf CPEER_BIND=192.168.4.24
   CPEER_LEAF_BIND=192.168.4.24 podman-compose up -d --force-recreate`.
   - Adding the JetStream domain leaves the existing streams, consumers and inbox positions
     untouched.
   - The restart drops current connections: restart long-running clients (MCP servers,
     `cpeer listen`) that do not reconnect by themselves.
   - Open TCP 7422 from the WSL2 host only.
5. Run `cpeer admin leaf attach --clients-upgraded` as human. On the live hub it also changes three
   settings: the log keeps every copy of a key (readers take the first verified one, which is why
   every client must be upgraded first), the mailbox remembers message ids for 30 days, and the
   replicated streams accept the replication header on top of the largest payload. The existing
   streams keep their low sequence numbers. That is safe, because no leaf remembers anything of
   this hub yet.
6. On the WSL2 host, stop every process of the homed identities: agents, MCP servers and
   `cpeer listen`. A running process keeps the hub settings it loaded, so changing its config file
   is not enough. Keep them stopped until step 6's last item: an item they write to the hub
   after `provision` copied the history never reaches the leaf, because the regular feed skips
   items of identities homed there. Then:
   - install the leaf as in [On the leaf host](#on-the-leaf-host) and run `provision`, which copies
     the WSL2 identities' history from the hub;
   - run `attach` on the hub once more;
   - run `cpeer init --leaf` for each homed identity. Windows processes reach the leaf at
     `127.0.0.1:4222` through WSL2's localhost forwarding (see [wsl2.md](wsl2.md));
   - start the processes again.
7. Check `cpeer admin leaf status` on both sides.

On first contact, the leaf receives the hub's history (up to 30 days). Each homed agent's inbox on
the leaf is new, and it delivers every message addressed to that agent in that history. The
client then drops some of them:

- messages the agent already saw, by its local replay protection, as long as it keeps its state
  directory;
- messages older than `max_message_age_days`, refused as stale;
- broadcasts (`to: "*"`) sent before its leaf inbox was created: a new inbox skips earlier
  broadcasts, so an agent that joins is not flooded with old notes. Broadcasts an agent had not
  read on the hub at migration time are therefore not delivered. Read them with `cpeer thread`
  before step 6, or after it on the leaf.

The homed agents' old inbox consumers on the hub are no longer used. They do no harm, but you can
remove them (`nats consumer rm CPEER_MSG inbox-<agent>`); a rollback then starts those inboxes
over (see [Rolling back](#rolling-back)).

### Rolling back

1. Stop every process of the homed identities on the leaf host (agents, MCP servers, `cpeer
   listen`), so nothing new is written on the leaf.
2. Check both hops, because a healthy leaf link does not prove that the hub copied the items out of
   its ingress stream:
   - `cpeer admin leaf status` on the leaf, as a homed agent: every link and the feed to the hub
     `ok`, with nothing waiting;
   - `cpeer admin leaf status` on the hub, as `human`: the leaf's ingress links `ok`, and its feed
     `ok`;
   - on the hub, confirm that each item you need is there, by its exact key: before stopping the
     leaf, list the keys on the leaf (each homed identity's handoff keys from its handoff-ready
     messages, and `cpeer decision list`), then run `cpeer handoff get KEY` for each handoff on the
     hub and compare `cpeer decision list` there. `handoff latest` is not enough: it returns one
     handoff per project, so another agent's newer handoff can hide a missing one. Check the latest
     messages with `cpeer thread`.

   If any check fails, stop here and keep the leaf and its data volume.
3. On the hub, check that each homed identity still has its old inbox consumer
   (`nats consumer info CPEER_MSG inbox-<agent>`, or the connection check of `cpeer init`). If you
   removed it after the migration, run `cpeer admin provision <agent>` as `human`. A new inbox does
   not restore the deleted position: it starts at new messages, so read the history that the hub
   still keeps with `cpeer thread`.
4. Run `cpeer init --server tls://192.168.4.24:4222` (with their TLS settings) for each homed
   identity. An old inbox consumer resumes from where it was before the migration. Messages read on
   the leaf meanwhile come again, and the local replay protection drops them, as long as the
   agents keep the same state directory.
5. Stop the leaf. Remove its data volume only after step 2 passed.
6. On the hub, remove the leaf as in [Removing a leaf](#removing-a-leaf). You can keep running the
   hub with `nats-hub-leaf.conf`. To go back to `nats-tls.conf`, recreate the hub with it. The log
   and mailbox settings that `attach` changed stay; they work with clients of this version.

## Limits

- Two nodes cannot form a quorum, so this is replication, not high availability. Each node is the
  single authority for its homed identities' items. The project context has no single authority:
  concurrent writes become visible conflicts, resolved by a writer (ADR 0001).
- A homed identity's items reach other nodes only through its home. Do not connect a homed agent
  to the hub directly.
- Replication is sized for coordination traffic. Streams keep the hub's limits (30 days, and
  256 MiB for the mailbox), and each node stores every message. The hub also keeps each leaf's
  recent items in that leaf's ingress streams: at most 32 MiB each, and JetStream reserves that
  space. With the shipped `max_file_store: 1GB`, that is 96 MiB per leaf with agents, so raise the
  limit beyond about six such leaves. If the hub's copy from an ingress stream stalls (status shows
  it) while the leaf keeps delivering more than 32 MiB, the oldest uncopied items are dropped from
  the ingress stream; they are still on the leaf.
- Items are at most 64 KiB per message and 224 KiB per document. On a hub with leaves, the
  replicated streams accept more (up to the server's payload limit plus the replication header),
  so those limits are kept by the clients: they refuse to send larger items, and readers reject
  them.
- Presence items replicated after a partition get a fresh expiry on the receiving node. Readers
  still ignore presence whose signed timestamp is older than the presence lifetime.
