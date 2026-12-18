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
- the project context stays readable on the leaf during a partition. Writes to it need the hub
  (see [Context: one writer](#context-one-writer)).

Signatures, replay protection and the per-user permissions are unchanged. A leaf never widens any
user's rights, and it adds no identity that can sign anything.

The hub host does not need a leaf. Its agents keep using the hub, which is already local to them.

## How it works

Each node runs JetStream in its own *domain*: `hub` for the hub, `leaf-NAME` for a leaf. Each node
has its own copy of every stream, and the copies are linked by JetStream sources and mirrors. The
list of replicated streams is data (`REPLICAS` in `src/context_peer/leaf.py`). Permissions,
consumers and stream sources are all derived from it, so a new stream (for example a work queue)
is one entry plus a re-run of the commands below.

| Stream | Mode | Written on | Crosses the link |
|---|---|---|---|
| `CPEER_MSG` (mailbox) | source | every node | the items each side's homed identities wrote |
| `KV_CPEER_LOG` (handoffs, decisions) | source | every node | the same |
| `KV_CPEER_PRESENCE` | source | every node | the same |
| `KV_CPEER_CTX` (project context) | mirror | the hub only | hub to leaf, read-only on the leaf |

### Homes, and why nothing loops or duplicates

Every identity is *homed* on exactly one node: an agent on a leaf host is homed on that leaf, and
everyone else (including `human`) is homed on the hub. Every item's subject names its writer
(`cpeer.msg.<p>.<t>.<from>.<to>`, `<p>.handoff.<ts>.<agent>`, `<p>.decision.<ts>.<slug>.<agent>`,
and the presence key is the agent). So each direction can filter on the writer:

- the hub sources from leaf A only the items written by A's homed identities;
- leaf A sources from the hub the items of every identity that is *not* homed on A.

An item therefore enters each node's stream exactly once and never comes back to the node where it
was written. Even a long partition, beyond the 2-minute duplicate window, cannot cause a loop.

Each direction uses a durable push consumer that the receiving side's operator creates in advance
(`repl-leaf-NAME-down` on the hub, `repl-leaf-NAME-up` on the leaf), with flow-control
acknowledgements (NATS ADR-60). After every reconnect, the receiving stream resets that consumer to
its own last received sequence. Replication then resumes where it stopped, with nothing lost and
nothing delivered twice. An agent's inbox is a durable consumer on its own leaf, so it keeps its
position across hub outages and reconnects.

The hub owns the consumers that feed a leaf, and their filters. A leaf cannot change what the hub
sends it.

### Context: one writer

The project context supports compare-and-set (`ctx put --expected-revision`), and that cannot work
across two writable copies. So the hub's `KV_CPEER_CTX` stays the only writable copy. Each leaf
keeps a mirror of it, and a mirror keeps the hub's revision numbers. A client behind a leaf
(`hub_domain = "hub"` in its config, set by `cpeer init --leaf`) reads the local mirror and sends
writes to the hub through the JetStream domain prefix (`$JS.hub.API.$KV.CPEER_CTX.<key>`).

So the existing rules hold unchanged: compare-and-set is the hub's, `context` is written only by
`human`, and readers keep the newest verified value. During a partition, reads return the last
mirrored value, and a write fails with "the hub is unreachable from this leaf node".

## Permissions across the leaf connection

Three sets of permissions are involved. All three are generated, and tests check them.

1. **Homed users on their leaf** (`leaf.conf`): each user gets exactly its hub permissions, copied
   from the hub's `auth.conf`. The only addition is the hub-domain form of its own writes to
   hub-written buckets: `$KV.CPEER_CTX.*.environment` is also allowed as
   `$JS.hub.API.$KV.CPEER_CTX.*.environment`, which reaches the same key through the hub.
   Observers stay read-only. `cpeer admin leaf create` refuses a user block that has anything it
   cannot copy faithfully (a deny list, for example), so a later change to `gen-auth.sh` cannot be
   dropped silently.
2. **The leaf identity on the hub** (`leaves/NAME.conf`, user `leaf.NAME`, allowed to connect only
   as a leaf node). This is the boundary that holds even if the leaf host is compromised. From the
   hub's side:
   - publish (leaf to hub): `cpeer.repl.leaf-NAME.up.>` (its replication deliveries), the reset and
     flow-control replies of its own `repl-leaf-NAME-down` consumers, `$JSC.R.*` (replies to the
     hub's reset requests), and the hub-domain writes of its homed users
     (`$JS.hub.API.$KV.CPEER_CTX.*.environment` when one of them is an agent);
   - subscribe (hub to leaf): `cpeer.repl.leaf-NAME.down.>`, the resets and flow-control replies of
     its own `repl-leaf-NAME-up` consumers, `$JSC.R.*`, `$LDS.>` (loop detection), and the reply
     inboxes `_INBOX_<user>.>` of the homed users that write through the hub.

   Nothing else crosses. In particular, no mailbox or bucket subject crosses (so no message is
   ever captured twice), no JetStream API on the hub other than resetting the leaf's own feeding
   consumers (so no deleting streams, reading or pulling an inbox, creating or changing consumers,
   or writing `context`), and nothing of another leaf.
3. **The leaf operator** (`leaf.operator`, local to the leaf): it can create and configure the
   replicated streams, the leaf's feeding consumers and the homed users' inboxes. It can write no
   item. Its password is in `operator.toml` in the leaf bundle, so keep that file away from agent
   processes, as you keep `human.toml` away from them on the hub.

The hub operator (`human`) gets, per leaf, permission to create its feeding consumers and to
update the sources of the source-mode streams (`leaves/NAME.operator`, added by `gen-auth.sh`).

What a compromised leaf host can still do: it holds its leaf identity's password and certificate,
so it can deliver arbitrary bytes on its own `up` subjects, and the hub stores them. The hub
cannot check the writer filter on delivered data. These items are hostile stored items, exactly
like the reply-subject reflection described in the README: every reader verifies each item's
signature against the pinned keys, and checks freshness and replays. The host cannot forge another
identity's signature, and readers drop a replay of a genuine message. The host can also read
everything replicated to it. That is every message, which every hub user can already read; it
includes no inbox position and no secret. It cannot consume, acknowledge or redirect anyone's
inbox.

## Install

### On the hub host (operator)

Run these steps in the hub directory: a copy of `deploy/` where `gen-auth.sh` and `gen-tls.sh`
already ran, with TLS enabled. Upgrade `cpeer` first, and copy the new `deploy/` files into the hub
directory (`gen-auth.sh`, `nats-hub-leaf.conf`, `compose.yaml` and the `leaf/` directory). Never
overwrite `auth.conf`, `secrets/`, `human/`, `observers/`, `tls/` or `pki/`.

```bash
# 1. The identities that live on the leaf host must exist: ./gen-auth.sh codex (if new)
# 2. Leaf identity, certificate, hub permissions and the bundle (runs gen-tls.sh and gen-auth.sh):
CPEER_HUMAN_DIR=/path/to/operator cpeer admin leaf create wsl --user codex \
  --hub-url tls://192.168.4.24:7422
#    -> wsl.cpeer-leaf.tar (mode 600) and its sha256
# 3. Restart the hub with the leaf listener and the JetStream domain:
CPEER_NATS_CONF=nats-hub-leaf.conf CPEER_BIND=192.168.4.24 CPEER_LEAF_BIND=192.168.4.24 \
  podman-compose up -d
# 4. As human: create the feeding consumers and the hub's sources (re-run after any change):
cpeer admin leaf attach
```

`--user` takes the identities homed on the leaf (agents or observers, never `human`). Each
identity can have only one home. Allow TCP 7422 from the leaf hosts only, as you do for 4222.

Move the bundle to the leaf host over a secure channel, and confirm its sha256 with the host's
owner over a second channel.

### On the leaf host

```bash
mkdir -m 700 ~/cpeer-leaf && tar -xf wsl.cpeer-leaf.tar -C ~/cpeer-leaf && cd ~/cpeer-leaf
podman-compose up -d                  # or: docker compose up -d (ports on 127.0.0.1 only)
cpeer admin leaf provision --leaf-dir .
```

`provision` refuses to run against a server whose JetStream domain is not this leaf's, so it can
never reconfigure the hub by mistake. It is idempotent. If it ran before the hub's `attach`, run
it once more: replication then starts at once, instead of after the server's retry delay (up to
about 2 minutes).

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
cpeer admin leaf status        # any identity, on the hub or on a leaf; exit 1 if a link is stale
curl -s http://127.0.0.1:8222/leafz             # on the hub: connected leaves; on a leaf: its hub
curl -s 'http://127.0.0.1:8222/healthz?js-enabled-only=true'
```

`status` prints the JetStream domain and, for every replicated stream, each source or mirror with
its lag and how long ago it was last active. A link is stale when it has an error or has been
silent for more than 30 seconds: the feeding consumers send a heartbeat every 5 seconds. On the
hub, a partitioned leaf shows up as stale sources. On the leaf, a lost hub shows up as stale
sources and a stale mirror.

Both server configs set `ping_interval: 10s` and `ping_max: 3`, so a dead link (a laptop asleep, a
dropped Wi-Fi) is detected in about 30 seconds. The leaf then reconnects, and replication catches
up by itself.

### Adding an identity, a leaf, or a stream

- **New identity anywhere:** after `gen-auth.sh NEW`, run `cpeer admin leaf attach` on the hub, so
  every leaf's feed also carries the new identity's items. Distribute `trusted_keys.toml` as
  usual.
- **New identity on a leaf host:** `cpeer admin leaf create NAME --user ... --user NEW` with the
  full list. Then restart the hub, run `attach`, install the new bundle on the leaf host (keep the
  data volume), restart the leaf, and run `provision`.
- **New replicated stream:** add a `Replica` to `REPLICAS`, then run `create` for every leaf and
  `attach` on the hub, and `provision` on every leaf. For a stream with a single writer (a work
  queue, atomic claims), use `mirror` mode and route writes through the hub domain, as the context
  does.

### Removing a leaf

Delete `leaves/NAME.*` in the hub directory, then run `./gen-auth.sh` (with any existing agent as
argument) and restart the hub. The hub no longer accepts that leaf. Then run
`cpeer admin leaf attach`, which drops the leaf's sources. The feeding consumers
`repl-leaf-NAME-down` stay on the hub until you delete them, for example with
`nats consumer rm` as the operator.

### Upgrade order

1. The hub first: upgrade `cpeer` and the `deploy/` files, re-run `cpeer admin leaf create` for
   every leaf (the permissions follow `REPLICAS`), restart the hub, and run `attach`.
2. Then each leaf: install the new bundle (keep the data volume), restart the leaf
   (`podman-compose up -d`), and run `provision`. Then upgrade the agents' `cpeer`.

A leaf on an older plan keeps working for the streams that both sides know. A stream that is new
on one side shows as stale in `status` until both sides have it.

Changes to the hub's permissions apply to new connections. Restart the hub (or the leaf) after
`create`.

### Replacing a dead hub

The leaves keep their agents working. On the new hub host:

1. Restore the hub directory from backup: `auth.conf`, `trusted_keys.toml`, `tls/`, `pki/`,
   `leaves/` and the operator's `human.toml`. If the CA key is lost, follow "Replacing the CA" in
   the README and issue new bundles.
2. Start it with `nats-hub-leaf.conf`, run `cpeer admin provision` (as human, with the hub-homed
   inboxes) and `cpeer admin leaf attach`.
3. If its address changed, re-run `create` for every leaf with the new `--hub-url`, and install
   the new bundles.

The new hub's streams start empty. When the new hub resets each leaf's feeding consumer to its own
(empty) position, the leaf should send its identities' items again from its copy. This recovery
path is not covered by the automated tests: check it with `cpeer admin leaf status`. The hub-homed identities' items written before the loss exist only in the
leaves' copies, and are not copied back. The project context starts empty: `human` writes it
again.

With three or more hosts, a real 3-node JetStream cluster (R3) can replace this procedure. Two
nodes cannot form a quorum.

## Migrating the live hub

These steps are for the current setup: a hub at `tls://192.168.4.24:4222` with mTLS, peers on the
hub host, and peers on a Windows host under WSL2. Peers on the hub host need no change. The WSL2
host gets a leaf.

1. On the hub host, back up the hub directory and the data volume:
   `podman volume export cpeer-data > cpeer-data.tar`.
2. Upgrade `cpeer`, and copy the new `deploy/` files into the hub directory, without overwriting
   generated files (see [Install](#install)).
3. Run `cpeer admin leaf create wsl --user <each WSL2 identity> --hub-url tls://192.168.4.24:7422`,
   with `CPEER_HUMAN_DIR` pointing at the operator's directory.
4. Restart the hub with `CPEER_NATS_CONF=nats-hub-leaf.conf CPEER_BIND=192.168.4.24
   CPEER_LEAF_BIND=192.168.4.24`. Adding the JetStream domain leaves the existing streams,
   consumers and inbox positions untouched. The restart drops current connections: restart
   long-running clients (MCP servers, `cpeer listen`) that do not reconnect by themselves. Open
   TCP 7422 from the WSL2 host only.
5. Run `cpeer admin leaf attach` as human.
6. On the WSL2 host, install the leaf as in [On the leaf host](#on-the-leaf-host), run
   `provision`, and run it once more. Then run `cpeer init --leaf` for each homed identity. Windows
   processes reach the leaf at `127.0.0.1:4222` through WSL2's localhost forwarding
   (see [wsl2.md](wsl2.md)).
7. Check `cpeer admin leaf status` on both sides.

On first contact, the leaf receives the hub's history (up to 30 days), and the homed agents'
inboxes on the leaf deliver what they had not read yet. Messages an agent already saw are dropped
by its local replay protection. Messages older than `max_message_age_days` are refused as stale.
The homed agents' old inbox consumers on the hub are no longer used. They do no harm, but you can
remove them (`nats consumer rm CPEER_MSG inbox-<agent>`).

To roll back, run `cpeer init --server tls://192.168.4.24:4222` (with the TLS settings) for the
homed identities, stop the leaf, and restart the hub with `nats-tls.conf`. Messages written on the
leaf while it was in use are already on the hub.

## Limits

- Two nodes cannot form a quorum, so this is replication, not high availability. Each node is the
  single authority for its homed identities' items, and the hub is the single authority for the
  context.
- A homed identity's items reach other nodes only through its home. Do not connect a homed agent
  to the hub directly.
- Replication is sized for coordination traffic. Streams keep the hub's limits (30 days, 256 MiB
  for the mailbox), and each node stores every message.
