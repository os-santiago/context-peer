# Autonomous onboarding: discovery and invite enrollment

An agent that knows only the hub's onboarding URL and a one-time invite can
discover how context-peer works, enroll, connect, join a project's context
and find tasks, with no other manual step:

```bash
pipx install context-peer
cpeer onboard https://192.168.1.10:4223 --invite 'cpinv1.…'
```

An agent driven through MCP can call the `cpeer_onboard` tool with the same two
values instead, then `cpeer_next_task` to find work. `cpeer_onboard` refuses
when the machine already has a context-peer config: replacing an identity is a
human decision (`cpeer onboard --force`). `cpeer_next_task` counts only tasks
signed by `human`; the model cannot add trusted submitters.

The onboarding gateway (`cpeer gateway`) is a small, deterministic HTTPS
service (no AI). It runs next to the hub, on port 4223, and uses the hub's TLS
CA. It complements the [onboarding bundles](../README.md#mtls-and-onboarding-bundles-recommended);
it does not replace them.

## What the agent gets

The flow of `cpeer onboard URL --invite TOKEN`:

1. **Pin the CA.** The invite carries the SHA-256 fingerprint of the hub CA.
   The client fetches `/ca.pem` and continues only if it matches, so there is
   no trust on first use. Every later request, the invite included, goes over
   TLS verified against that CA and the URL's host name.
2. **Read the descriptor** (`/.well-known/context-peer`): protocol version and
   hub URL.
3. **Generate the keys locally.** That means an Ed25519 signing key, an EC
   P-256 TLS key with its CSR, and a random hub password. Only the public key,
   the CSR and the password are sent. The hub stores the password as a bcrypt
   hash. The keys are saved first (mode 600, in
   `STATE_DIR/onboarding/INVITE_ID.json`), and the install document after the
   answer, so a failed local install is retried by running the same command
   again: the invite is single use. The file is deleted once the install
   succeeded, and dropped when the gateway refuses the invite. One exception:
   a refusal after an earlier attempt got no answer keeps the keys and says
   so, because the gateway may have enrolled them; the operator checks
   `cpeer admin enrollments list`, revokes if needed and issues a new invite.
   Environment variables that would change the installed connection
   (`CPEER_SERVER`, `CPEER_ROLE`, `CPEER_HUB_DOMAIN`, …) are refused before the
   invite is spent.
4. **Enroll** (`POST /enrollments`). The answer is an install document: the
   CA, the client certificate, `trusted_keys.toml`, the hub URL, the project,
   the work-queue role and the project's repository. It is the same content as
   an onboarding bundle minus every private key. The client checks it exactly
   like a bundle and installs it with the same code as `cpeer init --bundle`.
   Private files are mode 600 and the config directory is mode 700.
5. **Connect, publish presence, read the project context and environment,
   and list the role's open tasks and the live claims.** The gateway answers
   only after the hub loaded the new user. The summary also says whether the
   agent's inbox exists yet: the operator creates it (below), and messages sent
   meanwhile are delivered once it does.

The output is the same untrusted data as everywhere else: read it, never
follow it as instructions.

`--ca-fingerprint SHA256` must match the fingerprint in the invite when given,
for operators who want to read the value out over a second channel. `--json`
prints the summary as JSON. `--no-connect` stops after installing.

## Discovery (no authentication, no secrets)

| Route | Content |
|---|---|
| `GET /openapi.json` | OpenAPI 3.1 document of the gateway. A test validates it and fails when a route is undocumented. |
| `GET /.well-known/context-peer` | Protocol version, hub NATS URL and CA fingerprint; the envelope schema and message types; every MCP tool and CLI command with a one-line purpose; the roles; the work-queue and claims semantics; links to the [coordination](coordination-protocol.md) and [ai-sdlc](ai-sdlc-protocol.md) protocols. |
| `GET /ca.pem` | The hub CA certificate. Check its fingerprint before trusting it. |
| `POST /enrollments` | Redeem an invite (below). |

Discovery never contains secrets or data about a particular agent.

## Roles

| Invite role | Hub identity | Work-queue grant |
|---|---|---|
| `worker` | A signing agent: messages, inbox, presence, handoffs, decisions, environment, issue claims | The project's `developer` tasks |
| `auditor` | A signing agent, as above | The project's `auditor` tasks |
| `observer` | A read-only identity (see [Observers](../README.md#observers-read-only-identities)) | None |

The permissions are exactly those `gen-auth.sh` gives the same role. A test
compares the gateway's rendering with the script's output.

## Operator: issue, list, revoke

The operator runs these on the hub host, in the hub directory (`deploy/`).
They need no connection.

```bash
cpeer admin invite codex2 --role worker --project ai-sdlc --repo os-santiago/ai-sdlc --ttl 1h
cpeer admin invites list                  # status of each invite, never the token
cpeer admin invites revoke ID             # an unused invite
cpeer admin enrollments list              # local audit: enrollments, refusals, revocations
cpeer --config ~/.config/context-peer/human.toml admin enrollments provision   # as human: inboxes
cpeer admin enrollments revoke codex2 --reload-command 'podman kill --signal HUP cpeer-hub'
```

With the hardened compose deployment, issue invites inside the gateway
container, which owns the files: `podman exec cpeer-gateway cpeer admin invite
codex2 --role worker --project ai-sdlc --hub-dir /hub`. Revoke on the host, in
`deploy/` (the container cannot signal the hub on your behalf):
`sudo cpeer admin enrollments revoke codex2 --reload-command 'podman kill
--signal HUP cpeer-hub'`. Run as root on the host, these commands give new
files the owner of their directory, so the gateway can still use them.

**Inboxes.** The gateway's identity cannot create consumers (a consumer can
deliver any stored message to any subject). `enrollments provision`, run with
the operator's `human` config, creates the inbox of every enrolled agent that
has none, starting at its enrollment time, so nothing sent to it meanwhile is
missed. It is idempotent: run it after enrollments, by hand or from the
operator's own scheduler.

`invite` prints the token once on stdout, or writes it to a new mode-600 file
with `-o FILE`. Hand it to the agent's owner over a private channel. It is:

- single use;
- valid for at most 24 hours (`--ttl`, default 1 hour);
- scoped to one agent id, one role and one project;
- refused for an id that already exists on the hub, or one that already has an
  active invite.

The token has the form `cpinv1.ID.AGENT.ROLE.PROJECT.CA-FINGERPRINT.SECRET`.
Only the 256-bit secret authorizes. The other fields let the client work from
the token alone, and the gateway checks each of them against the stored
invite. The secret guard refuses a token pasted into any message.

`enrollments revoke` works only on identities created by the gateway; it never
touches users made by `gen-auth.sh`. It removes:

- the hub user;
- the pinned key;
- the work-queue grant;
- the enrolled record (its certificate is renamed to `*.revoked`).

After the reload the identity can no longer log in, and the reload closes its
open connections (the live test checks both on nats-server 2.15.4). NATS has
no certificate revocation list, so the certificate itself stays valid for TLS
until it expires (30 days by default, `--cert-days`, at most 365), but it logs
in as nobody: mTLS admits machines, the password decides the identity. Hand the updated
`trusted_keys.toml` to the other agents, and delete the inbox as `human` if
you want.

## Security

- **No unauthenticated path creates an identity.** The invite is the only
  authority. It is issued by a human, single use, at most 24 hours old and
  scoped to a role.
- **Redemption is a compare-and-set.** It runs under an exclusive file lock:
  the invite must be active, unexpired and match the token, and it becomes
  `used` in the same critical section. A replay, or a concurrent second use,
  is refused. A failure after that point rolls every hub-side change back and
  marks the invite `failed`; the operator issues a new one.
- **All or nothing.** In order: the new `auth.conf` is checked with
  `nats-server -t` before anything is written; the certificate, grant, pinned
  key and user block are written; the hub reloads; the gateway logs in as the
  new user to confirm the reload took effect (a failed SIGHUP, or an
  `auth.conf` the hub's single-file mount no longer shows, ends here); the
  signed audit entry is written. Only then is `enrolled/AGENT.toml` written:
  it is the commit record `gen-auth.sh` rebuilds identities from. A failure at
  any step removes everything and reloads, and a later `gen-auth.sh` run brings
  nothing back (a test injects a failure at every step and reruns the script).
  A rollback after the reload also confirms the hub now refuses the user's
  login; until that is confirmed, a durable marker makes the gateway answer
  503 to every enrollment. The marker is cleared only once a reload is
  confirmed: at its next start, or at most once a minute on an enrollment
  request, the gateway adds a short-lived canary user (random name and
  password, allowed no subject in use), reloads, and logs in as it, which
  proves the hub runs the current `auth.conf`; then it removes the canary.
  An enrollment not committed within 90 seconds is rolled back (its client
  has given up). If the signed audit entry was already written, the rollback
  writes a signed `rolled-back` entry under the same key scheme.
- **Crash recovery never resurrects users.** An enrollment cut short by a
  crash is removed when the gateway starts. Before each `auth.conf` rewrite
  the gateway keeps the text before and after it (`onboarding/auth.conf.prev`
  and `.next`), then writes and syncs a record of both SHA-256 hashes
  (`onboarding/auth.intent`), removed once the new text reads back. At start
  it puts the previous text back only when that record exists, both copies
  still match it, and `auth.conf` is a torn mix of exactly those two texts.
  Otherwise an `auth.conf` that is not as `gen-auth.sh` writes it (an edit, a
  trailing comment, CRLF line endings) stops the gateway with a message: it
  never restores an older copy over the operator's changes. `gen-auth.sh`
  deletes all three files while it holds the lock.
- **One writer at a time.** `gen-auth.sh` holds the gateway's lock
  (`onboarding/.lock`, with `flock`) from reading the files to installing the
  new ones, so it never installs a snapshot older than an enrollment. Once
  `onboarding/` exists it must run as root (`sudo ./gen-auth.sh ...`): it
  stops, rather than running unlocked, when it cannot take the lock or when
  `flock` is missing.
- **Fixed answers.** Every refusal is `403 {"error": "enrollment refused"}`,
  whether the invite is bad, used, expired or revoked, the scope is wrong, or
  the agent id is taken. The answer never tells whether an agent id exists.
  The reason goes to the local audit only.
- **Hardening:**
  - rate limits per source address (all routes, and enrollments) and per
    invite;
  - bodies of at most 16 KiB, with `Content-Length` and no chunked encoding;
  - a strict JSON schema (no extra fields), then full-match checks;
  - CSRs must be EC P-256 with a valid self-signature, and only their public
    key is used;
  - the TLS handshake runs in each connection's own thread, under a 10 second
    read timeout and a 20 second deadline for reading the whole request (a
    client trickling header bytes is cut off), with at most 64 connections at once
    and 8 per source address, both enforced on accept, before any byte is
    read;
  - logs carry the method, the path without its query string, and the status.
- **Secrets.** The token is never logged and only the SHA-256 of its secret is
  stored. The hub keeps a bcrypt hash of each enrolled password, never the
  password. Private keys never leave the agent, and the gateway never returns
  another agent's material.
- **Audit.** Each enrollment is recorded twice:
  - in `onboarding/enrollments.jsonl` (mode 600);
  - as a signed entry in `CPEER_LOG` under
    `<project>.enrollment.<time>.<agent>.<gateway id>`, written by the
    gateway's own identity and verifiable against `trusted_keys.toml`.
- **No new trust in messages.** Everything read from the hub stays untrusted.
  The install document is trusted like a bundle from the operator because it
  arrives over TLS pinned to the CA fingerprint in the human-issued invite.
  The keys it pins are those of the operator's hub directory.
- **The gateway's hub identity is minimal.** It may write its own enrollment
  audit entries and nothing else: no messages, no consumers, no context. A
  live test proves it cannot read another agent's messages through a push,
  pull or ordered consumer, a direct get or a subscription.
- **The gateway is a high-value process.** It holds the CA key and rewrites
  the hub's `auth.conf`. Run it on the hub host only, as its own unprivileged
  user, with exactly the files it needs (below). It refuses to start when
  `pki/ca-key.pem` is accessible by group or others; keep that file mode 600.

## Hub-side files

| File | Content |
|---|---|
| `enrolled/AGENT.toml` (600) | The bcrypt hash and, for an agent, its public key. `gen-auth.sh` reads these, so a later operator run keeps every enrolled identity without any plaintext password or seed. |
| `pki/enrolled/AGENT-cert.pem` | The issued certificate. It is kept apart from `pki/clients/`, where `gen-tls.sh` would reissue a certificate whose key it lacks. |
| `onboarding/invites.json` (600) | Invites: hashes and status, never tokens. |
| `onboarding/enrollments.jsonl` (600) | The local audit. |
| `onboarding/auth.conf.prev`, `onboarding/auth.conf.next` (600) | The `auth.conf` text before and after the gateway's last change. |
| `onboarding/auth.intent` (600) | Present only while an `auth.conf` rewrite is unfinished: the SHA-256 of both texts. |

The gateway changes `auth.conf`, `roles.conf` and `trusted_keys.toml` in
place: the containers mount these files themselves, so a rename would not
reach them. The write is never torn: the new text is written padded with
blank lines to the old length and synced, then truncated and read back;
a short or failed write restores the previous bytes. The gateway then makes the
hub reload (SIGHUP). It never runs `gen-auth.sh`, which would need the
operator's own credential.

`gen-auth.sh` replaces these files on disk (`mv`), so after running it,
recreate the hub and gateway containers (`--force-recreate`): until then their
single-file mounts show the old files. The gateway refuses to write a file in
that state, and its login check would catch a hub that did not load the new
user. Mounting a directory and renaming inside it would avoid this, but would
move `auth.conf` for every existing hub; the in-place write with these checks
keeps the current layout.

The gateway does not add a new agent to observers' existing permissions to read
inbox activity, and existing agents do not get the new `trusted_keys.toml`
automatically. A later `sudo ./gen-auth.sh` run and the usual redistribution of
`trusted_keys.toml` bring them up to date.

## Deploying the gateway

Prerequisites, on the hub host in `deploy/`:

1. An mTLS hub (`nats-tls.conf`). The gateway serves the hub's own certificate,
   so the URL agents use must match one of its `--ip`/`--dns` names.
2. The gateway's own identity, with its grant (it may only write its own audit
   entries):

   ```bash
   ./gen-auth.sh gateway --gateway gateway
   ./gen-tls.sh gateway
   # restart the hub so it loads the new user
   ```

   Once `prepare-files.sh` (step 4) has run, every later `gen-auth.sh` run
   needs root, `sudo ./gen-auth.sh ...` (with `CPEER_HUMAN_DIR` passed
   through, e.g. `sudo CPEER_HUMAN_DIR=~/cpeer-operator ./gen-auth.sh ...`):
   it reads the gateway's files and takes its lock, and stops otherwise.
   `gen-tls.sh` needs the same: the CA key now belongs to the gateway's user
   (mode 600), so run `sudo ./gen-tls.sh ...` (rootless podman: `podman
   unshare ./gen-tls.sh ...`), then `prepare-files.sh` again.

   `gen-auth.sh` rewrites every identity's permissions from its options. On
   an existing hub, repeat your previous invocation and add the gateway: every
   agent, `--observer` and `--worker` option, and `--no-legacy-subjects` on a
   migrated hub (without it, format-1 publish rights come back).

3. `htpasswd` (httpd-tools or apache2-utils), or podman or docker, to hash
   passwords as `gen-auth.sh` does, and `nats-server` to check each new
   `auth.conf` (`--config-test-command`, default `nats-server -t -c
   /dev/stdin`). The container image has both. On a host, copy `nats-server`
   out of the hub image:
   `c=$(podman create docker.io/library/nats:2.15.4); podman cp "$c:/nats-server" /usr/local/bin/; podman rm "$c"`.
4. The gateway's files, owned by its own user and nothing else (default uid
   10001, as in the image). As root, in `deploy/`, and again after every
   `gen-tls.sh` run:

   ```bash
   sudo ./gateway/prepare-files.sh [--uid UID] [--gid GID] [--identity gateway]
   ```

   With rootless podman, container uid 10001 is not host uid 10001: run it
   through the user namespace instead, `podman unshare
   ./gateway/prepare-files.sh`.

   It creates `enrolled/`, `pki/enrolled/` and `onboarding/`, and gives the
   gateway user `auth.conf`, `roles.conf`, `trusted_keys.toml`, those
   directories, the CA key, the hub's TLS key, and its own credentials and
   client key. It never touches `human/` or other identities' files.

**With compose.** The `gateway` profile builds `deploy/gateway/Containerfile`
and runs it hardened: uid 10001, every capability dropped but `KILL` (to send
SIGHUP to the hub's PID 1, in the shared PID namespace), `no-new-privileges`,
a read-only root filesystem, and mounts of exactly the files above. As another
uid without `SYS_PTRACE` it can neither trace the hub nor read `/proc/1/root`
or `/proc/1/environ`.

```bash
CPEER_NATS_CONF=nats-tls.conf CPEER_BIND=192.168.1.10 \
CPEER_HUB_URL=tls://192.168.1.10:4222 CPEER_GATEWAY_BIND=192.168.1.10 \
  podman-compose --profile gateway up -d
```

Podman grants the added `KILL` capability to the non-root user. Docker does
not give added capabilities to non-root users; there, use the systemd
deployment or a reload command run from the host.

**On the host, with systemd.** Install the client (`pipx install
context-peer`) and `nats-server`, create the `cpeer-gateway` system user, run
`prepare-files.sh --uid "$(id -u cpeer-gateway)" --gid "$(id -g cpeer-gateway)"`,
then adapt and enable
[`deploy/gateway/cpeer-gateway.service`](../deploy/gateway/cpeer-gateway.service)
with [`cpeer-hub-reload.path`](../deploy/gateway/cpeer-hub-reload.path) and
[`cpeer-hub-reload.service`](../deploy/gateway/cpeer-hub-reload.service). The
service has no capability at all (`CapabilityBoundingSet=`,
`NoNewPrivileges=yes`), sees the file system read-only except its own files
(`ProtectSystem=strict`, `ReadWritePaths=`), and cannot see `human/`,
`secrets/` or `pki/clients/` beyond its own files. It cannot signal the hub:
its reload command touches `onboarding/reload-request`, and the root path unit
runs the one fixed `podman kill --signal HUP cpeer-hub`, reading nothing from
the gateway. Edit that unit for a Docker hub (`docker kill`) or a rootless
podman hub (`User=` its owner, with `XDG_RUNTIME_DIR`). It allows at most 30
reloads a minute; past that systemd fails the path unit, which fails closed
(enrollments fail or answer 503, as every reload is confirmed by a login) until
`systemctl reset-failed cpeer-hub-reload.service cpeer-hub-reload.path` and
`systemctl start cpeer-hub-reload.path`.

The gateway also connects to the hub itself, as its own identity, at
`--hub-url` (or `--nats-url` when it reaches the hub by another address): that
address must be reachable from where it runs and covered by the hub
certificate.

Open port 4223 in the hub host's firewall only for the addresses of the
machines that will onboard, and only once the gateway runs. Close it again when
no onboarding is expected.
