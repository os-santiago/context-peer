"""Leaf nodes: a local NATS server on every peer host, synced with the hub (docs/leaf-nodes.md).

Agents on a leaf host connect to ``nats://127.0.0.1:4222``. The leaf runs JetStream in its own
domain and replicates the context-peer streams with the hub, so agents on the same host keep working
while the hub is unreachable and every stream converges when the link comes back.

Replication is data-driven: :data:`REPLICAS` lists every stream and how it crosses the link.

* ``source`` streams (the mailbox, handoffs and decisions, presence) are written on every node.
  Every item's subject names its writer, and every identity is homed on exactly one node, so each
  direction carries only the items written by identities homed on the sending side. Each leaf
  sources the hub's items of every identity that is not homed on it, through consumers the hub owns.
  The hub receives each leaf's deliveries into a per-leaf ingress stream (untrusted: a compromised
  leaf decides what it delivers) and copies into its own streams only the subjects of that leaf's
  homed writers, with a filter the hub's server enforces. An item therefore enters every stream
  exactly once and never loops back to where it was written. A source stream never refuses an item
  (no write-once or discard-new limit), because a refused sourced item stalls everything behind it.
* ``mirror`` streams (the project context) have one writer: the hub. A leaf keeps a read-only mirror,
  and a write from a leaf goes to the hub through the JetStream domain prefix, so the existing
  compare-and-set and the newest-verified-wins rule stay exactly as they are. Writes need the hub.

Both directions use durable push consumers created in advance by each side's operator (ADR-60), so
the leaf connection needs no JetStream API on the hub beyond resetting its own consumers: a leaf
cannot create, change or read any other consumer. What crosses the link is fixed by the hub-side
permissions of the leaf identity (:func:`leaf_user_permissions`), which are derived from the homed
users' own permissions and never exceed them. Which items the hub stores from a leaf is fixed by
the hub's ingress filter. Authenticity still comes only from signatures: a compromised leaf can
deliver junk under its own writers' subjects, which every reader rejects.

Streams created for replication start at a time-based sequence (:func:`fresh_first_seq`), so a node
whose data was lost and recreated continues above every sequence its peers remember.

To add a stream (for example a work queue), add a :class:`Replica`; the permissions, the consumers
and the stream sources of the hub and of every leaf follow from it after re-running ``cpeer admin
leaf create`` (hub side), ``cpeer admin leaf attach`` and ``cpeer admin leaf provision``.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import io
import json
import os
import re
import secrets
import shutil
import subprocess  # noqa: S404 - runs the deploy scripts and htpasswd with fixed argument lists
import tarfile
import time
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from nats.js import api
from nats.js import errors as js_errors

from .errors import ConfigError, CpeerError

SOURCE, MIRROR = "source", "mirror"
HUB_DOMAIN = "hub"
LEAF_LISTEN_PORT = 7422
LOCAL_URL = "nats://127.0.0.1:4222"
OPERATOR_USER = "leaf.operator"  # leaf-local provisioning identity; a dot never occurs in an agent id
REPL_PREFIX = "cpeer.repl"
HEARTBEAT_SECONDS = 5.0
STALE_SECONDS = 30.0  # a source or mirror silent for longer than this is reported as stale
BACKFILL_SECONDS = 120.0  # provision waits this long for a new leaf's history from the hub
# Sequences at or above this were set by fresh_first_seq (milliseconds since 1970 times 1000).
TIME_SEQ_FLOOR = 10**12
KEYED_HISTORY = 10**9  # copies kept per key of a keyed_once stream under replication
MANIFEST = "leaf.toml"
OPERATOR_CREDENTIALS = "operator.toml"
LEAF_CONF = "leaf.conf"
TEMPLATE_FILES = ("nats-leaf.conf", "compose.yaml")
# Same pinned image as gen-auth.sh (a test keeps them equal).
HTTPD_IMAGE = (
    "docker.io/library/httpd:2.4.72-alpine"
    "@sha256:5f1037c652aeef1cba075073b478cccb3427c3926acf939f838f3eba33425b34"
)
NAME_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,31}")
RESERVED_NAMES = {"hub", "operator"}


@dataclass(frozen=True)
class Replica:
    """One replicated stream.

    ``origin``: subject templates of the items one identity writes (``{u}`` is the identity), for
    ``source`` streams. They must cover every subject a writer may publish to that stream.

    ``keyed_once``: each key is written once by its author, and readers take the first copy that
    verifies. Replication then lifts the server-side write-once limit of this stream (a refused
    sourced copy would stall the source); other streams with such a limit are refused.

    ``backfill``: a new leaf first copies its homed identities' existing items from the hub, so
    their history (handoffs, decisions, messages) is there too. Not for presence (ephemeral).

    A stream with a single writer or atomic claims (write-once records, a work queue) cannot be a
    ``source``: replicate it as a ``mirror`` written through the hub domain, or not at all (clients
    behind a leaf then use it through the hub domain).
    """

    stream: str
    mode: str
    origin: tuple[str, ...] = ()
    keyed_once: bool = False
    backfill: bool = False

    @property
    def bucket(self) -> str | None:
        return self.stream[3:] if self.stream.startswith("KV_") else None


REPLICAS: tuple[Replica, ...] = (
    Replica("CPEER_MSG", SOURCE, ("cpeer.msg.*.*.{u}.*", "cpeer.msg.*.*.{u}"), backfill=True),
    Replica(
        "KV_CPEER_LOG",
        SOURCE,
        ("$KV.CPEER_LOG.*.handoff.*.{u}", "$KV.CPEER_LOG.*.decision.*.*.{u}"),
        keyed_once=True,
        backfill=True,
    ),
    Replica("KV_CPEER_PRESENCE", SOURCE, ("$KV.CPEER_PRESENCE.{u}",)),
    Replica("KV_CPEER_CTX", MIRROR),
)

# Buckets with a single writer (the hub). A client behind a leaf writes them through the hub domain.
HUB_WRITTEN_BUCKETS = frozenset(r.bucket for r in REPLICAS if r.mode == MIRROR and r.bucket)


def domain_of(name: str) -> str:
    return f"leaf-{name}"


def hub_user(name: str) -> str:
    return f"leaf.{name}"


def down_consumer(domain: str) -> str:
    """Durable consumer on a hub stream that feeds one leaf."""
    return f"repl-{domain}-down"


def up_consumer(domain: str) -> str:
    """Durable consumer on a leaf stream that feeds the hub."""
    return f"repl-{domain}-up"


def down_subject(domain: str, stream: str) -> str:
    return f"{REPL_PREFIX}.{domain}.down.{stream}"


def hist_consumer(domain: str) -> str:
    """Durable consumer on a hub stream with the leaf's homed identities' items (backfill)."""
    return f"repl-{domain}-hist"


def hist_subject(domain: str, stream: str) -> str:
    return f"{REPL_PREFIX}.{domain}.down.{stream}.hist"


def ingress_stream(domain: str, stream: str) -> str:
    """Hub stream that receives one leaf's deliveries of STREAM, before the hub's filter."""
    return f"IN_{domain}_{stream}"


def fresh_first_seq(now: float | None = None) -> int:
    """A first sequence above any sequence an earlier incarnation of the stream can have reached
    (it would need more than 1000 items per millisecond of its life), so peers that remember a
    position in a lost copy never skip items of the new one."""
    return int((time.time() if now is None else now) * 1000) * 1000


def up_subject(domain: str, stream: str) -> str:
    return f"{REPL_PREFIX}.{domain}.up.{stream}"


def origin_filters(replica: Replica, identities: list[str] | tuple[str, ...]) -> list[str]:
    return [t.format(u=u) for u in sorted(set(identities)) for t in replica.origin]


def down_filters(replica: Replica, identities: list[str], homed: list[str]) -> list[str] | None:
    """What the hub feeds a leaf: every trusted identity's items except those homed on the leaf
    (they come from the leaf itself). None for a mirror (everything); [] means nothing to feed."""
    if replica.mode != SOURCE:
        return None
    return origin_filters(replica, [i for i in identities if i not in set(homed)])


def replicable_config(replica: Replica, config: api.StreamConfig) -> tuple[api.StreamConfig, list[str]]:
    """The stream configuration replication needs, and what changed. A source stream must never
    refuse an item: a refused sourced item is retried forever and stalls everything behind it."""
    changes: list[str] = []
    if replica.mode != SOURCE:
        return config, changes
    if config.discard_new_per_subject:
        if not replica.keyed_once:
            raise CpeerError(
                f"{replica.stream} refuses a second item per subject (discard_new_per_subject); a "
                "sourced copy could stall replication. Replicate it as a mirror written through the hub, "
                "or not at all"
            )
        config.discard_new_per_subject = False
        # Effectively unbounded (KV clients refuse a bucket with no per-key limit): a bound that
        # could be reached would let junk evict the genuine entry.
        config.max_msgs_per_subject = KEYED_HISTORY
        changes.append("keeps every copy of a key (readers take the first verified one)")
    limited = any((v or 0) > 0 for v in (config.max_msgs, config.max_bytes))
    if config.discard == api.DiscardPolicy.NEW and limited:
        raise CpeerError(
            f"{replica.stream} refuses new items when full (discard new); a sourced copy could stall "
            "replication. Use discard old"
        )
    if replica.backfill and config.max_age and (config.duplicate_window or 0) < config.max_age:
        # Message ids are remembered for the whole retention, so an item delivered again (after a
        # node's data loss, or a backfill sent back) is stored once.
        config.duplicate_window = config.max_age
        changes.append("remembers message ids for the whole retention")
    return config, changes


def hub_write_subject(subject: str, hub_domain: str = HUB_DOMAIN) -> str | None:
    """The hub-domain form of a write to a hub-written bucket, or None for any other subject."""
    for bucket in HUB_WRITTEN_BUCKETS:
        if subject.startswith(f"$KV.{bucket}."):
            return f"$JS.{hub_domain}.API.{subject}"
    return None


# Hub streams a leaf does not carry, and why. Their guarantees hold only on the copy that enforces
# them (tasks.py): CPEER_DONE is write-once, CPEER_TASKS a work queue with per-subject discard-new
# caps, and issue claims are decided by compare-and-set in one place. A source copy would stall or
# drop those limits, and a mirror would let a leaf answer from a stale copy. Behind a leaf node the
# work-queue commands refuse, and issue claims fall back to "announced, not atomic".
NOT_REPLICATED = {
    "CPEER_TASKS": "work queue: each task is delivered once, from the hub",
    "CPEER_TASKS_DLQ": "dead letters written by workers on the hub",
    "KV_CPEER_DONE": "write-once task records (discard new per subject)",
    "KV_CPEER_CLAIMS": "atomic issue claims (compare-and-set on the hub)",
}


def refuse_behind_leaf(cfg: Any, what: str) -> None:
    """The work queue lives on the hub only (NOT_REPLICATED): refuse it through a leaf node."""
    if getattr(cfg, "hub_domain", None):
        raise ConfigError(
            f"{what} is not available through a leaf node: the work queue, task records and claims "
            "live on the hub only. Run it with a configuration that connects to the hub directly "
            "(see docs/leaf-nodes.md, 'Work queue and claims')"
        )


def check_local_url(url: str) -> str:
    """A leaf is reached on this machine only: nats:// on a loopback address, no TLS hop."""
    parts = urlsplit(url)
    if (
        parts.scheme != "nats"
        or parts.hostname not in ("127.0.0.1", "localhost", "::1")
        or "@" in parts.netloc
        or not _valid_port(parts)
        or parts.path not in ("", "/")
    ):
        raise ConfigError(f"a leaf node URL is nats:// on a loopback address, e.g. {LOCAL_URL} (got {url!r})")
    return url


def _valid_port(parts: Any, required: bool = False) -> bool:
    try:
        port = parts.port
    except ValueError:  # not a number, or out of range
        return False
    return port is not None if required else (port is None or port > 0)


def check_name(name: str) -> str:
    if not NAME_RE.fullmatch(name) or name in RESERVED_NAMES:
        raise ConfigError(
            f"invalid leaf name {name!r}: 1-32 of a-z, 0-9, - or _, starting with a letter or digit"
            f" (not {' or '.join(sorted(RESERVED_NAMES))})"
        )
    return name


# -- permission blocks ------------------------------------------------------------------------


@dataclass(frozen=True)
class UserBlock:
    """One user of a generated auth.conf: exactly user, password hash, publish and subscribe allow."""

    user: str
    password: str = field(repr=False)
    publish: tuple[str, ...]
    subscribe: tuple[str, ...]
    connection_types: tuple[str, ...] = ()

    @property
    def hub_writes(self) -> list[str]:
        return [s for s in (hub_write_subject(p) for p in self.publish) if s]

    @property
    def has_inbox(self) -> bool:
        return f"$JS.API.CONSUMER.MSG.NEXT.CPEER_MSG.inbox-{self.user}" in self.publish

    @property
    def signs(self) -> bool:
        """A writer: it may publish messages as itself (observers never do)."""
        return any(p.startswith("cpeer.msg.") for p in self.publish)


_QUOTED = r'"((?:[^"\\]|\\.)*)"'
_BLOCK_SKELETON = "{user:password:permissions:{publish:{allow:[]}subscribe:{allow:[]}}}"
_TYPES_SKELETON = (
    "{user:password:allowed_connection_types:[]permissions:{publish:{allow:[]}subscribe:{allow:[]}}}"
)


def parse_auth(text: str) -> dict[str, UserBlock]:
    """The user blocks of an auth.conf written by gen-auth.sh, by user name.

    Parsing is strict: a block with anything besides user, password, allowed_connection_types and the
    two allow lists (a deny list, allow_responses, another key) is refused, so a future change to
    gen-auth.sh cannot be silently dropped (which could widen a user on a leaf)."""
    users: dict[str, UserBlock] = {}
    for start in [m.start() for m in re.finditer(r"(?m)^    \{\n", text)]:
        end = text.find("\n    }\n", start)
        if end < 0:
            raise ConfigError("auth.conf: unterminated user block")
        raw = "\n".join(line.split("#", 1)[0] for line in text[start : end + 6].splitlines())
        user = re.search(r"user:\s*" + _QUOTED, raw)
        password = re.search(r"password:\s*" + _QUOTED, raw)
        publish = re.search(r"publish:\s*\{\s*allow:\s*\[([^\]]*)\]\s*\}", raw)
        subscribe = re.search(r"subscribe:\s*\{\s*allow:\s*\[([^\]]*)\]\s*\}", raw)
        types = re.search(r"allowed_connection_types:\s*\[([^\]]*)\]", raw)
        if not user:
            raise ConfigError("auth.conf: a user block without a user name")
        name = user.group(1)
        if not (password and publish and subscribe):
            if name.startswith("leaf."):
                continue
            raise ConfigError(
                f"auth.conf: the block of {name!r} has settings this version cannot carry to a leaf; "
                "regenerate it with the matching gen-auth.sh or upgrade cpeer"
            )
        rest = raw
        found = [m for m in (user, password, publish, subscribe, types) if m]
        for m in sorted(found, key=lambda m: m.start(), reverse=True):
            inner_start = m.start(1)
            inner_end = m.end(1)
            rest = rest[:inner_start] + rest[inner_end:]
        skeleton = re.sub(r'[\s"]', "", rest).replace(",", "")
        if name.startswith("leaf."):
            continue  # leaf identities (generated here) are not users that can be homed
        if skeleton != (_TYPES_SKELETON if types else _BLOCK_SKELETON):
            raise ConfigError(
                f"auth.conf: the block of {name!r} has settings this version cannot carry to a leaf; "
                "regenerate it with the matching gen-auth.sh or upgrade cpeer"
            )
        users[name] = UserBlock(
            name,
            password.group(1),
            tuple(re.findall(_QUOTED, publish.group(1))),
            tuple(re.findall(_QUOTED, subscribe.group(1))),
            tuple(re.findall(_QUOTED, types.group(1))) if types else (),
        )
    return users


def gen_auth_flags(blocks: dict[str, UserBlock]) -> list[str]:
    """The gen-auth.sh options that the existing auth.conf was generated with, so a rerun never widens
    a permission back. --no-legacy-subjects: no agent may publish format-1 subjects any more."""
    agents = [b for name, b in blocks.items() if name != "human" and b.signs]
    if agents and not any(f"cpeer.msg.*.*.{b.user}" in b.publish for b in agents):
        return ["--no-legacy-subjects"]
    return []


def _quote(values: list[str] | tuple[str, ...]) -> str:
    return ",\n            ".join(f'"{v}"' for v in values)


def _types_line(types: tuple[str, ...] | list[str]) -> str:
    if not types:
        return ""
    quoted = ", ".join(f'"{t}"' for t in types)
    return f"      allowed_connection_types: [{quoted}]\n"


def render_block(
    user: str, password_hash: str, publish: list[str], subscribe: list[str], extra: str = ""
) -> str:
    return (
        "    {\n"
        f'      user: "{user}"\n'
        f'      password: "{password_hash}"\n'
        f"{extra}"
        "      permissions: {\n"
        "        publish: {\n"
        "          allow: [\n"
        f"            {_quote(publish)}\n"
        "          ]\n"
        "        }\n"
        "        subscribe: {\n"
        "          allow: [\n"
        f"            {_quote(subscribe)}\n"
        "          ]\n"
        "        }\n"
        "      }\n"
        "    }\n"
    )


def local_permissions(block: UserBlock) -> tuple[list[str], list[str]]:
    """A homed user's permissions on its leaf: exactly its hub permissions, plus the hub-domain form
    of its own writes to hub-written buckets (the same keys, reached through the hub)."""
    return list(block.publish) + block.hub_writes, list(block.subscribe)


def leaf_user_permissions(domain: str, homed: list[UserBlock]) -> tuple[list[str], list[str]]:
    """What may cross the leaf connection, from the hub's point of view.

    publish (leaf -> hub): the leaf's own replication deliveries, resets and flow-control replies of
    the hub consumers that feed it, and the homed users' own writes to hub-written buckets.
    subscribe (hub -> leaf): the hub's deliveries to this leaf, resets and flow-control replies of the
    leaf consumers that feed the hub, and the reply inboxes of homed users that write to the hub.
    No core subject of the mailbox or of a bucket crosses, no JetStream API other than the resets of
    this leaf's own replication consumers, nothing of another leaf."""
    publish: list[str] = []
    subscribe: list[str] = []
    writers = [b for b in homed if b.signs]
    for r in REPLICAS:
        publish.append(f"$JS.{HUB_DOMAIN}.API.CONSUMER.RESET.{r.stream}.{down_consumer(domain)}")
        publish.append(f"$JS.FC.{r.stream}.{down_consumer(domain)}.*")
        if r.backfill and writers:
            publish.append(f"$JS.{HUB_DOMAIN}.API.CONSUMER.RESET.{r.stream}.{hist_consumer(domain)}")
            publish.append(f"$JS.FC.{r.stream}.{hist_consumer(domain)}.*")
        if r.mode == SOURCE and writers:
            subscribe.append(f"$JS.{domain}.API.CONSUMER.RESET.{r.stream}.{up_consumer(domain)}")
            subscribe.append(f"$JS.FC.{r.stream}.{up_consumer(domain)}.*")
    publish += [f"{REPL_PREFIX}.{domain}.up.>", "$JSC.R.*"]
    subscribe += [f"{REPL_PREFIX}.{domain}.down.>", "$JSC.R.*", "$LDS.>"]
    hub_writers = [b for b in homed if b.hub_writes]
    publish += sorted({s for b in hub_writers for s in b.hub_writes})
    subscribe += sorted({s for b in hub_writers for s in b.subscribe})
    return publish, subscribe


def operator_permissions(domain: str, homed: list[UserBlock]) -> tuple[list[str], list[str]]:
    """The leaf-local provisioning identity: create and configure the replicated streams, the
    replication consumers and the homed users' inboxes on this leaf. No message or bucket write."""
    publish = ["$JS.API.INFO"]
    for r in REPLICAS:
        publish += [f"$JS.API.STREAM.{op}.{r.stream}" for op in ("INFO", "CREATE", "UPDATE")]
        if r.mode == MIRROR:
            publish.append(f"$JS.API.STREAM.DELETE.{r.stream}")  # replace the empty copy with a mirror
        elif any(b.signs for b in homed):
            publish += [
                f"$JS.API.CONSUMER.{op}.{r.stream}.{up_consumer(domain)}" for op in ("DURABLE.CREATE", "INFO")
            ]
    for b in homed:
        if b.has_inbox:
            publish += [
                f"$JS.API.CONSUMER.{op}.CPEER_MSG.inbox-{b.user}"
                for op in ("DURABLE.CREATE", "INFO", "DELETE")
            ]
    return publish, ["_INBOX.>"]


def hub_operator_extra(domain: str) -> list[str]:
    """Extra permissions of the hub operator ('human') for one leaf: its feeding consumers, its
    ingress streams and the sources of the hub streams. Written to leaves/NAME.operator and added
    by gen-auth.sh."""
    extra: list[str] = []
    for r in REPLICAS:
        consumers = [down_consumer(domain)] + ([hist_consumer(domain)] if r.backfill else [])
        extra += [
            f"$JS.API.CONSUMER.{op}.{r.stream}.{c}"
            for c in consumers
            for op in ("DURABLE.CREATE", "INFO", "DELETE")
        ]
        if r.mode == SOURCE:
            extra.append(f"$JS.API.STREAM.UPDATE.{r.stream}")
            extra += [
                f"$JS.API.STREAM.{op}.{ingress_stream(domain, r.stream)}"
                for op in ("CREATE", "INFO", "UPDATE")
            ]
    return extra


# -- hub side: create a leaf identity and its bundle ---------------------------------------------


def _gen_password() -> str:
    return secrets.token_urlsafe(30).replace("-", "").replace("_", "")[:40]


def _bcrypt(password: str) -> str:
    """bcrypt hash as gen-auth.sh makes it: htpasswd, or the pinned httpd image. The password goes
    through stdin only."""
    if shutil.which("htpasswd"):
        cmd = ["htpasswd", "-niBC", "11", "user"]
    elif runtime := shutil.which("podman") or shutil.which("docker"):
        cmd = [runtime, "run", "--rm", "-i", HTTPD_IMAGE, "htpasswd", "-niBC", "11", "user"]
    else:
        raise ConfigError("need htpasswd, podman or docker to hash passwords")
    out = subprocess.run(cmd, input=password, capture_output=True, text=True, timeout=300)  # noqa: S603
    line = out.stdout.strip().splitlines()[-1] if out.stdout.strip() else ""
    if out.returncode != 0 or not line.startswith("user:$2"):
        raise ConfigError("bcrypt hashing failed")
    return line[len("user:") :]


def _run_script(hub_dir: Path, script: str, *args: str) -> None:
    path = hub_dir / script
    if not path.is_file():
        raise ConfigError(f"{path} not found: run this in a copy of deploy/ (or pass --hub-dir)")
    out = subprocess.run([str(path), *args], cwd=hub_dir, capture_output=True, text=True, timeout=600)  # noqa: S603
    if out.returncode != 0:
        # The scripts never print secret material; their stderr names files and problems.
        raise ConfigError(f"{script} failed:\n{out.stderr.strip()}")


def _write_private(path: Path, data: str) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(data)
    os.replace(tmp, path)


def _toml_str(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _toml_list(values: list[str]) -> str:
    return "[" + ", ".join(_toml_str(v) for v in values) + "]"


def load_hub_leaves(hub_dir: Path) -> dict[str, dict[str, Any]]:
    """leaves/NAME.toml of every leaf created in this hub directory."""
    leaves: dict[str, dict[str, Any]] = {}
    for path in sorted((hub_dir / "leaves").glob("*.toml")):
        with path.open("rb") as fh:
            data = tomllib.load(fh)
        name = check_name(path.stem)
        if data.get("name") != name or not isinstance(data.get("users"), list):
            raise ConfigError(f"{path}: not a leaf record written by cpeer admin leaf create")
        leaves[name] = data
    return leaves


@dataclass(frozen=True)
class CreatedLeaf:
    path: Path
    sha256: str
    domain: str


def _check_hub_url(url: str) -> str:
    parts = urlsplit(url)
    if (
        parts.scheme != "tls"
        or not parts.hostname
        or not _valid_port(parts, required=True)
        or "@" in parts.netloc
    ):
        raise ConfigError(f"--hub-url must look like tls://HUB:{LEAF_LISTEN_PORT} (got {url!r})")
    return url


def create(
    name: str, users: list[str], hub_url: str, hub_dir: Path, output: Path | None = None
) -> CreatedLeaf:
    """Create (or refresh) the leaf identity NAME homing USERS, and write its bundle."""
    name = check_name(name)
    hub_url = _check_hub_url(hub_url)
    hub_dir = hub_dir.expanduser().absolute()
    domain = domain_of(name)
    if not users:
        raise ConfigError("a leaf needs at least one homed identity (--user)")
    if len(set(users)) != len(users):
        raise ConfigError("an identity is listed twice")
    if "human" in users:
        raise ConfigError("'human' stays on the hub: it writes the project context, which needs the hub")
    for required in ("auth.conf", "tls/ca.pem"):
        if not (hub_dir / required).is_file():
            raise ConfigError(f"{hub_dir / required} not found: run gen-auth.sh and gen-tls.sh first")
    templates = hub_dir / "leaf"
    for t in TEMPLATE_FILES:
        if not (templates / t).is_file():
            raise ConfigError(f"{templates / t} not found: copy deploy/leaf/ from the repository")
    for other, data in load_hub_leaves(hub_dir).items():
        if other != name and (clash := sorted(set(users) & set(data["users"]))):
            raise ConfigError(f"{', '.join(clash)} already homed on leaf {other!r}; an identity has one home")
    blocks = parse_auth((hub_dir / "auth.conf").read_text())
    missing = [u for u in users if u not in blocks]
    if missing:
        raise ConfigError(f"no hub user for {', '.join(missing)}: run gen-auth.sh with them first")

    record_path = hub_dir / "leaves" / f"{name}.toml"
    record: dict[str, Any] = {}
    if record_path.is_file():
        with record_path.open("rb") as fh:
            record = tomllib.load(fh)
    password = record.get("password") or _gen_password()
    operator_password = record.get("operator_password") or _gen_password()
    _write_private(
        record_path,
        "# Leaf record written by cpeer admin leaf create. Holds the leaf's hub login: keep it private.\n"
        f"name = {_toml_str(name)}\nusers = {_toml_list(users)}\nhub_url = {_toml_str(hub_url)}\n"
        f"password = {_toml_str(password)}\noperator_password = {_toml_str(operator_password)}\n",
    )

    _run_script(hub_dir, "gen-tls.sh", f"leaf-{name}")
    homed = [blocks[u] for u in users]
    publish, subscribe = leaf_user_permissions(domain, homed)
    hub_block = render_block(
        hub_user(name),
        _bcrypt(password),
        publish,
        subscribe,
        '      allowed_connection_types: ["LEAFNODE"]\n',
    )
    _write_private(hub_dir / "leaves" / f"{name}.conf", f"    # leaf {name} (domain {domain})\n" + hub_block)
    _write_private(
        hub_dir / "leaves" / f"{name}.operator",
        "".join(f',\n            "{s}"' for s in hub_operator_extra(domain)),
    )
    # Regenerate auth.conf so it includes the leaf identity and the operator's extra permissions,
    # with the hub's current options (gen-auth.sh keeps users and grants, but not its flags).
    observers = {p.stem for p in (hub_dir / "observers").glob("*.toml")}
    args: list[str] = []
    for u in users:
        args += ["--observer", u] if u in observers else [u]
    _run_script(hub_dir, "gen-auth.sh", *args, *gen_auth_flags(blocks))
    blocks = parse_auth((hub_dir / "auth.conf").read_text())  # the same users with fresh hashes
    homed = [blocks[u] for u in users]

    local_blocks = []
    for b in homed:
        pub, sub = local_permissions(b)
        local_blocks.append(render_block(b.user, b.password, pub, sub, _types_line(b.connection_types)))
    op_pub, op_sub = operator_permissions(domain, homed)
    local_blocks.append(
        render_block(OPERATOR_USER, _bcrypt(operator_password), op_pub, op_sub, _types_line(("STANDARD",)))
    )
    host = urlsplit(hub_url)
    remote = f"tls://{hub_user(name)}:{password}@{host.netloc}"
    leaf_conf = (
        f"# Generated by cpeer admin leaf create for leaf {name!r}. It holds this leaf's hub login:\n"
        "# keep it mode 600, never commit it. Regenerate it on the hub instead of editing it.\n"
        f'CPEER_LEAF_DOMAIN: "{domain}"\n'
        f'server_name: "cpeer-{domain}"\n'
        "authorization {\n  users = [\n" + "".join(local_blocks) + "  ]\n}\n"
        "leafnodes {\n  remotes = [\n    {\n"
        f'      urls: ["{remote}"]\n'
        "      tls {\n"
        "        cert_file: /etc/nats/tls/leaf-cert.pem\n"
        "        key_file: /etc/nats/tls/leaf-key.pem\n"
        "        ca_file: /etc/nats/tls/ca.pem\n"
        "      }\n"
        "      # Defence in depth; the hub-side permissions of the leaf identity are the boundary.\n"
        '      deny_exports: ["cpeer.msg.>", "$KV.>", "$JS.ACK.>"]\n'
        '      deny_imports: ["cpeer.msg.>", "$KV.>", "$JS.ACK.>"]\n'
        "    }\n  ]\n}\n"
    )
    manifest = (
        "# context-peer leaf manifest (no secrets).\n"
        f"name = {_toml_str(name)}\ndomain = {_toml_str(domain)}\nhub_domain = {_toml_str(HUB_DOMAIN)}\n"
        f"hub_url = {_toml_str(hub_url)}\nlocal_url = {_toml_str(LOCAL_URL)}\n"
        f"users = {_toml_list(users)}\n"
        f"writers = {_toml_list([b.user for b in homed if b.signs])}\n"
        f"inboxes = {_toml_list([b.user for b in homed if b.has_inbox])}\n"
    )
    pki = hub_dir / "pki" / "clients"
    members: dict[str, tuple[bytes, int]] = {
        MANIFEST: (manifest.encode(), 0o644),
        LEAF_CONF: (leaf_conf.encode(), 0o600),
        OPERATOR_CREDENTIALS: (
            f'user = "{OPERATOR_USER}"\npassword = {_toml_str(operator_password)}\n'.encode(),
            0o600,
        ),
        "tls/ca.pem": ((hub_dir / "tls" / "ca.pem").read_bytes(), 0o644),
        "tls/leaf-cert.pem": ((pki / f"leaf-{name}-cert.pem").read_bytes(), 0o644),
        "tls/leaf-key.pem": ((pki / f"leaf-{name}-key.pem").read_bytes(), 0o600),
    }
    for t in TEMPLATE_FILES:
        members[t] = ((templates / t).read_bytes(), 0o644)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for d in ("tls",):
            info = tarfile.TarInfo(d)
            info.type, info.mode, info.mtime = tarfile.DIRTYPE, 0o700, int(time.time())
            tar.addfile(info)
        for member, (data, mode) in members.items():
            info = tarfile.TarInfo(member)
            info.size, info.mode, info.mtime = len(data), mode, int(time.time())
            tar.addfile(info, io.BytesIO(data))
    raw = buf.getvalue()
    output = output or Path(f"{name}.cpeer-leaf.tar")
    try:
        fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        raise ConfigError(f"{output} already exists; move it away first") from None
    with os.fdopen(fd, "wb") as fh:
        fh.write(raw)
    return CreatedLeaf(output, hashlib.sha256(raw).hexdigest(), domain)


# -- JetStream configuration ---------------------------------------------------------------------


def _feed_consumer(name: str, deliver: str, filters: list[str] | None) -> api.ConsumerConfig:
    """A durable push consumer driven by the sourcing stream (ADR-60): the sourcing side resets it to
    its own last sequence after every reconnect, so nothing is lost or delivered twice."""
    return api.ConsumerConfig(
        durable_name=name,
        description="context-peer leaf replication (cpeer admin leaf)",
        deliver_subject=deliver,
        deliver_policy=api.DeliverPolicy.ALL,
        ack_policy=api.AckPolicy.FLOW_CONTROL,
        flow_control=True,
        idle_heartbeat=HEARTBEAT_SECONDS,
        filter_subjects=filters or None,
    )


def _source(stream: str, api_domain: str, consumer: str, deliver: str) -> api.StreamSource:
    return api.StreamSource(
        name=stream,
        external=api.ExternalStream(api=f"$JS.{api_domain}.API"),
        consumer=api.StreamConsumerSource(name=consumer, deliver_subject=deliver),
    )


async def _domain(js: Any) -> str | None:
    return (await js.account_info()).domain


async def _admin(op: Any, what: str) -> Any:
    try:
        return await op
    except js_errors.APIError as exc:
        raise CpeerError(f"{what}: {exc.description or exc}") from None
    except TimeoutError:
        raise CpeerError(f"{what}: no answer (denied, or JetStream unavailable)") from None


def read_manifest(leaf_dir: Path) -> dict[str, Any]:
    path = leaf_dir / MANIFEST
    try:
        with path.open("rb") as fh:
            data = tomllib.load(fh)
    except FileNotFoundError:
        raise ConfigError(
            f"{path} not found: --leaf-dir must be where the leaf bundle was extracted"
        ) from None
    for key in ("name", "domain", "hub_domain", "users", "writers", "inboxes"):
        if key not in data:
            raise ConfigError(f"{path}: missing {key}")
    if data["domain"] != domain_of(check_name(data["name"])):
        raise ConfigError(f"{path}: domain does not match the leaf name")
    return data


async def _source_info(js: Any, stream: str, deliver: str) -> dict[str, Any] | None:
    """The state of STREAM's only source, if it is the one that delivers on DELIVER. The server
    reports sources without their consumer and in no fixed order, so a backfill runs alone."""
    info = await _admin(js.stream_info(stream), stream)
    configured = info.config.sources or []
    reported = info.sources or []
    if len(configured) != 1 or len(reported) != 1 or configured[0].consumer.deliver_subject != deliver:
        return None
    state = reported[0]
    active = state.active / 1e9 if isinstance(state.active, int) and state.active >= 0 else None
    return {"lag": state.lag or 0, "active": active, "messages": info.state.messages}


async def _backfill(js: Any, streams: list[str], domain: str) -> None:
    """Wait until every STREAM holds the hub's history for this leaf: its backfill source is active,
    reports no lag, and the stream stopped growing for longer than a heartbeat."""
    deadline = time.monotonic() + BACKFILL_SECONDS
    last: dict[str, Any] = {}
    stable_since: float | None = None
    while True:
        now = {s: await _source_info(js, s, hist_subject(domain, s)) for s in streams}
        done = all(
            v is not None and v["active"] is not None and v["active"] <= STALE_SECONDS and v["lag"] == 0
            for v in now.values()
        )
        counts = {s: v and v["messages"] for s, v in now.items()}
        if done and counts == last:
            stable_since = stable_since or time.monotonic()
            if time.monotonic() - stable_since > HEARTBEAT_SECONDS + 1:
                return
        else:
            stable_since = None
        last = counts
        if time.monotonic() > deadline:
            raise CpeerError(
                "the history of this leaf's identities did not arrive from the hub. Check that the hub is "
                "reachable ('cpeer admin leaf status') and that the operator ran 'cpeer admin leaf attach', "
                "then run provision again (it continues where it stopped)"
            )
        await asyncio.sleep(1)


async def provision(peer: Any, manifest: dict[str, Any]) -> dict[str, str]:
    """On the leaf, as the leaf operator: streams, inboxes, the consumers that feed the hub, and the
    sources and mirrors that bring the hub's items in. Idempotent.

    On the first run (no feeding consumer yet) a new leaf first copies its homed identities' items
    from the hub (backfill); the consumers that feed the hub then start after that history, so it
    is never sent back."""
    js = peer.js
    domain = manifest["domain"]
    actual = await _admin(_domain(js), "reading the JetStream domain")
    if actual != domain:
        raise CpeerError(
            f"connected to JetStream domain {actual!r}, expected this leaf's {domain!r}: point --server at "
            "the local leaf (never at the hub)"
        )
    result = await peer.provision(list(manifest["inboxes"]), first_seq=fresh_first_seq(), claims_bucket=False)
    writers = list(manifest["writers"])
    hub = manifest["hub_domain"]
    pending: list[Replica] = []  # source replicas whose feeding consumer does not exist yet
    for r in REPLICAS:
        info = await _admin(js.stream_info(r.stream), r.stream)
        config = info.config
        if r.mode == MIRROR:
            want = _source(r.stream, hub, down_consumer(domain), down_subject(domain, r.stream))
            if config.mirror is None:
                if info.state.messages:
                    raise CpeerError(f"{r.stream} on this leaf holds local data; it cannot become a mirror")
                await _admin(js.delete_stream(r.stream), r.stream)
                config.subjects = None
                config.mirror = want
                config.first_seq = None
                await _admin(js.add_stream(config), r.stream)
                result[r.stream] = f"mirror of the hub's {r.stream}"
            elif (config.mirror.consumer and config.mirror.consumer.name) != want.consumer.name:
                raise CpeerError(
                    f"{r.stream} mirrors another source than this leaf's feed from the hub. This data "
                    "volume belongs to another leaf: stop the leaf, remove its data volume (never restore "
                    "one from a backup), start it and run provision again"
                )
            else:
                result[r.stream] = "mirror (exists)"
            continue
        config, changes = replicable_config(r, config)
        sources = [_source(r.stream, hub, down_consumer(domain), down_subject(domain, r.stream))]
        existing = None
        if writers:
            try:
                existing = await js.consumer_info(r.stream, up_consumer(domain))
            except js_errors.NotFoundError:
                existing = None
            if existing is None:
                pending.append(r)
                if r.backfill:  # the history first, alone; the regular feed resumes after it
                    sources = [_source(r.stream, hub, hist_consumer(domain), hist_subject(domain, r.stream))]
            else:
                delivered = existing.delivered.stream_seq if existing.delivered else 0
                if delivered > info.state.last_seq:
                    raise CpeerError(
                        f"the hub has read {r.stream} up to sequence {delivered}, beyond this leaf's last "
                        f"({info.state.last_seq}): this data volume was restored from an older copy, and new "
                        "items would be skipped. Stop the leaf, remove its data volume (never restore one), "
                        "start it and run provision again"
                    )
                cfg = existing.config
                cfg.filter_subjects = origin_filters(r, writers)
                cfg.filter_subject = None
                await _admin(js.add_consumer(r.stream, cfg), f"{r.stream} consumer {up_consumer(domain)}")
        config.sources = sources
        await _admin(js.update_stream(config), r.stream)
        result[r.stream] = "sourced from the hub" + (f"; {', '.join(changes)}" if changes else "")
    if pending:
        backfill = [r.stream for r in pending if r.backfill]
        if backfill:
            await _backfill(js, backfill, domain)
        for r in pending:
            info = await _admin(js.stream_info(r.stream), r.stream)
            if r.backfill:  # history is in: back to the regular feed (the history must not loop)
                config = info.config
                config.sources = [
                    _source(r.stream, hub, down_consumer(domain), down_subject(domain, r.stream))
                ]
                await _admin(js.update_stream(config), r.stream)
            start = _feed_consumer(
                up_consumer(domain), up_subject(domain, r.stream), origin_filters(r, writers)
            )
            start.deliver_policy = api.DeliverPolicy.BY_START_SEQUENCE
            start.opt_start_seq = info.state.last_seq + 1
            await _admin(js.add_consumer(r.stream, start), f"{r.stream} consumer {up_consumer(domain)}")
            result[r.stream] += (
                f"; history copied ({info.state.messages} items)" if r.backfill else ""
            ) + f"; feeding the hub with {', '.join(writers)}"
    for r in REPLICAS:
        if r.mode == SOURCE and writers and r not in pending:
            result[r.stream] += f"; feeding the hub with {', '.join(writers)}"
    return result


def trusted_identities(hub_dir: Path) -> list[str]:
    path = hub_dir / "trusted_keys.toml"
    try:
        with path.open("rb") as fh:
            return sorted(tomllib.load(fh))
    except FileNotFoundError:
        raise ConfigError(f"{path} not found: run gen-auth.sh first") from None


def _ingress_config(main: api.StreamConfig, name: str, source: api.StreamSource) -> api.StreamConfig:
    """A hub stream that only receives one leaf's deliveries: no subjects (nobody publishes to it),
    nothing refused, the main stream's size limits, and a time-based first sequence."""
    return api.StreamConfig(
        name=name,
        description=f"context-peer leaf ingress for {main.name} (unfiltered; cpeer admin leaf attach)",
        retention=api.RetentionPolicy.LIMITS,
        storage=api.StorageType.FILE,
        max_age=main.max_age,
        max_bytes=main.max_bytes,
        max_msg_size=main.max_msg_size,
        discard=api.DiscardPolicy.OLD,
        duplicate_window=min(120, main.max_age) if main.max_age else 120,
        deny_delete=True,
        deny_purge=True,
        allow_rollup_hdrs=False,
        sources=[source],
        first_seq=fresh_first_seq(),
    )


def _is_leaf_source(source: api.StreamSource) -> bool:
    """A source attach manages: a leaf's ingress stream, or (older versions) a leaf domain."""
    ext = source.external.api if source.external else ""
    if re.fullmatch(r"\$JS\.leaf-[a-z0-9_-]+\.API", ext or ""):
        return True
    return source.external is None and source.name.startswith("IN_leaf-")


async def attach(peer: Any, hub_dir: Path, new_hub: bool = False) -> dict[str, str]:
    """On the hub, as the operator: for every leaf in HUB_DIR/leaves, the consumers that feed it, its
    ingress streams, and the filtered sources that bring its items in. Run again after adding an
    identity or a leaf. Missing streams are created with a time-based first sequence."""
    js = peer.js
    actual = await _admin(_domain(js), "reading the JetStream domain")
    if actual != HUB_DOMAIN:
        raise CpeerError(
            f"connected to JetStream domain {actual!r}, expected {HUB_DOMAIN!r}: run the hub with "
            "nats-hub-leaf.conf and connect to it"
        )
    leaves = load_hub_leaves(hub_dir)
    identities = trusted_identities(hub_dir)
    blocks = parse_auth((hub_dir / "auth.conf").read_text())
    result = await peer.provision([], first_seq=fresh_first_seq())
    mains: dict[str, api.StreamConfig] = {}
    for r in REPLICAS:
        info = await _admin(js.stream_info(r.stream), r.stream)
        if info.state.last_seq == 0 and info.state.first_seq < TIME_SEQ_FLOOR and not new_hub:
            raise CpeerError(
                f"{r.stream} on this hub is empty and starts at sequence 1. If this hub replaces one that "
                "leaf nodes synced with, they would skip its first items: recreate it with an empty data "
                "volume and run 'cpeer admin leaf attach' before 'cpeer admin provision'. If no leaf ever "
                "synced with an earlier hub, pass --new-hub"
            )
        config, changes = replicable_config(r, info.config)
        if changes:
            await _admin(js.update_stream(config), r.stream)
            result[r.stream] = "; ".join(changes)
        mains[r.stream] = config
    sources: dict[str, list[api.StreamSource]] = {r.stream: [] for r in REPLICAS if r.mode == SOURCE}
    for name, data in leaves.items():
        domain = domain_of(name)
        homed = list(data["users"])
        writers = [u for u in homed if u in blocks and blocks[u].signs]
        for r in REPLICAS:
            filters = down_filters(r, identities, homed)
            if filters != []:
                await _admin(
                    js.add_consumer(
                        r.stream,
                        _feed_consumer(down_consumer(domain), down_subject(domain, r.stream), filters),
                    ),
                    f"{r.stream} consumer {down_consumer(domain)}",
                )
            if r.mode != SOURCE or not writers:
                continue
            if r.backfill:
                await _admin(
                    js.add_consumer(
                        r.stream,
                        _feed_consumer(
                            hist_consumer(domain), hist_subject(domain, r.stream), origin_filters(r, writers)
                        ),
                    ),
                    f"{r.stream} consumer {hist_consumer(domain)}",
                )
            ingress = ingress_stream(domain, r.stream)
            feed = _source(r.stream, domain, up_consumer(domain), up_subject(domain, r.stream))
            try:
                current = await js.stream_info(ingress)
            except js_errors.NotFoundError:
                await _admin(js.add_stream(_ingress_config(mains[r.stream], ingress, feed)), ingress)
            else:
                cfg = current.config
                cfg.sources = [feed]
                await _admin(js.update_stream(cfg), ingress)
            # The hub's server applies this filter: only the leaf's homed writers' subjects get in.
            sources[r.stream].append(
                api.StreamSource(
                    name=ingress,
                    subject_transforms=[
                        api.SubjectTransform(src=f, dest="") for f in origin_filters(r, writers)
                    ],
                )
            )
        result[f"leaf {name}"] = f"domain {domain}, homes {', '.join(homed)}"
    for stream, wanted in sources.items():
        config = mains[stream]
        kept = [s for s in (config.sources or []) if not _is_leaf_source(s)]
        config.sources = kept + wanted or None
        await _admin(js.update_stream(config), stream)
        result[stream] = (result.get(stream, "") + "; " if stream in result else "") + (
            f"sourced from {len(wanted)} leaf node(s) through filtered ingress streams"
        )
    return result


@dataclass
class StreamHealth:
    stream: str
    messages: int
    links: list[tuple[str, str]]  # (what, state)
    ok: bool


UNREADABLE = "not readable with this identity (run status as an agent or the operator)"


def _link_key(src: dict[str, Any]) -> tuple[str, str]:
    return src.get("name", ""), (src.get("external") or {}).get("api") or ""


async def status(
    nc: Any, samples: int = 2, interval: float = HEARTBEAT_SECONDS / 2
) -> tuple[str | None, list[StreamHealth]]:
    """Replication health of this server's streams: every source and mirror with its lag and the
    time since it was last active, including the leaf links behind the hub's ingress streams. Any
    identity may run it. An observer may read the main streams but not the hub's ingress streams or
    the domain: those show as not readable, which is not a failure.

    A link is STALE when it reports an error or has been silent for longer than STALE_SECONDS, and
    STALLED when it has a lag that never shrinks across SAMPLES readings INTERVAL seconds apart: a
    source retrying an item the stream refuses stays active while nothing behind it arrives."""

    async def request(subject: str) -> dict[str, Any]:
        return json.loads((await nc.request(subject, b"", timeout=5)).data)

    unanswered: set[str] = set()  # asked once without an answer: not asked again in later readings

    async def info(stream: str) -> dict[str, Any]:
        if stream not in unanswered:
            try:
                return await request(f"$JS.API.STREAM.INFO.{stream}")
            except Exception:  # noqa: BLE001 - denied or unavailable: reported, never fatal
                unanswered.add(stream)
        return {"unanswered": True}

    def links_of(data: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
        out = [("mirror", data["mirror"])] if data.get("mirror") else []
        return out + [("source", s) for s in data.get("sources") or []]

    domain = None
    with contextlib.suppress(Exception):
        domain = (await request("$JS.API.INFO")).get("domain")
    readings: list[dict[str, dict[str, Any]]] = []
    for n in range(max(1, samples)):
        if n:
            await asyncio.sleep(interval)
        reading: dict[str, dict[str, Any]] = {}
        for r in REPLICAS:
            data = reading[r.stream] = await info(r.stream)
            for _, src in links_of(data):
                name = src.get("name", "")
                if not src.get("external") and name.startswith("IN_") and name not in reading:
                    reading[name] = await info(name)
        readings.append(reading)

    def health(stream: str, nested: bool = False) -> tuple[list[tuple[str, str]], bool]:
        last = readings[-1][stream]
        if last.get("unanswered") and nested:
            # The hub answered for the main stream, so a silent ingress stream is one this identity
            # may not read (observers): unknown, not a broken link.
            return [(f"stream {stream}", UNREADABLE)], True
        if last.get("unanswered"):
            return [("stream", "no answer (server unreachable, or not readable with this identity)")], False
        if "error" in last:
            return [
                (f"stream {stream}" if nested else "stream", last["error"].get("description", "error"))
            ], False
        links: list[tuple[str, str]] = []
        ok = True
        for kind, src in links_of(last):
            name = src.get("name", "")
            if not src.get("external") and name.startswith("IN_"):
                origin = f"ingress {name}"
            else:
                origin = (src.get("external") or {}).get("api") or "local"
            active_ns = src.get("active")
            active = active_ns / 1e9 if isinstance(active_ns, int) and active_ns >= 0 else None
            error = (src.get("error") or {}).get("description")
            lags = []
            for reading in readings:
                # The server lists sources in no fixed order: pair readings by source identity.
                same = [s for _, s in links_of(reading.get(stream, {})) if _link_key(s) == _link_key(src)]
                lags.append(same[0].get("lag", 0) if len(same) == 1 else 0)
            stalled = (
                len(lags) > 1
                and lags[-1] > 0
                and all(b >= a > 0 for a, b in zip(lags, lags[1:], strict=False))
            )
            healthy = error is None and active is not None and active <= STALE_SECONDS and not stalled
            ok = ok and healthy
            when = "never active" if active is None else f"active {active:.1f}s ago"
            state = f"lag {lags[-1]}, {when}" + (f", error: {error}" if error else "")
            label = "ok: " if healthy else ("STALLED (lag not shrinking): " if stalled else "STALE: ")
            links.append((f"{kind} {origin}", label + state))
            if origin.startswith("ingress ") and not nested:
                inner, inner_ok = health(name, nested=True)
                links += [(f"  {name}: {what}", st) for what, st in inner]
                ok = ok and inner_ok
        return links, ok

    report = []
    for r in REPLICAS:
        last = readings[-1][r.stream]
        links, ok = health(r.stream)
        if "error" in last:
            report.append(StreamHealth(r.stream, 0, links, False))
            continue
        report.append(StreamHealth(r.stream, last.get("state", {}).get("messages", 0), links, ok))
    return domain, report
