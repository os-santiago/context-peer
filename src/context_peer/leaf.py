"""Leaf nodes: a local NATS server on every peer host, synced with the hub (docs/leaf-nodes.md).

Agents on a leaf host connect to ``nats://127.0.0.1:4222``. The leaf runs JetStream in its own
domain and replicates the context-peer streams with the hub, so agents on the same host keep working
while the hub is unreachable and every stream converges when the link comes back.

Replication is data-driven: :data:`REPLICAS` lists every stream and how it crosses the link.

* ``source`` streams (the mailbox, handoffs and decisions, presence) are written on every node.
  Every item's subject names its writer, and every identity is homed on exactly one node, so each
  direction carries only the items written by identities homed on the sending side. The hub sources
  each leaf's items; each leaf sources the hub's items of every identity that is not homed on it. An
  item therefore enters every stream exactly once and never loops back to where it was written.
* ``mirror`` streams (the project context) have one writer: the hub. A leaf keeps a read-only mirror,
  and a write from a leaf goes to the hub through the JetStream domain prefix, so the existing
  compare-and-set and the newest-verified-wins rule stay exactly as they are. Writes need the hub.

Both directions use durable push consumers created in advance by each side's operator (ADR-60), so
the leaf connection needs no JetStream API on the hub beyond resetting its own consumers: a leaf
cannot create, change or read any other consumer. What crosses the link is fixed by the hub-side
permissions of the leaf identity (:func:`leaf_user_permissions`), which are derived from the homed
users' own permissions and never exceed them. Authenticity still comes only from signatures.

To add a stream (for example a work queue), add a :class:`Replica`; the permissions, the consumers
and the stream sources of the hub and of every leaf follow from it after re-running ``cpeer admin
leaf create`` (hub side), ``cpeer admin leaf attach`` and ``cpeer admin leaf provision``.
"""

from __future__ import annotations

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
    """

    stream: str
    mode: str
    origin: tuple[str, ...] = ()

    @property
    def bucket(self) -> str | None:
        return self.stream[3:] if self.stream.startswith("KV_") else None


REPLICAS: tuple[Replica, ...] = (
    Replica("CPEER_MSG", SOURCE, ("cpeer.msg.*.*.{u}.*", "cpeer.msg.*.*.{u}")),
    Replica("KV_CPEER_LOG", SOURCE, ("$KV.CPEER_LOG.*.handoff.*.{u}", "$KV.CPEER_LOG.*.decision.*.*.{u}")),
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


def up_subject(domain: str, stream: str) -> str:
    return f"{REPL_PREFIX}.{domain}.up.{stream}"


def origin_filters(replica: Replica, identities: list[str] | tuple[str, ...]) -> list[str]:
    return [t.format(u=u) for u in sorted(set(identities)) for t in replica.origin]


def hub_write_subject(subject: str, hub_domain: str = HUB_DOMAIN) -> str | None:
    """The hub-domain form of a write to a hub-written bucket, or None for any other subject."""
    for bucket in HUB_WRITTEN_BUCKETS:
        if subject.startswith(f"$KV.{bucket}."):
            return f"$JS.{hub_domain}.API.{subject}"
    return None


def check_local_url(url: str) -> str:
    """A leaf is reached on this machine only: nats:// on a loopback address, no TLS hop."""
    parts = urlsplit(url)
    if (
        parts.scheme != "nats"
        or parts.hostname not in ("127.0.0.1", "localhost", "::1")
        or "@" in parts.netloc
    ):
        raise ConfigError(f"a leaf node URL is nats:// on a loopback address, e.g. {LOCAL_URL} (got {url!r})")
    return url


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


def parse_auth(text: str) -> dict[str, UserBlock]:
    """The user blocks of an auth.conf written by gen-auth.sh, by user name.

    Parsing is strict: a block with anything besides user, password and the two allow lists (a deny
    list, allow_responses, another key) is refused, so a future change to gen-auth.sh cannot be
    silently dropped (which could widen a user on a leaf)."""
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
        for m in sorted((user, password, publish, subscribe), key=lambda m: m.start(), reverse=True):
            inner_start = m.start(1)
            inner_end = m.end(1)
            rest = rest[:inner_start] + rest[inner_end:]
        skeleton = re.sub(r'[\s"]', "", rest).replace(",", "")
        if name.startswith("leaf."):
            continue  # leaf identities (generated here) are not users that can be homed
        if skeleton != _BLOCK_SKELETON:
            raise ConfigError(
                f"auth.conf: the block of {name!r} has settings this version cannot carry to a leaf; "
                "regenerate it with the matching gen-auth.sh or upgrade cpeer"
            )
        users[name] = UserBlock(
            name,
            password.group(1),
            tuple(re.findall(_QUOTED, publish.group(1))),
            tuple(re.findall(_QUOTED, subscribe.group(1))),
        )
    return users


def _quote(values: list[str] | tuple[str, ...]) -> str:
    return ",\n            ".join(f'"{v}"' for v in values)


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
    """Extra permissions of the hub operator ('human') for one leaf: its feeding consumers and the
    sources of the hub streams. Written to leaves/NAME.operator and added by gen-auth.sh."""
    extra: list[str] = []
    for r in REPLICAS:
        extra += [
            f"$JS.API.CONSUMER.{op}.{r.stream}.{down_consumer(domain)}"
            for op in ("DURABLE.CREATE", "INFO", "DELETE")
        ]
        if r.mode == SOURCE:
            extra.append(f"$JS.API.STREAM.UPDATE.{r.stream}")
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
    if parts.scheme != "tls" or not parts.hostname or parts.port is None or "@" in parts.netloc:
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
    # Regenerate auth.conf so it includes the leaf identity and the operator's extra permissions.
    observers = {p.stem for p in (hub_dir / "observers").glob("*.toml")}
    args: list[str] = []
    for u in users:
        args += ["--observer", u] if u in observers else [u]
    _run_script(hub_dir, "gen-auth.sh", *args)
    blocks = parse_auth((hub_dir / "auth.conf").read_text())  # the same users with fresh hashes
    homed = [blocks[u] for u in users]

    local_blocks = []
    for b in homed:
        pub, sub = local_permissions(b)
        local_blocks.append(render_block(b.user, b.password, pub, sub))
    op_pub, op_sub = operator_permissions(domain, homed)
    local_blocks.append(render_block(OPERATOR_USER, _bcrypt(operator_password), op_pub, op_sub))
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


def _is_leaf_source(source: api.StreamSource) -> bool:
    ext = source.external.api if source.external else ""
    return bool(re.fullmatch(r"\$JS\.leaf-[a-z0-9_-]+\.API", ext or ""))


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


async def provision(peer: Any, manifest: dict[str, Any]) -> dict[str, str]:
    """On the leaf, as the leaf operator: streams, inboxes, the consumers that feed the hub, and the
    sources and mirrors that bring the hub's items in. Idempotent."""
    js = peer.js
    domain = manifest["domain"]
    actual = await _admin(_domain(js), "reading the JetStream domain")
    if actual != domain:
        raise CpeerError(
            f"connected to JetStream domain {actual!r}, expected this leaf's {domain!r}: point --server at "
            "the local leaf (never at the hub)"
        )
    result = await peer.provision(list(manifest["inboxes"]))
    writers = list(manifest["writers"])
    hub = manifest["hub_domain"]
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
                await _admin(js.add_stream(config), r.stream)
                result[r.stream] = f"mirror of the hub's {r.stream}"
            elif (config.mirror.consumer and config.mirror.consumer.name) != want.consumer.name:
                raise CpeerError(
                    f"{r.stream} mirrors something else; remove the leaf's data volume and retry"
                )
            else:
                result[r.stream] = "mirror (exists)"
            continue
        if writers:
            await _admin(
                js.add_consumer(
                    r.stream,
                    _feed_consumer(
                        up_consumer(domain), up_subject(domain, r.stream), origin_filters(r, writers)
                    ),
                ),
                f"{r.stream} consumer {up_consumer(domain)}",
            )
        config.sources = [_source(r.stream, hub, down_consumer(domain), down_subject(domain, r.stream))]
        await _admin(js.update_stream(config), r.stream)
        result[r.stream] = "sourced from the hub" + (f", feeding {', '.join(writers)}" if writers else "")
    return result


def trusted_identities(hub_dir: Path) -> list[str]:
    path = hub_dir / "trusted_keys.toml"
    try:
        with path.open("rb") as fh:
            return sorted(tomllib.load(fh))
    except FileNotFoundError:
        raise ConfigError(f"{path} not found: run gen-auth.sh first") from None


async def attach(peer: Any, hub_dir: Path) -> dict[str, str]:
    """On the hub, as the operator: for every leaf in HUB_DIR/leaves, the consumers that feed it and
    the sources that bring its items in. Run again after adding an identity or a leaf."""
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
    result: dict[str, str] = {}
    sources: dict[str, list[api.StreamSource]] = {r.stream: [] for r in REPLICAS if r.mode == SOURCE}
    for name, data in leaves.items():
        domain = domain_of(name)
        writers = [u for u in data["users"] if u in blocks and blocks[u].signs]
        others = [i for i in identities if i not in data["users"]]
        for r in REPLICAS:
            filters = origin_filters(r, others) if r.mode == SOURCE else None
            if r.mode == SOURCE and not filters:
                continue
            await _admin(
                js.add_consumer(
                    r.stream, _feed_consumer(down_consumer(domain), down_subject(domain, r.stream), filters)
                ),
                f"{r.stream} consumer {down_consumer(domain)}",
            )
            if r.mode == SOURCE and writers:
                sources[r.stream].append(
                    _source(r.stream, domain, up_consumer(domain), up_subject(domain, r.stream))
                )
        result[f"leaf {name}"] = f"domain {domain}, homes {', '.join(data['users'])}"
    for stream, wanted in sources.items():
        info = await _admin(js.stream_info(stream), stream)
        config = info.config
        kept = [s for s in (config.sources or []) if not _is_leaf_source(s)]
        config.sources = kept + wanted or None
        await _admin(js.update_stream(config), stream)
        result[stream] = f"sourced from {len(wanted)} leaf node(s)"
    return result


@dataclass
class StreamHealth:
    stream: str
    messages: int
    links: list[tuple[str, str]]  # (what, state)
    ok: bool


async def status(nc: Any) -> tuple[str | None, list[StreamHealth]]:
    """Replication health of this server's streams: every source and mirror with its lag and the
    time since it was last active. Any identity may run it (stream info is readable by everyone)."""

    async def request(subject: str) -> dict[str, Any]:
        return json.loads((await nc.request(subject, b"", timeout=5)).data)

    domain = None
    with contextlib.suppress(Exception):
        domain = (await request("$JS.API.INFO")).get("domain")
    report = []
    for r in REPLICAS:
        try:
            info = await request(f"$JS.API.STREAM.INFO.{r.stream}")
        except Exception:  # noqa: BLE001 - denied or unavailable: reported, never fatal
            info = {"error": {"description": "no answer"}}
        if "error" in info:
            report.append(
                StreamHealth(r.stream, 0, [("stream", info["error"].get("description", "error"))], False)
            )
            continue
        links = []
        ok = True
        for kind, src in [("mirror", info.get("mirror"))] + [
            ("source", s) for s in info.get("sources") or []
        ]:
            if not src:
                continue
            origin = (src.get("external") or {}).get("api") or "local"
            active_ns = src.get("active")
            active = active_ns / 1e9 if isinstance(active_ns, int) and active_ns >= 0 else None
            error = (src.get("error") or {}).get("description")
            healthy = error is None and active is not None and active <= STALE_SECONDS
            ok = ok and healthy
            when = "never active" if active is None else f"active {active:.1f}s ago"
            state = f"lag {src.get('lag', 0)}, {when}" + (f", error: {error}" if error else "")
            links.append((f"{kind} {origin}", ("ok: " if healthy else "STALE: ") + state))
        report.append(StreamHealth(r.stream, info.get("state", {}).get("messages", 0), links, ok))
    return domain, report
