"""Configuration from environment variables and ~/.config/context-peer/config.toml.

Precedence: explicit overrides > environment variables > config file > defaults.
Credentials are referenced by file path only and are never printed.
"""

from __future__ import annotations

import json
import os
import re
import stat
import tomllib
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .envelope import check_agent, check_token
from .errors import ConfigError

DEFAULT_SERVER = "nats://127.0.0.1:4222"
DEFAULT_MAX_THREAD_MESSAGES = 40

ENV_VARS = {
    "server": "CPEER_SERVER",
    "agent": "CPEER_AGENT",
    "credentials": "CPEER_CREDENTIALS",
    "project": "CPEER_PROJECT",
    "max_thread_messages": "CPEER_MAX_THREAD_MESSAGES",
    "tls_ca": "CPEER_TLS_CA",
    "tls_cert": "CPEER_TLS_CERT",
    "tls_key": "CPEER_TLS_KEY",
    "trusted_keys": "CPEER_TRUSTED_KEYS",
    "max_message_age_days": "CPEER_MAX_MESSAGE_AGE_DAYS",
    "issue_repos": "CPEER_ISSUE_REPOS",
    "role": "CPEER_ROLE",
    "hub_domain": "CPEER_HUB_DOMAIN",
    "task_role": "CPEER_TASK_ROLE",
    "mesh_config": "CPEER_MESH_CONFIG",
}
OBSERVER = "observer"
DEFAULT_MAX_MESSAGE_AGE_DAYS = 7


def default_config_path() -> Path:
    if env := os.environ.get("CPEER_CONFIG"):
        return Path(env).expanduser()
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "context-peer" / "config.toml"


@dataclass
class Config:
    server: str = DEFAULT_SERVER
    agent: str | None = None
    credentials: str | None = None
    project: str | None = None
    max_thread_messages: int = DEFAULT_MAX_THREAD_MESSAGES
    tls_ca: str | None = None
    tls_cert: str | None = None
    tls_key: str | None = None
    trusted_keys: str | None = None
    max_message_age_days: int = DEFAULT_MAX_MESSAGE_AGE_DAYS
    issue_repos: dict[str, str] | None = None  # project -> OWNER/REPO whose issues it follows
    role: str | None = None  # None: a signing agent; "observer": read-only identity, never publishes
    # JetStream domain of the hub when `server` is a local leaf node (cpeer init --leaf): writes to
    # buckets with a single writer (the project context) go to the hub through this domain.
    hub_domain: str | None = None
    # Work-queue role this agent was enrolled for (cpeer onboard): the default of cpeer task next.
    task_role: str | None = None
    mesh_config: str | None = None
    account: str | None = None
    cooldown_seconds: int = 900
    usage_limit_codes: list[int] = field(default_factory=list)
    permanent_codes: list[int] = field(default_factory=lambda: [64, 78])
    usage_limit_patterns: list[str] = field(
        default_factory=lambda: [
            "HTTP 429",
            "HTTP/1.1 429",
            "HTTP/2 429",
            "API rate limit",
            "provider rate limit",
            "API usage limit",
            "provider usage limit",
            "API quota",
            "plan quota",
            "RESOURCE_EXHAUSTED",
        ]
    )
    source: str = field(default="defaults", compare=False)

    @property
    def observer(self) -> bool:
        return self.role == OBSERVER

    def require_agent(self) -> str:
        if not self.agent:
            raise ConfigError("agent id is not configured (set CPEER_AGENT or run 'cpeer init --agent ID')")
        return self.agent

    def resolve_project(self, project: str | None) -> str:
        value = project or self.project
        if not value:
            raise ConfigError("no project given and no default project configured (CPEER_PROJECT)")
        return check_token(value, "project")

    def trusted_keys_path(self) -> str:
        """Pinned public keys. Defaults to trusted_keys.toml next to the config file."""
        return self.trusted_keys or str(default_config_path().parent / "trusted_keys.toml")

    def public_dict(self) -> dict[str, Any]:
        """Settings safe to display: the credentials path is shown, its content never is."""
        return {f.name: getattr(self, f.name) for f in fields(self) if f.name != "source"}

    def to_toml(self) -> str:
        lines = []
        for key, value in self.public_dict().items():
            if value is None:
                continue
            if isinstance(value, dict):  # issue_repos: keys are project tokens, values OWNER/REPO
                inner = ", ".join(f'{k} = "{v}"' for k, v in sorted(value.items()))
                lines.append(f"{key} = {{ {inner} }}")
            elif isinstance(value, list):
                # JSON escapes C0 controls, but TOML also forbids literal DEL.
                encoded = json.dumps(value, ensure_ascii=False).replace("\x7f", "\\u007f")
                lines.append(f"{key} = {encoded}")
            elif isinstance(value, int):
                lines.append(f"{key} = {value}")
            else:
                escaped = str(value).replace("\\", "\\\\").replace('"', '\\"')
                lines.append(f'{key} = "{escaped}"')
        return "\n".join(lines) + "\n"


def _issue_repos(value: Any, origin: str) -> dict[str, str]:
    """{project: OWNER/REPO} from a TOML table, or "proj=owner/repo,proj2=owner/repo" (environment)."""
    from .work import check_repo

    if isinstance(value, str):
        pairs = [p.split("=", 1) for p in value.split(",") if p.strip()]
        if any(len(p) != 2 for p in pairs):
            raise ConfigError(f"{origin}: issue_repos must look like project=OWNER/REPO[,project=OWNER/REPO]")
        value = {k.strip(): v.strip() for k, v in pairs}
    if not isinstance(value, dict):
        raise ConfigError(f'{origin}: issue_repos must be a table of project = "OWNER/REPO"')
    out = {}
    for project, repo in value.items():
        check_token(project, "project")
        out[project] = check_repo(str(repo), f"{origin}: issue_repos.{project}")
    return out


def valid_account(value):
    return isinstance(value, str) and bool(
        re.fullmatch(r"(openai|google|qwen|local|anthropic)(?:-[a-z][a-z0-9-]{0,11})?", value)
    )


def _coerce(data: dict[str, Any], origin: str) -> dict[str, Any]:
    known = {f.name for f in fields(Config)} - {"source"}
    unknown = set(data) - known
    if unknown:
        raise ConfigError(f"{origin}: unknown setting(s): {', '.join(sorted(unknown))}")
    out = dict(data)
    if "account" in out and not valid_account(out["account"]):
        raise ConfigError("account must be a provider label with an optional short alias")
    cooldown = out.get("cooldown_seconds", 900)
    if type(cooldown) is not int or not 1 <= cooldown <= 86400:
        raise ConfigError("cooldown_seconds must be an integer from 1 to 86400")
    for key in ("usage_limit_codes", "permanent_codes"):
        codes = out.get(key, [])
        if not isinstance(codes, list) or any(type(c) is not int or not 1 <= c <= 255 for c in codes):
            raise ConfigError(f"{key} must be an array of nonzero exit codes")
    patterns = out.get("usage_limit_patterns", [])
    if not isinstance(patterns, list) or any(not isinstance(p, str) or not p.strip() for p in patterns):
        raise ConfigError("usage_limit_patterns must be an array of nonempty strings")
    for name in ("max_thread_messages", "max_message_age_days"):
        if name in out:
            try:
                out[name] = int(out[name])
            except (TypeError, ValueError):
                raise ConfigError(f"{origin}: {name} must be an integer") from None
            if out[name] < 1:
                raise ConfigError(f"{origin}: {name} must be >= 1")
    if "server" in out:
        server = str(out["server"])
        netloc = urlsplit(server).netloc if "://" in server else server
        if "@" in netloc:
            raise ConfigError(
                f"{origin}: the server URL must not embed credentials; use a credentials file instead"
            )
    if "role" in out:
        role = str(out["role"]).strip() or None
        if role not in (None, OBSERVER):
            raise ConfigError(f'{origin}: role must be "{OBSERVER}" or absent (a signing agent)')
        out["role"] = role
    if "hub_domain" in out:
        domain = str(out["hub_domain"]).strip() or None
        if domain is not None and not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", domain):
            raise ConfigError(f"{origin}: hub_domain must be a JetStream domain (letters, digits, - or _)")
        out["hub_domain"] = domain
    if "task_role" in out:
        task_role = str(out["task_role"]).strip() or None
        if task_role not in (None, "developer", "reviewer", "auditor"):
            raise ConfigError(f"{origin}: task_role must be developer, reviewer or auditor")
        out["task_role"] = task_role
    if "issue_repos" in out:
        out["issue_repos"] = _issue_repos(out["issue_repos"], origin)
    for key in ("credentials", "tls_ca", "tls_cert", "tls_key", "trusted_keys", "mesh_config"):
        if out.get(key):
            out[key] = str(Path(str(out[key])).expanduser())
    return out


def load(
    path: Path | None = None, overrides: dict[str, Any] | None = None, drop_from_file: tuple[str, ...] = ()
) -> Config:
    """``drop_from_file`` ignores those settings of the config file (used when an onboarding bundle
    replaces the whole connection, so stale TLS paths of an earlier setup cannot linger)."""
    path = path or default_config_path()
    values: dict[str, Any] = {}
    sources = []
    if path.is_file():
        try:
            with path.open("rb") as fh:
                from_file = _coerce(tomllib.load(fh), str(path))
                values.update({k: v for k, v in from_file.items() if k not in drop_from_file})
        except tomllib.TOMLDecodeError as exc:
            raise ConfigError(f"{path}: invalid TOML: {exc}") from None
        sources.append(str(path))
    env = {k: os.environ[v] for k, v in ENV_VARS.items() if os.environ.get(v)}
    if env:
        values.update(_coerce(env, "environment"))
        sources.append("environment")
    if overrides:
        values.update(_coerce({k: v for k, v in overrides.items() if v is not None}, "arguments"))
    cfg = Config(**values, source=" + ".join(sources) or "defaults")
    check_tls_settings(cfg)
    if cfg.agent:
        check_agent(cfg.agent)
    if cfg.project:
        check_token(cfg.project, "project")
    return cfg


def check_tls_settings(cfg: Config) -> None:
    """TLS material means the hub must be reached over TLS: refuse a nats:// URL rather than rely on
    the client library upgrading it, so the configuration says what actually happens."""
    if (cfg.tls_cert is None) != (cfg.tls_key is None):
        raise ConfigError("tls_cert and tls_key go together: set both (the client certificate and its key)")
    configured = [k for k in ("tls_ca", "tls_cert") if getattr(cfg, k)]
    if configured and urlsplit(cfg.server).scheme != "tls":
        raise ConfigError(
            f"{' and '.join(configured)} {'are' if len(configured) > 1 else 'is'} configured, "
            f"so the server URL must use tls:// (got {cfg.server}); for example: cpeer init --server tls://HUB:4222"
        )


def write(cfg: Config, path: Path | None = None) -> Path:
    path = path or default_config_path()
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write("# context-peer configuration. Credentials live in the file referenced below.\n")
        fh.write(cfg.to_toml())
    return path


@dataclass(frozen=True)
class Credentials:
    """Connection credentials. repr() never shows secret material."""

    kind: str  # "userpass", "creds", "nkey" or "none"
    user: str | None = field(default=None, repr=False)
    password: str | None = field(default=None, repr=False)
    path: str | None = None
    signing_key: str | None = field(default=None, repr=False)


def load_credentials(path: str | None) -> tuple[Credentials, list[str]]:
    """Load credentials from a file. Returns (credentials, warnings).

    The file must not be accessible by group or others (mode 600 or stricter).

    Supported formats:
      * ``*.creds`` - a NATS decentralized-auth credentials file (JWT + NKey seed).
      * ``*.nk``    - an NKey seed file (needs the ``nkeys`` extra).
      * anything else - TOML with ``user`` and ``password`` (hub login) and ``signing_key`` (base64
        Ed25519 seed used to sign messages and documents). A file with only ``signing_key`` is valid
        for a hub without authentication (development).
    """
    warnings: list[str] = []
    if not path:
        return Credentials("none"), warnings
    p = Path(path).expanduser()
    if not p.is_file():
        raise ConfigError(f"credentials file not found: {p}")
    mode = p.stat().st_mode
    if mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise ConfigError(
            f"refusing credentials file {p}: it is accessible by group/others; run: chmod 600 {p}"
        )
    if p.suffix == ".creds":
        return Credentials("creds", path=str(p)), warnings
    if p.suffix == ".nk":
        return Credentials("nkey", path=str(p)), warnings
    try:
        with p.open("rb") as fh:
            data = tomllib.load(fh)
    except tomllib.TOMLDecodeError:
        raise ConfigError(f"credentials file {p} is not valid TOML (expected user and password)") from None
    user, password, signing_key = data.get("user"), data.get("password"), data.get("signing_key")
    if signing_key is not None and (not isinstance(signing_key, str) or not signing_key):
        raise ConfigError(f"credentials file {p}: 'signing_key' must be a non-empty string")
    if user is None and password is None:
        if signing_key is None:
            raise ConfigError(f"credentials file {p} must define 'user' and 'password' and/or 'signing_key'")
        return Credentials("none", path=str(p), signing_key=signing_key), warnings
    if not isinstance(user, str) or not isinstance(password, str) or not user or not password:
        raise ConfigError(f"credentials file {p} must define non-empty 'user' and 'password'")
    return Credentials(
        "userpass", user=user, password=password, path=str(p), signing_key=signing_key
    ), warnings
