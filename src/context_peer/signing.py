"""Ed25519 signatures that bind every message and document to its author.

The hub only stores and transports bytes. A user can make the hub write arbitrary bytes on
arbitrary subjects (for example through the reply subject of a JetStream API request), so subject
permissions cannot prove authorship. Authenticity therefore comes from signatures checked against a
locally pinned trusted-keys file, never from anything read from the hub.

What is signed (canonical JSON: sorted keys, no whitespace, UTF-8):

* message:  {"v": 1, "kind": "msg", "subject": <publish subject>, "envelope": <envelope without sig>}
* document: {"v": 1, "kind": "doc", "bucket": B, "key": K, "author": A, "ts": T, "content": C}

Binding the subject, bucket and key means a valid signed blob copied anywhere else fails.
"""

from __future__ import annotations

import base64
import binascii
import json
import os
import re
import stat
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .errors import ConfigError

VERSION = 1
_ID_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
_KEY_PREFIX = "ed25519:"


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def message_payload(subject: str, envelope: dict[str, Any]) -> bytes:
    body = {k: v for k, v in envelope.items() if k != "sig"}
    return canonical({"v": VERSION, "kind": "msg", "subject": subject, "envelope": body})


def doc_payload(bucket: str, key: str, author: str, ts: str, content: Any) -> bytes:
    return canonical(
        {
            "v": VERSION,
            "kind": "doc",
            "bucket": bucket,
            "key": key,
            "author": author,
            "ts": ts,
            "content": content,
        }
    )


def _b64decode(value: str, what: str, size: int) -> bytes:
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise ConfigError(f"{what} is not valid base64") from None
    if len(raw) != size:
        raise ConfigError(f"{what} must be {size} bytes")
    return raw


@dataclass(frozen=True)
class Signer:
    identity: str
    _key: Ed25519PrivateKey = field(repr=False)

    @classmethod
    def from_seed(cls, identity: str, seed_b64: str) -> Signer:
        seed = _b64decode(seed_b64, "signing_key", 32)
        return cls(identity, Ed25519PrivateKey.from_private_bytes(seed))

    @classmethod
    def generate(cls, identity: str) -> tuple[Signer, str]:
        """New key; returns (signer, base64 seed). Used by tests and tooling."""
        key = Ed25519PrivateKey.generate()
        seed = key.private_bytes(
            serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
        )
        return cls(identity, key), base64.b64encode(seed).decode()

    def public_key_line(self) -> str:
        raw = self._key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return _KEY_PREFIX + base64.b64encode(raw).decode()

    def sign(self, payload: bytes) -> str:
        return base64.b64encode(self._key.sign(payload)).decode()


class TrustStore:
    """identity -> public key, loaded from a local TOML file the operator distributes out of band.

    Format (one line per identity):  claude = "ed25519:<base64 public key>"
    The file is re-read when it changes on disk.
    """

    def __init__(self, path: str | None):
        self.path = Path(path).expanduser() if path else None
        self._stamp: tuple[int, ...] | None = None
        self._generation = 0
        self._keys: dict[str, Ed25519PublicKey] = {}

    def _load(self) -> dict[str, Ed25519PublicKey]:
        if self.path is None:
            raise ConfigError("no trusted keys file configured (trusted_keys / CPEER_TRUSTED_KEYS)")
        try:
            st = self.path.stat()
        except FileNotFoundError:
            raise ConfigError(f"trusted keys file not found: {self.path}") from None
        except OSError as exc:
            raise ConfigError(f"trusted keys file {self.path} cannot be checked ({exc.strerror})") from None
        if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise ConfigError(f"trusted keys file {self.path} is writable by group/others; run: chmod 644")
        if not hasattr(os, "getuid"):
            raise ConfigError(
                "context-peer needs a POSIX system (Linux, macOS) to check the trusted keys file"
            )
        if st.st_uid not in (os.getuid(), 0):
            raise ConfigError(f"trusted keys file {self.path} must be owned by you or by root")
        try:
            parent = self.path.resolve().parent.stat()
        except OSError as exc:
            raise ConfigError(
                f"the directory of the trusted keys file {self.path} cannot be checked ({exc.strerror})"
            ) from None
        if parent.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise ConfigError(
                f"the directory of the trusted keys file {self.path} is writable by group/others, so "
                "the file could be replaced; keep it in a private or root-owned directory"
            )
        stamp = (st.st_dev, st.st_ino, st.st_ctime_ns, st.st_mtime_ns, st.st_size)
        if self._stamp == stamp:
            return self._keys
        try:
            data = tomllib.loads(self.path.read_text("utf-8"))
        except OSError as exc:
            raise ConfigError(f"trusted keys file {self.path} cannot be read ({exc.strerror})") from None
        except (tomllib.TOMLDecodeError, UnicodeDecodeError):
            raise ConfigError(f"trusted keys file {self.path} is not valid TOML") from None
        keys = {}
        for ident, value in data.items():
            if not _ID_RE.fullmatch(ident) or not isinstance(value, str) or not value.startswith(_KEY_PREFIX):
                raise ConfigError(f"trusted keys file {self.path}: invalid entry for {ident!r}")
            raw = _b64decode(value[len(_KEY_PREFIX) :], f"public key of {ident}", 32)
            keys[ident] = Ed25519PublicKey.from_public_bytes(raw)
        self._keys, self._stamp = keys, stamp
        self._generation += 1
        return keys

    def generation(self) -> int:
        """Validate the store and return its local reload counter."""
        self._load()
        return self._generation

    def identities(self) -> set[str]:
        return set(self._load())

    def public_key_line(self, identity: str) -> str | None:
        key = self._load().get(identity)
        if key is None:
            return None
        raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return _KEY_PREFIX + base64.b64encode(raw).decode()

    def verify(self, identity: str, payload: bytes, sig_b64: Any) -> bool:
        """True only for a well-formed signature by the pinned key of `identity`."""
        key = self._load().get(identity)
        if key is None or not isinstance(sig_b64, str):
            return False
        try:
            sig = base64.b64decode(sig_b64, validate=True)
            key.verify(sig, payload)
        except (binascii.Error, ValueError, InvalidSignature):
            return False
        return True


def write_trusted_keys(path: Path, lines: dict[str, str]) -> None:
    """Helper for tooling and tests."""
    content = "".join(f'{ident} = "{line}"\n' for ident, line in sorted(lines.items()))
    tmp = path.with_suffix(".tmp")
    tmp.write_text("# context-peer trusted keys: identity = public key\n" + content, "utf-8")
    os.chmod(tmp, 0o644)
    tmp.replace(path)
