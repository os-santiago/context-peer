"""Small local state per identity: message ids already seen (replay protection) and the newest
signed timestamp seen per context key (rollback protection). Stored as JSON under
$CPEER_STATE_DIR or $XDG_STATE_HOME/context-peer, guarded by a file lock."""

from __future__ import annotations

import contextlib
import fcntl
import json
import os
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

MAX_IDS = 20_000


def default_state_dir() -> Path:
    if env := os.environ.get("CPEER_STATE_DIR"):
        return Path(env).expanduser()
    base = os.environ.get("XDG_STATE_HOME") or str(Path.home() / ".local" / "state")
    return Path(base) / "context-peer"


class LocalState:
    def __init__(self, identity: str, directory: Path | None = None, max_age_seconds: float = 30 * 86400):
        self.dir = directory or default_state_dir()
        self.path = self.dir / f"{identity}.json"
        self.max_age = max_age_seconds

    @contextlib.contextmanager
    def edit(self) -> Iterator[dict[str, Any]]:
        self.dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        with open(self.dir / f".{self.path.name}.lock", "a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            try:
                data = json.loads(self.path.read_text("utf-8")) if self.path.exists() else {}
            except (OSError, ValueError):
                data = {}
            data.setdefault("ids", {})
            data.setdefault("hwm", {})
            yield data
            self._prune(data)
            tmp = self.path.with_suffix(".tmp")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(data, fh, separators=(",", ":"))
            tmp.replace(self.path)

    def _prune(self, data: dict[str, Any]) -> None:
        cutoff = time.time() - self.max_age
        ids = {k: v for k, v in data["ids"].items() if v.get("t", 0) >= cutoff}
        if len(ids) > MAX_IDS:
            ids = dict(sorted(ids.items(), key=lambda kv: kv[1].get("t", 0))[-MAX_IDS:])
        data["ids"] = ids

    def snapshot(self) -> dict[str, Any]:
        with self.edit() as data:
            return json.loads(json.dumps(data))
