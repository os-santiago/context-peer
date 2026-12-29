"""Multi-writer project context: version vectors and the deterministic merge (docs/adr/0001).

Each writer keeps its own signed entries under ``$KV.CPEER_CTXV.<project>.<key>.<writer>``. An
entry's content is ``{"value": str, "vv": {identity: counter}, "home": domain}``. This module is pure
(no I/O): it validates the content of an entry whose signature the caller has already verified, and
turns a set of entries into the view every node computes the same way:

* A supersedes B when ``A.vv >= B.vv`` component-wise and the vectors differ;
* the heads are the entries nothing supersedes;
* the visible value is the head with the greatest ``(ts, writer, digest)``;
* the revision is the sum of the counters of the union of the heads' vectors.

The view depends only on the set of entries, never on the order they arrived in, so every node that
holds the same entries shows the same value and revision without any coordination.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Any

BUCKET = "CPEER_CTXV"
HISTORY = 64  # entries kept per writer and key (the most a KV bucket allows)
LEGACY_WRITER = "@v1"  # the legacy CPEER_CTX value, as one more writer (not a valid identity id)
VV_MAX_ENTRIES = 256
COUNTER_MAX = 2**53 - 1  # exact in every JSON implementation
HOME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")
_IDENTITY_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")  # envelope.AGENT_RE


class EntryError(ValueError):
    """Content that does not follow the entry schema (a counted rejection for readers)."""


@dataclass(frozen=True)
class Entry:
    writer: str  # the vector key: the subject's writer, or LEGACY_WRITER for the legacy value
    author: str  # who signed it (equals writer, except for the legacy value)
    ts: float  # signed wall clock, seconds; only breaks ties between concurrent heads
    ts_text: str
    value: str
    vv: dict[str, int] = field(hash=False, compare=False)
    home: str
    digest: str  # SHA-256 of the signed payload: the entry's identity

    @property
    def counter(self) -> int:
        return self.vv[self.writer]

    def rank(self) -> tuple[float, str, str]:
        return (self.ts, self.writer, self.digest)


@dataclass(frozen=True)
class Anomaly:
    kind: str  # "equivocation" | "unwitnessed claim"
    writer: str
    detail: str


@dataclass(frozen=True)
class View:
    heads: tuple[Entry, ...]  # sorted by rank, winner last
    revision: int
    merged: dict[str, int]
    anomalies: tuple[Anomaly, ...] = ()
    rolled_back: bool = False  # set by the reader when the state went back below what it had seen

    @property
    def winner(self) -> Entry | None:
        return self.heads[-1] if self.heads else None

    @property
    def conflict(self) -> bool:
        return len(self.heads) > 1


def digest(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def check_vv(vv: Any, writer: str) -> dict[str, int]:
    """A well-formed version vector that contains WRITER's own counter."""
    if not isinstance(vv, dict) or not vv or len(vv) > VV_MAX_ENTRIES:
        raise EntryError("version vector must be a non-empty object of at most 256 entries")
    out: dict[str, int] = {}
    for who, n in vv.items():
        if not isinstance(who, str) or not (who == LEGACY_WRITER or _IDENTITY_RE.fullmatch(who)):
            raise EntryError("version vector key is not an identity")
        # bool is an int subclass: True must not count as 1
        if type(n) is not int or not 1 <= n <= COUNTER_MAX:
            raise EntryError("version vector counter out of range")
        out[who] = n
    if writer not in out:
        raise EntryError("version vector lacks the writer's own counter")
    return out


def check_content(content: Any, writer: str) -> tuple[str, dict[str, int], str]:
    """(value, vv, home) of an entry's signed content, or EntryError."""
    if not isinstance(content, dict) or set(content) != {"value", "vv", "home"}:
        raise EntryError("entry content must have exactly value, vv and home")
    value, home = content["value"], content["home"]
    if not isinstance(value, str) or not value:
        raise EntryError("entry value must be a non-empty string")
    if not isinstance(home, str) or not HOME_RE.fullmatch(home):
        raise EntryError("entry home is not a node name")
    return value, check_vv(content["vv"], writer), home


def supersedes(a: Entry, b: Entry) -> bool:
    """A has seen everything B had seen (B included), and more: A.vv >= B.vv and A.vv != B.vv."""
    if a.vv == b.vv:
        return False
    return all(a.vv.get(who, 0) >= n for who, n in b.vv.items())


def merge(vectors: list[dict[str, int]]) -> dict[str, int]:
    out: dict[str, int] = {}
    for vv in vectors:
        for who, n in vv.items():
            if n > out.get(who, 0):
                out[who] = n
    return out


def resolve(entries: list[Entry]) -> View:
    """The deterministic view of one key from all of its verified entries, in any order."""
    unique = {e.digest: e for e in entries}  # the same entry stored twice counts once
    items = list(unique.values())
    heads = [e for e in items if not any(supersedes(o, e) for o in items if o is not e)]
    heads.sort(key=Entry.rank)
    merged = merge([e.vv for e in heads])
    return View(tuple(heads), sum(merged.values()), merged, tuple(anomalies(items)))


def anomalies(items: list[Entry]) -> list[Anomaly]:
    """Reported only; never used to change the view (that would depend on arrival order)."""
    out: list[Anomaly] = []
    seen: dict[tuple[str, int], str] = {}
    highest: dict[str, int] = {}
    for e in sorted(items, key=lambda e: (e.writer, e.counter, e.digest)):
        key = (e.writer, e.counter)
        if key in seen and seen[key] != e.digest:
            out.append(Anomaly("equivocation", e.writer, f"two entries with counter {e.counter}"))
        seen.setdefault(key, e.digest)
        highest[e.writer] = max(highest.get(e.writer, 0), e.counter)
    for e in sorted(items, key=Entry.rank):
        for who, n in sorted(e.vv.items()):
            if who != e.writer and n > highest.get(who, 0):
                out.append(
                    Anomaly(
                        "unwitnessed claim",
                        e.writer,
                        f"entry {e.digest[:12]} claims {who}:{n}, highest verified here is "
                        f"{highest.get(who, 0)}",
                    )
                )
    return out


def next_vector(view: View, writer: str, own_counters: list[int]) -> dict[str, int]:
    """The vector of WRITER's next entry: the union of every head (so it supersedes all of them),
    with WRITER's own counter above any counter of its own this node holds (heads or not)."""
    vv = dict(view.merged)
    vv[writer] = max([vv.get(writer, 0), *own_counters]) + 1
    if vv[writer] > COUNTER_MAX:
        raise EntryError("version vector counter out of range")
    return vv


def content(value: str, vv: dict[str, int], home: str) -> dict[str, Any]:
    return {"value": value, "vv": dict(sorted(vv.items())), "home": home}
