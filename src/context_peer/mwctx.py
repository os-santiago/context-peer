"""Multi-writer project context: version vectors and the deterministic merge (docs/adr/0001).

Each writer keeps its own signed entries under ``$KV.CPEER_CTXV.<project>.<key>.<writer>``. An
entry's content is ``{"value": str, "vv": {identity: counter}, "home": domain}``. This module is pure
(no I/O): it validates the content of an entry whose signature the caller has already verified, and
turns a set of entries into the view every node computes the same way:

* A supersedes B when ``A.vv >= B.vv`` component-wise and the vectors differ;
* the heads are the entries nothing supersedes;
* the visible value is the head with the greatest ``(ts, writer, digest)``;
* the revision is an opaque token: a 53-bit hash of the sorted head digests (0 without heads). It
  changes whenever the head set changes and never repeats a value for another head set (short of a
  hash collision), so a stale compare-and-set cannot pass after the heads went A -> B -> A'.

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
# A writer's own counter never jumps to an unwitnessed claim about it at or above this: such a
# claim is refused instead, so a forged claim cannot push the writer near COUNTER_MAX for good.
JUMP_CEILING = 2**52
READY_KEY = "cpeer_ctxv_ready"  # stream metadata: set once the node replicates the bucket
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


def token(digests: list[str]) -> int:
    """The revision of a head set: 53 bits of a hash over the sorted digests; 0 for no heads."""
    if not digests:
        return 0
    h = hashlib.sha256("\n".join(sorted(set(digests))).encode()).digest()
    return (int.from_bytes(h[:7], "big") >> 3) or 1  # 53 bits, exact in JSON; never 0


def restrict(vv: dict[str, int], allowed: set[str] | frozenset[str]) -> dict[str, int]:
    """Only the vector keys a reader can account for: trusted identities and the legacy writer.
    Keys of unknown writers (stuffing, or a revoked identity) never weigh in dominance."""
    return {who: n for who, n in vv.items() if who == LEGACY_WRITER or who in allowed}


def resolve(entries: list[Entry]) -> View:
    """The deterministic view of one key from all of its verified entries, in any order."""
    unique = {e.digest: e for e in entries}  # the same entry stored twice counts once
    items = list(unique.values())
    heads = [e for e in items if not any(supersedes(o, e) for o in items if o is not e)]
    heads.sort(key=Entry.rank)
    merged = merge([e.vv for e in heads])
    return View(tuple(heads), token([e.digest for e in heads]), merged, tuple(anomalies(items)))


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


def next_vector(
    view: View,
    writer: str,
    own_counters: list[int],
    witnessed: dict[str, int],
    floor: dict[str, int] | None = None,
) -> dict[str, int]:
    """The vector of WRITER's next entry: the union of every head (so it supersedes all of them),
    with WRITER's own counter above any counter of its own this node holds (heads or not).

    WITNESSED is, per writer, the highest counter of that writer verified on this node (the legacy
    revision for LEGACY_WRITER). Every other writer's claim is capped there, so an honest vector
    never inherits an unwitnessed (possibly forged) claim. FLOOR (a rolled-back key) adds the
    counters this client verified before: the new entry then supersedes the evicted entries too.
    WRITER's own counter also goes above any claim about WRITER in the heads (an entry of its own
    from another node that has not arrived yet, or from before a key rotation), so the new entry is
    never hidden under an entry that already claims it. A forged claim near the maximum makes this
    impossible: the result is checked like any stored vector (EntryError if it would not be
    accepted), and the write is refused until the claiming writer is revoked. The jump to an
    unwitnessed claim is bounded by JUMP_CEILING (refused above it), so a forged claim just below
    the maximum cannot leave the writer's own counter there after the forger is revoked."""
    vv: dict[str, int] = {}
    for who, n in view.merged.items():
        capped = min(n, witnessed.get(who, 0))
        if who != writer and capped > 0:
            vv[who] = capped
    for who, n in (floor or {}).items():
        if who != writer and n > vv.get(who, 0):
            vv[who] = n
    own = max([0, *own_counters, (floor or {}).get(writer, 0)])
    claimed = view.merged.get(writer, 0)
    if claimed > own and claimed >= JUMP_CEILING:
        raise EntryError(
            f"an entry claims counter {claimed} of {writer!r}, which this node never verified and "
            f"which is beyond the jump ceiling {JUMP_CEILING}"
        )
    vv[writer] = max(own, claimed) + 1
    return check_vv(vv, writer)


def content(value: str, vv: dict[str, int], home: str) -> dict[str, Any]:
    return {"value": value, "vv": dict(sorted(vv.items())), "home": home}
