"""The multi-writer context merge, without a server (docs/adr/0001-multi-writer-context.md)."""

import itertools
import random

import pytest

from context_peer import mwctx
from context_peer.mwctx import LEGACY_WRITER, Entry, EntryError


def entry(
    writer: str, vv: dict[str, int], ts: float = 1000.0, value: str | None = None, tag: str = ""
) -> Entry:
    return Entry(
        writer=writer,
        author=writer,
        ts=ts,
        ts_text=str(ts),
        value=value or f"{writer}{vv}",
        vv=dict(vv),
        home="hub",
        digest=mwctx.digest(f"{writer}|{sorted(vv.items())}|{ts}|{value}|{tag}".encode()),
    )


def test_a_later_write_that_saw_the_earlier_one_supersedes_it():
    a1 = entry("a", {"a": 1})
    b1 = entry("b", {"a": 1, "b": 1}, ts=900.0)  # clock behind: causality wins, not the clock
    assert mwctx.supersedes(b1, a1)
    assert not mwctx.supersedes(a1, b1)
    view = mwctx.resolve([a1, b1])
    assert view.heads == (b1,)
    assert view.winner is b1
    assert not view.conflict
    assert view.revision == 2


def test_equal_vectors_never_supersede_each_other():
    x = entry("a", {"a": 1}, tag="x")
    y = entry("a", {"a": 1}, tag="y")
    assert not mwctx.supersedes(x, y)
    assert not mwctx.supersedes(y, x)


def test_concurrent_writes_are_all_heads_and_the_winner_is_the_greatest_ts_writer_digest():
    base = entry("human", {"human": 1})
    a = entry("codex", {"human": 1, "codex": 1}, ts=2000.0)
    b = entry("claude", {"human": 1, "claude": 1}, ts=1999.0)
    view = mwctx.resolve([base, a, b])
    assert set(view.heads) == {a, b}
    assert view.conflict
    assert view.winner is a  # greatest ts
    assert view.revision == 3  # human 1 + codex 1 + claude 1


def test_ties_on_ts_go_to_the_greater_writer_then_the_greater_digest():
    # The writer decides before the digest: pick an "aider" entry whose digest is the greater one.
    z = entry("zed", {"zed": 1}, ts=5.0)
    a = next(
        e
        for e in (entry("aider", {"aider": 1}, ts=5.0, tag=str(i)) for i in range(64))
        if e.digest > z.digest
    )
    assert mwctx.resolve([z, a]).winner is z
    assert mwctx.resolve([a, z]).winner is z
    x = entry("w", {"w": 1}, ts=5.0, tag="1")
    y = entry("w", {"w": 1}, ts=5.0, tag="2")
    assert mwctx.resolve([x, y]).winner is max((x, y), key=lambda e: e.digest)


def test_the_view_does_not_depend_on_arrival_order():
    rng = random.Random(7)
    entries = [
        entry("human", {"human": 1}, ts=1.0),
        entry("codex", {"human": 1, "codex": 1}, ts=3.0),
        entry("claude", {"human": 1, "claude": 1}, ts=3.0),
        entry("codex", {"human": 1, "codex": 2}, ts=2.0),
        entry("gemini", {"gemini": 1}, ts=9.0),
        entry(LEGACY_WRITER, {LEGACY_WRITER: 41}, ts=0.5),
    ]
    reference = mwctx.resolve(entries)
    for perm in itertools.permutations(entries):
        view = mwctx.resolve(list(perm))
        assert view.heads == reference.heads
        assert view.revision == reference.revision
        assert view.winner is reference.winner
        assert view.anomalies == reference.anomalies
    for _ in range(50):
        sample = rng.sample(entries, k=len(entries))
        assert mwctx.resolve(sample + sample[:2]).heads == reference.heads  # duplicates too


def test_a_duplicate_entry_counts_once():
    a = entry("a", {"a": 1})
    copy = entry("a", {"a": 1})
    assert copy.digest == a.digest
    view = mwctx.resolve([a, copy])
    assert len(view.heads) == 1
    assert not view.conflict


def test_the_revision_grows_with_every_new_head_and_is_the_sum_of_the_union():
    a1 = entry("a", {"a": 1})
    assert mwctx.resolve([a1]).revision == 1
    b1 = entry("b", {"b": 1})
    assert mwctx.resolve([a1, b1]).revision == 2
    a2 = entry("a", {"a": 2, "b": 1})
    assert mwctx.resolve([a1, b1, a2]).revision == 3
    legacy = entry(LEGACY_WRITER, {LEGACY_WRITER: 40})
    assert mwctx.resolve([legacy, a1]).revision == 41


def test_the_next_vector_supersedes_every_head_it_read():
    heads = [entry("codex", {"codex": 3, "@v1": 7}), entry("claude", {"claude": 2, "@v1": 7})]
    view = mwctx.resolve(heads)
    vv = mwctx.next_vector(view, "claude", [1, 2])
    assert vv == {"codex": 3, "claude": 3, "@v1": 7}
    mine = entry("claude", vv)
    assert all(mwctx.supersedes(mine, h) for h in heads)
    assert mwctx.resolve([*heads, mine]).heads == (mine,)


def test_the_next_vector_counts_above_every_own_entry_even_superseded_ones():
    view = mwctx.resolve([entry("x", {"x": 1, "me": 2})])
    assert mwctx.next_vector(view, "me", [5])["me"] == 6


def test_a_legacy_write_after_a_v2_write_is_a_visible_conflict():
    old_legacy = entry(LEGACY_WRITER, {LEGACY_WRITER: 10}, ts=1.0)
    v2 = entry("codex", {LEGACY_WRITER: 10, "codex": 1}, ts=2.0)
    newer_legacy = entry(LEGACY_WRITER, {LEGACY_WRITER: 12}, ts=3.0)
    # A reader only ever has the newest legacy value; the v2 entry saw revision 10, not 12.
    view = mwctx.resolve([v2, newer_legacy])
    assert view.conflict
    assert set(view.heads) == {v2, newer_legacy}
    assert mwctx.resolve([old_legacy, v2]).heads == (v2,)


def test_equivocation_is_reported_and_both_versions_stay_heads():
    x = entry("rogue", {"rogue": 1}, tag="x")
    y = entry("rogue", {"rogue": 1}, tag="y")
    view = mwctx.resolve([x, y])
    assert view.conflict
    assert [a.kind for a in view.anomalies] == ["equivocation"]
    assert view.anomalies[0].writer == "rogue"


def test_an_unwitnessed_claim_is_reported_and_does_not_change_the_view():
    codex = entry("codex", {"codex": 2})
    forged = entry("rogue", {"rogue": 1, "codex": 99})
    view = mwctx.resolve([codex, forged])
    assert view.heads == (forged,)  # the claim supersedes, as the ADR says
    assert [(a.kind, a.writer) for a in view.anomalies] == [("unwitnessed claim", "rogue")]
    assert "codex:99" in view.anomalies[0].detail
    honest = entry("claude", {"claude": 1, "codex": 2})
    assert mwctx.resolve([codex, honest]).anomalies == ()


@pytest.mark.parametrize(
    "vv",
    [
        {},
        {"other": 1},  # lacks the writer's own counter
        {"w": 0},
        {"w": -1},
        {"w": 1.0},
        {"w": True},
        {"w": "1"},
        {"w": 2**53},
        {"w": 1, "Bad": 1},
        {"w": 1, "a.b": 1},
        {"w": 1, "": 1},
        {"w": 1, "@v2": 1},
        {f"x{i}": 1 for i in range(256)} | {"w": 1},  # 257 entries
        [["w", 1]],
        None,
    ],
)
def test_malformed_vectors_are_refused(vv):
    with pytest.raises(EntryError):
        mwctx.check_vv(vv, "w")


def test_well_formed_vectors_are_accepted():
    assert mwctx.check_vv({"w": 1, "@v1": 3, "a_b-9": 2**53 - 1}, "w") == {
        "w": 1,
        "@v1": 3,
        "a_b-9": 2**53 - 1,
    }
    assert len(mwctx.check_vv({f"x{i}": 1 for i in range(255)} | {"w": 1}, "w")) == 256


@pytest.mark.parametrize(
    "content",
    [
        "text",
        {"value": "v", "vv": {"w": 1}},
        {"value": "v", "vv": {"w": 1}, "home": "hub", "extra": 1},
        {"value": "", "vv": {"w": 1}, "home": "hub"},
        {"value": 3, "vv": {"w": 1}, "home": "hub"},
        {"value": "v", "vv": {"w": 1}, "home": "leaf a"},
        {"value": "v", "vv": {"w": 1}, "home": ""},
        {"value": "v", "vv": {"w": 1}, "home": 1},
    ],
)
def test_malformed_content_is_refused(content):
    with pytest.raises(EntryError):
        mwctx.check_content(content, "w")


def test_content_round_trip():
    c = mwctx.content("v", {"w": 2, "a": 1}, "leaf-wsl")
    assert list(c["vv"]) == ["a", "w"]  # sorted, so the signed form is canonical anyway
    assert mwctx.check_content(c, "w") == ("v", {"a": 1, "w": 2}, "leaf-wsl")


def test_the_next_vector_refuses_to_overflow():
    view = mwctx.resolve([entry("me", {"me": mwctx.COUNTER_MAX})])
    with pytest.raises(EntryError):
        mwctx.next_vector(view, "me", [])


def test_an_empty_key_has_no_winner_and_revision_zero():
    view = mwctx.resolve([])
    assert view.winner is None
    assert view.revision == 0
    assert not view.conflict
