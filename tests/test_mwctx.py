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
    assert view.revision == mwctx.token([b1.digest])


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
    assert view.revision == mwctx.token([a.digest, b.digest])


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


def test_the_revision_is_a_token_of_the_head_set():
    """The revision names the set of heads, not a count: two states have the same revision only
    when they show the same heads (so a stale compare-and-set can never match a different state,
    also after a revocation drops entries)."""
    a1 = entry("a", {"a": 1})
    b1 = entry("b", {"b": 1})
    a2 = entry("a", {"a": 2, "b": 1})
    legacy = entry(LEGACY_WRITER, {LEGACY_WRITER: 40})
    revisions = [
        mwctx.resolve(s).revision for s in ([a1], [a1, b1], [a1, b1, a2], [legacy, a1], [b1], [legacy])
    ]
    assert len(set(revisions)) == len(revisions)
    assert all(1 <= r <= mwctx.COUNTER_MAX for r in revisions)
    # Superseded entries do not change it: only the heads do.
    assert mwctx.resolve([a1, b1, a2]).revision == mwctx.resolve([a2]).revision
    assert mwctx.resolve([b1, a1]).revision == mwctx.resolve([a1, b1]).revision
    assert mwctx.token([]) == 0
    assert mwctx.token(["d1", "d2", "d1"]) == mwctx.token(["d2", "d1"])


def test_the_revision_after_a_revocation_never_repeats_a_different_state():
    """ABA: e1 -> e2 (by a writer later revoked) -> e3 on top of e1. A reader that saw e2 must not
    be able to write over e3 with e2's revision."""
    e1 = entry("a", {"a": 1})
    e2 = entry("b", {"a": 1, "b": 1})
    e3 = entry("a", {"a": 2})
    r2 = mwctx.resolve([e1, e2]).revision
    after = mwctx.resolve([e1, e3])  # b revoked: e2 no longer read
    assert after.revision != r2
    assert mwctx.resolve([e1]).revision != r2


def test_the_next_vector_supersedes_every_head_it_read():
    heads = [entry("codex", {"codex": 3, "@v1": 7}), entry("claude", {"claude": 2, "@v1": 7})]
    view = mwctx.resolve(heads)
    vv = mwctx.next_vector(view, "claude", [1, 2], {"codex": 3, "claude": 2, "@v1": 7})
    assert vv == {"codex": 3, "claude": 3, "@v1": 7}
    mine = entry("claude", vv)
    assert all(mwctx.supersedes(mine, h) for h in heads)
    assert mwctx.resolve([*heads, mine]).heads == (mine,)


def test_the_next_vector_counts_above_every_own_entry_even_superseded_ones():
    view = mwctx.resolve([entry("x", {"x": 1, "me": 2})])
    assert mwctx.next_vector(view, "me", [5], {"x": 1, "me": 5})["me"] == 6


def test_the_next_vector_caps_claims_at_what_this_node_witnessed():
    """A writer that claims another writer's counter far above anything stored (a forged or
    inflated claim) does not pass that claim on to honest writers."""
    rogue = entry("rogue", {"rogue": 1, "victim": mwctx.COUNTER_MAX, "other": 9})
    view = mwctx.resolve([rogue])
    vv = mwctx.next_vector(view, "me", [1], {"rogue": 1, "me": 1, "other": 2, "victim": 3})
    assert vv == {"rogue": 1, "me": 2, "other": 2, "victim": 3}
    vv = mwctx.next_vector(view, "me", [1], {"rogue": 1, "me": 1})
    assert vv == {"rogue": 1, "me": 2}  # never witnessed: dropped
    assert {(a.kind, a.writer) for a in view.anomalies} == {("unwitnessed claim", "rogue")}


def test_the_own_counter_goes_above_any_claim_about_the_writer():
    """After a key rotation (or with an own entry from another node still on its way), another
    writer's entry can claim a counter of this writer above its own verified ones. The new entry
    must not be hidden under it."""
    other = entry("b", {"a": 5, "b": 1})
    view = mwctx.resolve([other])
    vv = mwctx.next_vector(view, "a", [], {"b": 1})
    assert vv == {"a": 6, "b": 1}
    mine = entry("a", vv)
    assert mwctx.resolve([other, mine]).heads == (mine,)
    # The jump to an unwitnessed claim is bounded: just below the ceiling it is taken, at or above
    # it the write is refused (so a forged claim near the maximum cannot strand the writer there
    # after the forger is revoked).
    below = mwctx.resolve([entry("r", {"a": mwctx.JUMP_CEILING - 1, "r": 1})])
    assert mwctx.next_vector(below, "a", [1], {"a": 1, "r": 1})["a"] == mwctx.JUMP_CEILING
    at = mwctx.resolve([entry("r", {"a": mwctx.JUMP_CEILING, "r": 1})])
    with pytest.raises(EntryError, match="jump ceiling"):
        mwctx.next_vector(at, "a", [1], {"a": 1, "r": 1})
    just_below_max = mwctx.resolve([entry("r", {"a": mwctx.COUNTER_MAX - 1, "r": 1})])
    with pytest.raises(EntryError, match="jump ceiling"):
        mwctx.next_vector(just_below_max, "a", [1], {"a": 1, "r": 1})
    # A counter the writer itself reached is not a jump: it keeps counting.
    own = mwctx.resolve([entry("a", {"a": mwctx.JUMP_CEILING + 5})])
    try:
        vv = mwctx.next_vector(own, "a", [mwctx.JUMP_CEILING + 5], {"a": mwctx.JUMP_CEILING + 5})
    except EntryError as exc:
        raise AssertionError(f"a counter the writer reached itself was refused: {exc}") from None
    assert vv["a"] == mwctx.JUMP_CEILING + 6
    # A forged claim at the maximum makes a valid next counter impossible: refused, not hidden.
    forged = mwctx.resolve([entry("r", {"a": mwctx.COUNTER_MAX, "r": 1})])
    with pytest.raises(EntryError):
        mwctx.next_vector(forged, "a", [1], {"a": 1, "r": 1})


def test_the_next_vector_covers_the_floor_of_a_rolled_back_key():
    view = mwctx.resolve([entry("me", {"me": 1, "x": 1})])
    vv = mwctx.next_vector(view, "me", [1], {"me": 1, "x": 1}, {"me": 4, "x": 3})
    assert vv == {"me": 5, "x": 3}


def test_the_next_vector_is_checked_like_a_stored_one():
    view = mwctx.resolve([entry(f"w{i:03d}", {f"w{i:03d}": 1}) for i in range(mwctx.VV_MAX_ENTRIES)])
    witnessed = {f"w{i:03d}": 1 for i in range(mwctx.VV_MAX_ENTRIES)}
    with pytest.raises(EntryError):
        mwctx.next_vector(view, "me", [], witnessed)  # 257 writers


def test_readers_drop_vector_keys_of_untrusted_writers():
    vv = {"me": 2, "x001": 1, LEGACY_WRITER: 4, "gone": 7}
    assert mwctx.restrict(vv, {"me"}) == {"me": 2, LEGACY_WRITER: 4}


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
        mwctx.next_vector(view, "me", [mwctx.COUNTER_MAX], {"me": mwctx.COUNTER_MAX})


def test_an_empty_key_has_no_winner_and_revision_zero():
    view = mwctx.resolve([])
    assert view.winner is None
    assert view.revision == 0
    assert not view.conflict
