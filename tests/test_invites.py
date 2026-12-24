"""Invite store: one-time tokens, compare-and-set redemption, TTLs and the token format (offline)."""

from __future__ import annotations

import json
import os
import time

import pytest

from context_peer import invites
from context_peer.errors import ConfigError, CpeerError

FP = "AB:" * 31 + "AB"


@pytest.fixture
def store(tmp_path) -> invites.InviteStore:
    return invites.InviteStore(tmp_path / "hub")


def make(store, agent="a1", role="worker", project="p", ttl=3600, taken=(), now=None):
    return store.create(agent, role, project, ttl, FP, set(taken), now=now)


def consume(store, token, now=None):
    with store.locked():
        return store.consume(token, now=now)


def test_a_token_redeems_once(store):
    token, record = make(store)
    assert consume(store, token)["status"] == "used"
    with pytest.raises(invites.Refused, match="used"):
        consume(store, token)


@pytest.mark.parametrize(
    "edit, reason",
    [
        ({"invite_id": "0" * 16}, "unknown"),
        ({"secret": "0" * 64}, "wrong secret"),
        ({"role": "auditor"}, "scope"),
        ({"project": "other"}, "scope"),
        ({"agent": "a2"}, "scope"),
    ],
)
def test_consume_refuses_each_mismatch_and_keeps_the_invite(store, edit, reason):
    token, record = make(store)
    with pytest.raises(invites.Refused, match=reason):
        consume(store, invites.Token(**{**token.__dict__, **edit}))
    with store.locked(), pytest.raises(invites.Refused, match=reason):
        store.peek(invites.Token(**{**token.__dict__, **edit}))
    assert store.list()[0]["status"] == "active"


def test_consume_and_peek_refuse_expired_and_revoked(store):
    token, record = make(store, ttl=60, now=time.time() - 61)
    for check in ("consume", "peek"):
        with store.locked(), pytest.raises(invites.Refused):
            getattr(store, check)(token)
    assert store.list()[0]["status"] == "expired"
    other, rec2 = make(store, agent="a2")
    store.revoke(rec2["id"])
    for check in ("consume", "peek"):
        with store.locked(), pytest.raises(invites.Refused, match="revoked|not active"):
            getattr(store, check)(other)


def test_only_a_hash_of_the_secret_is_stored(store):
    token, _ = make(store)
    raw = (store.dir / invites.INVITES_FILE).read_text()
    assert token.secret not in raw and token.secret_sha256 in raw
    assert oct(os.stat(store.dir / invites.INVITES_FILE).st_mode & 0o777) == "0o600"
    assert oct(os.stat(store.dir).st_mode & 0o777) == "0o700"
    assert all("secret_sha256" not in r for r in store.list())


def test_create_refuses_bad_scope_and_lifetimes(store):
    for kwargs in (
        {"ttl": 24 * 3600 + 1},
        {"ttl": 59},
        {"role": "admin"},
        {"agent": "human"},
        {"agent": "leaf-x"},
        {"agent": "reload-canary-x"},
        {"agent": "Bad"},
        {"project": "dlq"},
        {"project": "a.b"},
        {"taken": {"a1"}},
    ):
        with pytest.raises(CpeerError):
            make(store, **kwargs)
    make(store, ttl=24 * 3600)
    with pytest.raises(ConfigError, match="active invite"):
        make(store)
    make(store, agent="a2")


def test_an_expired_invite_does_not_block_a_new_one(store):
    make(store, ttl=60, now=time.time() - 120)
    make(store)


def test_revoke_only_active_invites(store):
    token, record = make(store)
    consume(store, token)
    with pytest.raises(ConfigError, match="already used"):
        store.revoke(record["id"])
    with pytest.raises(ConfigError, match="16 hex"):
        store.revoke("../x")


def test_a_group_readable_store_is_refused(store):
    make(store)
    os.chmod(store.dir, 0o750)  # noqa: S103 - the refused case
    with pytest.raises(ConfigError, match="group/others"):
        store.list()


def test_the_ledger_is_append_only_jsonl(store):
    with store.locked():
        store.record({"event": "enrollment", "agent": "a"})
        store.record({"event": "revoked", "agent": "a"})
    (store.dir / invites.LEDGER_FILE).open("a").write("not json\n")
    assert [e["event"] for e in store.ledger()] == ["enrollment", "revoked"]
    assert json.loads((store.dir / invites.LEDGER_FILE).read_text().splitlines()[0])["agent"] == "a"


@pytest.mark.parametrize(
    "value, seconds", [("90s", 90), ("30m", 1800), ("1h", 3600), ("24h", 86400), ("1d", 86400)]
)
def test_parse_ttl(value, seconds):
    assert invites.parse_ttl(value) == seconds


@pytest.mark.parametrize("value", ["0", "59s", "25h", "2d", "1w", "-1h", "1h ", "h"])
def test_parse_ttl_refuses(value):
    if value == "1h ":
        assert invites.parse_ttl(value) == 3600  # surrounding spaces are fine
        return
    with pytest.raises(ConfigError):
        invites.parse_ttl(value)


def test_token_round_trip_and_strict_parse(store):
    token, _ = make(store)
    text = token.encode()
    assert invites.Token.parse(text) == token
    assert invites.Token.parse(f"  {text}\n") == token
    for bad in (text + "x", text[:-1], "x" + text, text.replace("worker", "admin"), text.upper()):
        with pytest.raises(ConfigError):
            invites.Token.parse(bad)


def test_fingerprint_forms():
    hexa = "ab" * 32
    for form in (hexa, hexa.upper(), FP, "SHA256:" + FP, "sha256:" + hexa):
        assert invites.normalize_fingerprint(form) == hexa
    for bad in ("ab" * 31, "zz" * 32, ""):
        with pytest.raises(ConfigError):
            invites.normalize_fingerprint(bad)
