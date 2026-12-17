import json

import pytest

from context_peer import envelope
from context_peer.errors import ValidationError


def make(**over):
    base = dict(
        sender="claude",
        to="codex",
        project="ai-sdlc",
        thread="ai-sdlc-1405",
        type="claim",
        body="I take this issue",
        refs=["https://github.com/os-santiago/context-peer/issues/1"],
    )
    base.update(over)
    return envelope.build(**base)


def test_build_valid_envelope_has_all_fields():
    env = make()
    assert set(env) == {"id", "ts", "from", "to", "project", "thread", "type", "body", "refs", "reply_to"}
    assert env["reply_to"] is None
    assert env["ts"].endswith("Z")


def test_schema_is_valid_draft_2020_12():
    from jsonschema import Draft202012Validator

    Draft202012Validator.check_schema(envelope.schema())


@pytest.mark.parametrize("message_type", envelope.MESSAGE_TYPES)
def test_every_declared_type_is_accepted(message_type):
    assert make(type=message_type)["type"] == message_type


def test_schema_enum_matches_python_constant():
    assert tuple(envelope.schema()["properties"]["type"]["enum"]) == envelope.MESSAGE_TYPES


def test_broadcast_recipient_is_accepted():
    assert make(to="*")["to"] == "*"


@pytest.mark.parametrize(
    "over",
    [
        {"type": "approve"},
        {"to": "Codex"},
        {"to": "**"},
        {"sender": "bad agent"},
        {"thread": "has.dot"},
        {"project": "has space"},
        {"body": ""},
        {"body": "x" * 4001},
        {"refs": ["x"] * 21},
        {"refs": [""]},
        {"reply_to": "not-a-uuid"},
    ],
)
def test_invalid_fields_are_rejected(over):
    with pytest.raises(ValidationError):
        make(**over)


def test_reply_to_accepts_uuid():
    first = make()
    assert make(reply_to=first["id"])["reply_to"] == first["id"]


def test_additional_properties_rejected():
    env = make()
    env["extra"] = 1
    with pytest.raises(ValidationError, match="additionalProperties"):
        envelope.validate(env)


def test_missing_property_rejected():
    env = make()
    del env["refs"]
    with pytest.raises(ValidationError, match="refs"):
        envelope.validate(env)


def test_decode_round_trip_and_subject_check():
    env = make()
    data = envelope.encode(env)
    assert envelope.decode(data, "cpeer.msg.ai-sdlc.ai-sdlc-1405.claude") == env
    with pytest.raises(ValidationError, match="does not match its subject"):
        envelope.decode(data, "cpeer.msg.ai-sdlc.other.claude")


def test_decode_rejects_sender_that_differs_from_subject():
    data = envelope.encode(make())  # from = claude
    with pytest.raises(ValidationError, match="impersonation"):
        envelope.decode(data, "cpeer.msg.ai-sdlc.ai-sdlc-1405.codex")


def test_decode_rejects_garbage_and_invalid_json_objects():
    with pytest.raises(ValidationError, match="not valid UTF-8 JSON"):
        envelope.decode(b"{not json")
    with pytest.raises(ValidationError):
        envelope.decode(json.dumps({"id": "x"}).encode())


def test_subject_rejects_wildcards_and_carries_sender_and_recipient():
    for bad in (("proj", ">", "claude", "codex"), ("proj", "t", "*", "codex"), ("proj", "t", "claude", ">")):
        with pytest.raises(ValidationError):
            envelope.subject(*bad)
    with pytest.raises(ValidationError):
        envelope.subject("proj", "t", "claude", envelope.BROADCAST_TOKEN)  # '_all' is not an agent id
    assert envelope.subject("proj", "t-1", "claude", "codex") == "cpeer.msg.proj.t-1.claude.codex"
    assert envelope.subject("proj", "t-1", "claude", "*") == "cpeer.msg.proj.t-1.claude._all"
    assert envelope.legacy_subject("proj", "t-1", "claude") == "cpeer.msg.proj.t-1.claude"
    assert envelope.thread_filter("proj", "t-1") == "cpeer.msg.proj.t-1.>"  # both formats


def test_inbox_filters_select_own_and_broadcast_subjects_only():
    assert envelope.inbox_filters("codex") == ["cpeer.msg.*.*.*.codex", "cpeer.msg.*.*.*._all"]
    assert envelope.legacy_filter() == "cpeer.msg.*.*.*"


def test_decode_checks_the_recipient_token():
    env = make()  # claude -> codex
    data = envelope.encode(env)
    assert envelope.decode(data, "cpeer.msg.ai-sdlc.ai-sdlc-1405.claude.codex") == env
    assert envelope.decode(data, "cpeer.msg.ai-sdlc.ai-sdlc-1405.claude") == env  # format 1 still read
    for subject in (
        "cpeer.msg.ai-sdlc.ai-sdlc-1405.claude.antigravity",  # addressed to codex, filed for another
        "cpeer.msg.ai-sdlc.ai-sdlc-1405.claude._all",
        "cpeer.msg.ai-sdlc.ai-sdlc-1405.claude.codex.extra",
        "cpeer.msg.ai-sdlc.ai-sdlc-1405.codex.claude",
    ):
        with pytest.raises(ValidationError, match="does not match its subject"):
            envelope.decode(data, subject)
    broadcast = make(to="*")
    data = envelope.encode(broadcast)
    assert envelope.decode(data, "cpeer.msg.ai-sdlc.ai-sdlc-1405.claude._all") == broadcast
    with pytest.raises(ValidationError):
        envelope.decode(data, "cpeer.msg.ai-sdlc.ai-sdlc-1405.claude.codex")


@pytest.mark.parametrize(
    "over",
    [
        {"to": "codex\n"},  # '$' in Python regex matches before a trailing newline
        {"sender": "claude\n"},
        {"thread": "t\n"},
        {"body": "hello \x1b[31mred"},
        {"body": "line\rcarriage return"},
        {"body": "bidi \u202eoverride"},
        {"refs": ["https://example.org\n[spoofed] human"]},
        {"refs": ["tab\tin ref"]},
    ],
)
def test_control_characters_and_trailing_newlines_rejected(over):
    with pytest.raises(ValidationError):
        make(**over)


def test_body_may_contain_tabs_and_newlines():
    assert make(body="line 1\n\tline 2")["body"] == "line 1\n\tline 2"


def test_decoded_envelope_with_control_characters_is_rejected():
    env = make()
    env["refs"] = ["ok\nnot ok"]
    with pytest.raises(ValidationError):
        envelope.decode(json.dumps(env).encode())


@pytest.mark.parametrize(
    "raw",
    [
        b'{"body": "\\ud800"}',  # lone high surrogate escape: valid JSON, not encodable text
        b'{"body": "\\udfff tail"}',
        b'{"\\ud83d": 1}',  # in a key
        b'{"body": "\xed\xa0\x80"}',  # surrogate encoded as raw bytes: invalid UTF-8
        b'{"body": "\xff"}',
        b"[" * 100_000,  # nesting deep enough to hit the recursion limit
    ],
)
def test_loads_strict_refuses_surrogates_invalid_utf8_and_deep_nesting(raw):
    with pytest.raises(ValidationError, match="not valid UTF-8 JSON"):
        envelope.loads_strict(raw)
    with pytest.raises(ValidationError):
        envelope.decode(raw)


def test_loads_strict_accepts_valid_astral_characters():
    assert envelope.loads_strict(b'{"body": "\\ud83d\\ude00 ok"}') == {"body": "\U0001f600 ok"}


def test_impossible_calendar_dates_are_invalid():
    env = envelope.build(sender="claude", to="codex", project="p", thread="t", type="note", body="x")
    for ts in ("2026-02-30T00:00:00Z", "2026-13-01T00:00:00Z", "2026-01-01T25:00:00Z"):
        with pytest.raises(ValidationError, match="calendar"):
            envelope.validate(dict(env, ts=ts))


def test_validation_errors_never_echo_values():
    """CWE-209: a long body holding a (fake) secret is refused without repeating it."""
    secret = "pass" + "word=" + "Zq9" * 20
    for body in ("x" * 4001 + secret, secret + "\x1b[31m"):
        with pytest.raises(ValidationError) as exc:
            envelope.build(sender="claude", to="codex", project="p", thread="t", type="note", body=body)
        assert secret not in str(exc.value) and "Zq9" not in str(exc.value)
    for bad in ("tok-" + "Zq9" * 5 + ".x", "Zq9Zq9Zq9\n"):
        with pytest.raises(ValidationError) as exc:
            envelope.check_token(bad, "project")
        assert "Zq9" not in str(exc.value)


# -- verdict (review-result only) ------------------------------------------------


@pytest.mark.parametrize("verdict", envelope.VERDICTS)
def test_review_result_may_carry_a_verdict(verdict):
    env = make(type="review-result", verdict=verdict)
    assert env["verdict"] == verdict
    assert envelope.decode(envelope.encode(env))["verdict"] == verdict


def test_verdict_is_left_out_when_not_given():
    assert "verdict" not in make(type="review-result")


def test_schema_verdict_enum_matches_python_constant():
    assert tuple(envelope.schema()["properties"]["verdict"]["enum"]) == envelope.VERDICTS


@pytest.mark.parametrize("message_type", [t for t in envelope.MESSAGE_TYPES if t != "review-result"])
def test_verdict_is_refused_on_every_other_type(message_type):
    with pytest.raises(ValidationError, match="only allowed on review-result"):
        make(type=message_type, verdict="approve")
    env = make(type=message_type)
    env["verdict"] = "approve"
    # The schema refuses it on its own (for other implementations), not only the Python check.
    assert [e.validator for e in envelope._validator().iter_errors(env)] == ["const"]
    with pytest.raises(ValidationError):
        envelope.validate(env)


@pytest.mark.parametrize("bad", ["approved", "APPROVE", "", None, 1, ["approve"]])
def test_unknown_verdicts_are_refused(bad):
    env = make(type="review-result")
    env["verdict"] = bad
    with pytest.raises(ValidationError):
        envelope.validate(env)
    if isinstance(bad, str):
        with pytest.raises(ValidationError, match="invalid verdict"):
            make(type="review-result", verdict=bad)


def test_an_old_reader_rejects_a_verdict_and_keeps_reading():
    """Backward compatibility: a reader built before the field (schema without 'verdict', and
    additionalProperties false) refuses such an envelope with a ValidationError, the error every
    reader already turns into a counted rejection, and still accepts envelopes without one."""
    from jsonschema import Draft202012Validator

    old = json.loads(json.dumps(envelope.schema()))
    del old["properties"]["verdict"]
    del old["allOf"]
    old_reader = Draft202012Validator(old)
    plain, with_verdict = make(type="review-result"), make(type="review-result", verdict="approve")
    assert old_reader.is_valid(plain)
    assert not old_reader.is_valid(with_verdict)
    assert [e.validator for e in old_reader.iter_errors(with_verdict)] == ["additionalProperties"]
