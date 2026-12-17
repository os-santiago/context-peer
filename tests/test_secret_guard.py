"""Secret guard tests. Every 'secret' here is fake and assembled at test time."""

import random
import string

import pytest

from context_peer import secret_guard
from context_peer.errors import SecretDetectedError

rng = random.Random(1234)


def rand(alphabet: str, n: int) -> str:
    return "".join(rng.choice(alphabet) for _ in range(n))


ALNUM = string.ascii_letters + string.digits
UPPER = string.ascii_uppercase + string.digits
B32 = string.ascii_uppercase + "234567"
B64URL = ALNUM + "-_"

POSITIVE = {
    "github-token": [
        "gh" + "p_" + rand(ALNUM, 36),
        "use gh" + "o_" + rand(ALNUM, 36) + " now",
        "gh" + "s_" + rand(ALNUM, 40),
    ],
    "github-fine-grained-pat": ["github" + "_pat_" + rand(ALNUM + "_", 60)],
    "aws-access-key-id": ["AK" + "IA" + rand(UPPER, 16)],
    "aws-secret-access-key": ["aws_secret_access_key = " + rand(ALNUM + "/+", 40)],
    "private-key-block": [
        "-----BEGIN " + "RSA PRIVATE KEY-----\nabc",
        "-----BEGIN " + "OPENSSH PRIVATE KEY-----",
        "-----BEGIN " + "PRIVATE KEY-----",
    ],
    "jwt": ["ey" + "J" + rand(B64URL, 20) + ".ey" + "J" + rand(B64URL, 30) + "." + rand(B64URL, 43)],
    "nats-nkey-seed": ["S" + "U" + rand(B32, 56)],
    "kubeconfig-client-key-data": ["    client-key" + "-data: " + rand(ALNUM, 40)],
    "secret-assignment": ["pass" + "word=" + rand(ALNUM, 12), "TOKEN = '" + rand(ALNUM, 10) + "'"],
    "secret-quoted-field": ['{"pass' + 'word": "' + rand(ALNUM, 10) + '"}'],
}


@pytest.mark.parametrize(
    ("rule", "text"), [(rule, text) for rule, texts in POSITIVE.items() for text in texts]
)
def test_detects_secret(rule, text):
    findings = secret_guard.scan(text)
    assert rule in {f.rule for f in findings}
    with pytest.raises(SecretDetectedError):
        secret_guard.ensure_clean(text)


@pytest.mark.parametrize(
    "text",
    [
        "Fixed the password reset flow in PR #12",
        "The token is stored in the cluster Secret named github-app; do not copy it",
        "See https://github.com/os-santiago/context-peer/pull/3 and commit 0323256",
        "ghp_short",
        "password: <redacted>",
        "## Evidencia\n- pytest: 42 passed\n",
        "eyJ alone is not a token",
    ],
)
def test_ordinary_text_passes(text):
    assert secret_guard.scan(text) == []
    secret_guard.ensure_clean(text)


def test_error_never_echoes_the_value_and_reports_line():
    value = "gh" + "p_" + rand(ALNUM, 36)
    with pytest.raises(SecretDetectedError) as exc:
        secret_guard.ensure_clean(f"line one\nline two {value}", "handoff")
    msg = str(exc.value)
    assert value not in msg
    assert "github-token (line 2)" in msg
    assert "handoff" in msg
