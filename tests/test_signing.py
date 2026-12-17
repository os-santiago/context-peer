import os

import pytest

from context_peer import signing
from context_peer.errors import ConfigError


def make_store(tmp_path, lines):
    path = tmp_path / "trusted_keys.toml"
    signing.write_trusted_keys(path, lines)
    return path, signing.TrustStore(str(path))


ENV = {"id": "00000000-0000-4000-8000-000000000001", "from": "claude", "to": "codex", "body": "approved"}


def test_canonical_is_sorted_and_compact():
    assert (
        signing.canonical({"b": 1, "a": [1, {"d": 2, "c": "é"}]})
        == '{"a":[1,{"c":"é","d":2}],"b":1}'.encode()
    )


def test_message_signature_binds_envelope_and_subject(tmp_path):
    claude, _ = signing.Signer.generate("claude")
    _, store = make_store(tmp_path, {"claude": claude.public_key_line()})
    subj = "cpeer.msg.p.t.claude"
    sig = claude.sign(signing.message_payload(subj, ENV))
    assert store.verify("claude", signing.message_payload(subj, {**ENV, "sig": sig}), sig)
    assert not store.verify("claude", signing.message_payload("cpeer.msg.p.other.claude", ENV), sig)
    assert not store.verify("claude", signing.message_payload(subj, {**ENV, "body": "rejected"}), sig)
    assert not store.verify("codex", signing.message_payload(subj, ENV), sig)  # unknown signer
    for bad in (None, 7, "", "not base64!", sig[:-4] + "AAA="):
        assert not store.verify("claude", signing.message_payload(subj, ENV), bad)


def test_doc_signature_binds_bucket_key_author_ts_and_content(tmp_path):
    human, _ = signing.Signer.generate("human")
    _, store = make_store(tmp_path, {"human": human.public_key_line()})
    args = ("CPEER_CTX", "p.context", "human", "2026-12-17T00:00:00Z", "Goal")
    sig = human.sign(signing.doc_payload(*args))
    assert store.verify("human", signing.doc_payload(*args), sig)
    for i, other in enumerate(("CPEER_LOG", "q.context", "claude", "2026-12-18T00:00:00Z", "Other")):
        changed = list(args)
        changed[i] = other
        assert not store.verify("human", signing.doc_payload(*changed), sig), i


def test_a_different_key_for_the_same_identity_is_rejected(tmp_path):
    real, _ = signing.Signer.generate("human")
    impostor, _ = signing.Signer.generate("human")
    _, store = make_store(tmp_path, {"human": real.public_key_line()})
    payload = signing.doc_payload("CPEER_CTX", "p.context", "human", "2026-12-17T00:00:00Z", "x")
    assert not store.verify("human", payload, impostor.sign(payload))


def test_seed_round_trip(tmp_path):
    signer, seed = signing.Signer.generate("codex")
    again = signing.Signer.from_seed("codex", seed)
    assert again.public_key_line() == signer.public_key_line()
    with pytest.raises(ConfigError):
        signing.Signer.from_seed("codex", "too-short")


def test_trust_store_refuses_writable_or_invalid_files(tmp_path):
    claude, _ = signing.Signer.generate("claude")
    path, store = make_store(tmp_path, {"claude": claude.public_key_line()})
    assert store.identities() == {"claude"}
    os.chmod(path, 0o666)  # noqa: S103 - the test checks that a writable file is refused
    with pytest.raises(ConfigError, match="writable"):
        store.identities()
    os.chmod(path, 0o644)
    path.write_text('claude = "rsa:AAAA"\n')
    with pytest.raises(ConfigError, match="invalid entry"):
        signing.TrustStore(str(path)).identities()
    with pytest.raises(ConfigError, match="not found"):
        signing.TrustStore(str(tmp_path / "missing.toml")).identities()
    with pytest.raises(ConfigError, match="no trusted keys"):
        signing.TrustStore(None).identities()


def test_trust_store_reloads_when_the_file_changes(tmp_path):
    claude, _ = signing.Signer.generate("claude")
    codex, _ = signing.Signer.generate("codex")
    path, store = make_store(tmp_path, {"claude": claude.public_key_line()})
    assert store.identities() == {"claude"}
    signing.write_trusted_keys(path, {"claude": claude.public_key_line(), "codex": codex.public_key_line()})
    os.utime(path, ns=(1, 1))  # make sure the mtime differs even on coarse clocks
    assert store.identities() == {"claude", "codex"}
