"""Onboarding bundles: one file per agent, verified and installed with correct modes. All material
is generated at test time."""

import io
import json
import os
import secrets
import tarfile

import pytest

from context_peer import bundle, cli, config, signing
from context_peer.errors import ConfigError

from .pki import CA, write

SERVER = "tls://192.0.2.10:4222"


def make_hub(base, agents=("codex", "claude"), ca=None):
    """A hub directory shaped like gen-auth.sh plus gen-tls.sh output, with throwaway material."""
    ca = ca or CA()
    (base / "secrets").mkdir(parents=True)
    (base / "tls").mkdir()
    (base / "pki" / "clients").mkdir(parents=True)
    pinned = {}
    for a in agents:
        signer, seed = signing.Signer.generate(a)
        pinned[a] = signer.public_key_line()
        password = secrets.token_urlsafe(24)  # throwaway
        write(
            base / "secrets" / f"{a}.toml",
            f'user = "{a}"\npassword = "{password}"\nsigning_key = "{seed}"\n'.encode(),
            0o600,
        )
        cert, key = ca.issue(a)
        write(base / "pki" / "clients" / f"{a}-cert.pem", cert)
        write(base / "pki" / "clients" / f"{a}-key.pem", key, 0o600)
    signing.write_trusted_keys(base / "trusted_keys.toml", pinned)
    write(base / "tls" / "ca.pem", ca.pem)
    return base


@pytest.fixture
def hub(tmp_path):
    return make_hub(tmp_path / "hub")


def test_bundle_round_trip_installs_every_file_with_its_mode(tmp_path, hub):
    out = bundle.create("codex", SERVER, hub, output=tmp_path / "codex.tar", project="ai-sdlc")
    assert out.stat().st_mode & 0o777 == 0o600
    with tarfile.open(out) as tar:
        names = set(tar.getnames())
        readme = tar.extractfile("README.txt").read().decode()
    assert names == {
        "manifest.json",
        "README.txt",
        "credentials.toml",
        "trusted_keys.toml",
        "ca.pem",
        "client-cert.pem",
        "client-key.pem",
    }
    assert "cpeer init --bundle codex.tar" in readme
    found, warnings = bundle.read(out)
    assert warnings == [] and (found.agent, found.server, found.project, found.tls) == (
        "codex",
        SERVER,
        "ai-sdlc",
        True,
    )
    dest = tmp_path / "home" / ".config" / "context-peer"
    settings = bundle.install(found, dest)
    modes = {p.name: p.stat().st_mode & 0o777 for p in dest.iterdir()}
    assert modes == {
        "codex-credentials.toml": 0o600,
        "codex-key.pem": 0o600,
        "codex-cert.pem": 0o644,
        "ca.pem": 0o644,
        "trusted_keys.toml": 0o644,
    }
    assert dest.stat().st_mode & 0o777 == 0o700
    assert (dest / "codex-credentials.toml").read_bytes() == (hub / "secrets" / "codex.toml").read_bytes()
    assert settings["tls_cert"] == str(dest / "codex-cert.pem") and settings["project"] == "ai-sdlc"


def test_bundle_is_never_overwritten(tmp_path, hub):
    out = bundle.create("codex", SERVER, hub, output=tmp_path / "codex.tar")
    with pytest.raises(ConfigError, match="already exists"):
        bundle.create("codex", SERVER, hub, output=out)


def test_bundle_with_tls_needs_a_tls_url(tmp_path, hub):
    with pytest.raises(ConfigError, match="tls://"):
        bundle.create("codex", "nats://192.0.2.10:4222", hub, output=tmp_path / "x.tar")
    out = bundle.create("codex", "nats://192.0.2.10:4222", hub, output=tmp_path / "plain.tar", tls=False)
    found, _ = bundle.read(out)
    assert not found.tls


def test_bundle_refuses_inconsistent_material(tmp_path, hub):
    # A client certificate from another CA.
    cert, key = CA().issue("codex")
    write(hub / "pki" / "clients" / "codex-cert.pem", cert)
    write(hub / "pki" / "clients" / "codex-key.pem", key, 0o600)
    with pytest.raises(ConfigError, match="not issued by the bundled CA"):
        bundle.create("codex", SERVER, hub, output=tmp_path / "a.tar")
    # Another agent's certificate.
    ca_hub = make_hub(tmp_path / "hub2")
    (ca_hub / "pki" / "clients" / "claude-cert.pem").replace(ca_hub / "pki" / "clients" / "codex-cert.pem")
    (ca_hub / "pki" / "clients" / "claude-key.pem").replace(ca_hub / "pki" / "clients" / "codex-key.pem")
    with pytest.raises(ConfigError, match="not for 'codex'"):
        bundle.create("codex", SERVER, ca_hub, output=tmp_path / "b.tar")
    # Trusted keys that do not pin this agent's signing key.
    stale = make_hub(tmp_path / "hub3")
    signing.write_trusted_keys(
        stale / "trusted_keys.toml", {"codex": signing.Signer.generate("codex")[0].public_key_line()}
    )
    with pytest.raises(ConfigError, match="does not pin the signing key"):
        bundle.create("codex", SERVER, stale, output=tmp_path / "c.tar")
    # Credentials of a group-readable file are refused, as everywhere.
    os.chmod(stale / "secrets" / "claude.toml", 0o640)
    with pytest.raises(ConfigError, match="chmod 600"):
        bundle.create("claude", SERVER, stale, output=tmp_path / "d.tar")
    assert not any((tmp_path / n).exists() for n in ("a.tar", "b.tar", "c.tar", "d.tar"))


def test_bundle_refuses_an_expired_client_certificate(tmp_path):
    ca = CA()
    hub = make_hub(tmp_path / "hub", ca=ca)
    cert, key = ca.issue("codex", valid_from=-3 * 86400, valid_for=86400)
    write(hub / "pki" / "clients" / "codex-cert.pem", cert)
    write(hub / "pki" / "clients" / "codex-key.pem", key, 0o600)
    with pytest.raises(ConfigError, match="expired"):
        bundle.create("codex", SERVER, hub, output=tmp_path / "x.tar")


def _rewrite(src, dst, mutate):
    """Copy a bundle, letting mutate(name, data) -> list of (TarInfo, data) change its entries."""
    with tarfile.open(src) as tar:
        entries = [(m, tar.extractfile(m).read()) for m in tar.getmembers()]
    with tarfile.open(dst, "w") as out:
        for info, data in entries:
            for new_info, new_data in mutate(info, data):
                if new_info.isreg():
                    new_info.size = len(new_data)
                    out.addfile(new_info, io.BytesIO(new_data))
                else:
                    out.addfile(new_info)
    os.chmod(dst, 0o600)
    return dst


def _symlink(name, target):
    info = tarfile.TarInfo(name)
    info.type = tarfile.SYMTYPE
    info.linkname = target
    return info


@pytest.mark.parametrize(
    ("case", "error"),
    [
        ("tampered credentials", "does not match its digest"),
        ("path traversal entry", "unexpected entry"),
        ("absolute path entry", "unexpected entry"),
        ("symlink instead of a file", "not a small regular file"),
        ("duplicate entry", "unexpected entry"),
        ("missing key", "do not match the manifest"),
        ("foreign manifest", "not a context-peer bundle"),
    ],
)
def test_install_refuses_a_tampered_or_hostile_bundle(tmp_path, hub, case, error):
    good = bundle.create("codex", SERVER, hub, output=tmp_path / "good.tar")

    def mutate(info, data):
        if case == "tampered credentials" and info.name == "credentials.toml":
            return [(info, data.replace(b"user", b"user ", 1))]
        if case == "path traversal entry" and info.name == "README.txt":
            return [(info, data), (tarfile.TarInfo("../../.bashrc"), b"echo pwned\n")]
        if case == "absolute path entry" and info.name == "README.txt":
            return [(info, data), (tarfile.TarInfo("/tmp/x"), b"x")]
        if case == "symlink instead of a file" and info.name == "ca.pem":
            return [(_symlink("ca.pem", "/etc/passwd"), b"")]
        if case == "duplicate entry" and info.name == "ca.pem":
            return [(info, data), (info, data)]
        if case == "missing key" and info.name == "client-key.pem":
            return []
        if case == "foreign manifest" and info.name == "manifest.json":
            m = json.loads(data)
            m["format"] = "something-else"
            return [(info, json.dumps(m).encode())]
        return [(info, data)]

    bad = _rewrite(good, tmp_path / "bad.tar", mutate)
    with pytest.raises(ConfigError, match=error):
        bundle.read(bad)
    assert not (tmp_path.parent / ".bashrc").exists()


def test_install_refuses_to_replace_different_files_without_force(tmp_path, hub):
    found, _ = bundle.read(bundle.create("codex", SERVER, hub, output=tmp_path / "a.tar"))
    dest = tmp_path / "cfg"
    bundle.install(found, dest)
    bundle.install(found, dest)  # same content: idempotent
    other, _ = bundle.read(
        bundle.create("codex", SERVER, make_hub(tmp_path / "hub2"), output=tmp_path / "b.tar")
    )
    before = (dest / "codex-credentials.toml").read_bytes()
    with pytest.raises(ConfigError, match="--force"):
        bundle.install(other, dest)
    assert (dest / "codex-credentials.toml").read_bytes() == before  # nothing written on refusal
    bundle.install(other, dest, force=True)
    assert (dest / "codex-credentials.toml").read_bytes() != before


def test_group_readable_bundle_is_reported(tmp_path, hub):
    out = bundle.create("codex", SERVER, hub, output=tmp_path / "a.tar")
    os.chmod(out, 0o644)
    _, warnings = bundle.read(out)
    assert any("delete it" in w for w in warnings)


def test_cli_admin_bundle_and_init_bundle(tmp_path, hub, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert (
        cli.main(
            ["admin", "bundle", "codex", "--server", SERVER, "--hub-dir", str(hub), "--project", "ai-sdlc"]
        )
        == 0
    )
    out = capsys.readouterr().out
    assert "cpeer init --bundle codex.cpeer-bundle.tar" in out
    cfg_path = tmp_path / "peer" / "config.toml"
    rc = cli.main(["--config", str(cfg_path), "init", "--bundle", "codex.cpeer-bundle.tar", "--no-connect"])
    assert rc == 0
    cfg = config.load(cfg_path)
    assert (cfg.agent, cfg.server, cfg.project) == ("codex", SERVER, "ai-sdlc")
    assert cfg.tls_key == str(tmp_path / "peer" / "codex-key.pem")
    assert cfg.trusted_keys == str(tmp_path / "peer" / "trusted_keys.toml")
    printed = capsys.readouterr()
    assert "password" not in printed.out + printed.err and "BEGIN" not in printed.out + printed.err
    # The bundle decides the identity: conflicting arguments are refused.
    rc = cli.main(
        ["--config", str(cfg_path), "init", "--bundle", "codex.cpeer-bundle.tar", "--agent", "claude"]
    )
    assert rc == 1 and "do not pass them" in capsys.readouterr().err


def test_a_huge_declared_pax_header_does_not_allocate_memory(tmp_path):
    """A 2 KB file whose PAX header claims 64 MiB must fail cheaply (bounded read, then BytesIO)."""
    import tracemalloc

    header = tarfile.TarInfo("././@PaxHeader")
    header.type = tarfile.XHDTYPE
    header.size = 64 * 1024 * 1024
    raw = header.tobuf(format=tarfile.USTAR_FORMAT) + b"\0" * 1024
    path = tmp_path / "evil.tar"
    path.write_bytes(raw)
    path.chmod(0o600)
    tracemalloc.start()
    try:
        with pytest.raises(ConfigError):
            bundle.read(path)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < 512 * 1024  # header-sized reads from a real file cost over 1 MiB even on 3.14
    big = tmp_path / "big.tar"
    big.write_bytes(b"\0" * (bundle.MAX_BUNDLE_BYTES + 1))
    with pytest.raises(ConfigError, match="larger than"):
        bundle.read(big)


def test_init_with_a_relative_config_path_stores_absolute_paths(tmp_path, hub, monkeypatch):
    monkeypatch.chdir(tmp_path)
    bundle.create("codex", SERVER, hub, output=tmp_path / "codex.tar")
    assert cli.main(["--config", "peer/config.toml", "init", "--bundle", "codex.tar", "--no-connect"]) == 0
    monkeypatch.chdir(hub)  # from elsewhere, the paths must still work
    cfg = config.load(tmp_path / "peer" / "config.toml")
    for value in (cfg.credentials, cfg.trusted_keys, cfg.tls_ca, cfg.tls_cert, cfg.tls_key):
        assert value.startswith("/") and os.path.exists(value)


def test_a_plain_bundle_replaces_an_earlier_tls_setup(tmp_path, hub, capsys):
    """The bundle defines the whole connection: stale TLS paths from the old config must go."""
    cfg_path = tmp_path / "peer" / "config.toml"
    tls_bundle = bundle.create("codex", SERVER, hub, output=tmp_path / "tls.tar")
    assert cli.main(["--config", str(cfg_path), "init", "--bundle", str(tls_bundle), "--no-connect"]) == 0
    plain = bundle.create("codex", "nats://192.0.2.10:4222", hub, output=tmp_path / "plain.tar", tls=False)
    assert cli.main(["--config", str(cfg_path), "init", "--bundle", str(plain), "--no-connect"]) == 0
    cfg = config.load(cfg_path)
    assert cfg.server == "nats://192.0.2.10:4222"
    assert (cfg.tls_ca, cfg.tls_cert, cfg.tls_key) == (None, None, None)


def test_an_invalid_effective_config_writes_no_files(tmp_path, hub, capsys):
    """Validation runs before any file is replaced."""
    cfg_path = tmp_path / "peer" / "config.toml"
    out = bundle.create("codex", SERVER, hub, output=tmp_path / "a.tar")
    rc = cli.main(
        ["--config", str(cfg_path), "init", "--bundle", str(out), "--server", "nats://192.0.2.10:4222"]
    )
    assert rc == 1 and "must use tls://" in capsys.readouterr().err
    assert not (tmp_path / "peer").exists()
