"""Onboarding bundles: one file per agent, verified and installed with correct modes. All material
is generated at test time."""

import hashlib
import io
import json
import os
import secrets
import tarfile
import tomllib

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
        ("hardlink instead of a file", "not a small regular file"),
        ("device instead of a file", "not a small regular file"),
        ("oversize entry", "not a small regular file"),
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
        if case == "hardlink instead of a file" and info.name == "ca.pem":
            link = tarfile.TarInfo("ca.pem")
            link.type = tarfile.LNKTYPE
            link.linkname = "credentials.toml"
            return [(link, b"")]
        if case == "device instead of a file" and info.name == "ca.pem":
            dev = tarfile.TarInfo("ca.pem")
            dev.type = tarfile.CHRTYPE
            dev.devmajor, dev.devminor = 1, 3
            return [(dev, b"")]
        if case == "oversize entry" and info.name == "README.txt":
            return [(info, b"x" * (bundle.MAX_MEMBER_BYTES + 1))]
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


def test_a_planted_temp_symlink_cannot_redirect_the_private_key(tmp_path, hub):
    """L3: install writes through a fresh O_EXCL|O_NOFOLLOW temp file, never through a planted link."""
    found, _ = bundle.read(bundle.create("codex", SERVER, hub, output=tmp_path / "a.tar"))
    dest = tmp_path / "cfg"
    dest.mkdir(mode=0o700)
    outside = tmp_path / "stolen.pem"
    for name in (".codex-key.pem.tmp", ".codex-credentials.toml.tmp"):
        (dest / name).symlink_to(outside)  # the old fixed temp names
    bundle.install(found, dest)
    assert not outside.exists()
    assert (dest / "codex-key.pem").stat().st_mode & 0o777 == 0o600
    assert not [p for p in dest.iterdir() if p.name.endswith(".tmp") and not p.is_symlink()]


def test_a_symlinked_destination_is_refused(tmp_path, hub):
    found, _ = bundle.read(bundle.create("codex", SERVER, hub, output=tmp_path / "a.tar"))
    dest = tmp_path / "cfg"
    dest.mkdir(mode=0o700)
    (dest / "codex-key.pem").symlink_to(tmp_path / "elsewhere.pem")
    with pytest.raises(ConfigError, match="not a regular file"):
        bundle.install(found, dest, force=True)
    assert not (tmp_path / "elsewhere.pem").exists()


def test_an_existing_shared_directory_is_refused_never_chmod_ed(tmp_path, hub, monkeypatch):
    """--config ~/cpeer.toml must not chmod $HOME: an existing group/other-accessible directory is
    refused with a hint, and left exactly as it was."""
    found, _ = bundle.read(bundle.create("codex", SERVER, hub, output=tmp_path / "a.tar"))
    home = tmp_path / "home"
    home.mkdir()
    os.chmod(home, 0o755)  # noqa: S103 - a typical home directory
    with pytest.raises(ConfigError, match="accessible by group/others"):
        bundle.install(found, home)
    assert home.stat().st_mode & 0o777 == 0o755 and list(home.iterdir()) == []
    capsys_rc = cli.main(
        ["--config", str(home / "cpeer.toml"), "init", "--bundle", str(tmp_path / "a.tar"), "--no-connect"]
    )
    assert capsys_rc == 1 and home.stat().st_mode & 0o777 == 0o755


def test_a_directory_created_by_install_is_private_and_must_be_yours(tmp_path, hub, monkeypatch):
    found, _ = bundle.read(bundle.create("codex", SERVER, hub, output=tmp_path / "a.tar"))
    old = os.umask(0o022)
    try:
        notes = []
        bundle.install(found, tmp_path / "new" / "cfg", report=notes)
    finally:
        os.umask(old)
    assert (tmp_path / "new" / "cfg").stat().st_mode & 0o777 == 0o700 and any("created" in n for n in notes)
    monkeypatch.setattr(os, "geteuid", lambda: os.stat(tmp_path / "new" / "cfg").st_uid + 4242)
    with pytest.raises(ConfigError, match="not owned by you"):
        bundle.install(found, tmp_path / "new" / "cfg")


def test_file_system_errors_are_one_line_cli_errors(tmp_path, hub, capsys, monkeypatch):
    out = bundle.create("codex", SERVER, hub, output=tmp_path / "a.tar")

    def full(*a, **kw):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(bundle, "_write_private", full)
    rc = cli.main(
        ["--config", str(tmp_path / "cfg" / "config.toml"), "init", "--bundle", str(out), "--no-connect"]
    )
    err = capsys.readouterr().err
    assert (
        rc == 1 and "cannot install the bundle" in err and "No space left" in err and "Traceback" not in err
    )


def test_values_for_out_of_band_comparison(tmp_path, hub, capsys, monkeypatch):
    """M1: the manifest is not a signature. The operator reads the bundle's sha256 and the CA
    fingerprint to the agent's owner; init shows the same values and the pinned identities, and
    --bundle-sha256 refuses a swapped bundle."""
    monkeypatch.chdir(tmp_path)
    assert cli.main(["admin", "bundle", "codex", "--server", SERVER, "--hub-dir", str(hub)]) == 0
    printed = capsys.readouterr().out
    digest = hashlib.sha256((tmp_path / "codex.cpeer-bundle.tar").read_bytes()).hexdigest()
    ca_fp = bundle.ca_fingerprint((hub / "tls" / "ca.pem").read_bytes())
    assert digest in printed and ca_fp in printed and f"--bundle-sha256 {digest}" in printed

    # A swapped bundle: same agent, an extra pin and recomputed manifest digests.
    evil_hub = make_hub(tmp_path / "evil", agents=("codex", "mallory"))
    swapped = bundle.create("codex", SERVER, evil_hub, output=tmp_path / "swapped.tar")
    cfg = str(tmp_path / "peer" / "config.toml")
    assert cli.main(["--config", cfg, "init", "--bundle", str(swapped), "--bundle-sha256", digest]) == 1
    out = capsys.readouterr()
    assert "does not match --bundle-sha256" in out.err and "pinned identities: codex, mallory" in out.out
    assert not (tmp_path / "peer").exists()

    rc = cli.main(
        [
            "--config",
            cfg,
            "init",
            "--bundle",
            "codex.cpeer-bundle.tar",
            "--bundle-sha256",
            digest,
            "--no-connect",
        ]
    )
    out = capsys.readouterr()
    assert rc == 0 and "matches --bundle-sha256" in out.out and ca_fp in out.out
    rc = cli.main(
        [
            "--config",
            str(tmp_path / "p2" / "config.toml"),
            "init",
            "--bundle",
            "codex.cpeer-bundle.tar",
            "--no-connect",
        ]
    )
    assert rc == 0 and "second channel" in capsys.readouterr().err


def test_the_checked_digest_is_the_digest_of_the_installed_bytes(tmp_path, hub, capsys, monkeypatch):
    """B1: swapping the file after it was parsed must not pass --bundle-sha256 with the good
    file's digest while the evil content gets installed. The digest comes from the parsed bytes."""
    good = bundle.create("codex", SERVER, hub, output=tmp_path / "good.tar")
    good_digest = hashlib.sha256(good.read_bytes()).hexdigest()
    evil = bundle.create(
        "codex",
        SERVER,
        make_hub(tmp_path / "evil", agents=("codex", "mallory")),
        output=tmp_path / "evil.tar",
    )
    target = tmp_path / "bundle.tar"
    target.write_bytes(evil.read_bytes())
    target.chmod(0o600)
    real_read = bundle.read

    def read_then_swap(path):
        result = real_read(path)
        target.write_bytes(good.read_bytes())  # a later re-read of the path would now see the good file
        return result

    monkeypatch.setattr(bundle, "read", read_then_swap)
    cfg = tmp_path / "peer" / "config.toml"
    rc = cli.main(
        [
            "--config",
            str(cfg),
            "init",
            "--bundle",
            str(target),
            "--bundle-sha256",
            good_digest,
            "--no-connect",
        ]
    )
    out = capsys.readouterr()
    assert rc == 1 and "does not match --bundle-sha256" in out.err
    assert not (tmp_path / "peer").exists()


def test_admin_bundle_prints_the_digest_of_the_bytes_written(tmp_path, hub, capsys, monkeypatch):
    created = bundle.create_bundle("codex", SERVER, hub, output=tmp_path / "x.tar")
    assert created.sha256 == hashlib.sha256(created.path.read_bytes()).hexdigest()
    found, _ = bundle.read(created.path)
    assert (
        created.ca_fingerprint == bundle.ca_fingerprint(found.files["ca.pem"])
        and found.sha256 == created.sha256
    )


def add_observer(hub, name="tiamos", ca=None, signing_key=False):
    """observers/NAME.toml as gen-auth.sh --observer writes it, plus a client certificate."""
    (hub / "observers").mkdir(exist_ok=True)
    password = secrets.token_urlsafe(24)  # throwaway
    text = f'user = "{name}"\npassword = "{password}"\n'
    if signing_key:
        text += f'signing_key = "{signing.Signer.generate(name)[1]}"\n'
    write(hub / "observers" / f"{name}.toml", text.encode(), 0o600)
    if ca is not None:
        cert, key = ca.issue(name)
        write(hub / "pki" / "clients" / f"{name}-cert.pem", cert)
        write(hub / "pki" / "clients" / f"{name}-key.pem", key, 0o600)


@pytest.fixture
def observer_hub(tmp_path):
    ca = CA()
    hub = make_hub(tmp_path / "hub", ca=ca)
    add_observer(hub, ca=ca)
    return hub


def test_observer_bundle_installs_a_read_only_identity(tmp_path, observer_hub, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    args = ["admin", "bundle", "tiamos", "--observer", "--server", SERVER, "--hub-dir", str(observer_hub)]
    assert cli.main(args) == 0
    with tarfile.open(tmp_path / "tiamos.cpeer-bundle.tar") as tar:
        manifest = json.loads(tar.extractfile("manifest.json").read())
        readme = tar.extractfile("README.txt").read().decode()
    assert manifest["role"] == "observer" and manifest["agent"] == "tiamos"
    assert "read-only" in readme and "signing key" not in readme
    cfg_path = tmp_path / "peer" / "config.toml"
    rc = cli.main(["--config", str(cfg_path), "init", "--bundle", "tiamos.cpeer-bundle.tar", "--no-connect"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "observer, read-only" in out
    cfg = config.load(cfg_path)
    assert (cfg.agent, cfg.role, cfg.observer) == ("tiamos", "observer", True)
    assert 'role = "observer"' in cfg_path.read_text()
    # Pinned: the agents it verifies, never itself.
    assert sorted(tomllib.loads((tmp_path / "peer" / "trusted_keys.toml").read_text())) == ["claude", "codex"]


def test_agent_bundles_carry_no_role_and_replace_an_observer_setup(tmp_path, observer_hub):
    cfg_path = tmp_path / "peer" / "config.toml"
    obs = bundle.create("tiamos", SERVER, observer_hub, output=tmp_path / "obs.tar", observer=True)
    assert cli.main(["--config", str(cfg_path), "init", "--bundle", str(obs), "--no-connect"]) == 0
    agent = bundle.create("codex", SERVER, observer_hub, output=tmp_path / "agent.tar")
    with tarfile.open(agent) as tar:
        assert "role" not in json.loads(tar.extractfile("manifest.json").read())
    assert cli.main(["--config", str(cfg_path), "init", "--bundle", str(agent), "--no-connect"]) == 0
    cfg = config.load(cfg_path)
    assert (cfg.agent, cfg.role) == ("codex", None)  # no stale role from the earlier bundle


def test_observer_bundle_refuses_inconsistent_material(tmp_path, observer_hub):
    with pytest.raises(ConfigError, match="no signing_key"):  # an agent bundle of an observer
        bundle.create(
            "tiamos",
            SERVER,
            observer_hub,
            output=tmp_path / "a.tar",
            credentials=observer_hub / "observers" / "tiamos.toml",
        )
    with pytest.raises(ConfigError, match="must not hold a signing_key"):  # an observer bundle of an agent
        bundle.create(
            "codex",
            SERVER,
            observer_hub,
            output=tmp_path / "b.tar",
            observer=True,
            credentials=observer_hub / "secrets" / "codex.toml",
        )
    add_observer(observer_hub, "keyed", signing_key=True)
    with pytest.raises(ConfigError, match="must not hold a signing_key"):
        bundle.create("keyed", SERVER, observer_hub, output=tmp_path / "c.tar", observer=True, tls=False)
    add_observer(observer_hub, "pinned")
    trusted = tomllib.loads((observer_hub / "trusted_keys.toml").read_text())
    signing.write_trusted_keys(
        observer_hub / "trusted_keys.toml",
        {**trusted, "pinned": signing.Signer.generate("pinned")[0].public_key_line()},
    )
    with pytest.raises(ConfigError, match="pins a key for observer 'pinned'"):
        bundle.create("pinned", SERVER, observer_hub, output=tmp_path / "d.tar", observer=True, tls=False)


@pytest.mark.parametrize("role", ["admin", "", 1])
def test_a_bundle_with_an_unknown_role_is_refused(tmp_path, observer_hub, role):
    out = bundle.create("tiamos", SERVER, observer_hub, output=tmp_path / "obs.tar", observer=True)
    with tarfile.open(out) as tar:
        members = {m.name: tar.extractfile(m).read() for m in tar}
    manifest = json.loads(members["manifest.json"])
    manifest["role"] = role
    members["manifest.json"] = json.dumps(manifest).encode()
    forged = tmp_path / "forged.tar"
    with tarfile.open(forged, "w") as tar:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    with pytest.raises(ConfigError, match="unknown role"):
        bundle.read(forged)


def test_dropping_the_role_from_an_observer_bundle_does_not_make_an_agent(tmp_path, observer_hub):
    """Without role the bundle is read as an agent's, which needs a signing key: refused."""
    out = bundle.create("tiamos", SERVER, observer_hub, output=tmp_path / "obs.tar", observer=True)
    with tarfile.open(out) as tar:
        members = {m.name: tar.extractfile(m).read() for m in tar}
    manifest = json.loads(members["manifest.json"])
    del manifest["role"]
    members["manifest.json"] = json.dumps(manifest).encode()
    forged = tmp_path / "forged.tar"
    with tarfile.open(forged, "w") as tar:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    with pytest.raises(ConfigError, match="no signing_key"):
        bundle.read(forged)
