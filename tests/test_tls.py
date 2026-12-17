"""TLS client settings: tls:// is required with TLS material, certificates are checked locally
before connecting, and TLS failures are explained."""

import ssl

import pytest

from context_peer import cli, client, config, tlsinfo
from context_peer.errors import ConfigError

from .pki import CA, write


def test_tls_material_requires_a_tls_url(tmp_path):
    for over in ({"tls_ca": "/x/ca.pem"}, {"tls_cert": "/x/c.pem", "tls_key": "/x/k.pem"}):
        with pytest.raises(ConfigError, match="must use tls://"):
            config.load(tmp_path / "none.toml", {"server": "nats://hub:4222", **over})
        cfg = config.load(tmp_path / "none.toml", {"server": "tls://hub:4222", **over})
        assert cfg.server == "tls://hub:4222"


def test_tls_material_requires_a_tls_url_from_the_environment(tmp_path, monkeypatch):
    path = tmp_path / "c.toml"
    path.write_text('server = "tls://hub:4222"\ntls_ca = "/x/ca.pem"\n')
    monkeypatch.setenv("CPEER_SERVER", "nats://hub:4222")
    with pytest.raises(ConfigError, match="must use tls://"):
        config.load(path)


def test_client_certificate_and_key_go_together(tmp_path):
    with pytest.raises(ConfigError, match="go together"):
        config.load(tmp_path / "none.toml", {"server": "tls://hub:4222", "tls_cert": "/x/c.pem"})
    with pytest.raises(ConfigError, match="go together"):
        config.load(tmp_path / "none.toml", {"server": "tls://hub:4222", "tls_key": "/x/k.pem"})


@pytest.fixture
def material(tmp_path):
    ca = CA()
    cert, key = ca.issue("codex")
    return {
        "ca": ca,
        "tls_ca": write(tmp_path / "ca.pem", ca.pem),
        "tls_cert": write(tmp_path / "codex-cert.pem", cert),
        "tls_key": write(tmp_path / "codex-key.pem", key, 0o600),
    }


def test_valid_material_passes_and_builds_a_context(material):
    cfg = config.Config(server="tls://127.0.0.1:4222", **{k: v for k, v in material.items() if k != "ca"})
    ctx = client._build_tls(cfg)
    assert isinstance(ctx, ssl.SSLContext)
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname


def test_an_expired_client_certificate_is_refused_before_connecting(tmp_path, material):
    cert, key = material["ca"].issue("codex", valid_from=-3 * 86400, valid_for=86400)
    write(tmp_path / "old.pem", cert)
    with pytest.raises(ConfigError, match=r"client certificate .*\(CN=codex\) expired on .*renew"):
        tlsinfo.check_client_material(material["tls_ca"], str(tmp_path / "old.pem"), material["tls_key"])


def test_a_not_yet_valid_certificate_points_at_the_clock(tmp_path, material):
    cert, _ = material["ca"].issue("codex", valid_from=86400)
    write(tmp_path / "future.pem", cert)
    with pytest.raises(ConfigError, match="clock"):
        tlsinfo.check_client_material(None, str(tmp_path / "future.pem"), None)


def test_an_unprotected_client_key_is_refused(material):
    import os

    os.chmod(material["tls_key"], 0o640)
    with pytest.raises(ConfigError, match="chmod 600"):
        tlsinfo.check_client_material(None, None, material["tls_key"])


def test_unreadable_or_invalid_tls_files_are_config_errors(tmp_path, material):
    with pytest.raises(ConfigError, match="cannot be read"):
        tlsinfo.check_client_material(None, str(tmp_path / "missing.pem"), None)
    (tmp_path / "junk.pem").write_text("not a certificate")
    with pytest.raises(ConfigError, match="not a PEM certificate"):
        tlsinfo.check_client_material(None, str(tmp_path / "junk.pem"), None)
    for ca in (tmp_path / "missing.pem", tmp_path / "junk.pem"):
        with pytest.raises(ConfigError, match="cannot load the TLS files"):
            client._build_tls(config.Config(server="tls://h:1", tls_ca=str(ca)))
    other_cert, _ = CA().issue("codex")
    write(tmp_path / "mismatch.pem", other_cert)  # a key that does not belong to the certificate
    cfg = config.Config(
        server="tls://h:1",
        tls_ca=material["tls_ca"],
        tls_cert=str(tmp_path / "mismatch.pem"),
        tls_key=material["tls_key"],
    )
    with pytest.raises(ConfigError, match="cannot load the TLS files"):
        client._build_tls(cfg)


def _verify_error(message: str) -> ssl.SSLCertVerificationError:
    exc = ssl.SSLCertVerificationError(
        1, f"[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: {message}"
    )
    exc.verify_message = message
    return exc


@pytest.mark.parametrize(
    ("exc", "has_cert", "expected"),
    [
        (_verify_error("unable to get local issuer certificate"), True, "failed verification against the CA"),
        (_verify_error("certificate has expired"), True, "certificate has expired"),
        (
            ssl.SSLError(1, "[SSL: TLSV1_ALERT_UNKNOWN_CA] tlsv1 alert unknown ca"),
            True,
            "not issued by the hub's CA",
        ),
        (ssl.SSLError(1, "[SSL: SSLV3_ALERT_CERTIFICATE_EXPIRED] sslv3 alert"), True, "as expired"),
        (
            ssl.SSLError(1, "[SSL: SSLV3_ALERT_BAD_CERTIFICATE] sslv3 alert bad certificate"),
            True,
            "unacceptable",
        ),
        (_verify_error("Hostname mismatch, certificate is not valid for 'hub'."), True, "not valid for 'h'"),
        (_verify_error("IP address mismatch, certificate is not valid for '10.0.0.1'."), True, "issued for"),
        (
            ssl.SSLError(1, "[SSL: TLSV13_ALERT_CERTIFICATE_REQUIRED] alert"),
            False,
            "requires a client certificate",
        ),
        (BrokenPipeError(32, "Broken pipe"), False, "requires a client certificate"),
        (BrokenPipeError(32, "Broken pipe"), True, None),
        (ConnectionRefusedError(111, "refused"), False, None),
    ],
)
def test_tls_failures_are_explained(exc, has_cert, expected):
    cfg = config.Config(
        server="tls://h:1",
        tls_ca="/x/ca.pem",
        tls_cert="/x/c.pem" if has_cert else None,
        tls_key="/x/k.pem" if has_cert else None,
    )
    reason = client._tls_failure(cfg, exc)
    if expected is None:
        assert reason is None
    else:
        assert expected in reason


def test_config_shows_certificate_paths_and_expiry(tmp_path, material, capsys, monkeypatch):
    path = tmp_path / "config.toml"
    path.write_text(
        f'server = "tls://hub:4222"\nagent = "codex"\ntls_ca = "{material["tls_ca"]}"\n'
        f'tls_cert = "{material["tls_cert"]}"\ntls_key = "{material["tls_key"]}"\n'
    )
    assert cli.main(["--config", str(path), "config"]) == 0
    out = capsys.readouterr().out
    assert f'tls_cert = "{material["tls_cert"]}"' in out
    assert "# tls_cert: client certificate CN=codex, expires " in out
    assert "# tls_ca: CA CN=test CA, expires " in out
    assert "BEGIN" not in out


def test_init_accepts_a_client_certificate(tmp_path, material, capsys):
    path = tmp_path / "config.toml"
    args = ["--config", str(path), "init", "--server", "tls://hub:4222", "--agent", "codex", "--no-connect"]
    args += [
        "--tls-ca",
        material["tls_ca"],
        "--tls-cert",
        material["tls_cert"],
        "--tls-key",
        material["tls_key"],
    ]
    assert cli.main(args) == 0
    cfg = config.load(path)
    assert (cfg.tls_cert, cfg.tls_key) == (material["tls_cert"], material["tls_key"])
    bad = ["--config", str(tmp_path / "b.toml"), "init", "--server", "nats://hub:4222", "--agent", "codex"]
    assert cli.main([*bad, "--tls-ca", material["tls_ca"], "--no-connect"]) == 1
    assert "must use tls://" in capsys.readouterr().err
    assert not (tmp_path / "b.toml").exists()


def test_a_ca_file_with_several_cas_is_left_to_tls_verification(tmp_path, material, capsys):
    """An expired first CA must not reject a store whose second CA signed the hub."""
    expired = CA("old CA", valid_from=-10 * 86400, valid_for=86400)
    bundle_path = tmp_path / "cas.pem"
    write(bundle_path, expired.pem + material["ca"].pem)
    infos = tlsinfo.read_certs(str(bundle_path), "CA")
    assert [i.subject_cn for i in infos] == ["old CA", "test CA"]
    assert infos[0].problem() is not None
    cfg = config.Config(
        server="tls://h:1",
        tls_ca=str(bundle_path),
        tls_cert=material["tls_cert"],
        tls_key=material["tls_key"],
    )
    assert isinstance(client._build_tls(cfg), ssl.SSLContext)  # not refused before the handshake
    path = tmp_path / "config.toml"
    path.write_text(f'server = "tls://h:1"\nagent = "codex"\ntls_ca = "{bundle_path}"\n')
    assert cli.main(["--config", str(path), "config"]) == 0
    out = capsys.readouterr().out
    assert "CN=old CA, EXPIRED" in out and "CN=test CA, expires" in out
