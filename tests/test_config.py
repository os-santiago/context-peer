import os
import stat

import pytest

from context_peer import config
from context_peer.errors import ConfigError, ValidationError


@pytest.fixture(autouse=True)
def clean_env(monkeypatch, tmp_path):
    for var in [*config.ENV_VARS.values(), "CPEER_CONFIG"]:
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))


def test_defaults_without_file(tmp_path):
    cfg = config.load(tmp_path / "missing.toml")
    assert cfg.server == config.DEFAULT_SERVER
    assert cfg.max_thread_messages == 40
    assert cfg.source == "defaults"


def test_default_path_honours_xdg_and_override(tmp_path, monkeypatch):
    assert config.default_config_path() == tmp_path / "xdg" / "context-peer" / "config.toml"
    monkeypatch.setenv("CPEER_CONFIG", str(tmp_path / "x.toml"))
    assert config.default_config_path() == tmp_path / "x.toml"


def test_file_then_env_then_overrides(tmp_path, monkeypatch):
    path = tmp_path / "c.toml"
    path.write_text(
        'server = "nats://hub:4222"\nagent = "claude"\nproject = "p1"\nmax_thread_messages = 10\n'
    )
    cfg = config.load(path)
    assert (cfg.server, cfg.agent, cfg.project, cfg.max_thread_messages) == (
        "nats://hub:4222",
        "claude",
        "p1",
        10,
    )
    monkeypatch.setenv("CPEER_PROJECT", "p2")
    monkeypatch.setenv("CPEER_MAX_THREAD_MESSAGES", "7")
    cfg = config.load(path)
    assert (cfg.project, cfg.max_thread_messages) == ("p2", 7)
    assert "environment" in cfg.source
    cfg = config.load(path, {"project": "p3", "agent": None})
    assert cfg.project == "p3" and cfg.agent == "claude"


@pytest.mark.parametrize(
    "content",
    [
        'agent = "Not Valid"\n',
        'project = "a.b"\n',
        "max_thread_messages = 0\n",
        'max_thread_messages = "many"\n',
        'unknown = "x"\n',
        "not toml = = \n",
    ],
)
def test_invalid_file_rejected(tmp_path, content):
    path = tmp_path / "c.toml"
    path.write_text(content)
    with pytest.raises((ConfigError, ValidationError)):
        config.load(path)


def test_server_url_with_embedded_credentials_rejected(tmp_path, monkeypatch):
    monkeypatch.setenv("CPEER_SERVER", "nats://someone:" + "fake" + "@hub:4222")
    with pytest.raises(ConfigError) as exc:
        config.load(tmp_path / "none.toml")
    assert "fake" not in str(exc.value)


def test_write_round_trip_with_private_mode(tmp_path):
    cfg = config.Config(server="tls://hub:4222", agent="codex", project="p", credentials="/x/codex.toml")
    path = config.write(cfg, tmp_path / "sub" / "config.toml")
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    loaded = config.load(path)
    assert loaded.public_dict() == cfg.public_dict()


def test_require_agent_and_project():
    cfg = config.Config()
    with pytest.raises(ConfigError):
        cfg.require_agent()
    with pytest.raises(ConfigError):
        cfg.resolve_project(None)
    assert config.Config(project="p").resolve_project(None) == "p"
    assert config.Config(project="p").resolve_project("q") == "q"


def test_userpass_credentials_are_loaded_and_hidden(tmp_path):
    password = os.urandom(8).hex()
    path = tmp_path / "creds.toml"
    path.write_text(f'user = "claude"\npassword = "{password}"\n')
    path.chmod(0o600)
    creds, warnings = config.load_credentials(str(path))
    assert creds.kind == "userpass" and creds.user == "claude" and creds.password == password
    assert warnings == []
    assert password not in repr(creds)


def test_group_or_world_accessible_credentials_are_refused(tmp_path):
    path = tmp_path / "creds.toml"
    path.write_text('user = "a"\npassword = "b"\n')
    for mode in (0o644, 0o640, 0o604, 0o660):
        path.chmod(mode)
        with pytest.raises(ConfigError, match="chmod 600"):
            config.load_credentials(str(path))


def test_credentials_errors_do_not_leak_content(tmp_path):
    path = tmp_path / "creds.toml"
    path.write_text('user = "a"\n')
    path.chmod(0o600)
    with pytest.raises(ConfigError, match="must define"):
        config.load_credentials(str(path))
    with pytest.raises(ConfigError, match="not found"):
        config.load_credentials(str(tmp_path / "nope"))


def test_creds_and_nkey_files_by_suffix(tmp_path):
    for suffix, kind in ((".creds", "creds"), (".nk", "nkey")):
        p = tmp_path / f"agent{suffix}"
        p.write_text("placeholder")
        p.chmod(0o600)
        assert config.load_credentials(str(p))[0].kind == kind
    assert config.load_credentials(None)[0].kind == "none"
