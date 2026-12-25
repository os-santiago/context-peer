"""The verification image (verify/) must install what pyproject.toml declares."""

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def load_checker():
    path = ROOT / "verify" / "check_requirements.py"
    spec = importlib.util.spec_from_file_location("check_requirements", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_image_requirements_follow_pyproject(capsys):
    assert load_checker().main() == 0, capsys.readouterr().err


def test_requirement_names_are_normalized():
    canonical = load_checker().canonical
    assert canonical("Pytest_Asyncio >= 0.23, <2") == "pytest-asyncio>=0.23,<2"
    assert canonical("nats.py>=2.17,<3") == "nats-py>=2.17,<3"


def test_a_pin_outside_the_declared_range_is_refused(tmp_path, monkeypatch, capsys):
    checker = load_checker()
    (tmp_path / "verify").mkdir()
    (tmp_path / "pyproject.toml").write_text(
        '[project]\ndependencies = ["ruff>=0.18,<1"]\n[project.optional-dependencies]\ndev = []\n'
    )
    (tmp_path / "verify" / "requirements.in").write_text("ruff>=0.18,<1\n")
    (tmp_path / "verify" / "requirements.txt").write_text("ruff==0.17.8 \\\n    --hash=sha256:00\n")
    monkeypatch.setattr(checker, "ROOT", tmp_path)
    assert checker.main() == 1
    assert "pins ruff==0.17.8, outside ruff>=0.18,<1" in capsys.readouterr().err
