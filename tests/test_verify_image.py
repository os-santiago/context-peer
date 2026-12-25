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
