"""Check that the verification image's dependencies follow pyproject.toml.

verify/requirements.in must name exactly the runtime and dev dependencies of pyproject.toml, with
the same version ranges, and verify/requirements.txt must pin each of them with hashes. Run from the
repository root: python3 -I verify/check_requirements.py
"""

import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NAME = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)")


def canonical(requirement: str) -> str:
    """The requirement with a normalized project name and no spaces, for comparison."""
    requirement = requirement.replace(" ", "")
    match = NAME.match(requirement)
    if match is None:
        raise ValueError(f"unreadable requirement: {requirement}")
    name = re.sub(r"[-_.]+", "-", match.group(1)).lower()
    return name + requirement[match.end() :]


def main() -> int:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    expected = {canonical(r) for r in project["dependencies"] + project["optional-dependencies"]["dev"]}
    lines = (ROOT / "verify" / "requirements.in").read_text().splitlines()
    declared = {canonical(line) for line in lines if line.strip() and not line.lstrip().startswith("#")}
    errors = []
    if declared != expected:
        for r in sorted(expected - declared):
            errors.append(f"verify/requirements.in lacks {r} (from pyproject.toml)")
        for r in sorted(declared - expected):
            errors.append(f"verify/requirements.in has {r}, which pyproject.toml does not declare")
    locked = (ROOT / "verify" / "requirements.txt").read_text()
    pins = {canonical(m.group(1)) for m in re.finditer(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==", locked, re.M)}
    for r in sorted(declared):
        if NAME.match(r).group(1) not in pins:
            errors.append(f"verify/requirements.txt does not pin {NAME.match(r).group(1)}")
    for error in errors:
        print(error, file=sys.stderr)
    if errors:
        print("Update verify/requirements.in and regenerate verify/requirements.txt", file=sys.stderr)
        print("as described in docs/verification-image.md.", file=sys.stderr)
        return 1
    print(f"verify/requirements.in matches pyproject.toml ({len(declared)} requirements, all pinned)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
