"""A throwaway hub directory and a running onboarding gateway for the gateway tests.

Everything is generated at test time by the real deploy scripts (gen-auth.sh, gen-tls.sh) into a
temporary directory: a fresh CA, passwords and keys that exist only for the test."""

from __future__ import annotations

import contextlib
import secrets
import shutil
import string
import subprocess
import threading
from collections.abc import Iterator
from pathlib import Path

import pytest

from context_peer import bundle, enrollment, gateway, invites

ROOT = Path(__file__).resolve().parent.parent
DEPLOY = ROOT / "deploy"

needs_scripts = pytest.mark.skipif(
    shutil.which("openssl") is None or not any(shutil.which(t) for t in ("htpasswd", "podman", "docker")),
    reason="gen-auth.sh and gen-tls.sh need openssl and htpasswd, podman or docker",
)


def run_script(hub: Path, script: str, *args: str) -> None:
    out = subprocess.run([str(hub / script), *args], cwd=hub, capture_output=True, text=True, timeout=600)
    assert out.returncode == 0, out.stderr  # the scripts name files and problems, never secrets


def build_hub(base: Path, agents: tuple[str, ...] = ("claude", "gw"), gw: str = "gw") -> Path:
    hub = base / "hub"
    hub.mkdir(parents=True)
    for name in ("gen-auth.sh", "gen-tls.sh", "nats.conf", "nats-tls.conf"):
        shutil.copy(DEPLOY / name, hub / name)
    run_script(hub, "gen-auth.sh", *agents, "--gateway", gw)
    run_script(hub, "gen-tls.sh", "--ip", "127.0.0.1", "human", *agents)
    return hub


_B64 = "./" + string.ascii_letters + string.digits


def fake_bcrypt(password: str) -> str:
    """A well-formed bcrypt-looking value for offline tests (no hub ever checks it)."""
    return "$2y$11$" + "".join(secrets.choice(_B64) for _ in range(53))


def invite(
    hub: Path,
    agent: str,
    role: str = "worker",
    project: str = "proj",
    ttl: int = 3600,
    repo: str | None = None,
    now: float | None = None,
) -> tuple[invites.Token, dict]:
    store = invites.InviteStore(hub)
    fp = bundle.ca_fingerprint(enrollment.ca_certificate(hub))
    return store.create(
        agent, role, project, ttl, fp, enrollment.existing_identities(hub), repo=repo, now=now
    )


@contextlib.contextmanager
def running(gw: gateway.Gateway) -> Iterator[str]:
    srv = gateway.make_server(gw, "127.0.0.1", 0, gateway.server_context(gw.hub_dir))
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"https://127.0.0.1:{srv.server_address[1]}"
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=5)
