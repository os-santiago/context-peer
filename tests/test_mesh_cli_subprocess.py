"""Synthetic two-identity loopback regression through the cpeer CLI subprocesses."""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import signal
import socket
import sqlite3
import ssl
import sys
from pathlib import Path

import pytest

from context_peer import signing
from tests.pki import CA, write

COMMAND_TIMEOUT = 10.0
LISTENER_READY_TIMEOUT = 5.0
LISTENER_STOP_TIMEOUT = 3.0
LOG_TAIL_BYTES = 64 * 1024
LOOPBACK = "127.0.0.1"


class _CleanupIncomplete(RuntimeError):
    """The test could not confirm both child exit and pipe collection."""


def _check_loopback_endpoint(host: str, port: int, *, allow_zero: bool = False) -> None:
    address = ipaddress.ip_address(host)
    if not address.is_loopback:
        raise AssertionError(f"test endpoint is not loopback: {host}")
    if not (0 if allow_zero else 1) <= port <= 65535:
        raise AssertionError(f"test endpoint port is invalid: {port}")


def _reserve_loopback_port() -> tuple[socket.socket, int]:
    # Validate the numeric address before opening the reservation socket.
    address = ipaddress.ip_address(LOOPBACK)
    if not address.is_loopback:
        raise AssertionError("the test listener address must be loopback")
    reservation = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        reservation.bind((LOOPBACK, 0))
        port = int(reservation.getsockname()[1])
        _check_loopback_endpoint(LOOPBACK, port)
        return reservation, port
    except BaseException:
        reservation.close()
        raise


def _toml_string(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def _fingerprint(cert_path: Path) -> str:
    der = ssl.PEM_cert_to_DER_cert(cert_path.read_text("ascii"))
    return hashlib.sha256(der).hexdigest()


def _write_manifest(
    path: Path,
    *,
    own_host: str,
    own_port: int,
    own_cert: Path,
    own_key: Path,
    ca_path: Path,
    peer: str,
    peer_host: str,
    peer_port: int,
    peer_cert: Path,
) -> None:
    _check_loopback_endpoint(own_host, own_port, allow_zero=True)
    _check_loopback_endpoint(peer_host, peer_port)
    path.write_text(
        "\n".join(
            (
                'factory = "factory"',
                'project = "factory"',
                f"host = {_toml_string(own_host)}",
                f"port = {own_port}",
                f"tls_ca = {_toml_string(str(ca_path.resolve()))}",
                f"tls_cert = {_toml_string(str(own_cert.resolve()))}",
                f"tls_key = {_toml_string(str(own_key.resolve()))}",
                "",
                f"[members.{peer}]",
                f"host = {_toml_string(peer_host)}",
                f"port = {peer_port}",
                'projects = ["factory"]',
                f"tls_cert_sha256 = {_toml_string(_fingerprint(peer_cert))}",
                "",
            )
        ),
        encoding="utf-8",
    )


def _write_config(path: Path, *, identity: str, credentials: Path, trust: Path, manifest: Path) -> None:
    path.write_text(
        "\n".join(
            (
                'server = "nats://127.0.0.1:1"',
                f"agent = {_toml_string(identity)}",
                'project = "factory"',
                f"credentials = {_toml_string(str(credentials.resolve()))}",
                f"trusted_keys = {_toml_string(str(trust.resolve()))}",
                f"mesh_config = {_toml_string(str(manifest.resolve()))}",
                "",
            )
        ),
        encoding="utf-8",
    )


def _child_env(tmp_path: Path, identity: str, state_dir: Path) -> dict[str, str]:
    # Construct from scratch. In particular, no inherited CPEER_* override can supersede the TOML.
    assert state_dir.is_absolute()
    home = (tmp_path / f"home-{identity}").resolve()
    xdg_config = (tmp_path / f"xdg-config-{identity}").resolve()
    xdg_state = (tmp_path / f"xdg-state-{identity}").resolve()
    xdg_cache = (tmp_path / f"xdg-cache-{identity}").resolve()
    xdg_runtime = (tmp_path / f"xdg-runtime-{identity}").resolve()
    temp_dir = (tmp_path / f"temp-{identity}").resolve()
    for directory in (home, xdg_config, xdg_state, xdg_cache, xdg_runtime, temp_dir, state_dir):
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    xdg_runtime.chmod(0o700)
    return {
        "HOME": str(home),
        "XDG_CONFIG_HOME": str(xdg_config),
        "XDG_STATE_HOME": str(xdg_state),
        "XDG_CACHE_HOME": str(xdg_cache),
        "XDG_RUNTIME_DIR": str(xdg_runtime),
        "TMPDIR": str(temp_dir),
        "TEMP": str(temp_dir),
        "TMP": str(temp_dir),
        "CPEER_STATE_DIR": str(state_dir.resolve()),
        "PATH": str(Path(sys.executable).resolve().parent),
        "PYTHONPATH": str((Path(__file__).resolve().parents[1] / "src").resolve()),
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONNOUSERSITE": "1",
        "PYTHONPYCACHEPREFIX": str((tmp_path / "pycache").resolve()),
    }


async def _run_cli(
    tmp_path: Path,
    identity: str,
    state_dir: Path,
    config_path: Path,
    *arguments: str,
) -> tuple[int, str, str]:
    env = _child_env(tmp_path, identity, state_dir)
    process = await asyncio.create_subprocess_exec(
        sys.executable,
        "-m",
        "context_peer.cli",
        "--config",
        str(config_path.resolve()),
        *arguments,
        cwd=str(tmp_path.resolve()),
        env=env,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    communicate = asyncio.create_task(process.communicate())
    process_wait = asyncio.create_task(process.wait())
    stdout = b""
    stderr = b""
    timed_out = False
    try:
        try:
            stdout, stderr = await asyncio.wait_for(asyncio.shield(communicate), COMMAND_TIMEOUT)
        except TimeoutError:
            timed_out = True
    finally:
        active_error = sys.exception()
        if process.returncode is None or not communicate.done() or not process_wait.done():
            cleanup = asyncio.create_task(_stop_command_child(process, communicate, process_wait))
            try:
                stdout, stderr = await _await_cleanup(cleanup)
            except BaseException as cleanup_error:
                if active_error is not None:
                    active_error.add_note(str(cleanup_error))
                elif timed_out:
                    pytest.fail(f"CLI command timed out and cleanup was incomplete: {cleanup_error}")
                else:
                    raise
    if timed_out:
        pytest.fail(
            f"CLI command timed out for {identity}\nstdout={stdout[-LOG_TAIL_BYTES:]!r}\n"
            f"stderr={stderr[-LOG_TAIL_BYTES:]!r}"
        )
    return process.returncode, stdout.decode("utf-8", "replace"), stderr.decode("utf-8", "replace")


async def _stop_command_child(
    process: asyncio.subprocess.Process,
    communicate: asyncio.Task[tuple[bytes, bytes]],
    process_wait: asyncio.Task[int],
) -> tuple[bytes, bytes]:
    async def wait_for_exit_and_pipes(timeout: float) -> tuple[bytes, bytes]:
        await asyncio.wait_for(asyncio.shield(process_wait), timeout)
        if process.returncode is None:
            raise _CleanupIncomplete(f"child PID {process.pid} has no confirmed return code")
        result = await asyncio.wait_for(asyncio.shield(communicate), timeout)
        if not communicate.done() or communicate.cancelled():
            raise _CleanupIncomplete(f"child PID {process.pid} pipes were not collected")
        return result

    if process.returncode is None:
        try:
            process.send_signal(signal.SIGINT)
        except ProcessLookupError:
            pass
    for action, timeout in ((None, 1.0), ("terminate", 1.0), ("kill", 1.0)):
        if action is not None and process.returncode is None:
            try:
                getattr(process, action)()
            except ProcessLookupError:
                pass
        try:
            return await wait_for_exit_and_pipes(timeout)
        except TimeoutError:
            continue
    # Stop waiting tasks explicitly, but report that OS-level exit or pipe collection was
    # not confirmed. A test cannot guarantee reaping an unresponsive process.
    pending_cleanup: list[str] = []
    for task, label in ((communicate, "stdout/stderr task"), (process_wait, "wait task")):
        if not task.done():
            task.cancel()
        try:
            await asyncio.wait_for(asyncio.gather(task, return_exceptions=True), 0.5)
        except TimeoutError:
            pending_cleanup.append(label)
    details = f"exit or stdout/stderr collection was not confirmed for child PID {process.pid}"
    if pending_cleanup:
        details += f"; cleanup tasks did not finish: {', '.join(pending_cleanup)}"
    raise _CleanupIncomplete(f"cleanup incomplete: {details}")


async def _await_cleanup(task: asyncio.Task):
    """Finish a cleanup task despite cancellation of its caller."""
    while not task.done():
        try:
            await asyncio.shield(task)
        except asyncio.CancelledError:
            continue
    return task.result()


class _ListenerChild:
    def __init__(self, process: asyncio.subprocess.Process, identity: str, host: str, port: int):
        self.process = process
        self.identity = identity
        self.host = host
        self.configured_port = port
        self.port: int | None = None
        self.stdout_tail = bytearray()
        self.stderr_tail = bytearray()
        self.ready = asyncio.Event()
        self.process_wait = asyncio.create_task(process.wait())
        self.stdout_pump = asyncio.create_task(self._pump(process.stdout, self.stdout_tail, True))
        self.stderr_pump = asyncio.create_task(self._pump(process.stderr, self.stderr_tail, False))

    @staticmethod
    def _append_tail(target: bytearray, data: bytes) -> None:
        target.extend(data)
        if len(target) > LOG_TAIL_BYTES:
            del target[:-LOG_TAIL_BYTES]

    async def _pump(self, stream, target: bytearray, is_stdout: bool) -> None:
        assert stream is not None
        prefix = f"mesh node {self.identity} listening on {self.host}:".encode()
        while line := await stream.readline():
            self._append_tail(target, line)
            if is_stdout and line.startswith(prefix):
                try:
                    announced_port = int(line.rstrip(b"\r\n")[len(prefix) :])
                    _check_loopback_endpoint(self.host, announced_port)
                except (AssertionError, ValueError):
                    continue
                if self.configured_port and announced_port != self.configured_port:
                    continue
                self.port = announced_port
                self.ready.set()

    async def wait_ready(self) -> None:
        ready_task = asyncio.create_task(self.ready.wait())
        try:
            done, _pending = await asyncio.wait(
                {ready_task, self.process_wait},
                timeout=LISTENER_READY_TIMEOUT,
                return_when=asyncio.FIRST_COMPLETED,
            )
            if self.process_wait in done or self.process.returncode is not None:
                raise AssertionError(
                    f"listener {self.identity} exited before readiness was usable "
                    f"(returncode={self.process.returncode})\n"
                    f"stdout={bytes(self.stdout_tail)!r}\nstderr={bytes(self.stderr_tail)!r}"
                )
            if ready_task not in done:
                raise AssertionError(
                    f"listener {self.identity} did not announce readiness\n"
                    f"stdout={bytes(self.stdout_tail)!r}\nstderr={bytes(self.stderr_tail)!r}"
                )
        finally:
            if not ready_task.done():
                ready_task.cancel()
            await asyncio.gather(ready_task, return_exceptions=True)

    async def stop(self) -> bool:
        cleanup = asyncio.create_task(self._stop_impl())
        try:
            return await asyncio.shield(cleanup)
        except asyncio.CancelledError as cancellation:
            try:
                await _await_cleanup(cleanup)
            except BaseException as cleanup_error:
                cancellation.add_note(str(cleanup_error))
            raise

    async def _stop_impl(self) -> bool:
        forced = False
        cleanup_problem: str | None = None
        if self.process.returncode is None:
            # Signal only this Process object. Do not signal a process group.
            try:
                self.process.send_signal(signal.SIGINT)
            except ProcessLookupError:
                pass
            try:
                await asyncio.wait_for(asyncio.shield(self.process_wait), LISTENER_STOP_TIMEOUT)
            except TimeoutError:
                forced = True
                if self.process.returncode is None:
                    try:
                        self.process.terminate()
                    except ProcessLookupError:
                        pass
                try:
                    await asyncio.wait_for(asyncio.shield(self.process_wait), 1.0)
                except TimeoutError:
                    forced = True
                    if self.process.returncode is None:
                        try:
                            self.process.kill()
                        except ProcessLookupError:
                            pass
                    try:
                        await asyncio.wait_for(asyncio.shield(self.process_wait), 1.0)
                    except TimeoutError:
                        cleanup_problem = (
                            f"cleanup incomplete for listener PID {self.process.pid}: "
                            "process exit was not confirmed after kill"
                        )
        pumps = (self.stdout_pump, self.stderr_pump)
        try:
            await asyncio.wait_for(asyncio.gather(*pumps, return_exceptions=True), 1.0)
        except TimeoutError:
            cleanup_problem = cleanup_problem or (
                f"cleanup incomplete for listener PID {self.process.pid}: "
                "stdout/stderr collection did not finish"
            )
            for task in pumps:
                if not task.done():
                    task.cancel()
            try:
                await asyncio.wait_for(asyncio.gather(*pumps, return_exceptions=True), 0.5)
            except TimeoutError:
                cleanup_problem += "; cancelled output pumps did not finish"
        if not self.process_wait.done():
            self.process_wait.cancel()
            try:
                await asyncio.wait_for(
                    asyncio.gather(self.process_wait, return_exceptions=True), 0.5
                )
            except TimeoutError:
                cleanup_problem = cleanup_problem or (
                    f"cleanup incomplete for listener PID {self.process.pid}: "
                    "wait task did not finish after cancellation"
                )
        if self.process.returncode is None:
            cleanup_problem = cleanup_problem or (
                f"cleanup incomplete for listener PID {self.process.pid}: "
                "process exit was not confirmed"
            )
        if any(not task.done() for task in pumps):
            cleanup_problem = cleanup_problem or (
                f"cleanup incomplete for listener PID {self.process.pid}: "
                "stdout/stderr pumps were not collected"
            )
        if cleanup_problem is not None:
            raise _CleanupIncomplete(cleanup_problem)
        return forced


async def _start_listener(
    tmp_path: Path,
    identity: str,
    state_dir: Path,
    config_path: Path,
    host: str,
    port: int,
) -> _ListenerChild:
    _check_loopback_endpoint(host, port, allow_zero=True)
    process = await asyncio.create_subprocess_exec(
        sys.executable,
        "-m",
        "context_peer.cli",
        "--config",
        str(config_path.resolve()),
        "mesh",
        "listen",
        cwd=str(tmp_path.resolve()),
        env=_child_env(tmp_path, identity, state_dir),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    child = _ListenerChild(process, identity, host, port)
    try:
        await child.wait_ready()
    except BaseException as original_error:
        try:
            await child.stop()
        except BaseException as cleanup_error:
            original_error.add_note(str(cleanup_error))
        raise
    return child


def _read_sent_row(state_dir: Path, message_id: str) -> tuple[bytes, int]:
    database = state_dir / "mesh" / "skydive.sqlite3"
    with sqlite3.connect(database.as_uri() + "?mode=ro", uri=True) as db:
        row = db.execute("SELECT payload, peer_accepted FROM sent WHERE id=?", (message_id,)).fetchone()
    assert row is not None
    return bytes(row[0]), int(row[1])


def _read_context_count(state_dir: Path, key: str) -> int:
    database = state_dir / "mesh" / "codex.sqlite3"
    with sqlite3.connect(database.as_uri() + "?mode=ro", uri=True) as db:
        row = db.execute(
            "SELECT COUNT(*) FROM context WHERE project=? AND key=?", ("factory", key)
        ).fetchone()
        return int(row[0])


@pytest.mark.asyncio
async def test_cli_retry_inbox_ack_and_context_with_two_synthetic_identities(tmp_path):
    host = LOOPBACK
    assert ipaddress.ip_address(host).is_loopback
    reservation, offline_port = _reserve_loopback_port()
    _check_loopback_endpoint(host, offline_port)

    identities = {name: signing.Signer.generate(name) for name in ("skydive", "codex")}
    signers = {name: pair[0] for name, pair in identities.items()}
    ca = CA("synthetic Context Peer CLI test CA")
    ca_path = Path(write(tmp_path / "factory-ca.pem", ca.pem))
    certs: dict[str, Path] = {}
    keys: dict[str, Path] = {}
    credentials: dict[str, Path] = {}
    configs: dict[str, Path] = {}
    manifests: dict[str, Path] = {}
    states = {name: (tmp_path / f"state-{name}").resolve() for name in identities}
    trusted = tmp_path / "trusted_keys.toml"
    listener: _ListenerChild | None = None

    try:
        for name in identities:
            cert_bytes, key_bytes = ca.issue(name, client=None, ips=(host,))
            certs[name] = Path(write(tmp_path / f"{name}.pem", cert_bytes, 0o644))
            keys[name] = Path(write(tmp_path / f"{name}.key", key_bytes, 0o600))
            credentials[name] = tmp_path / f"{name}-credentials.toml"
            credentials[name].write_text(
                f"signing_key = {_toml_string(identities[name][1])}\n", encoding="utf-8"
            )
            credentials[name].chmod(0o600)

        signing.write_trusted_keys(
            trusted,
            {name: signers[name].public_key_line() for name in identities},
        )
        manifests["skydive"] = tmp_path / "skydive-mesh.toml"
        manifests["codex"] = tmp_path / "codex-mesh.toml"
        _write_manifest(
            manifests["skydive"],
            own_host=host,
            own_port=17440,
            own_cert=certs["skydive"],
            own_key=keys["skydive"],
            ca_path=ca_path,
            peer="codex",
            peer_host=host,
            peer_port=offline_port,
            peer_cert=certs["codex"],
        )
        _write_manifest(
            manifests["codex"],
            own_host=host,
            own_port=0,
            own_cert=certs["codex"],
            own_key=keys["codex"],
            ca_path=ca_path,
            peer="skydive",
            peer_host=host,
            peer_port=1,
            peer_cert=certs["skydive"],
        )
        for name in identities:
            configs[name] = tmp_path / f"{name}.toml"
            _write_config(
                configs[name],
                identity=name,
                credentials=credentials[name],
                trust=trusted,
                manifest=manifests[name],
            )

        # The bound, non-listening loopback reservation makes the first direct sends fail locally.
        failed = await _run_cli(
            tmp_path,
            "skydive",
            states["skydive"],
            configs["skydive"],
            "mesh",
            "send",
            "--to",
            "codex",
            "--thread",
            "synthetic-cli",
            "--type",
            "review-request",
            "synthetic review request for retry",
        )
        assert failed[0] != 0
        assert "mesh connection failed" in failed[2]
        outbox_result = await _run_cli(
            tmp_path, "skydive", states["skydive"], configs["skydive"], "mesh", "outbox"
        )
        assert outbox_result[0] == 0, outbox_result[2]
        outbox = json.loads(outbox_result[1])["messages"]
        assert len(outbox) == 1 and outbox[0]["status"] == "pending-peer"
        message_id = outbox[0]["id"]
        original_payload, original_accepted = _read_sent_row(states["skydive"], message_id)
        assert original_accepted == 0

        context_key = "skydive-plan"
        context_value = {"task": "synthetic-review", "items": ["alpha", "beta"]}
        failed_context_put = await _run_cli(
            tmp_path,
            "skydive",
            states["skydive"],
            configs["skydive"],
            "mesh",
            "context-put",
            "--to",
            "codex",
            "--key",
            context_key,
            "--value",
            json.dumps(context_value, separators=(",", ":")),
        )
        assert failed_context_put[0] != 0
        assert "mesh connection failed" in failed_context_put[2]
        local_context = await _run_cli(
            tmp_path, "skydive", states["skydive"], configs["skydive"], "mesh", "context"
        )
        local_entry = json.loads(local_context[1])["context"][context_key]
        assert local_entry["author"] == "skydive"
        assert local_entry["value"] == context_value

        reservation.close()
        listener = await _start_listener(
            tmp_path,
            "codex",
            states["codex"],
            configs["codex"],
            host,
            0,
        )
        assert listener.port is not None
        _write_manifest(
            manifests["skydive"],
            own_host=host,
            own_port=17440,
            own_cert=certs["skydive"],
            own_key=keys["skydive"],
            ca_path=ca_path,
            peer="codex",
            peer_host=host,
            peer_port=listener.port,
            peer_cert=certs["codex"],
        )

        retry_result = await _run_cli(
            tmp_path, "skydive", states["skydive"], configs["skydive"], "mesh", "retry"
        )
        assert retry_result[0] == 0, retry_result[2]
        assert json.loads(retry_result[1]) == {"peer_accepted": 1, "pending": 0}
        retried_payload, retried_accepted = _read_sent_row(states["skydive"], message_id)
        assert retried_payload == original_payload
        assert retried_accepted == 1

        inbox_result = await _run_cli(
            tmp_path, "codex", states["codex"], configs["codex"], "mesh", "inbox", "--json"
        )
        assert inbox_result[0] == 0, inbox_result[2]
        inbox = json.loads(inbox_result[1])["messages"]
        assert [item["id"] for item in inbox] == [message_id]
        assert inbox[0]["type"] == "review-request"
        assert inbox[0]["body"] == "synthetic review request for retry"
        ack_result = await _run_cli(
            tmp_path,
            "codex",
            states["codex"],
            configs["codex"],
            "mesh",
            "inbox",
            "--ack",
            message_id,
        )
        assert ack_result[0] == 0, ack_result[2]
        assert f"acknowledged {message_id}" in ack_result[1]
        empty_inbox = await _run_cli(
            tmp_path, "codex", states["codex"], configs["codex"], "mesh", "inbox", "--json"
        )
        assert json.loads(empty_inbox[1])["messages"] == []
        accepted_outbox = await _run_cli(
            tmp_path, "skydive", states["skydive"], configs["skydive"], "mesh", "outbox"
        )
        accepted_message = json.loads(accepted_outbox[1])["messages"][0]
        assert accepted_message["status"] == "peer-accepted"
        assert accepted_message["agent_read"] == "unknown"

        online_reply = await _run_cli(
            tmp_path,
            "skydive",
            states["skydive"],
            configs["skydive"],
            "mesh",
            "send",
            "--to",
            "codex",
            "--thread",
            "synthetic-cli",
            "--type",
            "review-result",
            "--ref",
            "issue:42",
            "--ref",
            "commit:synthetic-abc123",
            "--reply-to",
            message_id,
            "synthetic review result",
        )
        assert online_reply[0] == 0, online_reply[2]
        online_reply_output = online_reply[1].strip().split()
        assert len(online_reply_output) == 6 and online_reply_output[0] == "sent"
        online_reply_id = online_reply_output[1]

        reply_inbox_result = await _run_cli(
            tmp_path, "codex", states["codex"], configs["codex"], "mesh", "inbox", "--json"
        )
        assert reply_inbox_result[0] == 0, reply_inbox_result[2]
        reply_inbox = json.loads(reply_inbox_result[1])["messages"]
        assert [item["id"] for item in reply_inbox] == [online_reply_id]
        assert reply_inbox[0]["id"] == online_reply_id
        assert reply_inbox[0]["from"] == "skydive"
        assert reply_inbox[0]["type"] == "review-result"
        assert reply_inbox[0]["body"] == "synthetic review result"
        assert reply_inbox[0]["refs"] == ["issue:42", "commit:synthetic-abc123"]
        assert reply_inbox[0]["reply_to"] == message_id

        reply_ack = await _run_cli(
            tmp_path,
            "codex",
            states["codex"],
            configs["codex"],
            "mesh",
            "inbox",
            "--ack",
            online_reply_id,
        )
        assert reply_ack[0] == 0, reply_ack[2]
        assert f"acknowledged {online_reply_id}" in reply_ack[1]

        context_before_sync = await _run_cli(
            tmp_path, "codex", states["codex"], configs["codex"], "mesh", "context"
        )
        assert context_key not in json.loads(context_before_sync[1])["context"]

        sync_result = await _run_cli(
            tmp_path,
            "skydive",
            states["skydive"],
            configs["skydive"],
            "mesh",
            "sync-context",
            "--to",
            "codex",
        )
        assert sync_result[0] == 0, sync_result[2]
        assert f"synced 1 context record(s) to codex" in sync_result[1]
        context_after_sync = await _run_cli(
            tmp_path, "codex", states["codex"], configs["codex"], "mesh", "context"
        )
        after_entry = json.loads(context_after_sync[1])["context"][context_key]
        assert after_entry["author"] == "skydive"
        assert after_entry["value"] == context_value
        assert after_entry["id"] == local_entry["id"]
        assert _read_context_count(states["codex"], context_key) == 1

        repeated_sync = await _run_cli(
            tmp_path,
            "skydive",
            states["skydive"],
            configs["skydive"],
            "mesh",
            "sync-context",
            "--to",
            "codex",
        )
        assert repeated_sync[0] == 0, repeated_sync[2]
        assert f"synced 1 context record(s) to codex" in repeated_sync[1]
        repeated_context = await _run_cli(
            tmp_path, "codex", states["codex"], configs["codex"], "mesh", "context"
        )
        repeated_entry = json.loads(repeated_context[1])["context"][context_key]
        assert repeated_entry["id"] == after_entry["id"]
        assert repeated_entry["value"] == context_value
        assert _read_context_count(states["codex"], context_key) == 1

        forced_cleanup = await listener.stop()
        assert not forced_cleanup
        assert listener.process.returncode == 130
        assert b"mesh close" not in bytes(listener.stderr_tail)
        listener = None
    finally:
        reservation.close()
        if listener is not None:
            active_error = sys.exception()
            try:
                await listener.stop()
            except BaseException as cleanup_error:
                if active_error is not None:
                    active_error.add_note(str(cleanup_error))
                else:
                    raise

