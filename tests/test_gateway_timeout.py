"""The gateway answers a request body that never arrives with 408 and keeps its error log for faults.

These tests serve plain HTTP with a stub gateway, so they need neither a hub nor TLS."""

from __future__ import annotations

import json
import logging
import socket
import threading
import time

import pytest

from context_peer import gateway


class _Allow:
    def allow(self, source: str) -> bool:
        return True


class _Stub:
    source_limiter = _Allow()

    def post_enrollment(self, body: bytes, source: str):
        raise RuntimeError("unexpected")


@pytest.fixture
def server(monkeypatch):
    monkeypatch.setattr(gateway, "SOCKET_TIMEOUT", 0.5)
    srv = gateway.make_server(_Stub(), "127.0.0.1", 0, None)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        yield srv.server_address[1]
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=5)


def _exchange(port: int, request: bytes) -> tuple[int, dict, bytes]:
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        sock.sendall(request)
        chunks = []
        while True:
            chunk = sock.recv(4096)
            if not chunk:  # the server closed the connection
                break
            chunks.append(chunk)
    raw = b"".join(chunks)
    head, _, body = raw.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    headers = {k.lower(): v for k, _, v in (line.partition(": ") for line in lines[1:])}
    return int(lines[0].split()[1]), headers, body


def test_a_body_that_never_arrives_is_a_408_and_not_an_internal_error(server, caplog):
    caplog.set_level(logging.DEBUG)
    started = time.monotonic()
    status, headers, body = _exchange(
        server,
        b"POST /enrollments HTTP/1.0\r\nContent-Type: application/json\r\nContent-Length: 50\r\n\r\n",
    )
    assert time.monotonic() - started < 4
    assert status == 408
    assert json.loads(body) == {"error": gateway.ERRORS[408]}
    assert headers["connection"] == "close"
    assert "internal error" not in caplog.text


def test_a_real_fault_is_still_a_500_with_the_internal_error_log(server, caplog):
    caplog.set_level(logging.DEBUG)
    data = b"{}"
    status, _, body = _exchange(
        server,
        b"POST /enrollments HTTP/1.0\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n" + data,
    )
    assert status == 500
    assert json.loads(body) == {"error": gateway.ERRORS[500]}
    assert "internal error on POST /enrollments: RuntimeError" in caplog.text
