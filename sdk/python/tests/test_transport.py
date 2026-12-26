import asyncio
import json
import socket
import threading
import time

import pytest

from conftest import json_response
from test_asgi_core import body_messages, make_scope, run_asgi
from test_wsgi import call_wsgi, make_environ, make_handler
from verity import (
    CODE_INVALID_SERVER_RESPONSE,
    CODE_SERVER_UNREACHABLE,
    InvalidServerResponseError,
    ServerUnreachableError,
    SiteVerifyResponse,
    VerityASGIMiddleware,
    VerityClient,
    VerityError,
    VerityWSGIMiddleware,
)


def _read_request(conn):
    conn.settimeout(2.0)
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = conn.recv(4096)
        if not chunk:
            return
        data += chunk
    head, _, _rest = data.partition(b"\r\n\r\n")
    length = 0
    for line in head.split(b"\r\n")[1:]:
        name, _, value = line.partition(b":")
        if name.strip().lower() == b"content-length":
            try:
                length = int(value.strip())
            except ValueError:
                length = 0
    while len(_rest) < length:
        chunk = conn.recv(length - len(_rest))
        if not chunk:
            break
        _rest += chunk


class RawServer:
    def __init__(self, handler):
        self._handler = handler
        self._listener = socket.socket()
        self._listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._listener.bind(("127.0.0.1", 0))
        self._listener.listen(8)
        self._listener.settimeout(0.05)
        self.url = "http://127.0.0.1:%d" % self._listener.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        while not self._stop.is_set():
            try:
                conn, _ = self._listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(
                target=self._handle, args=(conn,), daemon=True
            ).start()

    def _handle(self, conn):
        try:
            _read_request(conn)
            self._handler(conn)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self):
        self._stop.set()
        try:
            self._listener.close()
        except OSError:
            pass
        self._thread.join(timeout=1.0)


@pytest.fixture
def raw_server():
    servers = []

    def start(handler):
        server = RawServer(handler)
        servers.append(server)
        return server

    yield start
    for server in servers:
        server.close()


def _send_garbage(conn):
    conn.sendall(b"NOT HTTP AT ALL\r\n\r\n")


def _send_truncated(conn):
    conn.sendall(
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: application/json\r\n"
        b"Content-Length: 100\r\n\r\n"
        b'{"success":'
    )


def _send_nothing(conn):
    pass


def _trickle_body(conn):
    body = b'{"success":true,"action":"signup"}'
    conn.sendall(
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: application/json\r\n"
        b"Content-Length: %d\r\n\r\n" % len(body)
    )
    for byte in body:
        time.sleep(0.08)
        conn.sendall(bytes([byte]))


def _trickle_headers(conn):
    response = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: application/json\r\n"
        b"Content-Length: 18\r\n\r\n"
        b'{"success":true}'
    )
    for byte in response:
        time.sleep(0.05)
        conn.sendall(bytes([byte]))


def test_siteverify_malformed_http_response(raw_server):
    server = raw_server(_send_garbage)
    client = VerityClient("vsk_secret", server_url=server.url)
    with pytest.raises(InvalidServerResponseError) as excinfo:
        client.siteverify("vfy_token")
    assert isinstance(excinfo.value, VerityError)
    assert excinfo.value.code == CODE_INVALID_SERVER_RESPONSE
    assert excinfo.value.status_code == 0


def test_siteverify_truncated_response(raw_server):
    server = raw_server(_send_truncated)
    client = VerityClient("vsk_secret", server_url=server.url)
    with pytest.raises(InvalidServerResponseError) as excinfo:
        client.siteverify("vfy_token")
    assert isinstance(excinfo.value, VerityError)
    assert excinfo.value.code == CODE_INVALID_SERVER_RESPONSE
    assert excinfo.value.status_code == 200


def test_siteverify_closed_without_response(raw_server):
    server = raw_server(_send_nothing)
    client = VerityClient("vsk_secret", server_url=server.url)
    with pytest.raises(ServerUnreachableError) as excinfo:
        client.siteverify("vfy_token")
    assert excinfo.value.code == CODE_SERVER_UNREACHABLE
    assert excinfo.value.status_code == 0


def test_siteverify_total_deadline_trickling_body(raw_server):
    server = raw_server(_trickle_body)
    client = VerityClient("vsk_secret", server_url=server.url, timeout=0.2)
    start = time.monotonic()
    with pytest.raises(ServerUnreachableError) as excinfo:
        client.siteverify("vfy_token")
    elapsed = time.monotonic() - start
    assert excinfo.value.code == CODE_SERVER_UNREACHABLE
    assert excinfo.value.status_code == 0
    assert "timed out" in excinfo.value.message
    assert elapsed < 0.6


def test_siteverify_total_deadline_trickling_headers(raw_server):
    server = raw_server(_trickle_headers)
    client = VerityClient("vsk_secret", server_url=server.url, timeout=0.2)
    start = time.monotonic()
    with pytest.raises(VerityError):
        client.siteverify("vfy_token")
    elapsed = time.monotonic() - start
    assert elapsed < 0.6


@pytest.mark.parametrize("handler", [_send_garbage, _send_truncated])
def test_wsgi_malformed_server_response_returns_502_json(raw_server, handler):
    server = raw_server(handler)
    calls = []
    app = VerityWSGIMiddleware(
        make_handler(calls),
        "vsk_secret",
        server_url=server.url,
    )
    status, headers, body, _ = call_wsgi(
        app, make_environ(headers={"X-Verity-Token": "vfy_token"})
    )
    assert calls == []
    assert status == 502
    assert headers["content-type"] == "application/json"
    assert headers["cache-control"] == "no-store"
    assert json.loads(body)["error"]["code"] == CODE_INVALID_SERVER_RESPONSE


@pytest.mark.parametrize("handler", [_send_garbage, _send_truncated])
def test_asgi_malformed_server_response_returns_502_json(raw_server, handler):
    server = raw_server(handler)
    seen = []

    async def app(scope, receive, send):
        seen.append(scope)
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    middleware = VerityASGIMiddleware(
        app,
        "vsk_secret",
        server_url=server.url,
    )
    status, headers, body, _, _ = run_asgi(
        middleware,
        make_scope(headers={"X-Verity-Token": "vfy_token"}),
        body_messages(b""),
    )
    assert seen == []
    assert status == 502
    assert headers["content-type"] == "application/json"
    assert headers["cache-control"] == "no-store"
    assert json.loads(body)["error"]["code"] == CODE_INVALID_SERVER_RESPONSE


class _SlowClient:
    def __init__(self, delay):
        self.delay = delay

    def siteverify(self, token, remote_ip=None, action=None):
        time.sleep(self.delay)
        return SiteVerifyResponse(
            success=True,
            action="signup",
            hostname="app.example.com",
        )


def test_asgi_offloads_blocking_verify_to_thread():
    seen = []

    async def downstream(scope, receive, send):
        seen.append(scope)
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [(b"content-type", b"application/json")],
            }
        )
        await send({"type": "http.response.body", "body": b"{}"})

    app = VerityASGIMiddleware(
        downstream,
        client=_SlowClient(0.3),
        action="signup",
        hostname="app.example.com",
    )

    async def call_one():
        sent = []
        inbox = [{"type": "http.request", "body": b"", "more_body": False}]

        async def receive():
            if inbox:
                return inbox.pop(0)
            return {"type": "http.disconnect"}

        async def send(message):
            sent.append(message)

        await app(
            make_scope(headers={"X-Verity-Token": "vfy_good"}),
            receive,
            send,
        )
        return sent[0]["status"]

    async def run_both():
        return await asyncio.gather(call_one(), call_one())

    start = time.monotonic()
    statuses = asyncio.run(run_both())
    elapsed = time.monotonic() - start
    assert statuses == [200, 200]
    assert len(seen) == 2
    assert elapsed < 0.45
