import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

# Allow running pytest from the repository root without installing the package.
SDK_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if SDK_ROOT not in sys.path:
    sys.path.insert(0, SDK_ROOT)


def json_response(obj, status=200, headers=None):
    body = json.dumps(obj).encode("utf-8")
    hdrs = {"Content-Type": "application/json"}
    if headers:
        hdrs.update(headers)
    return status, hdrs, body


class StubState:
    def __init__(self):
        self.requests = []
        self.responder = lambda req: json_response({"success": True})
        self.delay = 0.0
        self.lock = threading.Lock()

    def respond(self, req):
        with self.lock:
            self.requests.append(req)
        if self.delay:
            time.sleep(self.delay)
        return self.responder(req)


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _handle(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        req = {
            "method": self.command,
            "path": self.path,
            "headers": {k.lower(): v for k, v in self.headers.items()},
            "body": body,
            "json": None,
        }
        try:
            req["json"] = json.loads(body.decode("utf-8"))
        except Exception:
            pass
        status, headers, resp_body = self.server.state.respond(req)
        if isinstance(resp_body, str):
            resp_body = resp_body.encode("utf-8")
        self.send_response(status)
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(resp_body)))
        self.end_headers()
        try:
            self.wfile.write(resp_body)
        except BrokenPipeError:
            pass

    def do_GET(self):
        self._handle()

    def do_POST(self):
        self._handle()

    def do_DELETE(self):
        self._handle()

    def log_message(self, fmt, *args):
        pass


@pytest.fixture
def stub_server():
    state = StubState()
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.daemon_threads = True
    server.state = state
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
    )
    thread.start()
    state.url = "http://127.0.0.1:%d" % server.server_address[1]
    state.server = server
    try:
        yield state
    finally:
        server.shutdown()
        server.server_close()


def standard_mock_verity(stub, action="signup", want_secret="vsk_secret", want_remote_ip=None):
    """Configure the stub to mimic siteverify's documented behaviour."""

    def responder(req):
        if req["path"] != "/api/v1/siteverify" or req["method"] != "POST":
            return 404, {"Content-Type": "text/plain"}, b"bad path"
        data = req["json"] or {}
        if data.get("secret") != want_secret:
            return json_response({"success": False, "error-codes": ["invalid-input-secret"]})
        token = data.get("response")
        if want_remote_ip is not None and data.get("remoteip") != want_remote_ip:
            return 500, {"Content-Type": "text/plain"}, b"wrong remote ip"
        if token == "vfy_good":
            return json_response(
                {
                    "success": True,
                    "sitekey": "pub_test",
                    "action": action,
                    "hostname": "app.example.com",
                    "challenge_ts": "2026-01-01T00:00:00Z",
                    "challenge_type": "image",
                    "error-codes": [],
                    "assurance": 2,
                }
            )
        if token == "vfy_limited":
            return json_response(
                {
                    "success": True,
                    "sitekey": "pub_test",
                    "action": action,
                    "hostname": "app.example.com",
                    "challenge_ts": "2026-01-01T00:00:00Z",
                    "challenge_type": "agent_policy",
                    "error-codes": [],
                    "assurance": 1,
                    "access": "limited",
                    "agent": {
                        "class": "ai_search",
                        "crawler": "PerplexityBot",
                        "verified": True,
                    },
                }
            )
        if token == "vfy_superadmin":
            return json_response(
                {
                    "success": True,
                    "sitekey": "pub_test",
                    "action": action,
                    "hostname": "app.example.com",
                    "challenge_ts": "2026-01-01T00:00:00Z",
                    "challenge_type": "agent_policy",
                    "error-codes": [],
                    "assurance": 2,
                    "access": "superadmin",
                }
            )
        if token == "vfy_used":
            return json_response({"success": False, "error-codes": ["timeout-or-duplicate"]})
        if token == "vfy_bad":
            return json_response({"success": False, "error-codes": ["invalid-input-response"]})
        if token == "vfy_wrong_action":
            return json_response(
                {
                    "success": True,
                    "sitekey": "pub_test",
                    "action": "login",
                    "hostname": "app.example.com",
                    "challenge_ts": "2026-01-01T00:00:00Z",
                    "challenge_type": "image",
                    "error-codes": [],
                }
            )
        if token == "vfy_wrong_host":
            return json_response(
                {
                    "success": True,
                    "sitekey": "pub_test",
                    "action": action,
                    "hostname": "other.example.com",
                    "challenge_ts": "2026-01-01T00:00:00Z",
                    "challenge_type": "image",
                    "error-codes": [],
                }
            )
        return json_response({"success": False, "error-codes": ["invalid-input-response"]})

    stub.responder = responder
    return stub
