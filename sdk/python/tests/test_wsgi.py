import io
import json
from urllib.parse import urlencode

import pytest

from conftest import standard_mock_verity
from verity import (
    CODE_INVALID_CONFIG,
    CODE_INVALID_SECRET,
    CODE_TOKEN_EXPIRED_OR_USED,
    RESULT_ENVIRON_KEY,
    VerityWSGIMiddleware,
)
from test_extract import make_environ


def call_wsgi(app, environ):
    captured = {}

    def start_response(status, headers, exc_info=None):
        captured["status_line"] = status
        captured["status"] = int(status.split(" ", 1)[0])
        captured["headers"] = {k.lower(): v for k, v in headers}
        captured["header_list"] = headers

    result = app(environ, start_response)
    body = b"".join(result)
    return captured.get("status"), captured.get("headers", {}), body, environ


def make_handler(calls, body_capture=None):
    def handler(environ, start_response):
        calls.append(environ.get("PATH_INFO"))
        if body_capture is not None:
            body_capture.append(environ["wsgi.input"].read())
        start_response("201 Created", [("Content-Type", "text/plain"), ("X-Handler", "yes")])
        return [b"created"]

    return handler


def test_wsgi_success(stub_server):
    standard_mock_verity(stub_server, action="signup", want_remote_ip="203.0.113.5")
    calls = []
    bodies = []
    app = VerityWSGIMiddleware(
        make_handler(calls, bodies),
        "vsk_secret",
        server_url=stub_server.url,
        action="signup",
    )
    body = b'{"email":"a@b.c"}'
    environ = make_environ(
        headers={"Content-Type": "application/json", "X-Verity-Token": "vfy_good"},
        body=body,
        method="POST",
    )
    environ["REMOTE_ADDR"] = "203.0.113.5"
    status, headers, resp_body, env = call_wsgi(app, environ)
    assert status == 201
    assert resp_body == b"created"
    assert headers["x-handler"] == "yes"
    assert calls == ["/x"]
    assert bodies == [body]
    assert RESULT_ENVIRON_KEY in env
    assert env[RESULT_ENVIRON_KEY].action == "signup"
    assert stub_server.requests[-1]["json"]["action"] == "signup"


def test_wsgi_missing_token(stub_server):
    standard_mock_verity(stub_server)
    calls = []
    app = VerityWSGIMiddleware(make_handler(calls), "vsk_secret", server_url=stub_server.url)
    environ = make_environ(
        headers={"Content-Type": "application/json"},
        body=b'{"email":"a@b.c"}',
    )
    status, headers, body, _ = call_wsgi(app, environ)
    assert calls == []
    assert len(stub_server.requests) == 0
    assert status == 403
    assert headers["content-type"] == "application/json"
    assert headers["cache-control"] == "no-store"
    payload = json.loads(body)
    assert payload == {"error": {"code": "missing_token", "message": "missing verification token"}}


def test_wsgi_form_token_and_json_body_untouched(stub_server):
    standard_mock_verity(stub_server, action="signup")
    calls = []
    bodies = []
    app = VerityWSGIMiddleware(
        make_handler(calls, bodies),
        "vsk_secret",
        server_url=stub_server.url,
        action="signup",
    )
    form = urlencode({"verity_token": "vfy_good", "email": "a@b.c"}).encode()
    environ = make_environ(
        headers={"Content-Type": "application/x-www-form-urlencoded"}, body=form
    )
    status, _, _, _ = call_wsgi(app, environ)
    assert status == 201
    assert bodies == [form]
    assert calls == ["/x"]

    # JSON body with query token is ignored (token must be in a header).
    req_count = len(stub_server.requests)
    environ2 = make_environ(
        headers={"Content-Type": "application/json"},
        body=b'{"email":"a@b.c"}',
        query="verity_token=vfy_good",
    )
    status2, _, body2, _ = call_wsgi(app, environ2)
    assert status2 == 403
    assert json.loads(body2)["error"]["code"] == "missing_token"
    assert len(stub_server.requests) == req_count


@pytest.mark.parametrize(
    "token,want_code,want_status",
    [
        ("vfy_bad", "invalid_token", 403),
        ("vfy_used", CODE_TOKEN_EXPIRED_OR_USED, 403),
    ],
)
def test_wsgi_token_failures_do_not_leak(stub_server, token, want_code, want_status):
    standard_mock_verity(stub_server)
    calls = []
    app = VerityWSGIMiddleware(make_handler(calls), "vsk_secret", server_url=stub_server.url)
    environ = make_environ(headers={"X-Verity-Token": token}, body=b"", method="POST")
    status, headers, body, _ = call_wsgi(app, environ)
    assert calls == []
    assert status == want_status
    payload = json.loads(body)
    assert payload["error"]["code"] == want_code
    assert token.encode() not in body
    assert b"vsk_secret" not in body
    assert headers["cache-control"] == "no-store"


def test_wsgi_action_and_hostname_checks(stub_server):
    standard_mock_verity(stub_server, action="login")
    calls = []
    app = VerityWSGIMiddleware(
        make_handler(calls),
        "vsk_secret",
        server_url=stub_server.url,
        action="signup",
    )
    environ = make_environ(headers={"X-Verity-Token": "vfy_good"})
    status, _, body, _ = call_wsgi(app, environ)
    assert calls == []
    assert status == 403
    assert json.loads(body)["error"]["code"] == "action_mismatch"

    # Empty action accepts any action.
    app2 = VerityWSGIMiddleware(
        make_handler(calls), "vsk_secret", server_url=stub_server.url
    )
    environ2 = make_environ(headers={"X-Verity-Token": "vfy_good"})
    status2, _, _, _ = call_wsgi(app2, environ2)
    assert status2 == 201
    assert calls == ["/x"]

    # Hostname enforcement.
    standard_mock_verity(stub_server, action="signup")
    app3 = VerityWSGIMiddleware(
        make_handler(calls),
        "vsk_secret",
        server_url=stub_server.url,
        action="signup",
        hostname="expected.example.com",
    )
    environ3 = make_environ(headers={"X-Verity-Token": "vfy_good"})
    status3, _, body3, _ = call_wsgi(app3, environ3)
    assert status3 == 403
    assert json.loads(body3)["error"]["code"] == "hostname_mismatch"
    assert calls == ["/x"]

    app4 = VerityWSGIMiddleware(
        make_handler(calls),
        "vsk_secret",
        server_url=stub_server.url,
        action="signup",
        hostname="app.example.com",
    )
    status4, _, _, _ = call_wsgi(
        app4, make_environ(headers={"X-Verity-Token": "vfy_good"})
    )
    assert status4 == 201


def test_wsgi_custom_extractor_remote_ip_and_error_hooks(stub_server):
    standard_mock_verity(stub_server, action="signup", want_remote_ip="198.51.100.7")
    calls = []
    app = VerityWSGIMiddleware(
        make_handler(calls),
        "vsk_secret",
        server_url=stub_server.url,
        action="signup",
        token_extractor=lambda environ: environ.get("HTTP_X_CAPTCHA", ""),
        remote_ip=lambda environ: environ.get("HTTP_X_REAL_IP", ""),
    )
    environ = make_environ(
        headers={"X-Captcha": "vfy_good", "X-Real-IP": "198.51.100.7"},
    )
    environ["REMOTE_ADDR"] = "10.0.0.1:1234"
    status, _, _, _ = call_wsgi(app, environ)
    assert status == 201
    assert calls == ["/x"]

    seen = []

    def on_error(err, env, start_response):
        seen.append(err)
        start_response("418 I'm a teapot", [("Content-Type", "text/plain")])
        return [("custom:" + err.code).encode()]

    standard_mock_verity(stub_server)
    app2 = VerityWSGIMiddleware(
        make_handler(calls),
        "vsk_secret",
        server_url=stub_server.url,
        on_error=on_error,
    )
    environ2 = make_environ(headers={"X-Verity-Token": "vfy_used"})
    status2, headers2, body2, _ = call_wsgi(app2, environ2)
    assert status2 == 418
    assert headers2["content-type"] == "text/plain"
    assert body2 == b"custom:token_expired_or_used"
    assert seen and seen[0].code == CODE_TOKEN_EXPIRED_OR_USED

    # Returning False falls back to the default JSON error.
    app3 = VerityWSGIMiddleware(
        make_handler(calls),
        "vsk_secret",
        server_url=stub_server.url,
        on_error=lambda err, env, start_response: False,
        format_error=lambda err: {"custom": {"code": err.code}},
    )
    status3, _, body3, _ = call_wsgi(
        app3, make_environ(headers={"X-Verity-Token": "vfy_used"})
    )
    assert status3 == 403
    assert json.loads(body3) == {"custom": {"code": CODE_TOKEN_EXPIRED_OR_USED}}


@pytest.mark.parametrize(
    "server_status,server_body,want_status,want_code",
    [
        (500, b"boom", 502, "server_unreachable"),
        (
            503,
            b'{"error":{"code":"internal_error","message":"db down"}}',
            502,
            "server_unreachable",
        ),
        (
            429,
            b'{"error":{"code":"rate_limited","message":"slow down"}}',
            429,
            "rate_limited",
        ),
        (200, b'{"success":false,"error-codes":["invalid-input-secret"]}', 502, "invalid_secret"),
        (200, b"not-json", 502, "invalid_server_response"),
        (
            400,
            b'{"error":{"code":"invalid_request","message":"bad"}}',
            502,
            "invalid_request",
        ),
    ],
)
def test_wsgi_server_failures(stub_server, server_status, server_body, want_status, want_code):
    stub_server.responder = lambda req: (server_status, {"Content-Type": "text/plain"}, server_body)
    calls = []
    app = VerityWSGIMiddleware(make_handler(calls), "vsk_secret", server_url=stub_server.url)
    environ = make_environ(headers={"X-Verity-Token": "vfy_token"})
    status, headers, body, _ = call_wsgi(app, environ)
    assert calls == []
    assert status == want_status
    payload = json.loads(body)
    assert payload["error"]["code"] == want_code
    assert headers["cache-control"] == "no-store"


def test_wsgi_unreachable_and_invalid_config():
    calls = []
    import socket

    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    app = VerityWSGIMiddleware(
        make_handler(calls), "vsk_secret", server_url=f"http://127.0.0.1:{port}"
    )
    environ = make_environ(headers={"X-Verity-Token": "vfy_good"})
    status, _, body, _ = call_wsgi(app, environ)
    assert calls == []
    assert status == 502
    assert json.loads(body)["error"]["code"] == "server_unreachable"

    for cfg in (
        {"secret_key": "", "server_url": "https://captcha.example.com"},
        {"secret_key": "vsk_secret", "server_url": ""},
        {"secret_key": "vsk_secret", "server_url": "not-a-url"},
    ):
        app_bad = VerityWSGIMiddleware(make_handler(calls), **cfg)
        status_bad, headers_bad, body_bad, _ = call_wsgi(
            app_bad, make_environ(headers={"X-Verity-Token": "vfy_good"})
        )
        assert status_bad == 500
        assert headers_bad["content-type"] == "application/json"
        assert headers_bad["cache-control"] == "no-store"
        assert json.loads(body_bad)["error"]["code"] == CODE_INVALID_CONFIG
        assert calls == []


def test_wsgi_chunked_oversized_form_fails_closed(stub_server):
    standard_mock_verity(stub_server)
    calls = []
    app = VerityWSGIMiddleware(make_handler(calls), "vsk_secret", server_url=stub_server.url)
    big = urlencode({"verity_token": "vfy_good", "pad": "a" * ((1 << 20) + 10)}).encode()
    environ = make_environ(
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        body=big,
        content_length=None,
    )
    status, _, body, _ = call_wsgi(app, environ)
    assert status == 403
    assert json.loads(body)["error"]["code"] == "missing_token"
    assert calls == []
    assert len(stub_server.requests) == 0


def test_wsgi_assurance_access_enforcement(stub_server):
    standard_mock_verity(stub_server, action="signup")
    calls = []
    app = VerityWSGIMiddleware(
        make_handler(calls),
        "vsk_secret",
        server_url=stub_server.url,
        action="signup",
    )
    environ = make_environ(headers={"X-Verity-Token": "vfy_limited"})
    status, _, body, _ = call_wsgi(app, environ)
    assert calls == []
    assert status == 403
    assert json.loads(body)["error"]["code"] == "limited_access"

    app_allow = VerityWSGIMiddleware(
        make_handler(calls),
        "vsk_secret",
        server_url=stub_server.url,
        action="signup",
        allow_limited=True,
    )
    environ_allow = make_environ(headers={"X-Verity-Token": "vfy_limited"})
    status2, _, _, env2 = call_wsgi(app_allow, environ_allow)
    assert status2 == 201
    assert calls == ["/x"]
    result = env2[RESULT_ENVIRON_KEY]
    assert result.assurance == 1
    assert result.access == "limited"
    assert result.agent["crawler"] == "PerplexityBot"

    app_high = VerityWSGIMiddleware(
        make_handler(calls),
        "vsk_secret",
        server_url=stub_server.url,
        action="signup",
        allow_limited=True,
        require_assurance=2,
    )
    status3, _, body3, _ = call_wsgi(
        app_high, make_environ(headers={"X-Verity-Token": "vfy_limited"})
    )
    assert status3 == 403
    assert json.loads(body3)["error"]["code"] == "insufficient_assurance"

    status_unknown, _, body_unknown, _ = call_wsgi(
        app_allow, make_environ(headers={"X-Verity-Token": "vfy_superadmin"})
    )
    assert status_unknown == 403
    assert json.loads(body_unknown)["error"]["code"] == "limited_access"

    app_human = VerityWSGIMiddleware(
        make_handler(calls),
        "vsk_secret",
        server_url=stub_server.url,
        action="signup",
        require_assurance=2,
    )
    status4, _, _, _ = call_wsgi(
        app_human, make_environ(headers={"X-Verity-Token": "vfy_good"})
    )
    assert status4 == 201
