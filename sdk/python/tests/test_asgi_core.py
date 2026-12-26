import asyncio
import json
from urllib.parse import urlencode

from conftest import standard_mock_verity
from verity import CODE_INVALID_CONFIG, VerityASGIMiddleware


def make_scope(*, method="POST", path="/x", query="", headers=None, client=("203.0.113.5", 5555)):
    raw_headers = []
    for key, value in (headers or {}).items():
        raw_headers.append((key.lower().encode("latin-1"), value.encode("latin-1")))
    return {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "query_string": query.encode("latin-1"),
        "headers": raw_headers,
        "client": client,
        "server": ("localhost", 80),
    }


def run_asgi(app, scope, messages):
    sent = []
    received = []
    inbox = list(messages)

    async def receive():
        if inbox:
            return inbox.pop(0)
        return {"type": "http.disconnect"}

    async def send(message):
        sent.append(message)

    asyncio.run(app(scope, receive, send))
    status = None
    headers = {}
    body = b""
    for message in sent:
        if message["type"] == "http.response.start":
            status = message["status"]
            headers = {k.decode().lower(): v.decode() for k, v in message["headers"]}
        elif message["type"] == "http.response.body":
            body += message.get("body", b"")
    return status, headers, body, sent, scope


def body_messages(body, chunk_size=None):
    if chunk_size is None:
        return [{"type": "http.request", "body": body, "more_body": False}]
    messages = []
    for i in range(0, len(body), chunk_size):
        chunk = body[i : i + chunk_size]
        messages.append(
            {
                "type": "http.request",
                "body": chunk,
                "more_body": i + chunk_size < len(body),
            }
        )
    if not messages:
        messages.append({"type": "http.request", "body": b"", "more_body": False})
    return messages


def make_asgi_app(seen):
    async def app(scope, receive, send):
        body = b""
        while True:
            message = await receive()
            if message.get("type") == "http.request":
                body += message.get("body", b"")
                if not message.get("more_body", False):
                    break
        seen.append((scope, body))
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [(b"content-type", b"application/json")],
            }
        )
        state = scope.get("state", {})
        payload = {
            "body": body.decode(),
            "verity_action": getattr(state.get("verity"), "action", None),
        }
        await send(
            {"type": "http.response.body", "body": json.dumps(payload).encode()}
        )

    return app


def test_asgi_success_json_body_preserved_and_state_attached(stub_server):
    standard_mock_verity(stub_server, action="signup", want_remote_ip="203.0.113.5")
    seen = []
    app = VerityASGIMiddleware(
        make_asgi_app(seen),
        "vsk_secret",
        server_url=stub_server.url,
        action="signup",
    )
    body = b'{"email":"a@b.c"}'
    scope = make_scope(
        headers={"Content-Type": "application/json", "X-Verity-Token": "vfy_good"}
    )
    status, _, resp_body, _, out_scope = run_asgi(app, scope, body_messages(body))
    assert status == 200
    assert seen[0][1] == body
    payload = json.loads(resp_body)
    assert payload == {"body": body.decode(), "verity_action": "signup"}
    assert out_scope["state"]["verity"].success is True


def test_asgi_missing_token_does_not_call_app_or_siteverify(stub_server):
    standard_mock_verity(stub_server)
    seen = []
    app = VerityASGIMiddleware(make_asgi_app(seen), "vsk_secret", server_url=stub_server.url)
    scope = make_scope(headers={"Content-Type": "application/json"})
    status, headers, body, _, _ = run_asgi(app, scope, body_messages(b'{"a":1}'))
    assert status == 403
    assert seen == []
    assert len(stub_server.requests) == 0
    assert headers["content-type"] == "application/json"
    assert headers["cache-control"] == "no-store"
    assert json.loads(body) == {
        "error": {"code": "missing_token", "message": "missing verification token"}
    }


def test_asgi_form_chunked_small_and_oversized(stub_server):
    standard_mock_verity(stub_server, action="signup")
    seen = []
    app = VerityASGIMiddleware(
        make_asgi_app(seen),
        "vsk_secret",
        server_url=stub_server.url,
        action="signup",
    )
    form = urlencode({"verity_token": "vfy_good", "email": "a@b.c"}).encode()
    scope = make_scope(headers={"Content-Type": "application/x-www-form-urlencoded"})
    status, _, resp_body, _, _ = run_asgi(app, scope, body_messages(form, chunk_size=7))
    assert status == 200
    assert seen[0][1] == form
    assert json.loads(resp_body)["verity_action"] == "signup"

    requests_before = len(stub_server.requests)
    big = urlencode(
        {"verity_token": "vfy_good", "pad": "a" * ((1 << 20) + 10)}
    ).encode()
    seen2 = []
    app2 = VerityASGIMiddleware(
        make_asgi_app(seen2),
        "vsk_secret",
        server_url=stub_server.url,
        action="signup",
    )
    scope2 = make_scope(headers={"Content-Type": "application/x-www-form-urlencoded"})
    status2, _, body2, _, _ = run_asgi(app2, scope2, body_messages(big, chunk_size=65536))
    assert status2 == 403
    assert seen2 == []
    assert len(stub_server.requests) == requests_before
    assert json.loads(body2)["error"]["code"] == "missing_token"


def test_asgi_declared_oversized_and_json_query_ignored(stub_server):
    standard_mock_verity(stub_server)
    seen = []
    app = VerityASGIMiddleware(make_asgi_app(seen), "vsk_secret", server_url=stub_server.url)
    scope = make_scope(
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Content-Length": str((1 << 20) + 10),
        },
        query="verity_token=vfy_good",
    )
    status, _, body, _, _ = run_asgi(app, scope, body_messages(b"verity_token=vfy_good"))
    assert status == 403
    assert json.loads(body)["error"]["code"] == "missing_token"
    assert seen == []

    scope2 = make_scope(
        headers={"Content-Type": "application/json"},
        query="verity_token=vfy_good",
    )
    status2, _, body2, _, _ = run_asgi(app, scope2, body_messages(b'{"x":1}'))
    assert status2 == 403
    assert json.loads(body2)["error"]["code"] == "missing_token"


def test_asgi_action_hostname_and_server_errors(stub_server):
    standard_mock_verity(stub_server, action="login")
    seen = []
    app = VerityASGIMiddleware(
        make_asgi_app(seen),
        "vsk_secret",
        server_url=stub_server.url,
        action="signup",
    )
    status, _, body, _, _ = run_asgi(
        app,
        make_scope(headers={"X-Verity-Token": "vfy_good"}),
        body_messages(b""),
    )
    assert status == 403
    assert json.loads(body)["error"]["code"] == "action_mismatch"
    assert seen == []

    standard_mock_verity(stub_server, action="signup")
    app_host = VerityASGIMiddleware(
        make_asgi_app(seen),
        "vsk_secret",
        server_url=stub_server.url,
        action="signup",
        hostname="expected.example.com",
    )
    status_h, _, body_h, _, _ = run_asgi(
        app_host,
        make_scope(headers={"X-Verity-Token": "vfy_good"}),
        body_messages(b""),
    )
    assert status_h == 403
    assert json.loads(body_h)["error"]["code"] == "hostname_mismatch"

    stub_server.responder = lambda req: (
        429,
        {"Content-Type": "application/json"},
        b'{"error":{"code":"rate_limited","message":"slow down"}}',
    )
    app_rate = VerityASGIMiddleware(
        make_asgi_app(seen), "vsk_secret", server_url=stub_server.url
    )
    status_r, _, body_r, _, _ = run_asgi(
        app_rate,
        make_scope(headers={"X-Verity-Token": "vfy_good"}),
        body_messages(b""),
    )
    assert status_r == 429
    assert json.loads(body_r)["error"]["code"] == "rate_limited"

    stub_server.responder = lambda req: (500, {"Content-Type": "text/plain"}, b"boom")
    status_s, _, body_s, _, _ = run_asgi(
        app_rate,
        make_scope(headers={"X-Verity-Token": "vfy_good"}),
        body_messages(b""),
    )
    assert status_s == 502
    assert json.loads(body_s)["error"]["code"] == "server_unreachable"


def test_asgi_custom_extractor_remote_ip_and_hooks(stub_server):
    standard_mock_verity(stub_server, action="signup", want_remote_ip="198.51.100.7")

    def extractor(scope):
        for k, v in scope["headers"]:
            if k == b"x-captcha":
                return v.decode()
        return ""

    seen = []
    app = VerityASGIMiddleware(
        make_asgi_app(seen),
        "vsk_secret",
        server_url=stub_server.url,
        action="signup",
        token_extractor=extractor,
        remote_ip=lambda scope: "198.51.100.7",
    )
    status, _, _, _, _ = run_asgi(
        app,
        make_scope(headers={"X-Captcha": "vfy_good"}),
        body_messages(b""),
    )
    assert status == 200
    assert seen

    standard_mock_verity(stub_server)

    async def async_on_error(err, scope):
        return (418, {"custom": err.code, "status": 418})

    app2 = VerityASGIMiddleware(
        make_asgi_app(seen),
        "vsk_secret",
        server_url=stub_server.url,
        on_error=async_on_error,
    )
    status2, headers2, body2, _, _ = run_asgi(
        app2,
        make_scope(headers={"X-Verity-Token": "vfy_used"}),
        body_messages(b""),
    )
    assert status2 == 418
    assert headers2["content-type"] == "application/json"
    assert headers2["cache-control"] == "no-store"
    assert json.loads(body2) == {"custom": "token_expired_or_used", "status": 418}

    app3 = VerityASGIMiddleware(
        make_asgi_app(seen),
        "vsk_secret",
        server_url=stub_server.url,
        format_error=lambda err: {"custom": {"code": err.code}},
    )
    status3, _, body3, _, _ = run_asgi(
        app3,
        make_scope(headers={"X-Verity-Token": "vfy_used"}),
        body_messages(b""),
    )
    assert status3 == 403
    assert json.loads(body3) == {"custom": {"code": "token_expired_or_used"}}


def test_asgi_invalid_config_and_non_http_passthrough():
    async def app(scope, receive, send):
        await send({"type": "http.response.start", "status": 204, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    middleware = VerityASGIMiddleware(app, "", server_url="")
    status, headers, body, _, _ = run_asgi(
        middleware,
        make_scope(headers={"X-Verity-Token": "vfy_good"}),
        body_messages(b""),
    )
    assert status == 500
    assert headers["content-type"] == "application/json"
    assert headers["cache-control"] == "no-store"
    assert json.loads(body)["error"]["code"] == CODE_INVALID_CONFIG

    # Non-http scopes (websocket/lifespan) pass straight through.
    called = []

    async def ws_app(scope, receive, send):
        called.append(scope["type"])

    mw = VerityASGIMiddleware(ws_app, "vsk_secret", server_url="http://127.0.0.1:1")
    asyncio.run(mw({"type": "lifespan"}, None, None))
    assert called == ["lifespan"]


def test_asgi_sends_action_and_enforces_assurance_access(stub_server):
    standard_mock_verity(stub_server, action="signup")
    seen = []
    app = VerityASGIMiddleware(
        make_asgi_app(seen),
        "vsk_secret",
        server_url=stub_server.url,
        action="signup",
    )
    status, _, _, _, _ = run_asgi(
        app,
        make_scope(headers={"X-Verity-Token": "vfy_good"}),
        body_messages(b""),
    )
    assert status == 200
    assert stub_server.requests[-1]["json"]["action"] == "signup"

    status_l, _, body_l, _, _ = run_asgi(
        app,
        make_scope(headers={"X-Verity-Token": "vfy_limited"}),
        body_messages(b""),
    )
    assert status_l == 403
    assert json.loads(body_l)["error"]["code"] == "limited_access"

    app_allow = VerityASGIMiddleware(
        make_asgi_app(seen),
        "vsk_secret",
        server_url=stub_server.url,
        action="signup",
        allow_limited=True,
    )
    status_a, _, _, _, scope_a = run_asgi(
        app_allow,
        make_scope(headers={"X-Verity-Token": "vfy_limited"}),
        body_messages(b""),
    )
    assert status_a == 200
    result = scope_a["state"]["verity"]
    assert result.assurance == 1
    assert result.access == "limited"
    assert result.agent["class"] == "ai_search"

    app_high = VerityASGIMiddleware(
        make_asgi_app(seen),
        "vsk_secret",
        server_url=stub_server.url,
        action="signup",
        allow_limited=True,
        require_assurance=2,
    )
    status_h, _, body_h, _, _ = run_asgi(
        app_high,
        make_scope(headers={"X-Verity-Token": "vfy_limited"}),
        body_messages(b""),
    )
    assert status_h == 403
    assert json.loads(body_h)["error"]["code"] == "insufficient_assurance"
