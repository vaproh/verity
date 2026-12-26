import json

import pytest

from conftest import standard_mock_verity

fastapi = pytest.importorskip("fastapi")
pytest.importorskip("httpx")

from fastapi import FastAPI, Request  # noqa: E402
from fastapi.responses import JSONResponse  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from verity import CODE_INVALID_CONFIG  # noqa: E402
from verity.asgi import VerityMiddleware  # noqa: E402


def make_app(stub, *, action=None, hostname=None, **mw_kwargs):
    app = FastAPI()
    app.add_middleware(
        VerityMiddleware,
        secret_key=mw_kwargs.pop("secret_key", "vsk_secret"),
        server_url=mw_kwargs.pop("server_url", stub.url),
        action=action,
        hostname=hostname,
        **mw_kwargs,
    )

    @app.post("/protected")
    async def protected(request: Request):
        body = await request.body()
        return {
            "ok": True,
            "action": request.state.verity.action,
            "body": body.decode(),
        }

    return app


def test_fastapi_allow_json_body_preserved(stub_server):
    standard_mock_verity(stub_server, action="signup", want_remote_ip="203.0.113.5")
    app = make_app(stub_server, action="signup")
    client = TestClient(app, client=("203.0.113.5", 5555))
    body = '{"email":"a@b.c"}'
    resp = client.post(
        "/protected",
        content=body,
        headers={"Content-Type": "application/json", "X-Verity-Token": "vfy_good"},
    )
    assert resp.status_code == 200
    assert resp.json() == {"ok": True, "action": "signup", "body": body}


def test_fastapi_missing_token_and_errors(stub_server):
    standard_mock_verity(stub_server)
    app = make_app(stub_server)
    client = TestClient(app, client=("203.0.113.5", 5555))
    resp = client.post("/protected", json={"a": 1})
    assert resp.status_code == 403
    assert resp.headers["content-type"].startswith("application/json")
    assert resp.headers["cache-control"] == "no-store"
    assert resp.json() == {
        "error": {"code": "missing_token", "message": "missing verification token"}
    }
    assert len(stub_server.requests) == 0


def test_fastapi_action_hostname_and_form_token(stub_server):
    standard_mock_verity(stub_server, action="login")
    app = make_app(stub_server, action="signup")
    client = TestClient(app)
    resp = client.post("/protected", headers={"X-Verity-Token": "vfy_good"})
    assert resp.status_code == 403
    assert resp.json()["error"]["code"] == "action_mismatch"

    standard_mock_verity(stub_server, action="signup")
    app_h = make_app(stub_server, action="signup", hostname="expected.example.com")
    resp_h = TestClient(app_h).post("/protected", headers={"X-Verity-Token": "vfy_good"})
    assert resp_h.status_code == 403
    assert resp_h.json()["error"]["code"] == "hostname_mismatch"

    app_form = make_app(stub_server, action="signup")
    resp_f = TestClient(app_form).post(
        "/protected", data={"verity_token": "vfy_good", "email": "a@b.c"}
    )
    assert resp_f.status_code == 200
    assert resp_f.json()["action"] == "signup"
    assert "verity_token=vfy_good" in resp_f.json()["body"]

    resp_used = TestClient(app_form).post(
        "/protected", headers={"X-Verity-Token": "vfy_used"}
    )
    assert resp_used.status_code == 403
    assert resp_used.json()["error"]["code"] == "token_expired_or_used"


def test_fastapi_oversized_form_and_json_query_ignored(stub_server):
    standard_mock_verity(stub_server)
    app = make_app(stub_server)
    client = TestClient(app)
    big = "verity_token=vfy_good&pad=" + ("a" * ((1 << 20) + 10))
    resp = client.post(
        "/protected",
        content=big,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    assert resp.status_code == 403
    assert resp.json()["error"]["code"] == "missing_token"
    assert len(stub_server.requests) == 0

    resp2 = client.post(
        "/protected?verity_token=vfy_good",
        json={"verity_token": "vfy_good"},
    )
    assert resp2.status_code == 403
    assert resp2.json()["error"]["code"] == "missing_token"


def test_fastapi_custom_hooks_format_and_extractor(stub_server):
    standard_mock_verity(stub_server, action="signup")

    def extractor(scope):
        for key, value in scope["headers"]:
            if key == b"x-captcha":
                return value.decode()
        return None

    app = make_app(stub_server, action="signup", token_extractor=extractor)
    resp = TestClient(app).post("/protected", headers={"X-Captcha": "vfy_good"})
    assert resp.status_code == 200

    standard_mock_verity(stub_server, action="signup")

    def on_error(error, scope):
        return JSONResponse({"custom": error.code}, status_code=418)

    app2 = make_app(stub_server, action="signup", on_error=on_error)
    resp2 = TestClient(app2).post("/protected", headers={"X-Verity-Token": "vfy_used"})
    assert resp2.status_code == 418
    assert resp2.json() == {"custom": "token_expired_or_used"}

    app3 = make_app(
        stub_server,
        action="signup",
        format_error=lambda err: {"custom": {"code": err.code}},
    )
    resp3 = TestClient(app3).post("/protected", headers={"X-Verity-Token": "vfy_bad"})
    assert resp3.status_code == 403
    assert resp3.json() == {"custom": {"code": "invalid_token"}}


def test_fastapi_server_errors_and_invalid_config(stub_server):
    standard_mock_verity(stub_server)
    stub_server.responder = lambda req: (500, {"Content-Type": "text/plain"}, b"boom")
    app = make_app(stub_server)
    resp = TestClient(app).post("/protected", headers={"X-Verity-Token": "vfy_good"})
    assert resp.status_code == 502
    assert resp.json()["error"]["code"] == "server_unreachable"

    stub_server.responder = lambda req: (
        429,
        {"Content-Type": "application/json"},
        b'{"error":{"code":"rate_limited","message":"slow down"}}',
    )
    resp2 = TestClient(app).post("/protected", headers={"X-Verity-Token": "vfy_good"})
    assert resp2.status_code == 429
    assert resp2.json()["error"]["code"] == "rate_limited"

    app_bad = make_app(stub_server, secret_key="", server_url="")
    resp3 = TestClient(app_bad).post("/protected", headers={"X-Verity-Token": "vfy_good"})
    assert resp3.status_code == 500
    assert resp3.json()["error"]["code"] == CODE_INVALID_CONFIG
