import json

import pytest

from conftest import standard_mock_verity

flask = pytest.importorskip("flask")

from verity import CODE_INVALID_CONFIG  # noqa: E402
from verity.flask_ext import Verity, require_verity  # noqa: E402


def make_app(stub, verity_action=None, verity_hostname=None, ext_kwargs=None, init_kwargs=None):
    app = flask.Flask(__name__)
    app.config["TESTING"] = True
    extension = Verity()
    kwargs = {
        "secret_key": "vsk_secret",
        "server_url": stub.url,
        "action": verity_action,
        "hostname": verity_hostname,
    }
    kwargs.update(init_kwargs or {})
    extension.init_app(app, **kwargs)

    @app.post("/protected")
    @extension.protect()
    def protected():
        return flask.jsonify(
            {
                "ok": True,
                "action": flask.g.verity_result.action,
                "body": flask.request.get_data(as_text=True),
            }
        )

    @app.post("/strict")
    @require_verity(action="signup")
    def strict():
        return flask.jsonify({"ok": True})

    @app.post("/bare")
    @require_verity
    def bare():
        return flask.jsonify({"ok": True})

    return app, extension


def test_flask_allow_with_json_body_and_g_result(stub_server):
    standard_mock_verity(stub_server, action="signup", want_remote_ip="203.0.113.5")
    app, _ = make_app(stub_server, verity_action="signup")
    client = app.test_client()
    body = '{"email":"a@b.c"}'
    resp = client.post(
        "/protected",
        data=body,
        content_type="application/json",
        headers={"X-Verity-Token": "vfy_good"},
        environ_base={"REMOTE_ADDR": "203.0.113.5"},
    )
    assert resp.status_code == 200
    assert resp.get_json() == {"ok": True, "action": "signup", "body": body}


def test_flask_missing_token_and_no_siteverify_call(stub_server):
    standard_mock_verity(stub_server)
    app, _ = make_app(stub_server)
    client = app.test_client()
    resp = client.post(
        "/protected",
        data='{"a":1}',
        content_type="application/json",
        environ_base={"REMOTE_ADDR": "203.0.113.5"},
    )
    assert resp.status_code == 403
    assert resp.headers["Content-Type"].startswith("application/json")
    assert resp.headers["Cache-Control"] == "no-store"
    assert resp.get_json() == {
        "error": {"code": "missing_token", "message": "missing verification token"}
    }
    assert len(stub_server.requests) == 0


def test_flask_action_hostname_and_bare_decorator(stub_server):
    standard_mock_verity(stub_server, action="login")
    app, _ = make_app(stub_server, verity_action="signup")
    client = app.test_client()
    resp = client.post("/protected", headers={"X-Verity-Token": "vfy_good"})
    assert resp.status_code == 403
    assert resp.get_json()["error"]["code"] == "action_mismatch"

    standard_mock_verity(stub_server, action="signup")
    app2, _ = make_app(stub_server, verity_action="signup", verity_hostname="expected.example.com")
    resp2 = app2.test_client().post("/protected", headers={"X-Verity-Token": "vfy_good"})
    assert resp2.status_code == 403
    assert resp2.get_json()["error"]["code"] == "hostname_mismatch"

    standard_mock_verity(stub_server, action="signup")
    app3, _ = make_app(stub_server, verity_action=None)
    resp3 = app3.test_client().post("/bare", headers={"X-Verity-Token": "vfy_good"})
    assert resp3.status_code == 200
    resp4 = app3.test_client().post("/strict", headers={"X-Verity-Token": "vfy_good"})
    assert resp4.status_code == 200

    standard_mock_verity(stub_server, action="login")
    resp5 = app3.test_client().post("/strict", headers={"X-Verity-Token": "vfy_good"})
    assert resp5.status_code == 403
    assert resp5.get_json()["error"]["code"] == "action_mismatch"


def test_flask_form_token_and_token_failures(stub_server):
    standard_mock_verity(stub_server, action="signup")
    app, _ = make_app(stub_server, verity_action="signup")
    client = app.test_client()
    resp = client.post("/protected", data={"verity_token": "vfy_good", "email": "a@b.c"})
    assert resp.status_code == 200
    assert resp.get_json()["action"] == "signup"

    resp_used = client.post("/protected", headers={"X-Verity-Token": "vfy_used"})
    assert resp_used.status_code == 403
    assert resp_used.get_json()["error"]["code"] == "token_expired_or_used"
    assert b"vfy_used" not in resp_used.data

    resp_bad = client.post("/protected", headers={"X-Verity-Token": "vfy_bad"})
    assert resp_bad.status_code == 403
    assert resp_bad.get_json()["error"]["code"] == "invalid_token"


def test_flask_custom_extractor_hooks_and_format(stub_server):
    standard_mock_verity(stub_server, action="signup")
    app, _ = make_app(
        stub_server,
        verity_action="signup",
        init_kwargs={
            "token_extractor": lambda request: request.headers.get("X-Captcha"),
        },
    )
    resp = app.test_client().post("/protected", headers={"X-Captcha": "vfy_good"})
    assert resp.status_code == 200

    standard_mock_verity(stub_server, action="signup")
    app2, _ = make_app(
        stub_server,
        verity_action="signup",
        init_kwargs={
            "format_error": lambda err: {"custom": {"code": err.code}},
            "on_error": lambda err, req: flask.Response(
                "hook:" + err.code, status=418, mimetype="text/plain"
            )
            if req.headers.get("X-Custom") == "yes"
            else None,
        },
    )
    client2 = app2.test_client()
    resp2 = client2.post("/protected", headers={"X-Verity-Token": "vfy_used"})
    assert resp2.status_code == 403
    assert resp2.get_json() == {"custom": {"code": "token_expired_or_used"}}

    resp3 = client2.post(
        "/protected",
        headers={"X-Verity-Token": "vfy_bad", "X-Custom": "yes"},
    )
    assert resp3.status_code == 418
    assert resp3.data == b"hook:invalid_token"

    resp4 = client2.post("/protected", headers={"X-Custom": "yes"})
    assert resp4.status_code == 418
    assert resp4.data == b"hook:missing_token"


def test_flask_server_errors_and_invalid_config(stub_server):
    standard_mock_verity(stub_server, action="signup")
    stub_server.responder = lambda req: (
        500,
        {"Content-Type": "text/plain"},
        b"boom",
    )
    app, _ = make_app(stub_server, verity_action="signup")
    resp = app.test_client().post("/protected", headers={"X-Verity-Token": "vfy_good"})
    assert resp.status_code == 502
    assert resp.get_json()["error"]["code"] == "server_unreachable"

    stub_server.responder = lambda req: (
        429,
        {"Content-Type": "application/json"},
        b'{"error":{"code":"rate_limited","message":"slow down"}}',
    )
    resp2 = app.test_client().post("/protected", headers={"X-Verity-Token": "vfy_good"})
    assert resp2.status_code == 429
    assert resp2.get_json()["error"]["code"] == "rate_limited"

    app_bad, _ = make_app(
        stub_server,
        init_kwargs={"secret_key": "", "server_url": ""},
    )
    resp3 = app_bad.test_client().post("/protected", headers={"X-Verity-Token": "vfy_good"})
    assert resp3.status_code == 500
    assert resp3.get_json()["error"]["code"] == CODE_INVALID_CONFIG


def test_flask_config_from_env(monkeypatch, stub_server):
    standard_mock_verity(stub_server, action="signup")
    monkeypatch.setenv("VERITY_SECRET_KEY", "vsk_secret")
    monkeypatch.setenv("VERITY_SERVER_URL", stub_server.url)
    monkeypatch.setenv("VERITY_ACTION", "signup")
    app = flask.Flask(__name__)
    Verity().init_app(app)

    @app.post("/env")
    @require_verity()
    def env_view():
        return flask.jsonify({"ok": True, "action": flask.g.verity_result.action})

    resp = app.test_client().post("/env", headers={"X-Verity-Token": "vfy_good"})
    assert resp.status_code == 200
    assert resp.get_json()["action"] == "signup"


def test_flask_sends_action_and_enforces_assurance_access(stub_server):
    standard_mock_verity(stub_server, action="signup")
    app, _ = make_app(stub_server, verity_action="signup")
    client = app.test_client()
    resp = client.post("/protected", headers={"X-Verity-Token": "vfy_good"})
    assert resp.status_code == 200
    assert stub_server.requests[-1]["json"]["action"] == "signup"

    resp_limited = client.post("/protected", headers={"X-Verity-Token": "vfy_limited"})
    assert resp_limited.status_code == 403
    assert resp_limited.get_json()["error"]["code"] == "limited_access"

    app_allow, _ = make_app(
        stub_server,
        verity_action="signup",
        init_kwargs={"allow_limited": True},
    )
    resp_allow = app_allow.test_client().post(
        "/protected", headers={"X-Verity-Token": "vfy_limited"}
    )
    assert resp_allow.status_code == 200
    assert resp_allow.get_json()["action"] == "signup"

    app_high, _ = make_app(
        stub_server,
        verity_action="signup",
        init_kwargs={"allow_limited": True, "require_assurance": 2},
    )
    resp_high = app_high.test_client().post(
        "/protected", headers={"X-Verity-Token": "vfy_limited"}
    )
    assert resp_high.status_code == 403
    assert resp_high.get_json()["error"]["code"] == "insufficient_assurance"

    app_human, _ = make_app(
        stub_server,
        verity_action="signup",
        init_kwargs={"require_assurance": 3},
    )
    resp_human = app_human.test_client().post(
        "/protected", headers={"X-Verity-Token": "vfy_good"}
    )
    assert resp_human.status_code == 403
    assert resp_human.get_json()["error"]["code"] == "insufficient_assurance"
