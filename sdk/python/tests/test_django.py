import json

import pytest

django = pytest.importorskip("django")

from django.conf import settings  # noqa: E402

if not settings.configured:
    settings.configure(
        DEBUG=True,
        SECRET_KEY="test-secret-key",
        ALLOWED_HOSTS=["*"],
        INSTALLED_APPS=[],
        MIDDLEWARE=[],
        DATABASES={
            "default": {
                "ENGINE": "django.db.backends.sqlite3",
                "NAME": ":memory:",
            }
        },
        USE_TZ=True,
        DEFAULT_CHARSET="utf-8",
    )
    django.setup()

from django.http import HttpResponse, JsonResponse  # noqa: E402
from django.test import RequestFactory, override_settings  # noqa: E402

from conftest import standard_mock_verity  # noqa: E402
from verity import CODE_INVALID_CONFIG  # noqa: E402
from verity.django_ext import VerityMiddleware  # noqa: E402


def make_middleware(seen):
    def get_response(request):
        result = getattr(request, "verity_result", None)
        seen.append(request)
        payload = {"ok": True}
        if result is not None:
            payload["action"] = result.action
        payload["body"] = request.body.decode("utf-8")
        return JsonResponse(payload)

    return VerityMiddleware(get_response)


def settings_for(stub, **extra):
    values = {
        "VERITY_SECRET_KEY": "vsk_secret",
        "VERITY_SERVER_URL": stub.url,
        "VERITY_ACTION": None,
        "VERITY_HOSTNAME": None,
    }
    values.update(extra)
    return override_settings(**values)


def test_django_allow_with_json_body_and_result(stub_server):
    standard_mock_verity(stub_server, action="signup", want_remote_ip="203.0.113.5")
    seen = []
    factory = RequestFactory()
    body = '{"email":"a@b.c"}'
    request = factory.post(
        "/x",
        data=body,
        content_type="application/json",
        HTTP_X_VERITY_TOKEN="vfy_good",
        REMOTE_ADDR="203.0.113.5",
    )
    with settings_for(stub_server, VERITY_ACTION="signup"):
        middleware = make_middleware(seen)
        response = middleware(request)
    assert response.status_code == 200
    payload = json.loads(response.content)
    assert payload == {"ok": True, "action": "signup", "body": body}
    assert seen and hasattr(seen[0], "verity_result")


def test_django_missing_token_does_not_call_next_or_siteverify(stub_server):
    standard_mock_verity(stub_server)
    seen = []
    factory = RequestFactory()
    request = factory.post(
        "/x",
        data='{"email":"a@b.c"}',
        content_type="application/json",
        REMOTE_ADDR="203.0.113.5",
    )
    with settings_for(stub_server):
        response = make_middleware(seen)(request)
    assert response.status_code == 403
    assert response["Content-Type"].startswith("application/json")
    assert response["Cache-Control"] == "no-store"
    assert json.loads(response.content) == {
        "error": {"code": "missing_token", "message": "missing verification token"}
    }
    assert seen == []
    assert len(stub_server.requests) == 0


def test_django_json_body_token_and_query_ignored(stub_server):
    standard_mock_verity(stub_server)
    seen = []
    factory = RequestFactory()
    request = factory.post(
        "/x?verity_token=vfy_good",
        data='{"verity_token":"vfy_good"}',
        content_type="application/json",
    )
    with settings_for(stub_server):
        response = make_middleware(seen)(request)
    assert response.status_code == 403
    assert json.loads(response.content)["error"]["code"] == "missing_token"
    assert seen == []


def test_django_form_and_query_tokens(stub_server):
    standard_mock_verity(stub_server, action="signup")
    factory = RequestFactory()
    seen = []
    with settings_for(stub_server, VERITY_ACTION="signup"):
        middleware = make_middleware(seen)
        form_req = factory.post("/x", data={"verity_token": "vfy_good", "email": "a@b.c"})
        resp_form = middleware(form_req)
        query_req = factory.get("/x?verity_token=vfy_good")
        resp_query = middleware(query_req)
    assert resp_form.status_code == 200
    payload = json.loads(resp_form.content)
    assert payload["action"] == "signup"
    assert "vfy_good" in payload["body"]
    assert resp_query.status_code == 200
    assert json.loads(resp_query.content)["action"] == "signup"

    urlencoded = factory.post(
        "/x",
        data="verity_token=vfy_good&email=a%40b.c",
        content_type="application/x-www-form-urlencoded",
    )
    with settings_for(stub_server, VERITY_ACTION="signup"):
        resp_url = make_middleware(seen)(urlencoded)
    assert resp_url.status_code == 200
    assert "verity_token=vfy_good" in json.loads(resp_url.content)["body"]


def test_django_action_hostname_and_token_failures(stub_server):
    standard_mock_verity(stub_server, action="login")
    factory = RequestFactory()
    seen = []
    with settings_for(stub_server, VERITY_ACTION="signup"):
        middleware = make_middleware(seen)
        req = factory.post("/x", HTTP_X_VERITY_TOKEN="vfy_good")
        resp = middleware(req)
    assert resp.status_code == 403
    assert json.loads(resp.content)["error"]["code"] == "action_mismatch"
    assert seen == []

    standard_mock_verity(stub_server, action="signup")
    with settings_for(
        stub_server,
        VERITY_ACTION="signup",
        VERITY_HOSTNAME="expected.example.com",
    ):
        resp_h = make_middleware(seen)(factory.post("/x", HTTP_X_VERITY_TOKEN="vfy_good"))
    assert resp_h.status_code == 403
    assert json.loads(resp_h.content)["error"]["code"] == "hostname_mismatch"

    with settings_for(stub_server):
        middleware = make_middleware(seen)
        resp_used = middleware(factory.post("/x", HTTP_X_VERITY_TOKEN="vfy_used"))
        resp_bad = middleware(factory.post("/x", HTTP_X_VERITY_TOKEN="vfy_bad"))
    assert resp_used.status_code == 403
    assert json.loads(resp_used.content)["error"]["code"] == "token_expired_or_used"
    assert b"vfy_used" not in resp_used.content
    assert resp_bad.status_code == 403
    assert json.loads(resp_bad.content)["error"]["code"] == "invalid_token"


def test_django_custom_extractor_hooks_and_format(stub_server):
    standard_mock_verity(stub_server, action="signup")
    factory = RequestFactory()
    seen = []
    with settings_for(
        stub_server,
        VERITY_ACTION="signup",
        VERITY_TOKEN_EXTRACTOR=lambda request: request.headers.get("X-Captcha"),
        VERITY_REMOTE_IP=lambda request: "198.51.100.7",
    ):
        standard_mock_verity(stub_server, action="signup", want_remote_ip="198.51.100.7")
        middleware = make_middleware(seen)
        resp = middleware(factory.post("/x", HTTP_X_CAPTCHA="vfy_good"))
    assert resp.status_code == 200

    standard_mock_verity(stub_server, action="signup")
    with settings_for(
        stub_server,
        VERITY_ACTION="signup",
        VERITY_ON_ERROR=lambda err, request: HttpResponse(
            "custom:" + err.code, status=418, content_type="text/plain"
        ),
    ):
        middleware = make_middleware(seen)
        resp2 = middleware(factory.post("/x", HTTP_X_VERITY_TOKEN="vfy_used"))
    assert resp2.status_code == 418
    assert resp2.content == b"custom:token_expired_or_used"

    with settings_for(
        stub_server,
        VERITY_ACTION="signup",
        VERITY_FORMAT_ERROR=lambda err: {"custom": {"code": err.code}},
    ):
        middleware = make_middleware(seen)
        resp3 = middleware(factory.post("/x"))
    assert resp3.status_code == 403
    assert json.loads(resp3.content) == {"custom": {"code": "missing_token"}}


def test_django_server_errors_and_invalid_config(stub_server):
    standard_mock_verity(stub_server)
    stub_server.responder = lambda req: (500, {"Content-Type": "text/plain"}, b"boom")
    factory = RequestFactory()
    seen = []
    with settings_for(stub_server):
        resp = make_middleware(seen)(factory.post("/x", HTTP_X_VERITY_TOKEN="vfy_good"))
    assert resp.status_code == 502
    assert json.loads(resp.content)["error"]["code"] == "server_unreachable"

    stub_server.responder = lambda req: (
        429,
        {"Content-Type": "application/json"},
        b'{"error":{"code":"rate_limited","message":"slow down"}}',
    )
    with settings_for(stub_server):
        resp2 = make_middleware(seen)(factory.post("/x", HTTP_X_VERITY_TOKEN="vfy_good"))
    assert resp2.status_code == 429
    assert json.loads(resp2.content)["error"]["code"] == "rate_limited"

    with override_settings(VERITY_SECRET_KEY="vsk_secret", VERITY_SERVER_URL=""):
        resp3 = make_middleware(seen)(factory.post("/x", HTTP_X_VERITY_TOKEN="vfy_good"))
    assert resp3.status_code == 500
    assert resp3["Cache-Control"] == "no-store"
    assert json.loads(resp3.content)["error"]["code"] == CODE_INVALID_CONFIG


def test_django_settings_from_env(monkeypatch, stub_server):
    standard_mock_verity(stub_server, action="signup")
    monkeypatch.setenv("VERITY_SECRET_KEY", "vsk_secret")
    monkeypatch.setenv("VERITY_SERVER_URL", stub_server.url)
    monkeypatch.setenv("VERITY_ACTION", "signup")
    factory = RequestFactory()
    seen = []
    with override_settings(
        VERITY_SECRET_KEY=None,
        VERITY_SERVER_URL=None,
        VERITY_ACTION=None,
        VERITY_HOSTNAME=None,
    ):
        resp = make_middleware(seen)(factory.post("/x", HTTP_X_VERITY_TOKEN="vfy_good"))
    assert resp.status_code == 200
    assert json.loads(resp.content)["action"] == "signup"


def test_django_sends_action_and_enforces_assurance_access(stub_server):
    standard_mock_verity(stub_server, action="signup")
    factory = RequestFactory()
    seen = []
    with settings_for(stub_server, VERITY_ACTION="signup"):
        resp = make_middleware(seen)(factory.post("/x", HTTP_X_VERITY_TOKEN="vfy_good"))
    assert resp.status_code == 200
    assert stub_server.requests[-1]["json"]["action"] == "signup"

    with settings_for(stub_server, VERITY_ACTION="signup"):
        resp_limited = make_middleware(seen)(
            factory.post("/x", HTTP_X_VERITY_TOKEN="vfy_limited")
        )
    assert resp_limited.status_code == 403
    assert json.loads(resp_limited.content)["error"]["code"] == "limited_access"

    with settings_for(stub_server, VERITY_ACTION="signup", VERITY_ALLOW_LIMITED=True):
        resp_allow = make_middleware(seen)(
            factory.post("/x", HTTP_X_VERITY_TOKEN="vfy_limited")
        )
    assert resp_allow.status_code == 200
    assert json.loads(resp_allow.content)["action"] == "signup"

    with settings_for(
        stub_server,
        VERITY_ACTION="signup",
        VERITY_ALLOW_LIMITED=True,
        VERITY_REQUIRE_ASSURANCE=2,
    ):
        resp_high = make_middleware(seen)(
            factory.post("/x", HTTP_X_VERITY_TOKEN="vfy_limited")
        )
    assert resp_high.status_code == 403
    assert json.loads(resp_high.content)["error"]["code"] == "insufficient_assurance"

    with settings_for(stub_server, VERITY_ACTION="signup", VERITY_REQUIRE_ASSURANCE=3):
        resp_human = make_middleware(seen)(
            factory.post("/x", HTTP_X_VERITY_TOKEN="vfy_good")
        )
    assert resp_human.status_code == 403
    assert json.loads(resp_human.content)["error"]["code"] == "insufficient_assurance"
