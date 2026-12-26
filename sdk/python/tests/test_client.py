import time

import pytest

from conftest import json_response
from verity import (
    CODE_ACTION_MISMATCH,
    CODE_INSUFFICIENT_ASSURANCE,
    CODE_INVALID_CONFIG,
    CODE_IP_MISMATCH,
    CODE_LIMITED_ACCESS,
    CODE_MISSING_REMOTE_IP,
    CODE_INVALID_SECRET,
    CODE_INVALID_SERVER_RESPONSE,
    CODE_INVALID_TOKEN,
    CODE_MISSING_TOKEN,
    CODE_RATE_LIMITED,
    CODE_SERVER_UNREACHABLE,
    CODE_TOKEN_EXPIRED_OR_USED,
    CODE_VERIFICATION_FAILED,
    InsufficientAssuranceError,
    ActionMismatchError,
    InvalidConfigError,
    InvalidSecretError,
    InvalidServerResponseError,
    InvalidTokenError,
    IPMismatchError,
    LimitedAccessError,
    MissingRemoteIPError,
    MissingTokenError,
    RateLimitedError,
    ServerUnreachableError,
    SiteVerifyResponse,
    TokenExpiredOrUsedError,
    VerityClient,
    VerificationFailedError,
    VerityError,
    check_response,
    map_siteverify_error_codes,
    status_for_code,
)


def make_client(url, **kw):
    kw.setdefault("secret_key", "vsk_secret")
    return VerityClient(server_url=url, **kw)


def test_new_client_validation():
    for kwargs in (
        {"secret_key": "", "server_url": "https://captcha.example.com"},
        {"secret_key": "   ", "server_url": "https://captcha.example.com"},
        {"secret_key": "vsk_abc", "server_url": ""},
        {"secret_key": "vsk_abc", "server_url": "/api"},
        {"secret_key": "vsk_abc", "server_url": "ftp://captcha.example.com"},
        {"secret_key": "vsk_abc", "server_url": "https://"},
        {"secret_key": "vsk_abc", "server_url": "https:///path"},
    ):
        with pytest.raises(InvalidConfigError) as exc:
            VerityClient(**kwargs)
        assert exc.value.code == CODE_INVALID_CONFIG
        assert exc.value.status_code == 0
        assert status_for_code(exc.value.code) == 500


def test_new_client_trims_url_and_defaults():
    c = VerityClient("vsk_abc", server_url="https://captcha.example.com///")
    assert c.server_url == "https://captcha.example.com"
    assert c.timeout == 5.0
    c2 = VerityClient("vsk_abc", server_url="http://127.0.0.1:8080", timeout=2)
    assert c2.timeout == 2.0
    c3 = VerityClient("vsk_abc", server_url="http://127.0.0.1:8080", timeout=0)
    assert c3.timeout == 5.0
    assert "vsk_abc" not in repr(c)


def test_siteverify_success_payload_and_response(stub_server):
    stub_server.responder = lambda req: json_response(
        {
            "success": True,
            "sitekey": "pub_123",
            "action": "signup",
            "hostname": "app.example.com",
            "challenge_ts": "2026-01-01T00:00:05Z",
            "challenge_type": "image",
            "error-codes": [],
        }
    )
    c = make_client(stub_server.url + "/")
    resp = c.siteverify("vfy_token")
    assert resp.success is True
    assert resp.is_success() is True
    assert resp.sitekey == "pub_123"
    assert resp.action == "signup"
    assert resp.hostname == "app.example.com"
    assert resp.challenge_ts == "2026-01-01T00:00:05Z"
    assert resp.challenge_type == "image"
    assert resp.error_codes == []
    assert resp.raw["sitekey"] == "pub_123"
    assert resp.to_error() is None

    assert len(stub_server.requests) == 1
    req = stub_server.requests[0]
    assert req["method"] == "POST"
    assert req["path"] == "/api/v1/siteverify"
    assert req["headers"]["accept"] == "application/json"
    assert req["headers"]["content-type"] == "application/json"
    assert req["json"] == {"secret": "vsk_secret", "response": "vfy_token"}
    assert "remoteip" not in req["json"]


def test_siteverify_sends_remote_ip(stub_server):
    stub_server.responder = lambda req: json_response({"success": True, "action": "signup"})
    c = make_client(stub_server.url)
    resp = c.siteverify("vfy_token", "203.0.113.10")
    assert resp.success is True
    assert stub_server.requests[0]["json"]["remoteip"] == "203.0.113.10"


def test_siteverify_empty_remote_ip_omitted(stub_server):
    stub_server.responder = lambda req: json_response({"success": True})
    c = make_client(stub_server.url)
    c.siteverify("vfy_token", "")
    assert "remoteip" not in stub_server.requests[0]["json"]


@pytest.mark.parametrize(
    "server_code,want_code,want_cls",
    [
        ("missing-input-secret", CODE_INVALID_SECRET, InvalidSecretError),
        ("invalid-input-secret", CODE_INVALID_SECRET, InvalidSecretError),
        ("missing-input-response", CODE_MISSING_TOKEN, MissingTokenError),
        ("invalid-input-response", CODE_INVALID_TOKEN, InvalidTokenError),
        ("timeout-or-duplicate", CODE_TOKEN_EXPIRED_OR_USED, TokenExpiredOrUsedError),
        ("action-mismatch", CODE_ACTION_MISMATCH, ActionMismatchError),
        ("ip-mismatch", CODE_IP_MISMATCH, IPMismatchError),
        ("missing-input-remoteip", CODE_MISSING_REMOTE_IP, MissingRemoteIPError),
        ("something-else", CODE_VERIFICATION_FAILED, VerificationFailedError),
    ],
)
def test_siteverify_error_code_mapping(stub_server, server_code, want_code, want_cls):
    stub_server.responder = lambda req: json_response(
        {"success": False, "error-codes": [server_code]}
    )
    c = make_client(stub_server.url)
    resp = c.siteverify("vfy_token")
    assert isinstance(resp, SiteVerifyResponse)
    assert resp.success is False
    assert resp.is_success() is False
    assert resp.error_codes == [server_code]
    err = resp.to_error()
    assert isinstance(err, want_cls)
    assert isinstance(err, VerityError)
    assert err.code == want_code
    assert err.status_code == 200
    assert err.error_codes == [server_code]
    response, error = __import__("verity").verify_token(c, "vfy_token")
    assert response is not None and response.success is False
    assert error is not None and error.code == want_code


def test_siteverify_no_error_codes(stub_server):
    stub_server.responder = lambda req: json_response({"success": False})
    c = make_client(stub_server.url)
    resp = c.siteverify("vfy_token")
    assert resp.success is False
    err = resp.to_error()
    assert isinstance(err, VerificationFailedError)
    assert err.code == CODE_VERIFICATION_FAILED
    assert "verification failed" in err.message


def test_map_siteverify_error_codes_messages():
    assert map_siteverify_error_codes(["missing-input-secret"]) == (
        CODE_INVALID_SECRET,
        "site secret key was rejected by the verity server",
    )
    assert map_siteverify_error_codes(["invalid-input-secret"]) == (
        CODE_INVALID_SECRET,
        "site secret key was rejected by the verity server",
    )
    assert map_siteverify_error_codes(["missing-input-response"]) == (
        CODE_MISSING_TOKEN,
        "missing verification token",
    )
    assert map_siteverify_error_codes(["invalid-input-response"]) == (
        CODE_INVALID_TOKEN,
        "invalid verification token",
    )
    assert map_siteverify_error_codes(["timeout-or-duplicate"]) == (
        CODE_TOKEN_EXPIRED_OR_USED,
        "verification token expired or was already used",
    )
    assert map_siteverify_error_codes(["action-mismatch"]) == (
        CODE_ACTION_MISMATCH,
        "verification token was issued for a different action",
    )
    assert map_siteverify_error_codes(["ip-mismatch"]) == (
        CODE_IP_MISMATCH,
        "verification token was issued for a different IP address",
    )
    assert map_siteverify_error_codes(["missing-input-remoteip"]) == (
        CODE_MISSING_REMOTE_IP,
        "remoteip is required for this verification",
    )
    assert map_siteverify_error_codes(["something-else"]) == (
        CODE_VERIFICATION_FAILED,
        "verification failed: something-else",
    )
    assert map_siteverify_error_codes([]) == (
        CODE_VERIFICATION_FAILED,
        "verification failed",
    )


@pytest.mark.parametrize(
    "status,body,want_code,want_msg,want_status,want_cls",
    [
        (500, b"internal error", CODE_SERVER_UNREACHABLE, "", 500, ServerUnreachableError),
        (
            503,
            b'{"error":{"code":"internal_error","message":"db down"}}',
            CODE_SERVER_UNREACHABLE,
            "",
            503,
            ServerUnreachableError,
        ),
        (
            429,
            b'{"error":{"code":"rate_limited","message":"slow down"}}',
            CODE_RATE_LIMITED,
            "slow down",
            429,
            RateLimitedError,
        ),
        (429, b"slow down", CODE_RATE_LIMITED, "rate limited", 429, RateLimitedError),
        (
            400,
            b'{"error":{"code":"invalid_request","message":"bad field"}}',
            "invalid_request",
            "bad field",
            400,
            VerityError,
        ),
        (404, b"not found", CODE_INVALID_SERVER_RESPONSE, "", 404, InvalidServerResponseError),
    ],
)
def test_siteverify_http_errors(stub_server, status, body, want_code, want_msg, want_status, want_cls):
    stub_server.responder = lambda req: (status, {"Content-Type": "text/plain"}, body)
    c = make_client(stub_server.url)
    with pytest.raises(want_cls) as excinfo:
        c.siteverify("vfy_token")
    err = excinfo.value
    assert isinstance(err, VerityError)
    assert err.code == want_code
    assert err.status_code == want_status
    if want_msg:
        assert err.message == want_msg
    if want_code == "invalid_request":
        assert type(err) is VerityError


def test_siteverify_malformed_json(stub_server):
    for body in (b"not json", b'{"success":', b"[]", b'{"success":"yes"}'):
        stub_server.responder = lambda req, b=body: (200, {"Content-Type": "application/json"}, b)
        c = make_client(stub_server.url)
        with pytest.raises(InvalidServerResponseError) as excinfo:
            c.siteverify("vfy_token")
        assert excinfo.value.code == CODE_INVALID_SERVER_RESPONSE
        assert excinfo.value.status_code == 200


def test_siteverify_unreachable():
    s = __import__("socket").socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    c = VerityClient("vsk_secret", server_url=f"http://127.0.0.1:{port}")
    with pytest.raises(ServerUnreachableError) as excinfo:
        c.siteverify("vfy_token")
    assert excinfo.value.code == CODE_SERVER_UNREACHABLE
    assert excinfo.value.status_code == 0


def test_siteverify_timeout(stub_server):
    stub_server.delay = 0.6
    c = make_client(stub_server.url, timeout=0.1)
    start = time.monotonic()
    with pytest.raises(ServerUnreachableError):
        c.siteverify("vfy_token")
    assert time.monotonic() - start < 2.0


def test_check_response_action_and_hostname():
    resp = SiteVerifyResponse(
        success=True, action="login", hostname="app.example.com"
    )
    assert check_response(resp, action="login", hostname="app.example.com") is None
    err = check_response(resp, action="signup")
    assert err is not None and err.code == "action_mismatch" and err.status_code == 403
    err = check_response(resp, hostname="other.example.com")
    assert err is not None and err.code == "hostname_mismatch" and err.status_code == 403
    # Empty config accepts any action/hostname.
    assert check_response(resp) is None
    failed = SiteVerifyResponse(success=False, error_codes=["invalid-input-response"])
    err = check_response(failed, action="login")
    assert err is not None and err.code == CODE_INVALID_TOKEN


def test_error_str_and_to_dict():
    err = InvalidTokenError("invalid verification token", status_code=403)
    assert str(err) == "verity: invalid_token: invalid verification token"
    assert err.to_dict() == {
        "error": {"code": "invalid_token", "message": "invalid verification token"}
    }
    assert str(VerityError(code="custom")) == "verity: custom"
    assert status_for_code("invalid_token") == 403
    assert status_for_code("token_expired_or_used") == 403
    assert status_for_code("action_mismatch") == 403
    assert status_for_code("hostname_mismatch") == 403
    assert status_for_code("rate_limited") == 429
    assert status_for_code("invalid_secret") == 502
    assert status_for_code("invalid_config") == 500


def test_siteverify_sends_action_and_parses_metadata(stub_server):
    stub_server.responder = lambda req: json_response(
        {
            "success": True,
            "action": "signup",
            "assurance": 1,
            "access": "limited",
            "agent": {"class": "ai_search", "crawler": "PerplexityBot", "verified": True},
            "error-codes": [],
        }
    )
    c = make_client(stub_server.url, action="signup")
    resp = c.siteverify("vfy_token", "203.0.113.10")
    assert stub_server.requests[0]["json"]["action"] == "signup"
    assert resp.assurance == 1
    assert resp.access == "limited"
    assert resp.agent == {
        "class": "ai_search",
        "crawler": "PerplexityBot",
        "verified": True,
    }

    resp2 = c.siteverify("vfy_token", action="login")
    assert stub_server.requests[1]["json"]["action"] == "login"
    c.siteverify("vfy_token", action="")
    assert "action" not in stub_server.requests[2]["json"]
    assert resp2.action == "signup"


def test_siteverify_rejects_malformed_metadata(stub_server):
    for body in (
        {"success": True, "assurance": "2"},
        {"success": True, "access": 1},
        {"success": True, "agent": "bot"},
    ):
        stub_server.responder = lambda req, b=body: json_response(b)
        c = make_client(stub_server.url)
        with pytest.raises(InvalidServerResponseError):
            c.siteverify("vfy_token")


def test_check_response_assurance_and_limited_access():
    limited = SiteVerifyResponse(
        success=True,
        action="signup",
        assurance=1,
        access="limited",
        agent={"class": "ai_search", "crawler": "PerplexityBot", "verified": True},
    )
    err = check_response(limited)
    assert isinstance(err, LimitedAccessError)
    assert err.code == CODE_LIMITED_ACCESS and err.status_code == 403
    err = check_response(limited, allow_limited=True)
    assert err is None
    err = check_response(limited, allow_limited=True, require_assurance=2)
    assert isinstance(err, InsufficientAssuranceError)
    assert err.code == CODE_INSUFFICIENT_ASSURANCE and err.status_code == 403
    assert check_response(limited, allow_limited=True, require_assurance=1) is None
    human = SiteVerifyResponse(success=True, action="signup", assurance=2)
    assert check_response(human, require_assurance=2) is None
    err = check_response(human, require_assurance=3)
    assert isinstance(err, InsufficientAssuranceError)
    full = SiteVerifyResponse(success=True, action="signup", assurance=2, access="full")
    assert check_response(full) is None
    unknown = SiteVerifyResponse(
        success=True, action="signup", assurance=2, access="superadmin"
    )
    for allow in (False, True):
        err = check_response(unknown, allow_limited=allow)
        assert isinstance(err, LimitedAccessError)
        assert err.code == CODE_LIMITED_ACCESS and err.status_code == 403
