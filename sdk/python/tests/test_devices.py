import time

import pytest

from conftest import json_response
from verity import (
    ADMIN_DEVICES_PATH,
    AdminDevicesClient,
    CreateDeviceRequest,
    Device,
    InvalidConfigError,
    InvalidServerResponseError,
    RateLimitedError,
    ServerUnreachableError,
    VerityError,
)


ADMIN_KEY = "vak_secret_admin_key"


def make_client(url, **kw):
    kw.setdefault("api_key", ADMIN_KEY)
    return AdminDevicesClient(server_url=url, **kw)


def device_payload(**overrides):
    data = {
        "id": "dev_1",
        "label": "Living room TV",
        "host": "media.example.com",
        "mode": "url",
        "credential": "https://media.example.com/d/vd_abc.def/",
        "created_at": "2026-01-01T00:00:00Z",
        "expires_at": "2026-04-01T00:00:00Z",
        "revoked_at": None,
        "last_seen_at": None,
    }
    data.update(overrides)
    return data


def test_admin_client_validation_and_repr():
    for kwargs in (
        {"api_key": "", "server_url": "https://captcha.example.com"},
        {"api_key": "   ", "server_url": "https://captcha.example.com"},
        {"api_key": "vak_abc", "server_url": ""},
        {"api_key": "vak_abc", "server_url": "/api"},
        {"api_key": "vak_abc", "server_url": "ftp://captcha.example.com"},
    ):
        with pytest.raises(InvalidConfigError) as exc:
            AdminDevicesClient(**kwargs)
        assert exc.value.code == "invalid_config"
    c = AdminDevicesClient(ADMIN_KEY, server_url="https://captcha.example.com///")
    assert c.server_url == "https://captcha.example.com"
    assert c.timeout == 5.0
    assert ADMIN_KEY not in repr(c)
    assert ADMIN_DEVICES_PATH == "/api/v1/admin/devices"
    c2 = AdminDevicesClient(ADMIN_KEY, server_url="http://127.0.0.1:8080", timeout=0)
    assert c2.timeout == 5.0


def test_list_devices(stub_server):
    stub_server.responder = lambda req: json_response(
        {
            "devices": [
                device_payload(),
                device_payload(
                    id="dev_2",
                    label="Header box",
                    mode="header",
                    credential="vd_xyz.123",
                    last_seen_at="2026-01-02T00:00:00Z",
                ),
                device_payload(
                    id="dev_3",
                    label="Revoked",
                    mode="header",
                    credential="",
                    revoked_at="2026-01-03T00:00:00Z",
                ),
            ]
        }
    )
    c = make_client(stub_server.url + "/")
    devices = c.list_devices()
    assert len(devices) == 3
    assert devices[0].id == "dev_1"
    assert isinstance(devices[0], Device)
    assert devices[0].credential == devices[0].url
    assert devices[0].token == "vd_abc.def"
    assert devices[0].created_at == "2026-01-01T00:00:00Z"
    assert devices[0].raw["id"] == "dev_1"
    assert devices[1].token == "vd_xyz.123"
    assert devices[1].url == ""
    assert devices[1].last_seen_at == "2026-01-02T00:00:00Z"
    assert devices[2].credential == ""
    assert devices[2].url == "" and devices[2].token == ""
    assert devices[2].revoked_at == "2026-01-03T00:00:00Z"
    assert "vd_abc.def" not in repr(devices[0])
    assert ADMIN_KEY not in repr(devices[0])

    req = stub_server.requests[0]
    assert req["method"] == "GET"
    assert req["path"] == "/api/v1/admin/devices"
    assert req["headers"]["authorization"] == f"Bearer {ADMIN_KEY}"
    assert req["headers"]["accept"] == "application/json"
    assert "content-type" not in req["headers"]


def test_create_device(stub_server):
    stub_server.responder = lambda req: json_response(
        {"device": device_payload(id="dev_new", credential="https://media.example.com/d/vd_new.tok/")},
        status=201,
    )
    c = make_client(stub_server.url)
    device = c.create_device(
        CreateDeviceRequest(
            label="Living room TV",
            host="media.example.com",
            mode="url",
            expires_days=90,
        )
    )
    assert device.id == "dev_new"
    assert device.url == device.credential
    assert device.token == "vd_new.tok"
    req = stub_server.requests[0]
    assert req["method"] == "POST"
    assert req["path"] == "/api/v1/admin/devices"
    assert req["headers"]["authorization"] == f"Bearer {ADMIN_KEY}"
    assert req["headers"]["content-type"] == "application/json"
    assert req["json"] == {
        "label": "Living room TV",
        "host": "media.example.com",
        "mode": "url",
        "expires_days": 90,
    }
    with pytest.raises(InvalidConfigError):
        c.create_device("not a request")  # type: ignore[arg-type]
    with pytest.raises(InvalidConfigError):
        c.create_device({"label": "x"})

    # Plain dict request body is accepted with the exact JSON field names.
    device2 = c.create_device(
        {"label": "Room 2", "host": "media2.example.com", "mode": "header", "expires_days": 30}
    )
    assert device2.id == "dev_new"
    assert stub_server.requests[-1]["json"] == {
        "label": "Room 2",
        "host": "media2.example.com",
        "mode": "header",
        "expires_days": 30,
    }


def test_revoke_device_and_escape_id(stub_server):
    stub_server.responder = lambda req: json_response(
        {
            "device": device_payload(
                credential="", revoked_at="2026-01-03T00:00:00Z"
            )
        }
    )
    c = make_client(stub_server.url)
    device = c.revoke_device("dev/1")
    assert device.credential == "" and device.url == "" and device.token == ""
    assert device.revoked_at == "2026-01-03T00:00:00Z"
    req = stub_server.requests[0]
    assert req["method"] == "DELETE"
    assert req["path"] == "/api/v1/admin/devices/dev%2F1"
    assert req["headers"]["authorization"] == f"Bearer {ADMIN_KEY}"


@pytest.mark.parametrize(
    "status,body,error_cls,code",
    [
        (401, {"error": {"code": "unauthorized", "message": "invalid or revoked API key"}}, VerityError, "unauthorized"),
        (403, {"error": {"code": "scope_forbidden", "message": "admin API key scope does not allow device management"}}, VerityError, "scope_forbidden"),
        (404, {"error": {"code": "not_found", "message": "device not found"}}, VerityError, "not_found"),
        (422, {"error": {"code": "validation_failed", "message": "label must be between 1 and 64 characters"}}, VerityError, "validation_failed"),
        (429, {"error": {"code": "rate_limited", "message": "too many requests"}}, RateLimitedError, "rate_limited"),
        (503, {"error": {"code": "devices_unavailable", "message": "device enrollment requires gate.device_secret"}}, ServerUnreachableError, "server_unreachable"),
    ],
)
def test_admin_errors(stub_server, status, body, error_cls, code):
    stub_server.responder = lambda req: json_response(body, status=status)
    c = make_client(stub_server.url)
    with pytest.raises(error_cls) as excinfo:
        c.list_devices()
    err = excinfo.value
    assert isinstance(err, VerityError)
    assert err.code == code
    assert err.status_code == status
    assert ADMIN_KEY not in str(err)


def test_admin_plain_http_error_and_malformed_responses(stub_server):
    stub_server.responder = lambda req: (404, {"Content-Type": "text/plain"}, b"not found")
    c = make_client(stub_server.url)
    with pytest.raises(InvalidServerResponseError) as excinfo:
        c.list_devices()
    assert excinfo.value.code == "invalid_server_response"
    assert excinfo.value.status_code == 404

    for body in (b"not json", b"[]", b"{}", b'{"devices":null}', b'{"devices":"nope"}'):
        stub_server.responder = lambda req, body=body: (
            200,
            {"Content-Type": "application/json"},
            body,
        )
        with pytest.raises(InvalidServerResponseError) as excinfo:
            c.list_devices()
        assert excinfo.value.code == "invalid_server_response"
        assert excinfo.value.status_code == 200

    for body in (b"{}", b'{"device":null}', b'{"device":"nope"}'):
        stub_server.responder = lambda req, body=body: (
            201,
            {"Content-Type": "application/json"},
            body,
        )
        with pytest.raises(InvalidServerResponseError) as excinfo:
            c.create_device(CreateDeviceRequest("x", "x.example", "url", 1))
        assert excinfo.value.status_code == 201


def test_admin_timeout(stub_server):
    stub_server.responder = lambda req: json_response({"devices": []})
    stub_server.delay = 0.8
    c = make_client(stub_server.url, timeout=0.1)
    start = time.monotonic()
    with pytest.raises(ServerUnreachableError) as excinfo:
        c.list_devices()
    elapsed = time.monotonic() - start
    assert excinfo.value.code == "server_unreachable"
    assert excinfo.value.status_code == 0
    assert "timed out" in excinfo.value.message
    assert elapsed < 0.6
