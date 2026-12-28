"""Admin API key client for Verity v3.1 device passport management.

Standard-library only, mirroring ``VerityClient``'s transport and error
mapping. Authenticates with a full-scope admin API key (``vak_...``) via
``Authorization: Bearer``. Device credentials are capabilities: never log them.
"""

from __future__ import annotations

import http.client
import json
import socket
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple, Union

from .client import (
    DEFAULT_TIMEOUT,
    MAX_RESPONSE_BYTES,
    _error_from_http,
    _validate_server_url,
)
from .errors import (
    InvalidConfigError,
    InvalidServerResponseError,
    ServerUnreachableError,
)

ADMIN_DEVICES_PATH = "/api/v1/admin/devices"


@dataclass
class CreateDeviceRequest:
    """Body of ``POST /api/v1/admin/devices``."""

    label: str
    host: str
    mode: str  # "url" or "header"
    expires_days: int

    def to_dict(self) -> Dict[str, Any]:
        return {
            "label": self.label,
            "host": self.host,
            "mode": self.mode,
            "expires_days": self.expires_days,
        }


@dataclass
class Device:
    """Enrolled Verity-gate device passport (v3.1).

    ``credential`` is the exact server value: ``https://<host>/d/<vd_...>/``
    in ``url`` mode or the raw ``vd_...`` token in ``header`` mode. It is
    blank for revoked or expired devices. ``url`` and ``token`` are derived
    from ``credential`` for convenience.
    """

    id: str = ""
    label: str = ""
    host: str = ""
    mode: str = ""
    credential: str = field(default="", repr=False)
    created_at: Optional[str] = None
    expires_at: Optional[str] = None
    revoked_at: Optional[str] = None
    last_seen_at: Optional[str] = None
    url: str = field(default="", repr=False)
    token: str = field(default="", repr=False)
    raw: Dict[str, Any] = field(default_factory=dict, repr=False)


def _derive_credential_fields(device: Device) -> None:
    device.url = ""
    device.token = ""
    if not device.credential:
        return
    if device.mode == "url":
        if device.credential.startswith("https://"):
            device.url = device.credential
        if "/d/" in device.credential:
            rest = device.credential.split("/d/", 1)[1].rstrip("/")
            if rest and "/" not in rest:
                device.token = rest
    elif device.mode == "header":
        device.token = device.credential


def _malformed(status: int) -> InvalidServerResponseError:
    return InvalidServerResponseError("malformed device response", status_code=status)


def _device_from_dict(value: Any, status: int) -> Device:
    if not isinstance(value, dict):
        raise _malformed(status)
    strings: Dict[str, str] = {}
    for key in ("id", "label", "host", "mode", "credential"):
        raw = value.get(key, "")
        if raw is None:
            raw = ""
        if not isinstance(raw, str):
            raise _malformed(status)
        strings[key] = raw
    times: Dict[str, Optional[str]] = {}
    for key in ("created_at", "expires_at", "revoked_at", "last_seen_at"):
        raw = value.get(key)
        if raw is not None and not isinstance(raw, str):
            raise _malformed(status)
        times[key] = raw
    device = Device(
        id=strings["id"],
        label=strings["label"],
        host=strings["host"],
        mode=strings["mode"],
        credential=strings["credential"],
        created_at=times["created_at"],
        expires_at=times["expires_at"],
        revoked_at=times["revoked_at"],
        last_seen_at=times["last_seen_at"],
        raw=dict(value),
    )
    _derive_credential_fields(device)
    return device


def _parse_envelope(status: int, body: bytes) -> Dict[str, Any]:
    try:
        parsed = json.loads(body.decode("utf-8"))
    except Exception:
        raise _malformed(status) from None
    if not isinstance(parsed, dict):
        raise _malformed(status)
    return parsed


def _read_limited(
    response: http.client.HTTPResponse,
    sock: socket.socket,
    deadline: float,
    timed_out: threading.Event,
    limit: int = MAX_RESPONSE_BYTES,
) -> bytes:
    chunks: List[bytes] = []
    total = 0
    while total < limit:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("device request timed out")
        sock.settimeout(remaining)
        chunk = response.read1(min(65536, limit - total))
        if not chunk:
            if timed_out.is_set() or time.monotonic() >= deadline:
                raise TimeoutError("device request timed out")
            if response.length:
                raise _malformed(int(response.status))
            break
        chunks.append(chunk)
        total += len(chunk)
    return b"".join(chunks)


class AdminDevicesClient:
    """Calls Verity's admin device management endpoints with a ``vak_`` key."""

    def __init__(
        self,
        api_key: str,
        *,
        server_url: str,
        timeout: float = DEFAULT_TIMEOUT,
    ) -> None:
        if not isinstance(api_key, str) or not api_key.strip():
            raise InvalidConfigError("admin API key is required")
        self._api_key = api_key
        self.server_url = _validate_server_url(server_url)
        try:
            timeout_value = float(timeout)
        except (TypeError, ValueError):
            timeout_value = DEFAULT_TIMEOUT
        self.timeout = timeout_value if timeout_value > 0 else DEFAULT_TIMEOUT

    def __repr__(self) -> str:
        return (
            f"<AdminDevicesClient server_url={self.server_url!r} "
            f"timeout={self.timeout!r}>"
        )

    def list_devices(self) -> List[Device]:
        """List enrolled device passports (``GET /api/v1/admin/devices``)."""
        status, parsed = self._request_json("GET", ADMIN_DEVICES_PATH, None)
        devices = parsed.get("devices")
        if not isinstance(devices, list):
            raise _malformed(status)
        return [_device_from_dict(item, status) for item in devices]

    def create_device(
        self, request: Union[CreateDeviceRequest, Dict[str, Any]]
    ) -> Device:
        """Enroll a device passport (``POST /api/v1/admin/devices``)."""
        if isinstance(request, CreateDeviceRequest):
            payload = request.to_dict()
        elif isinstance(request, dict):
            required = ("label", "host", "mode", "expires_days")
            if not all(key in request for key in required):
                raise InvalidConfigError(
                    "request must contain label, host, mode and expires_days"
                )
            payload = {key: request[key] for key in required}
        else:
            raise InvalidConfigError(
                "request must be a CreateDeviceRequest or dict"
            )
        status, parsed = self._request_json("POST", ADMIN_DEVICES_PATH, payload)
        if "device" not in parsed:
            raise _malformed(status)
        return _device_from_dict(parsed["device"], status)

    def revoke_device(self, device_id: str) -> Device:
        """Revoke a device immediately (``DELETE /api/v1/admin/devices/{id}``)."""
        if not isinstance(device_id, str):
            raise InvalidConfigError("device id must be a string")
        path = ADMIN_DEVICES_PATH + "/" + urllib.parse.quote(device_id, safe="")
        status, parsed = self._request_json("DELETE", path, None)
        if "device" not in parsed:
            raise _malformed(status)
        return _device_from_dict(parsed["device"], status)

    def _request_json(
        self, method: str, path: str, payload: Optional[Dict[str, Any]]
    ) -> Tuple[int, Dict[str, Any]]:
        data: Optional[bytes] = None
        headers = {
            "Accept": "application/json",
            "Authorization": f"Bearer {self._api_key}",
        }
        if payload is not None:
            data = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            headers["Content-Type"] = "application/json"
        parsed_url = urllib.parse.urlsplit(self.server_url)
        full_path = (parsed_url.path.rstrip("/") or "") + path
        deadline = time.monotonic() + self.timeout
        conn: http.client.HTTPConnection
        if parsed_url.scheme == "https":
            conn = http.client.HTTPSConnection(
                parsed_url.hostname, parsed_url.port, timeout=self.timeout
            )
        else:
            conn = http.client.HTTPConnection(
                parsed_url.hostname, parsed_url.port, timeout=self.timeout
            )
        timer: Optional[threading.Timer] = None
        timed_out = threading.Event()
        try:
            conn.connect()
            sock = conn.sock
            if sock is None:
                raise ServerUnreachableError("server unreachable")

            def _abort() -> None:
                timed_out.set()
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

            timer = threading.Timer(max(deadline - time.monotonic(), 0.0), _abort)
            timer.daemon = True
            timer.start()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("device request timed out")
            sock.settimeout(remaining)
            conn.request(method, full_path, body=data, headers=headers)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("device request timed out")
            sock.settimeout(remaining)
            response = conn.getresponse()
            status = int(response.status)
            body = _read_limited(response, sock, deadline, timed_out)
            response.close()
            if timed_out.is_set() or time.monotonic() >= deadline:
                raise TimeoutError("device request timed out")
        except (socket.timeout, TimeoutError):
            raise ServerUnreachableError("device request timed out") from None
        except http.client.RemoteDisconnected as exc:
            if timed_out.is_set():
                raise ServerUnreachableError("device request timed out") from None
            raise ServerUnreachableError(str(exc) or "server unreachable") from None
        except (http.client.HTTPException, UnicodeError):
            if timed_out.is_set():
                raise ServerUnreachableError("device request timed out") from None
            raise InvalidServerResponseError("malformed device response") from None
        except OSError as exc:
            if timed_out.is_set():
                raise ServerUnreachableError("device request timed out") from None
            raise ServerUnreachableError(str(exc) or "server unreachable") from None
        finally:
            if timer is not None:
                timer.cancel()
            conn.close()
        if not (200 <= status < 300):
            raise _error_from_http(status, body)
        parsed = _parse_envelope(status, body)
        return status, parsed
