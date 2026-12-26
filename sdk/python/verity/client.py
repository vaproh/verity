"""Blocking siteverify client using only the Python standard library."""

from __future__ import annotations

import json
import socket
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Dict, Optional, Sequence, Tuple, List

from .errors import (
    ActionMismatchError,
    HostnameMismatchError,
    InvalidConfigError,
    InvalidServerResponseError,
    RateLimitedError,
    ServerUnreachableError,
    VerityError,
    error_from_code,
    map_siteverify_error_codes,
)

DEFAULT_TIMEOUT = 5.0
SITEVERIFY_PATH = "/api/v1/siteverify"
MAX_RESPONSE_BYTES = 1 << 20


@dataclass
class SiteVerifyResponse:
    """Parsed response of ``POST /api/v1/siteverify``."""

    success: bool = False
    sitekey: str = ""
    action: str = ""
    hostname: str = ""
    challenge_ts: Optional[str] = None
    challenge_type: str = ""
    error_codes: List[str] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict, repr=False)

    def is_success(self) -> bool:
        return bool(self.success)

    def to_error(self) -> Optional[VerityError]:
        """Map a ``success=False`` response to its typed SDK error."""
        if self.success:
            return None
        code, message = map_siteverify_error_codes(self.error_codes)
        return error_from_code(
            code,
            message,
            status_code=200,
            error_codes=self.error_codes,
        )


def _validate_server_url(server_url: Any) -> str:
    if not isinstance(server_url, str) or not server_url.strip():
        raise InvalidConfigError("server URL is required")
    raw = server_url.strip().rstrip("/")
    if not raw:
        raise InvalidConfigError("server URL is required")
    parsed = urllib.parse.urlsplit(raw)
    if (
        parsed.scheme not in ("http", "https")
        or not parsed.hostname
        or not parsed.netloc
    ):
        raise InvalidConfigError("server URL must be an absolute http(s) URL")
    return raw


def _read_limited(stream: Any, limit: int = MAX_RESPONSE_BYTES) -> bytes:
    try:
        data = stream.read(limit)
    except Exception:
        return b""
    return data if isinstance(data, bytes) else bytes(data or b"")


class VerityClient:
    """Calls Verity's ``POST /api/v1/siteverify`` endpoint."""

    def __init__(
        self,
        secret_key: str,
        *,
        server_url: str,
        timeout: float = DEFAULT_TIMEOUT,
        action: Optional[str] = None,
        hostname: Optional[str] = None,
    ) -> None:
        if not isinstance(secret_key, str) or not secret_key.strip():
            raise InvalidConfigError("secret key is required")
        self.secret_key = secret_key
        self.server_url = _validate_server_url(server_url)
        try:
            timeout_value = float(timeout)
        except (TypeError, ValueError):
            timeout_value = DEFAULT_TIMEOUT
        self.timeout = timeout_value if timeout_value > 0 else DEFAULT_TIMEOUT
        self.action = action or None
        self.hostname = hostname or None

    def __repr__(self) -> str:
        return (
            f"<VerityClient server_url={self.server_url!r} "
            f"action={self.action!r} hostname={self.hostname!r}>"
        )

    def siteverify(
        self,
        token: str,
        remote_ip: Optional[str] = None,
    ) -> SiteVerifyResponse:
        """Redeem ``token`` with the Verity server.

        A ``success=False`` response is returned normally (inspect
        ``response.error_codes`` or call ``response.to_error()``). Transport,
        timeout, HTTP 429 and other non-2xx responses raise ``VerityError``.
        """
        payload: Dict[str, Any] = {"secret": self.secret_key, "response": token}
        if remote_ip:
            payload["remoteip"] = remote_ip
        data = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        request = urllib.request.Request(
            self.server_url + SITEVERIFY_PATH,
            data=data,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as resp:
                status = int(getattr(resp, "status", resp.getcode()))
                body = _read_limited(resp)
        except urllib.error.HTTPError as exc:
            body = _read_limited(exc)
            raise _error_from_http(int(exc.code), body) from None
        except (urllib.error.URLError, socket.timeout, TimeoutError, OSError) as exc:
            reason = getattr(exc, "reason", exc)
            raise ServerUnreachableError(str(reason) or "server unreachable") from None
        return _parse_response(status, body)


def _parse_response(status: int, body: bytes) -> SiteVerifyResponse:
    try:
        parsed = json.loads(body.decode("utf-8"))
    except Exception:
        raise InvalidServerResponseError(
            "malformed siteverify response", status_code=status
        ) from None
    if not isinstance(parsed, dict):
        raise InvalidServerResponseError(
            "malformed siteverify response", status_code=status
        )
    success = parsed.get("success", False)
    if not isinstance(success, bool):
        raise InvalidServerResponseError(
            "malformed siteverify response", status_code=status
        )
    challenge_ts = parsed.get("challenge_ts")
    if challenge_ts is not None and not isinstance(challenge_ts, str):
        raise InvalidServerResponseError(
            "malformed siteverify response", status_code=status
        )
    error_codes = parsed.get("error-codes") or []
    if not isinstance(error_codes, list) or not all(
        isinstance(code, str) for code in error_codes
    ):
        raise InvalidServerResponseError(
            "malformed siteverify response", status_code=status
        )
    strings = {}
    for key in ("sitekey", "action", "hostname", "challenge_type"):
        value = parsed.get(key, "")
        if value is None:
            value = ""
        if not isinstance(value, str):
            raise InvalidServerResponseError(
                "malformed siteverify response", status_code=status
            )
        strings[key] = value
    return SiteVerifyResponse(
        success=success,
        sitekey=strings["sitekey"],
        action=strings["action"],
        hostname=strings["hostname"],
        challenge_ts=challenge_ts,
        challenge_type=strings["challenge_type"],
        error_codes=list(error_codes),
        raw=parsed,
    )


def _error_from_http(status: int, body: bytes) -> VerityError:
    env_code = ""
    env_message = ""
    try:
        parsed = json.loads(body.decode("utf-8"))
    except Exception:
        parsed = None
    if isinstance(parsed, dict):
        env = parsed.get("error")
        if isinstance(env, dict):
            code = env.get("code")
            message = env.get("message")
            if isinstance(code, str):
                env_code = code
            if isinstance(message, str):
                env_message = message
    if status == 429:
        return RateLimitedError(
            env_message or "rate limited", status_code=status
        )
    if status >= 500:
        return ServerUnreachableError(
            f"verity server returned HTTP {status}", status_code=status
        )
    if env_code:
        return error_from_code(env_code, env_message, status_code=status)
    return InvalidServerResponseError(
        f"unexpected HTTP {status} from verity server", status_code=status
    )


def check_response(
    response: SiteVerifyResponse,
    *,
    action: Optional[str] = None,
    hostname: Optional[str] = None,
) -> Optional[VerityError]:
    """Enforce success, action and hostname; return None when accepted."""
    if not response.success:
        return response.to_error()
    if action and response.action != action:
        return ActionMismatchError(
            "verification token was issued for a different action",
            status_code=403,
        )
    if hostname and response.hostname != hostname:
        return HostnameMismatchError(
            "verification token was issued for a different hostname",
            status_code=403,
        )
    return None


def verify_token(
    client: VerityClient,
    token: str,
    remote_ip: Optional[str] = None,
    *,
    action: Optional[str] = None,
    hostname: Optional[str] = None,
) -> Tuple[Optional[SiteVerifyResponse], Optional[VerityError]]:
    """Call siteverify and enforce success/action/hostname.

    Returns ``(response_or_None, error_or_None)``; middleware integrations use
    this shared flow so behaviour stays identical across frameworks.
    """
    try:
        response = client.siteverify(token, remote_ip)
    except VerityError as exc:
        return None, exc
    error = check_response(response, action=action, hostname=hostname)
    return response, error
