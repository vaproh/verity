"""Blocking siteverify client using only the Python standard library."""

from __future__ import annotations

import http.client
import json
import socket
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Dict, Optional, Sequence, Tuple, List

from .errors import (
    ActionMismatchError,
    HostnameMismatchError,
    InsufficientAssuranceError,
    InvalidConfigError,
    InvalidServerResponseError,
    LimitedAccessError,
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
    assurance: int = 0
    access: str = ""
    agent: Optional[Dict[str, Any]] = None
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


def _read_limited(
    response: http.client.HTTPResponse,
    sock: socket.socket,
    deadline: float,
    timed_out: threading.Event,
    limit: int = MAX_RESPONSE_BYTES,
) -> bytes:
    """Read the body in chunks while enforcing the overall request deadline."""
    chunks: List[bytes] = []
    total = 0
    while total < limit:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("siteverify request timed out")
        sock.settimeout(remaining)
        chunk = response.read1(min(65536, limit - total))
        if not chunk:
            if timed_out.is_set() or time.monotonic() >= deadline:
                raise TimeoutError("siteverify request timed out")
            if response.length:
                raise InvalidServerResponseError(
                    "malformed siteverify response",
                    status_code=int(response.status),
                )
            break
        chunks.append(chunk)
        total += len(chunk)
    return b"".join(chunks)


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
        action: Optional[str] = None,
    ) -> SiteVerifyResponse:
        """Redeem ``token`` with the Verity server.

        A ``success=False`` response is returned normally (inspect
        ``response.error_codes`` or call ``response.to_error()``). Transport,
        timeout, HTTP 429 and other non-2xx responses raise ``VerityError``.
        """
        payload: Dict[str, Any] = {"secret": self.secret_key, "response": token}
        if remote_ip:
            payload["remoteip"] = remote_ip
        resolved_action = self.action if action is None else action
        if resolved_action:
            payload["action"] = resolved_action
        data = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        parsed_url = urllib.parse.urlsplit(self.server_url)
        path = (parsed_url.path.rstrip("/") or "") + SITEVERIFY_PATH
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
                raise TimeoutError("siteverify request timed out")
            sock.settimeout(remaining)
            conn.request(
                "POST",
                path,
                body=data,
                headers={
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                },
            )
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("siteverify request timed out")
            sock.settimeout(remaining)
            response = conn.getresponse()
            status = int(response.status)
            body = _read_limited(response, sock, deadline, timed_out)
            response.close()
            if timed_out.is_set() or time.monotonic() >= deadline:
                raise TimeoutError("siteverify request timed out")
        except (socket.timeout, TimeoutError):
            raise ServerUnreachableError(
                "siteverify request timed out"
            ) from None
        except http.client.RemoteDisconnected as exc:
            if timed_out.is_set():
                raise ServerUnreachableError(
                    "siteverify request timed out"
                ) from None
            raise ServerUnreachableError(str(exc) or "server unreachable") from None
        except (http.client.HTTPException, UnicodeError):
            if timed_out.is_set():
                raise ServerUnreachableError(
                    "siteverify request timed out"
                ) from None
            raise InvalidServerResponseError("malformed siteverify response") from None
        except OSError as exc:
            if timed_out.is_set():
                raise ServerUnreachableError(
                    "siteverify request timed out"
                ) from None
            raise ServerUnreachableError(str(exc) or "server unreachable") from None
        finally:
            if timer is not None:
                timer.cancel()
            conn.close()
        if not (200 <= status < 300):
            raise _error_from_http(status, body)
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
    assurance = parsed.get("assurance", 0)
    if assurance is None:
        assurance = 0
    if not isinstance(assurance, int) or isinstance(assurance, bool):
        raise InvalidServerResponseError(
            "malformed siteverify response", status_code=status
        )
    access = parsed.get("access", "")
    if access is None:
        access = ""
    if not isinstance(access, str):
        raise InvalidServerResponseError(
            "malformed siteverify response", status_code=status
        )
    agent = parsed.get("agent")
    if agent is not None and not isinstance(agent, dict):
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
        assurance=assurance,
        access=access,
        agent=dict(agent) if agent is not None else None,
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
    require_assurance: Optional[int] = None,
    allow_limited: bool = False,
) -> Optional[VerityError]:
    """Enforce success, action, hostname, access and assurance; return None when accepted."""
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
    if response.access not in ("", "full") and not (
        response.access == "limited" and allow_limited
    ):
        message = (
            "limited access token is not allowed"
            if response.access == "limited"
            else "access level is not allowed"
        )
        return LimitedAccessError(message, status_code=403)
    if require_assurance is not None and response.assurance < require_assurance:
        return InsufficientAssuranceError(
            "verification assurance is below the required level",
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
    require_assurance: Optional[int] = None,
    allow_limited: bool = False,
) -> Tuple[Optional[SiteVerifyResponse], Optional[VerityError]]:
    """Call siteverify and enforce success/action/hostname/access/assurance.

    Returns ``(response_or_None, error_or_None)``; middleware integrations use
    this shared flow so behaviour stays identical across frameworks.
    """
    try:
        response = client.siteverify(token, remote_ip, action=action)
    except VerityError as exc:
        return None, exc
    error = check_response(
        response,
        action=action,
        hostname=hostname,
        require_assurance=require_assurance,
        allow_limited=allow_limited,
    )
    return response, error
