"""Django middleware (lazy imports; Django is optional)."""

from __future__ import annotations

import io
import json
import os
from dataclasses import dataclass
from typing import Any, Callable, Dict, Optional

from .client import VerityClient, verify_token
from .errors import MissingTokenError, VerityError, error_payload, status_for_code
from .extract import (
    DEFAULT_TOKEN_FIELD,
    MAX_FORM_BODY_BYTES,
    is_form_content_type,
    is_json_content_type,
    normalize_remote_ip,
    token_from_form_body,
    token_from_headers,
    token_from_query,
)


def _setting(settings: Any, name: str, env_key: Optional[str] = None, default: Any = None) -> Any:
    value = getattr(settings, name, None)
    if value is not None:
        return value
    if env_key and os.environ.get(env_key) is not None:
        return os.environ.get(env_key)
    return default


def _optional_int(value: Any) -> Optional[int]:
    if value is None or value == "":
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _bool_value(value: Any, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "on")
    return bool(value)


@dataclass
class _Settings:
    client: Optional[VerityClient]
    config_error: Optional[VerityError]
    action: Optional[str]
    hostname: Optional[str]
    require_assurance: Optional[int]
    allow_limited: bool
    token_field: str
    token_extractor: Optional[Callable]
    remote_ip: Optional[Callable]
    on_error: Optional[Callable]
    format_error: Optional[Callable]
    attach_result: bool
    max_form_bytes: int


def _load_settings() -> _Settings:
    from django.conf import settings

    secret = _setting(settings, "VERITY_SECRET_KEY", "VERITY_SECRET_KEY")
    url = _setting(settings, "VERITY_SERVER_URL", "VERITY_SERVER_URL") or _setting(
        settings, "VERITY_BASE_URL", "VERITY_BASE_URL"
    )
    action = _setting(settings, "VERITY_ACTION", "VERITY_ACTION")
    hostname = _setting(settings, "VERITY_HOSTNAME", "VERITY_HOSTNAME")
    require_assurance = _setting(
        settings, "VERITY_REQUIRE_ASSURANCE", "VERITY_REQUIRE_ASSURANCE"
    )
    allow_limited = _setting(settings, "VERITY_ALLOW_LIMITED", "VERITY_ALLOW_LIMITED")
    timeout = _setting(settings, "VERITY_TIMEOUT", "VERITY_TIMEOUT", 5.0)
    try:
        timeout = float(timeout)
    except (TypeError, ValueError):
        timeout = 5.0
    token_field = _setting(settings, "VERITY_TOKEN_FIELD", "VERITY_TOKEN_FIELD", DEFAULT_TOKEN_FIELD)
    extractor = _setting(settings, "VERITY_TOKEN_EXTRACTOR", None)
    remote_ip = _setting(settings, "VERITY_REMOTE_IP", None)
    on_error = _setting(settings, "VERITY_ON_ERROR", None) or _setting(
        settings, "VERITY_ERROR_HANDLER", None
    )
    format_error = _setting(settings, "VERITY_FORMAT_ERROR", None)
    attach_result = bool(_setting(settings, "VERITY_ATTACH_RESULT", None, True))
    max_form_bytes = int(_setting(settings, "VERITY_MAX_FORM_BYTES", None, MAX_FORM_BODY_BYTES))

    config_error: Optional[VerityError] = None
    client: Optional[VerityClient]
    try:
        client = VerityClient(
            secret or "",
            server_url=url or "",
            timeout=timeout,
            action=action,
            hostname=hostname,
        )
    except VerityError as exc:
        client = None
        config_error = exc
    return _Settings(
        client=client,
        config_error=config_error,
        action=action or None,
        hostname=hostname or None,
        require_assurance=_optional_int(require_assurance),
        allow_limited=_bool_value(allow_limited, False),
        token_field=token_field or DEFAULT_TOKEN_FIELD,
        token_extractor=extractor,
        remote_ip=remote_ip,
        on_error=on_error,
        format_error=format_error,
        attach_result=attach_result,
        max_form_bytes=max_form_bytes,
    )


def _read_body(request: Any, max_bytes: int) -> Optional[bytes]:
    meta = getattr(request, "META", {}) or {}
    raw_len = meta.get("CONTENT_LENGTH")
    content_length: Optional[int]
    try:
        content_length = int(str(raw_len).strip()) if raw_len not in (None, "") else None
    except (TypeError, ValueError):
        content_length = None
    if content_length is not None and content_length > max_bytes:
        return None
    cached = getattr(request, "_body", None)
    if cached is not None:
        return cached if len(cached) <= max_bytes else None
    if content_length is not None:
        try:
            body = request.body
        except Exception:
            return None
        return body if len(body) <= max_bytes else None
    # Unknown/chunked length: read through a hard cap and restore the stream.
    try:
        if hasattr(request, "read"):
            chunks = []
            total = 0
            while total <= max_bytes:
                chunk = request.read(max_bytes + 1 - total)
                if not chunk:
                    break
                if isinstance(chunk, str):
                    chunk = chunk.encode("utf-8")
                chunks.append(chunk)
                total += len(chunk)
            body = b"".join(chunks)
            if len(body) > max_bytes:
                return None
            try:
                request._stream = io.BytesIO(body)
                request._body = body
            except Exception:
                pass
            return body
        body = request.body
        return body if len(body) <= max_bytes else None
    except Exception:
        return None


def _extract_token(request: Any, cfg: _Settings) -> Optional[str]:
    if cfg.token_extractor is not None:
        try:
            tok = cfg.token_extractor(request)
        except Exception:
            tok = None
        if isinstance(tok, str) and tok.strip():
            return tok.strip()
    headers = getattr(request, "headers", None)
    if headers is None:
        meta = getattr(request, "META", {}) or {}
        headers = {
            key[5:].replace("_", "-").lower(): value
            for key, value in meta.items()
            if key.startswith("HTTP_")
        }
        if getattr(request, "content_type", None):
            headers["content-type"] = request.content_type
    tok = token_from_headers(headers)
    if tok:
        return tok
    content_type = None
    if hasattr(headers, "get"):
        content_type = headers.get("Content-Type") or headers.get("content-type")
    if not content_type:
        content_type = getattr(request, "content_type", None)
    if is_json_content_type(content_type):
        return None
    if is_form_content_type(content_type):
        body = _read_body(request, cfg.max_form_bytes)
        if body is None:
            return None
        form_token = token_from_form_body(body, content_type, cfg.token_field)
        if form_token is not None:
            return form_token or None
    meta = getattr(request, "META", {}) or {}
    query_token = token_from_query(meta.get("QUERY_STRING", ""), cfg.token_field)
    if query_token is not None:
        return query_token or None
    return None


class VerityMiddleware:
    """Django middleware verifying every request (fail closed)."""

    sync_capable = True
    async_capable = False

    def __init__(self, get_response: Callable) -> None:
        self.get_response = get_response
        self._cfg = _load_settings()

    def __call__(self, request: Any):
        cfg = self._cfg
        if cfg.config_error is not None:
            return self._fail(request, cfg.config_error, 500)
        token = _extract_token(request, cfg)
        if not token:
            return self._fail(
                request,
                MissingTokenError("missing verification token", status_code=403),
                403,
            )
        if cfg.remote_ip is not None:
            remote = normalize_remote_ip(cfg.remote_ip(request))
        else:
            remote = normalize_remote_ip(
                (getattr(request, "META", {}) or {}).get("REMOTE_ADDR")
            )
        assert cfg.client is not None
        response, error = verify_token(
            cfg.client,
            token,
            remote,
            action=cfg.action,
            hostname=cfg.hostname,
            require_assurance=cfg.require_assurance,
            allow_limited=cfg.allow_limited,
        )
        if error is not None:
            return self._fail(request, error, status_for_code(error.code))
        if cfg.attach_result and response is not None:
            request.verity_result = response
        return self.get_response(request)

    def _fail(self, request: Any, error: VerityError, status: int):
        from django.http import HttpResponse

        if self._cfg.on_error is not None:
            result = self._cfg.on_error(error, request)
            if result is not None and result is not False:
                return result
        payload = (
            self._cfg.format_error(error)
            if self._cfg.format_error is not None
            else error_payload(error)
        )
        if isinstance(payload, (bytes, bytearray)):
            body = bytes(payload)
        elif isinstance(payload, str):
            body = payload.encode("utf-8")
        else:
            body = json.dumps(payload).encode("utf-8")
        response = HttpResponse(body, content_type="application/json", status=status)
        response["Cache-Control"] = "no-store"
        return response


DjangoVerityMiddleware = VerityMiddleware
