"""Flask extension and decorator (lazy imports; Flask is optional)."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from typing import Any, Callable, Dict, Optional

from .client import VerityClient, verify_token
from .errors import (
    MissingTokenError,
    VerityError,
    error_payload,
    status_for_code,
)
from .extract import (
    DEFAULT_TOKEN_FIELD,
    MAX_FORM_BODY_BYTES,
    extract_token_from_environ,
    normalize_remote_ip,
)


def _cfg(app: Any, explicit: Any, key: str, env_key: Optional[str] = None) -> Any:
    if explicit is not None:
        return explicit
    if app is not None and app.config.get(key) is not None:
        return app.config.get(key)
    if env_key and os.environ.get(env_key) is not None:
        return os.environ.get(env_key)
    return None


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
class _AppState:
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


class Verity:
    """Flask extension; initialize with ``verity.init_app(app, ...)``."""

    def __init__(self, app: Any = None) -> None:
        # Avoid importing Flask unless an app is actually supplied.
        if app is not None:
            self.init_app(app)

    def init_app(
        self,
        app: Any,
        *,
        secret_key: Optional[str] = None,
        server_url: Optional[str] = None,
        action: Optional[str] = None,
        hostname: Optional[str] = None,
        require_assurance: Optional[int] = None,
        allow_limited: Optional[bool] = None,
        timeout: Optional[float] = None,
        token_field: Optional[str] = None,
        token_extractor: Optional[Callable] = None,
        remote_ip: Optional[Callable] = None,
        on_error: Optional[Callable] = None,
        error_handler: Optional[Callable] = None,
        format_error: Optional[Callable] = None,
        attach_result: Optional[bool] = None,
        max_form_bytes: int = MAX_FORM_BODY_BYTES,
        client: Optional[VerityClient] = None,
    ) -> None:
        secret = _cfg(app, secret_key, "VERITY_SECRET_KEY", "VERITY_SECRET_KEY")
        url = _cfg(app, server_url, "VERITY_SERVER_URL", "VERITY_SERVER_URL") or _cfg(
            app, None, "VERITY_BASE_URL", "VERITY_BASE_URL"
        )
        act = _cfg(app, action, "VERITY_ACTION", "VERITY_ACTION")
        host = _cfg(app, hostname, "VERITY_HOSTNAME", "VERITY_HOSTNAME")
        req_assurance = _cfg(
            app, require_assurance, "VERITY_REQUIRE_ASSURANCE", "VERITY_REQUIRE_ASSURANCE"
        )
        allow_limited_value = _cfg(
            app, allow_limited, "VERITY_ALLOW_LIMITED", "VERITY_ALLOW_LIMITED"
        )
        timeout_value = _cfg(app, timeout, "VERITY_TIMEOUT", "VERITY_TIMEOUT")
        try:
            timeout_value = 5.0 if timeout_value is None else float(timeout_value)
        except (TypeError, ValueError):
            timeout_value = 5.0
        field = _cfg(app, token_field, "VERITY_TOKEN_FIELD", "VERITY_TOKEN_FIELD") or DEFAULT_TOKEN_FIELD
        extractor = _cfg(app, token_extractor, "VERITY_TOKEN_EXTRACTOR", None)
        remote = _cfg(app, remote_ip, "VERITY_REMOTE_IP", None)
        on_err = _cfg(app, error_handler or on_error, "VERITY_ON_ERROR", None)
        fmt = _cfg(app, format_error, "VERITY_FORMAT_ERROR", None)
        if attach_result is None:
            attach_result = app.config.get("VERITY_ATTACH_RESULT", True)
        if client is None and max_form_bytes <= 0:
            max_form_bytes = MAX_FORM_BODY_BYTES

        config_error: Optional[VerityError] = None
        built: Optional[VerityClient] = client
        if built is None:
            try:
                built = VerityClient(
                    secret or "",
                    server_url=url or "",
                    timeout=timeout_value,
                    action=act,
                    hostname=host,
                )
            except VerityError as exc:
                built = None
                config_error = exc

        app.extensions["verity"] = _AppState(
            client=built,
            config_error=config_error,
            action=act or None,
            hostname=host or None,
            require_assurance=_optional_int(req_assurance),
            allow_limited=_bool_value(allow_limited_value, False),
            token_field=field,
            token_extractor=extractor,
            remote_ip=remote,
            on_error=on_err,
            format_error=fmt,
            attach_result=bool(attach_result),
            max_form_bytes=max_form_bytes,
        )

    def protect(
        self,
        action: Optional[str] = None,
        hostname: Optional[str] = None,
        on_error: Optional[Callable] = None,
    ) -> Callable:
        return require_verity(action=action, hostname=hostname, on_error=on_error)


def _response(payload: Any, status: int):
    from flask import Response

    if isinstance(payload, (bytes, bytearray)):
        body = bytes(payload)
    elif isinstance(payload, str):
        body = payload.encode("utf-8")
    else:
        body = json.dumps(payload).encode("utf-8")
    resp = Response(body, status=status, mimetype="application/json")
    resp.headers["Cache-Control"] = "no-store"
    return resp


def _fail(state: _AppState, request: Any, error: VerityError, status: int, hook: Optional[Callable]):
    handler = hook or state.on_error
    if handler is not None:
        result = handler(error, request)
        if result is not None and result is not False:
            return result
    payload = state.format_error(error) if state.format_error is not None else error_payload(error)
    return _response(payload, status)


def _decorate(func: Callable, action: Optional[str], hostname: Optional[str], on_error: Optional[Callable]):
    def wrapper(*args, **kwargs):
        from flask import current_app, g, request

        state = current_app.extensions.get("verity")
        if not isinstance(state, _AppState):
            raise RuntimeError(
                "verity Flask extension is not initialized; call Verity().init_app(app)"
            )
        if state.config_error is not None:
            return _fail(state, request, state.config_error, 500, on_error)

        custom_token = None
        if state.token_extractor is not None:
            try:
                custom_token = state.token_extractor(request)
            except Exception:
                custom_token = None
        token = extract_token_from_environ(
            request.environ,
            token_field=state.token_field,
            custom_token=custom_token,
            max_bytes=state.max_form_bytes,
        )
        if not token:
            return _fail(
                state,
                request,
                MissingTokenError("missing verification token", status_code=403),
                403,
                on_error,
            )

        if state.remote_ip is not None:
            remote = normalize_remote_ip(state.remote_ip(request))
        else:
            remote = normalize_remote_ip(
                request.remote_addr or request.environ.get("REMOTE_ADDR")
            )
        assert state.client is not None
        response, error = verify_token(
            state.client,
            token,
            remote,
            action=action if action is not None else state.action,
            hostname=hostname if hostname is not None else state.hostname,
            require_assurance=state.require_assurance,
            allow_limited=state.allow_limited,
        )
        if error is not None:
            return _fail(state, request, error, status_for_code(error.code), on_error)
        if state.attach_result and response is not None:
            g.verity_result = response
        return func(*args, **kwargs)

    wrapper.__name__ = getattr(func, "__name__", "wrapper")
    wrapper.__doc__ = getattr(func, "__doc__", None)
    return wrapper


def require_verity(
    action: Optional[Callable] = None,
    hostname: Optional[str] = None,
    on_error: Optional[Callable] = None,
) -> Callable:
    """Protect a Flask view. Supports ``@require_verity`` and ``@require_verity(action=...)``."""
    if callable(action) and hostname is None and on_error is None:
        func = action
        return _decorate(func, None, None, None)

    def decorator(func: Callable) -> Callable:
        return _decorate(func, action if isinstance(action, str) else None, hostname, on_error)

    return decorator


FlaskVerity = Verity
