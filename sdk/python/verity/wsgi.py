"""WSGI middleware for Verity token verification."""

from __future__ import annotations

import json
from http import HTTPStatus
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

RESULT_ENVIRON_KEY = "verity.result"


def _status_line(status: int) -> str:
    try:
        phrase = HTTPStatus(status).phrase
    except ValueError:
        phrase = "Error"
    return f"{status} {phrase}"


class VerityMiddleware:
    """WSGI middleware that verifies the request token before ``app``.

    Configuration is validated at construction; an invalid configuration makes
    every request fail closed with ``500 invalid_config`` (matching the Go SDK).
    On success the verification result is stored in ``environ[RESULT_ENVIRON_KEY]``.
    """

    def __init__(
        self,
        app: Callable,
        secret_key: Optional[str] = None,
        *,
        server_url: Optional[str] = None,
        action: Optional[str] = None,
        hostname: Optional[str] = None,
        require_assurance: Optional[int] = None,
        allow_limited: bool = False,
        timeout: float = 5.0,
        token_field: str = DEFAULT_TOKEN_FIELD,
        token_extractor: Optional[Callable[[Dict[str, Any]], str]] = None,
        remote_ip: Optional[Callable[[Dict[str, Any]], str]] = None,
        on_error: Optional[Callable[[VerityError, Dict[str, Any], Callable], Any]] = None,
        error_handler: Optional[Callable[[VerityError, Dict[str, Any], Callable], Any]] = None,
        format_error: Optional[Callable[[VerityError], Dict[str, Any]]] = None,
        attach_result: bool = True,
        client: Optional[VerityClient] = None,
        max_form_bytes: int = MAX_FORM_BODY_BYTES,
    ) -> None:
        self.app = app
        self.action = action
        self.hostname = hostname
        self.require_assurance = require_assurance
        self.allow_limited = allow_limited
        self.token_field = token_field
        self.token_extractor = token_extractor
        self.remote_ip = remote_ip
        self.on_error = error_handler or on_error
        self.format_error = format_error
        self.attach_result = attach_result
        self.max_form_bytes = max_form_bytes
        self._config_error: Optional[VerityError] = None
        if client is not None:
            self.client: Optional[VerityClient] = client
        else:
            try:
                self.client = VerityClient(
                    secret_key or "",
                    server_url=server_url or "",
                    timeout=timeout,
                    action=action,
                    hostname=hostname,
                )
            except VerityError as exc:
                self.client = None
                self._config_error = exc

    def __call__(self, environ: Dict[str, Any], start_response: Callable):
        if self._config_error is not None:
            return self._fail(environ, start_response, self._config_error, 500)

        custom_token = None
        if self.token_extractor is not None:
            try:
                custom_token = self.token_extractor(environ)
            except Exception:
                custom_token = None
        token = extract_token_from_environ(
            environ,
            token_field=self.token_field,
            custom_token=custom_token,
            max_bytes=self.max_form_bytes,
        )
        if not token:
            return self._fail(
                environ,
                start_response,
                MissingTokenError("missing verification token", status_code=403),
                403,
            )

        remote = self._remote_ip(environ)
        assert self.client is not None
        response, error = verify_token(
            self.client,
            token,
            remote,
            action=self.action,
            hostname=self.hostname,
            require_assurance=self.require_assurance,
            allow_limited=self.allow_limited,
        )
        if error is not None:
            return self._fail(
                environ, start_response, error, status_for_code(error.code)
            )
        if self.attach_result and response is not None:
            environ[RESULT_ENVIRON_KEY] = response
        return self.app(environ, start_response)

    def _remote_ip(self, environ: Dict[str, Any]) -> str:
        if self.remote_ip is not None:
            return normalize_remote_ip(self.remote_ip(environ))
        return normalize_remote_ip(environ.get("REMOTE_ADDR"))

    def _fail(
        self,
        environ: Dict[str, Any],
        start_response: Callable,
        error: VerityError,
        status: int,
    ):
        if self.on_error is not None:
            result = self.on_error(error, environ, start_response)
            if result is True:
                return []
            if result is not None and result is not False:
                return result
        payload = (
            self.format_error(error) if self.format_error is not None else error_payload(error)
        )
        if isinstance(payload, (bytes, bytearray)):
            body = bytes(payload)
        elif isinstance(payload, str):
            body = payload.encode("utf-8")
        else:
            body = json.dumps(payload).encode("utf-8")
        headers = [
            ("Content-Type", "application/json"),
            ("Cache-Control", "no-store"),
            ("Content-Length", str(len(body))),
        ]
        start_response(_status_line(status), headers)
        return [body]


# Alias for intuitive imports from verity.wsgi.
VerityWSGIMiddleware = VerityMiddleware
