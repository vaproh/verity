"""Pure ASGI middleware for Starlette and FastAPI."""

from __future__ import annotations

import asyncio
import inspect
import json
from http import HTTPStatus
from typing import Any, Callable, Dict, List, Optional, Tuple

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
    is_form_content_type,
    is_json_content_type,
    normalize_remote_ip,
    token_from_form_body,
    token_from_headers,
    token_from_query,
)


def _headers_dict(scope: Dict[str, Any]) -> Dict[str, str]:
    headers: Dict[str, str] = {}
    for raw_key, raw_value in scope.get("headers") or []:
        key = raw_key.decode("latin-1").lower()
        value = raw_value.decode("latin-1")
        if key in headers:
            headers[key] = headers[key] + "," + value
        else:
            headers[key] = value
    return headers


def _parse_content_length(raw: Optional[str]) -> Optional[int]:
    if raw is None or raw == "":
        return None
    try:
        value = int(str(raw).strip())
    except (TypeError, ValueError):
        return None
    return value if value >= 0 else None


async def _read_bounded_asgi(receive: Callable, max_bytes: int) -> Tuple[bytes, bool]:
    chunks: List[bytes] = []
    total = 0
    while True:
        message = await receive()
        if message.get("type") == "http.disconnect":
            return b"".join(chunks), False
        if message.get("type") != "http.request":
            continue
        chunk = message.get("body", b"") or b""
        if isinstance(chunk, str):
            chunk = chunk.encode("utf-8")
        chunks.append(chunk)
        total += len(chunk)
        if total > max_bytes:
            return b"".join(chunks), False
        if not message.get("more_body", False):
            return b"".join(chunks), True


def _replay_receive(original: Callable, body: bytes) -> Callable:
    sent = False

    async def receive() -> Dict[str, Any]:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        return await original()

    return receive


def _body_bytes(payload: Any) -> bytes:
    if isinstance(payload, (bytes, bytearray)):
        return bytes(payload)
    if isinstance(payload, str):
        return payload.encode("utf-8")
    return json.dumps(payload).encode("utf-8")


def _status_line(status: int) -> str:
    try:
        phrase = HTTPStatus(status).phrase
    except ValueError:
        phrase = "Error"
    return f"{status} {phrase}"


async def _send_response(
    send: Callable,
    status: int,
    body: bytes,
    headers: Optional[Any] = None,
) -> None:
    if headers is None:
        header_list = [
            (b"content-type", b"application/json"),
            (b"cache-control", b"no-store"),
        ]
    elif hasattr(headers, "items"):
        header_list = [
            (str(k).lower().encode("latin-1"), str(v).encode("latin-1"))
            for k, v in headers.items()
        ]
    else:
        header_list = [
            (
                str(k).lower().encode("latin-1"),
                (v if isinstance(v, bytes) else str(v).encode("latin-1")),
            )
            for k, v in headers
        ]
    names = {k for k, _ in header_list}
    if b"content-length" not in names:
        header_list.append((b"content-length", str(len(body)).encode("latin-1")))
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": header_list,
        }
    )
    await send({"type": "http.response.body", "body": body})


class VerityMiddleware:
    """ASGI middleware verifying the request token before calling ``app``.

    On success the ``SiteVerifyResponse`` is stored in
    ``scope["state"]["verity"]`` (accessible as ``request.state.verity`` in
    Starlette/FastAPI). Non-HTTP scopes (websocket/lifespan) pass through.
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
        token_extractor: Optional[Callable[[Dict[str, Any]], Any]] = None,
        remote_ip: Optional[Callable[[Dict[str, Any]], str]] = None,
        on_error: Optional[Callable[[VerityError, Dict[str, Any]], Any]] = None,
        error_handler: Optional[Callable[[VerityError, Dict[str, Any]], Any]] = None,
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

    async def __call__(self, scope: Dict[str, Any], receive: Callable, send: Callable) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        if self._config_error is not None:
            await self._fail(scope, send, self._config_error, 500)
            return

        headers = _headers_dict(scope)
        custom_token: Optional[str] = None
        if self.token_extractor is not None:
            try:
                result = self.token_extractor(scope)
                if inspect.isawaitable(result):
                    result = await result
                if isinstance(result, str):
                    custom_token = result
            except Exception:
                custom_token = None
        token = custom_token.strip() if custom_token and custom_token.strip() else None
        if not token:
            token = token_from_headers(headers)

        replay_receive = receive
        if not token:
            content_type = headers.get("content-type")
            if not is_json_content_type(content_type):
                field = self.token_field or DEFAULT_TOKEN_FIELD
                form_token: Optional[str] = None
                if is_form_content_type(content_type):
                    content_length = _parse_content_length(headers.get("content-length"))
                    if content_length is not None and content_length > self.max_form_bytes:
                        await self._fail(
                            scope,
                            send,
                            MissingTokenError("missing verification token", status_code=403),
                            403,
                        )
                        return
                    body, ok = await _read_bounded_asgi(receive, self.max_form_bytes)
                    if not ok:
                        await self._fail(
                            scope,
                            send,
                            MissingTokenError("missing verification token", status_code=403),
                            403,
                        )
                        return
                    replay_receive = _replay_receive(receive, body)
                    form_token = token_from_form_body(body, content_type, field)
                if form_token is not None:
                    token = form_token or None
                else:
                    query = (scope.get("query_string") or b"").decode("latin-1")
                    token = token_from_query(query, field) or None

        if not token:
            await self._fail(
                scope,
                send,
                MissingTokenError("missing verification token", status_code=403),
                403,
            )
            return

        remote = self._remote_ip(scope)
        assert self.client is not None
        response, error = await asyncio.to_thread(
            verify_token,
            self.client,
            token,
            remote,
            action=self.action,
            hostname=self.hostname,
            require_assurance=self.require_assurance,
            allow_limited=self.allow_limited,
        )
        if error is not None:
            await self._fail(scope, send, error, status_for_code(error.code))
            return
        if self.attach_result and response is not None:
            state = scope.setdefault("state", {})
            if isinstance(state, dict):
                state["verity"] = response
        await self.app(scope, replay_receive, send)

    def _remote_ip(self, scope: Dict[str, Any]) -> str:
        if self.remote_ip is not None:
            return normalize_remote_ip(self.remote_ip(scope))
        client = scope.get("client")
        if isinstance(client, (tuple, list)) and client:
            return normalize_remote_ip(client[0])
        return ""

    async def _fail(
        self,
        scope: Dict[str, Any],
        send: Callable,
        error: VerityError,
        status: int,
    ) -> None:
        if self.on_error is not None:
            try:
                result = self.on_error(error, scope)
                if inspect.isawaitable(result):
                    result = await result
            except Exception:
                result = None
            if result is not None and result is not False:
                if callable(result) and not isinstance(result, (tuple, list, bytes, str)):
                    async def _dummy_receive() -> Dict[str, Any]:
                        return {"type": "http.disconnect"}

                    await result(scope, _dummy_receive, send)
                    return
                if isinstance(result, (tuple, list)) and len(result) >= 2:
                    custom_status = int(result[0])
                    body = _body_bytes(result[1])
                    custom_headers = result[2] if len(result) >= 3 else None
                    await _send_response(send, custom_status, body, custom_headers)
                    return
        payload = (
            self.format_error(error)
            if self.format_error is not None
            else error_payload(error)
        )
        await _send_response(send, status, _body_bytes(payload))


VerityASGIMiddleware = VerityMiddleware
