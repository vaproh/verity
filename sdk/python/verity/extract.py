"""Framework-neutral token extraction mirroring the Go SDK rules.

Order: custom source -> ``X-Verity-Token`` -> ``Authorization: Bearer`` ->
non-JSON form body field -> query field (default ``verity_token``).
JSON bodies are never parsed. Form bodies are capped at 1 MiB; unknown-length
(chunked) bodies are read through a hard cap and fail closed when exceeded.
"""

from __future__ import annotations

import io
from email.parser import BytesParser
from email.policy import default as email_default_policy
from typing import Any, Callable, Iterable, List, Mapping, Optional, Tuple
from urllib.parse import parse_qs

MAX_FORM_BODY_BYTES = 1 << 20
DEFAULT_TOKEN_FIELD = "verity_token"


def _trim(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    return value.strip()


def _header_items(headers: Any) -> Iterable[Tuple[str, str]]:
    if headers is None:
        return []
    if hasattr(headers, "items") and callable(headers.items):
        return [(str(k), str(v)) for k, v in headers.items()]
    return [(str(k), str(v)) for k, v in headers]


def token_from_headers(headers: Any) -> Optional[str]:
    """Extract ``X-Verity-Token`` or ``Authorization: Bearer`` from headers."""
    items = _header_items(headers)
    for key, value in items:
        if key.lower() == "x-verity-token":
            tok = _trim(value)
            if tok:
                return tok
    for key, value in items:
        if key.lower() == "authorization":
            auth = _trim(value)
            if not auth:
                continue
            if " " in auth:
                scheme, rest = auth.split(" ", 1)
                if scheme.lower() == "bearer":
                    tok = _trim(rest)
                    if tok:
                        return tok
    return None


def media_type(content_type: Optional[str]) -> str:
    if not content_type:
        return ""
    return content_type.split(";", 1)[0].strip().lower()


def is_json_content_type(content_type: Optional[str]) -> bool:
    mt = media_type(content_type)
    return mt == "application/json" or mt.endswith("+json")


def is_form_content_type(content_type: Optional[str]) -> bool:
    return media_type(content_type) in (
        "application/x-www-form-urlencoded",
        "multipart/form-data",
    )


def _multipart_field(body: bytes, content_type: str, field: str) -> Optional[str]:
    raw = (
        b"Content-Type: "
        + content_type.encode("latin-1", "replace")
        + b"\r\nMIME-Version: 1.0\r\n\r\n"
        + body
    )
    try:
        msg = BytesParser(policy=email_default_policy).parsebytes(raw)
    except Exception:
        return None
    if not msg.is_multipart():
        return None
    for part in msg.walk():
        if part.is_multipart():
            continue
        if part.get_content_disposition() != "form-data":
            continue
        name = part.get_param("name", header="content-disposition")
        if name != field:
            continue
        payload = part.get_payload(decode=True)
        if payload is None:
            payload = part.get_payload()
            if isinstance(payload, str):
                return payload
            return None
        return payload.decode("utf-8", "replace")
    return None


def token_from_form_body(
    body: Any,
    content_type: Optional[str],
    field: Optional[str] = None,
) -> Optional[str]:
    """Return the trimmed form field value, or None when the field is absent.

    An empty string is returned when the field exists but is empty, so callers
    can mirror Go's FormValue shadowing (an empty form field hides a query one).
    """
    if body is None:
        return None
    data = body.encode("utf-8") if isinstance(body, str) else bytes(body)
    field = field or DEFAULT_TOKEN_FIELD
    mt = media_type(content_type)
    if mt == "application/x-www-form-urlencoded":
        try:
            parsed = parse_qs(data.decode("utf-8", "replace"), keep_blank_values=True)
        except Exception:
            return None
        values = parsed.get(field)
        if not values:
            return None
        return _trim(values[0])
    if mt == "multipart/form-data":
        value = _multipart_field(data, content_type or "", field)
        if value is None:
            return None
        return _trim(value)
    return None


def token_from_query(query: Any, field: Optional[str] = None) -> Optional[str]:
    """Return the trimmed query field value, or None when absent."""
    field = field or DEFAULT_TOKEN_FIELD
    if query is None:
        return None
    if isinstance(query, str):
        text = query[1:] if query.startswith("?") else query
        try:
            parsed = parse_qs(text, keep_blank_values=True)
        except Exception:
            return None
        values = parsed.get(field)
        return _trim(values[0]) if values else None
    if isinstance(query, Mapping):
        value = query.get(field)
        if isinstance(value, (list, tuple)):
            return _trim(value[0]) if value else None
        return _trim(value) if value is not None else None
    try:
        for key, value in query:
            if key == field:
                return _trim(value)
    except Exception:
        return None
    return None


def read_bounded_body(
    stream: Any,
    content_length: Optional[int] = None,
    max_bytes: int = MAX_FORM_BODY_BYTES,
) -> Tuple[bytes, bool]:
    """Read a body stream up to ``max_bytes``. Returns ``(data, ok)``.

    ``ok`` is False when the declared or actual body exceeds the cap; callers
    must fail closed (treat the token as missing) in that case.
    """
    if content_length is not None and content_length > max_bytes:
        return b"", False
    if stream is None:
        return b"", True
    chunks: List[bytes] = []
    total = 0
    while total <= max_bytes:
        try:
            chunk = stream.read(max_bytes + 1 - total)
        except Exception:
            return b"".join(chunks), False
        if not chunk:
            break
        if isinstance(chunk, str):
            chunk = chunk.encode("utf-8")
        chunks.append(chunk)
        total += len(chunk)
    data = b"".join(chunks)
    if len(data) > max_bytes:
        return data, False
    return data, True


def extract_token(
    *,
    headers: Any = None,
    content_type: Optional[str] = None,
    body: Any = b"",
    body_length: Optional[int] = None,
    query: Any = None,
    token_field: Optional[str] = None,
    token_source: Optional[Callable[[], str]] = None,
) -> Optional[str]:
    """Extract a token from already-buffered request parts (Go order)."""
    if token_source is not None:
        tok = _trim(token_source())
        if tok:
            return tok
    tok = token_from_headers(headers)
    if tok:
        return tok
    if is_json_content_type(content_type):
        return None
    if body_length is not None and body_length > MAX_FORM_BODY_BYTES:
        return None
    if isinstance(body, str):
        body_bytes = body.encode("utf-8")
    else:
        body_bytes = bytes(body or b"")
    if len(body_bytes) > MAX_FORM_BODY_BYTES:
        return None
    field = token_field or DEFAULT_TOKEN_FIELD
    form_token = token_from_form_body(body_bytes, content_type, field)
    if form_token is not None:
        return form_token or None
    query_token = token_from_query(query, field)
    if query_token is not None:
        return query_token or None
    return None


def headers_from_wsgi_environ(environ: Mapping[str, Any]) -> dict:
    headers = {}
    for key, value in environ.items():
        if key.startswith("HTTP_"):
            headers[key[5:].replace("_", "-").lower()] = str(value)
    if environ.get("CONTENT_TYPE"):
        headers["content-type"] = str(environ.get("CONTENT_TYPE"))
    if environ.get("CONTENT_LENGTH"):
        headers["content-length"] = str(environ.get("CONTENT_LENGTH"))
    return headers


def extract_token_from_environ(
    environ: Mapping[str, Any],
    *,
    token_field: Optional[str] = None,
    custom_token: Optional[str] = None,
    max_bytes: int = MAX_FORM_BODY_BYTES,
) -> Optional[str]:
    """Extract a token from a WSGI environ, preserving buffered form bodies."""
    if custom_token is not None:
        tok = _trim(custom_token)
        if tok:
            return tok
    headers = headers_from_wsgi_environ(environ)
    tok = token_from_headers(headers)
    if tok:
        return tok
    content_type = str(environ.get("CONTENT_TYPE") or headers.get("content-type") or "")
    if is_json_content_type(content_type):
        return None
    field = token_field or DEFAULT_TOKEN_FIELD
    body = b""
    content_length = _parse_content_length(environ.get("CONTENT_LENGTH"))
    if content_length is not None and content_length > max_bytes:
        return None
    if is_form_content_type(content_type):
        stream = environ.get("wsgi.input")
        body, ok = read_bounded_body(stream, content_length, max_bytes)
        if not ok:
            return None
        if body:
            environ["wsgi.input"] = io.BytesIO(body)
            if not environ.get("CONTENT_LENGTH"):
                environ["CONTENT_LENGTH"] = str(len(body))
        form_token = token_from_form_body(body, content_type, field)
        if form_token is not None:
            return form_token or None
    query_token = token_from_query(environ.get("QUERY_STRING", ""), field)
    if query_token is not None:
        return query_token or None
    return None


def _parse_content_length(raw: Any) -> Optional[int]:
    if raw is None or raw == "":
        return None
    try:
        value = int(str(raw).strip())
    except (TypeError, ValueError):
        return None
    return value if value >= 0 else None


def normalize_remote_ip(value: Optional[str]) -> str:
    """Strip a port and IPv6 brackets from a remote address string."""
    if not value:
        return ""
    addr = str(value).strip()
    if not addr:
        return ""
    if addr.startswith("["):
        end = addr.find("]")
        if end != -1:
            return addr[1:end]
        return addr.strip("[]")
    if addr.count(":") == 1:
        host, port = addr.rsplit(":", 1)
        if port.isdigit():
            return host
    return addr
