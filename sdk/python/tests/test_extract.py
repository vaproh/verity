import io
from urllib.parse import urlencode

from conftest import json_response
from verity import (
    MAX_FORM_BODY_BYTES,
    extract_token,
    extract_token_from_environ,
    is_json_content_type,
    normalize_remote_ip,
    token_from_form_body,
    token_from_headers,
    token_from_query,
)


def make_environ(
    *,
    method="POST",
    query="",
    headers=None,
    body=b"",
    content_length="auto",
    content_type=None,
):
    headers = dict(headers or {})
    environ = {
        "REQUEST_METHOD": method,
        "PATH_INFO": "/x",
        "QUERY_STRING": query,
        "SERVER_NAME": "localhost",
        "SERVER_PORT": "80",
        "wsgi.version": (1, 0),
        "wsgi.url_scheme": "http",
        "wsgi.input": io.BytesIO(body),
        "REMOTE_ADDR": "203.0.113.5",
    }
    if content_type is not None:
        environ["CONTENT_TYPE"] = content_type
    for key, value in headers.items():
        lk = key.lower()
        if lk == "content-type":
            environ["CONTENT_TYPE"] = value
        elif lk == "content-length":
            environ["CONTENT_LENGTH"] = value
        else:
            environ["HTTP_" + key.upper().replace("-", "_")] = value
    if content_length == "auto":
        if "CONTENT_LENGTH" not in environ and (body or method in ("POST", "PUT")):
            environ["CONTENT_LENGTH"] = str(len(body))
    elif content_length is not None:
        environ["CONTENT_LENGTH"] = str(content_length)
    return environ


def multipart_body(field, value, boundary="verityboundary"):
    body = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="{field}"\r\n\r\n'
        f"{value}\r\n"
        f"--{boundary}--\r\n"
    ).encode()
    return body, f"multipart/form-data; boundary={boundary}"


def test_token_from_headers_order_and_bearer():
    headers = {
        "X-Verity-Token": "  header-token  ",
        "Authorization": "Bearer bearer-token",
    }
    assert token_from_headers(headers) == "header-token"
    assert token_from_headers({"authorization": "bEaReR   bearer-token  "}) == "bearer-token"
    assert token_from_headers({"Authorization": "Basic dXNlcjpwYXNz"}) is None
    assert token_from_headers({"Authorization": "Bearer "}) is None
    assert token_from_headers({"X-Verity-Token": "   "}) is None
    assert token_from_headers({}) is None
    assert token_from_headers(None) is None
    # Mapping key order does not matter; X-Verity-Token wins.
    assert token_from_headers({"authorization": "Bearer b", "x-verity-token": "h"}) == "h"


def test_extract_token_order():
    form = urlencode({"verity_token": "form-token"}).encode()
    headers = {
        "Content-Type": "application/x-www-form-urlencoded",
        "Authorization": "Bearer bearer-token",
        "X-Verity-Token": "  header-token  ",
    }
    assert (
        extract_token(
            headers=headers,
            content_type="application/x-www-form-urlencoded",
            body=form,
            query="verity_token=query-token",
        )
        == "header-token"
    )
    headers2 = {
        "Content-Type": "application/x-www-form-urlencoded",
        "Authorization": "bEaReR   bearer-token  ",
    }
    assert (
        extract_token(
            headers=headers2,
            content_type="application/x-www-form-urlencoded",
            body=form,
            query="verity_token=query-token",
        )
        == "bearer-token"
    )
    assert (
        extract_token(
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            content_type="application/x-www-form-urlencoded",
            body=form,
            query="verity_token=query-token",
        )
        == "form-token"
    )
    assert (
        extract_token(
            headers={},
            content_type=None,
            query="verity_token=query-token",
        )
        == "query-token"
    )


def test_extract_empty_and_custom_source_field():
    assert extract_token(headers={}) is None
    assert extract_token(headers={}, query="") is None
    assert extract_token(headers={}, query="captcha=field-token", token_field="captcha") == "field-token"
    assert (
        extract_token(
            headers={"X-Verity-Token": "header-token"},
            token_source=lambda: "custom-token",
        )
        == "custom-token"
    )
    assert (
        extract_token(
            headers={"X-Verity-Token": "header-token"},
            token_source=lambda: "   ",
        )
        == "header-token"
    )
    # An empty form field shadows the query value, mirroring Go FormValue.
    assert (
        extract_token(
            headers={},
            content_type="application/x-www-form-urlencoded",
            body=b"verity_token=",
            query="verity_token=query-token",
        )
        is None
    )


def test_json_body_not_parsed_and_not_consumed():
    body = b'{"verity_token":"in-json","email":"a@b.c"}'
    assert (
        extract_token(
            headers={"Content-Type": "application/json; charset=utf-8"},
            content_type="application/json; charset=utf-8",
            body=body,
            query="verity_token=query-ignored",
        )
        is None
    )
    assert is_json_content_type("application/merge-patch+json")
    assert is_json_content_type("Application/JSON")
    assert not is_json_content_type("text/plain")
    assert not is_json_content_type(None)
    assert (
        extract_token(
            headers={"Content-Type": "application/merge-patch+json"},
            content_type="application/merge-patch+json",
            body=b"{}",
            query="verity_token=q",
        )
        is None
    )
    # Header still works for JSON bodies.
    assert (
        extract_token(
            headers={"Content-Type": "application/json", "X-Verity-Token": "hdr"},
            content_type="application/json",
            body=body,
        )
        == "hdr"
    )
    environ = make_environ(
        headers={"Content-Type": "application/json"},
        body=body,
        query="verity_token=query-ignored",
    )
    assert extract_token_from_environ(environ) is None
    assert environ["wsgi.input"].read() == body


def test_multipart_form_token():
    body, content_type = multipart_body("verity_token", "multi-token")
    assert token_from_form_body(body, content_type, "verity_token") == "multi-token"
    assert (
        extract_token(headers={"Content-Type": content_type}, content_type=content_type, body=body)
        == "multi-token"
    )
    environ = make_environ(headers={"Content-Type": content_type}, body=body)
    assert extract_token_from_environ(environ) == "multi-token"
    assert environ["wsgi.input"].read() == body


def test_oversized_declared_form_body_fails_closed():
    big = urlencode(
        {"verity_token": "token", "pad": "a" * (MAX_FORM_BODY_BYTES + 10)}
    ).encode()
    environ = make_environ(
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        body=big,
        content_length=len(big),
        query="verity_token=query",
    )
    assert len(big) > MAX_FORM_BODY_BYTES
    assert extract_token_from_environ(environ) is None
    # Core helper also fails closed with explicit length or actual body length.
    assert (
        extract_token(
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            content_type="application/x-www-form-urlencoded",
            body=big,
            body_length=len(big),
            query="verity_token=query",
        )
        is None
    )
    assert (
        extract_token(
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            content_type="application/x-www-form-urlencoded",
            body=big,
            query="verity_token=query",
        )
        is None
    )


def test_chunked_oversized_form_body_fails_closed():
    big = urlencode(
        {"verity_token": "token", "pad": "a" * (MAX_FORM_BODY_BYTES + 10)}
    ).encode()
    environ = make_environ(
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        body=big,
        content_length=None,
        method="POST",
    )
    assert "CONTENT_LENGTH" not in environ
    assert extract_token_from_environ(environ) is None

    small_body = b"verity_token=chunked-ok"
    small = make_environ(
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        body=small_body,
        content_length=None,
    )
    assert extract_token_from_environ(small) == "chunked-ok"
    assert small["wsgi.input"].read() == small_body


def test_extract_from_environ_order_and_restore():
    form = urlencode({"verity_token": "form-token", "email": "a@b.c"}).encode()
    environ = make_environ(
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Authorization": "Bearer bearer-token",
        },
        body=form,
        query="verity_token=query-token",
    )
    assert extract_token_from_environ(environ) == "bearer-token"
    # Header extraction did not consume the body.
    assert environ["wsgi.input"].read() == form

    environ2 = make_environ(
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        body=form,
        query="verity_token=query-token",
    )
    assert extract_token_from_environ(environ2) == "form-token"
    assert environ2["wsgi.input"].read() == form

    environ3 = make_environ(method="GET", query="verity_token=query-token")
    assert extract_token_from_environ(environ3) == "query-token"
    assert extract_token_from_environ(environ3, custom_token=" custom ") == "custom"
    assert extract_token_from_environ(environ3, token_field="captcha") is None


def test_query_helpers_and_remote_ip():
    assert token_from_query("?verity_token=tok", None) == "tok"
    assert token_from_query({"verity_token": ["a", "b"]}, None) == "a"
    assert token_from_query([("verity_token", "v")], None) == "v"
    assert token_from_query("verity_token=", None) == ""
    assert normalize_remote_ip("203.0.113.5:43210") == "203.0.113.5"
    assert normalize_remote_ip("[2001:db8::1]:443") == "2001:db8::1"
    assert normalize_remote_ip("203.0.113.9") == "203.0.113.9"
    assert normalize_remote_ip("2001:db8::1") == "2001:db8::1"
    assert normalize_remote_ip("") == ""
    assert normalize_remote_ip(None) == ""
