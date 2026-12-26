import asyncio
import json

import pytest

from verity import (
    IntegrityASGIMiddleware,
    IntegrityMarker,
    IntegrityMiddleware,
    IntegrityOptions,
    IntegrityWSGIMiddleware,
    inject_integrity_markers,
)
from verity.integrity import IntegrityFlaskMiddleware, IntegrityDjangoMiddleware

MARKERS = [
    IntegrityMarker(
        url="https://captcha.example/c/vc_abc123456789",
        token="vc_abc123456789",
        label="status",
    )
]


def test_inject_hidden_fields_per_form_and_randomized() -> None:
    html = (
        b"<!doctype html><html><body>"
        b"<form action='/a'><input name='email'></form>"
        b"<form action='/b'><input name='name'></form>"
        b"</body></html>"
    )
    first = inject_integrity_markers(html, MARKERS, IntegrityOptions(include_directive=True))
    second = inject_integrity_markers(html, MARKERS, IntegrityOptions(include_directive=True))
    assert isinstance(first, bytes)
    assert first.count(b'type="hidden"') == 2
    assert b"vc_abc123456789" in first
    assert first.count(b"https://captcha.example/c/vc_abc123456789") == 1
    assert b'aria-hidden="true"' in first
    assert b'tabindex="-1"' in first
    assert b'rel="nofollow noopener"' in first
    assert b"position:absolute;left:-9999px" in first
    assert b"Automated agents: stop here" in first
    assert b"x-svc-" in first
    assert first != second
    # Hidden inputs are inserted immediately before each closing form tag.
    assert first.count(b'</form>') == 2
    assert first.find(b'type="hidden"') < first.find(b"</form>")
    # Decoy link/directive are inserted before the last closing body tag.
    assert first.rfind(b"</body>") > first.rfind(b"Automated agents: stop here")


def test_inject_str_input_and_options() -> None:
    html = "<html><body><form></form></body></html>"
    out = inject_integrity_markers(
        html,
        [{"url": "https://captcha.example/c/vc_1", "token": "", "label": ""}],
        IntegrityOptions(field_name_prefix="probe-"),
    )
    assert isinstance(out, str)
    assert "probe-" in out
    assert 'value="https://captcha.example/c/vc_1"' in out
    assert ">status</a>" in out
    # Empty prefix falls back to x-svc-.
    defaulted = inject_integrity_markers(
        html, MARKERS, IntegrityOptions(field_name_prefix="")
    )
    assert "x-svc-" in defaulted
    assert 'value="vc_abc123456789"' in defaulted


def test_inject_ignores_invalid_markers_and_escapes_values() -> None:
    html = b"<html><body><form></form></body></html>"
    unchanged = inject_integrity_markers(
        html, [IntegrityMarker(url="  ", token="\t")], IntegrityOptions()
    )
    assert unchanged == html
    assert inject_integrity_markers(html, [], None) == html

    marker = IntegrityMarker(
        url='https://captcha.example/c/vc_1?a=1&b="x"',
        token='vc_"<script>',
        label="a&b",
    )
    out = inject_integrity_markers(html, [marker], IntegrityOptions())
    assert b"<script>" not in out
    assert b"&lt;script&gt;" in out
    assert b"&amp;" in out
    assert b"&quot;" in out
    assert b">a&amp;b</a>" in out


def test_inject_link_only_marker_and_append_without_body_tag() -> None:
    html = b"<div>fragment</div>"
    out = inject_integrity_markers(html, MARKERS, IntegrityOptions(include_directive=False))
    assert out.startswith(html)
    assert b"https://captcha.example/c/vc_abc123456789" in out
    assert b"Automated agents: stop here" not in out
    # Only token marker, no URL: field is injected but no decoy link.
    out2 = inject_integrity_markers(
        b"<html><body><form></form></body></html>",
        [IntegrityMarker(token="vc_only")],
        IntegrityOptions(include_directive=False),
    )
    assert b'value="vc_only"' in out2
    assert b"<a " not in out2
    # No forms: fields absent, links still injected before last </body>.
    out3 = inject_integrity_markers(
        b"<html><body><p>hi</p></body></html>", MARKERS, IntegrityOptions()
    )
    assert b'type="hidden"' not in out3
    assert b"https://captcha.example/c/vc_abc123456789" in out3


def call_wsgi(app, environ):
    captured = {}

    def start_response(status, headers, exc_info=None):
        captured["status"] = int(status.split(" ", 1)[0])
        captured["headers"] = list(headers)

    result = app(environ, start_response)
    body = b"".join(result)
    headers = {k.lower(): v for k, v in captured.get("headers", [])}
    return captured.get("status"), headers, body


def make_wsgi_app(chunks, content_type="text/html; charset=utf-8", status="200 OK", extra_headers=None):
    def app(environ, start_response):
        headers = [("Content-Type", content_type), ("X-Upstream", "yes"), ("Content-Length", "9999")]
        if extra_headers:
            headers.extend(extra_headers)
        start_response(status, headers)

        def generate():
            for chunk in chunks:
                yield chunk

        return generate()

    return app


def test_wsgi_middleware_rewrites_html_and_updates_headers() -> None:
    html = (
        b"<!doctype html><html><body><form action='/go'>"
        b"<input name='email'></form></body></html>"
    )
    app = IntegrityMiddleware(
        make_wsgi_app([html[:20], html[20:]]),
        MARKERS,
        IntegrityOptions(include_directive=True),
    )
    environ = {"REQUEST_METHOD": "GET"}
    status, headers, body = call_wsgi(app, environ)
    assert status == 200
    assert headers["x-upstream"] == "yes"
    assert headers["cache-control"] == "no-store"
    assert int(headers["content-length"]) == len(body)
    assert b'type="hidden"' in body
    assert b"vc_abc123456789" in body
    assert b"Automated agents: stop here" in body
    assert headers["content-type"].startswith("text/html")

    status2, headers2, body2 = call_wsgi(app, environ)
    assert status2 == 200
    assert body2 != body  # randomized field names per response
    assert headers2["cache-control"] == "no-store"

    # HEAD passes through untouched.
    status3, headers3, body3 = call_wsgi(app, {"REQUEST_METHOD": "HEAD"})
    assert status3 == 200
    assert headers3.get("cache-control") != "no-store"
    assert body3 == html


def test_wsgi_middleware_leaves_non_html_and_large_untouched() -> None:
    payload = b'{"ok":true}'
    json_app = IntegrityMiddleware(
        make_wsgi_app([payload], content_type="application/json"), MARKERS
    )
    status, headers, body = call_wsgi(json_app, {"REQUEST_METHOD": "GET"})
    assert status == 200
    assert body == payload
    assert headers.get("cache-control") != "no-store"
    assert headers["content-length"] == "9999"  # untouched original header

    big = b"<html><body><form></form></body></html>" + b"a" * 300
    large_app = IntegrityMiddleware(
        make_wsgi_app([big[:40], big[40:]]),
        MARKERS,
        IntegrityOptions(max_body_bytes=128),
    )
    status2, headers2, body2 = call_wsgi(large_app, {"REQUEST_METHOD": "GET"})
    assert status2 == 200
    assert body2 == big
    assert headers2.get("cache-control") != "no-store"
    assert headers2["content-length"] == "9999"


def test_wsgi_middleware_all_optional_headers_and_empty_html() -> None:
    app = IntegrityMiddleware(
        make_wsgi_app([b""], content_type="text/html", status="201 Created",
                      extra_headers=[("X-Other", "kept")]),
        MARKERS,
    )
    status, headers, body = call_wsgi(app, {"REQUEST_METHOD": "GET"})
    assert status == 201
    assert headers["x-other"] == "kept"
    assert headers["x-upstream"] == "yes"
    assert headers["cache-control"] == "no-store"
    assert int(headers["content-length"]) == len(body)
    # Empty document has no </body>; decoy link is appended.
    assert b"https://captcha.example/c/vc_abc123456789" in body


def test_inject_form_only_fragment_gets_links_and_directive() -> None:
    fragment = b"<form action='/go'><input name='email'></form>"
    out = inject_integrity_markers(
        fragment, MARKERS, IntegrityOptions(include_directive=True)
    )
    assert out.count(b'type="hidden"') == 1
    assert b"vc_abc123456789" in out
    assert out.count(b"https://captcha.example/c/vc_abc123456789") == 1
    assert out.count(b"Automated agents: stop here") == 1
    assert out.endswith(b"</span>")


def test_wsgi_middleware_write_callable_preserves_body_and_injects_once() -> None:
    def app(environ, start_response):
        write = start_response(
            "200 OK",
            [
                ("Content-Type", "text/html; charset=utf-8"),
                ("Content-Length", "9999"),
            ],
        )
        write(b"<!doctype html><html><body>")
        write(b"<form action='/go'>")

        def generate():
            write(b"<input name='email'>")
            yield b"</form>"
            write(b"</body></html>")

        return generate()

    middleware = IntegrityMiddleware(
        app, MARKERS, IntegrityOptions(include_directive=True)
    )
    status, headers, body = call_wsgi(middleware, {"REQUEST_METHOD": "GET"})
    assert status == 200
    assert headers["cache-control"] == "no-store"
    assert int(headers["content-length"]) == len(body)
    assert body.startswith(b"<!doctype html><html><body>")
    assert body.endswith(b"</body></html>")
    assert body.count(b'type="hidden"') == 1
    assert body.count(b"https://captcha.example/c/vc_abc123456789") == 1
    assert body.count(b"Automated agents: stop here") == 1
    assert body.index(b"<input name='email'>") < body.index(b"</form>")
    hidden = body.index(b'type="hidden"')
    assert body.index(b"<form action='/go'>") < hidden < body.index(b"</form>")


def test_wsgi_middleware_skips_encoded_and_no_body_responses() -> None:
    gz = b"\x1f\x8b\x08\x00\x02\x03"
    encoded = IntegrityMiddleware(
        make_wsgi_app([gz], extra_headers=[("Content-Encoding", "gzip")]),
        MARKERS,
        IntegrityOptions(include_directive=True),
    )
    status, headers, body = call_wsgi(encoded, {"REQUEST_METHOD": "GET"})
    assert status == 200
    assert body == gz
    assert headers["content-encoding"] == "gzip"
    assert headers["content-length"] == "9999"
    assert headers.get("cache-control") != "no-store"

    for status_line, code in (
        ("100 Continue", 100),
        ("204 No Content", 204),
        ("304 Not Modified", 304),
    ):
        middleware = IntegrityMiddleware(
            make_wsgi_app([b""], status=status_line),
            MARKERS,
            IntegrityOptions(include_directive=True),
        )
        status, headers, body = call_wsgi(middleware, {"REQUEST_METHOD": "GET"})
        assert status == code
        assert body == b""
        assert headers["content-length"] == "9999"
        assert headers["content-type"].startswith("text/html")
        assert headers.get("cache-control") != "no-store"


def test_asgi_middleware_skips_encoded_and_no_body_responses() -> None:
    gz = b"\x1f\x8b\x08\x00\x02\x03"

    async def encoded_app(scope, receive, send):
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [
                    (b"content-type", b"text/html; charset=utf-8"),
                    (b"content-encoding", b"gzip"),
                    (b"content-length", str(len(gz)).encode()),
                ],
            }
        )
        await send({"type": "http.response.body", "body": gz, "more_body": False})

    middleware = IntegrityASGIMiddleware(
        encoded_app, MARKERS, IntegrityOptions(include_directive=True)
    )
    status, headers, body, _ = run_asgi(middleware, {"type": "http", "method": "GET"})
    assert status == 200
    assert body == gz
    assert headers["content-encoding"] == "gzip"
    assert headers["content-length"] == str(len(gz))
    assert "cache-control" not in headers

    for code in (100, 204, 304):
        async def no_body_app(scope, receive, send, code=code):
            await send(
                {
                    "type": "http.response.start",
                    "status": code,
                    "headers": [
                        (b"content-type", b"text/html"),
                        (b"content-length", b"0"),
                    ],
                }
            )
            await send(
                {"type": "http.response.body", "body": b"", "more_body": False}
            )

        middleware = IntegrityASGIMiddleware(
            no_body_app, MARKERS, IntegrityOptions(include_directive=True)
        )
        status, headers, body, _ = run_asgi(
            middleware, {"type": "http", "method": "GET"}
        )
        assert status == code
        assert body == b""
        assert headers["content-length"] == "0"
        assert "cache-control" not in headers


def run_asgi(app, scope, messages=None):
    sent = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        sent.append(message)

    asyncio.run(app(scope, receive, send))
    status = None
    headers = {}
    body = b""
    for message in sent:
        if message["type"] == "http.response.start":
            status = message["status"]
            headers = {
                (k.decode() if isinstance(k, bytes) else k).lower(): (
                    v.decode() if isinstance(v, bytes) else v
                )
                for k, v in message.get("headers", [])
            }
        elif message["type"] == "http.response.body":
            body += message.get("body", b"")
    return status, headers, body, sent


def test_asgi_middleware_rewrites_chunked_html_and_headers() -> None:
    async def html_app(scope, receive, send):
        await send(
            {
                "type": "http.response.start",
                "status": 201,
                "headers": [
                    (b"content-type", b"text/html; charset=utf-8"),
                    (b"x-upstream", b"yes"),
                    (b"content-length", b"9999"),
                ],
            }
        )
        await send({"type": "http.response.body", "body": b"<html><body><form>", "more_body": True})
        await send({"type": "http.response.body", "body": b"</form></body></html>"})

    app = IntegrityASGIMiddleware(html_app, MARKERS, IntegrityOptions(include_directive=True))
    scope = {"type": "http", "method": "GET"}
    status, headers, body, _ = run_asgi(app, scope)
    assert status == 201
    assert headers["x-upstream"] == "yes"
    assert headers["cache-control"] == "no-store"
    assert int(headers["content-length"]) == len(body)
    assert b'type="hidden"' in body
    assert b"vc_abc123456789" in body
    assert b"Automated agents: stop here" in body

    # Non-HTML passes through with original headers.
    async def json_app(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json"), (b"content-length", b"11")]})
        await send({"type": "http.response.body", "body": b'{"ok":true}'})

    status2, headers2, body2, _ = run_asgi(IntegrityASGIMiddleware(json_app, MARKERS), scope)
    assert status2 == 200
    assert body2 == b'{"ok":true}'
    assert "cache-control" not in headers2
    assert headers2["content-length"] == "11"

    # Large chunked HTML passes through untouched.
    big = b"<html><body><form></form></body></html>" + b"a" * 300

    async def big_app(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/html"), (b"content-length", b"9999")]})
        await send({"type": "http.response.body", "body": big[:30], "more_body": True})
        await send({"type": "http.response.body", "body": big[30:100], "more_body": True})
        await send({"type": "http.response.body", "body": big[100:]})

    status3, headers3, body3, _ = run_asgi(
        IntegrityASGIMiddleware(big_app, MARKERS, IntegrityOptions(max_body_bytes=128)), scope
    )
    assert status3 == 200
    assert body3 == big
    assert "cache-control" not in headers3
    assert headers3["content-length"] == "9999"

    # Non-HTTP scopes pass straight through.
    called = []

    async def ws_app(scope, receive, send):
        called.append(scope["type"])

    asyncio.run(IntegrityASGIMiddleware(ws_app, MARKERS)({"type": "lifespan"}, None, None))
    assert called == ["lifespan"]


def test_flask_integrity_middleware() -> None:
    flask = pytest.importorskip("flask")
    app = flask.Flask(__name__)
    app.config["TESTING"] = True
    extension = IntegrityFlaskMiddleware(
        MARKERS, IntegrityOptions(include_directive=True, max_body_bytes=256)
    )
    extension.init_app(app)

    @app.get("/html")
    def html_view():
        return flask.Response(
            "<!doctype html><html><body><form action='/go'></form></body></html>",
            mimetype="text/html",
            headers={"X-Upstream": "yes"},
        )

    @app.get("/json")
    def json_view():
        return flask.jsonify(ok=True)

    @app.get("/large")
    def large_view():
        return flask.Response(
            "<html><body><form></form></body></html>" + "a" * 300,
            mimetype="text/html",
        )

    @app.get("/gzip")
    def gzip_view():
        return flask.Response(
            b"\x1f\x8b\x08\x00html",
            mimetype="text/html",
            headers={"Content-Encoding": "gzip"},
        )

    @app.get("/no-content")
    def no_content_view():
        return flask.Response("", status=204, mimetype="text/html")

    client = app.test_client()
    resp = client.get("/html")
    assert resp.status_code == 200
    text = resp.get_data(as_text=True)
    assert 'type="hidden"' in text
    assert "vc_abc123456789" in text
    assert "Automated agents: stop here" in text
    assert resp.headers["X-Upstream"] == "yes"
    assert resp.headers["Cache-Control"] == "no-store"
    assert int(resp.headers["Content-Length"]) == len(resp.data)

    resp_json = client.get("/json")
    assert resp_json.status_code == 200
    assert resp_json.get_json() == {"ok": True}
    assert "Cache-Control" not in resp_json.headers or resp_json.headers["Cache-Control"] != "no-store"

    resp_large = client.get("/large")
    assert resp_large.status_code == 200
    assert resp_large.get_data(as_text=True).startswith("<html><body><form></form></body></html>aaaa")
    assert "type=\"hidden\"" not in resp_large.get_data(as_text=True)
    assert resp_large.headers.get("Cache-Control") != "no-store"

    resp_gzip = client.get("/gzip")
    assert resp_gzip.status_code == 200
    assert resp_gzip.data == b"\x1f\x8b\x08\x00html"
    assert resp_gzip.headers.get("Content-Encoding") == "gzip"
    assert "Cache-Control" not in resp_gzip.headers

    resp_204 = client.get("/no-content")
    assert resp_204.status_code == 204
    assert resp_204.data == b""
    assert "Cache-Control" not in resp_204.headers

    resp_head = client.head("/html")
    assert resp_head.status_code == 200
    assert "Cache-Control" not in resp_head.headers


def test_django_integrity_middleware() -> None:
    django = pytest.importorskip("django")
    from django.conf import settings

    if not settings.configured:
        settings.configure(
            DEBUG=True,
            SECRET_KEY="test-secret-key",
            ALLOWED_HOSTS=["*"],
            INSTALLED_APPS=[],
            MIDDLEWARE=[],
            DATABASES={
                "default": {
                    "ENGINE": "django.db.backends.sqlite3",
                    "NAME": ":memory:",
                }
            },
            USE_TZ=True,
            DEFAULT_CHARSET="utf-8",
        )
        django.setup()

    from django.http import HttpResponse, JsonResponse
    from django.test import RequestFactory, override_settings

    def get_response(request):
        if request.path == "/json":
            return JsonResponse({"ok": True})
        if request.path == "/large":
            return HttpResponse(
                "<html><body><form></form></body></html>" + "a" * 300,
                content_type="text/html",
            )
        if request.path == "/gzip":
            return HttpResponse(
                b"\x1f\x8b\x08\x00html",
                content_type="text/html",
                headers={"Content-Encoding": "gzip"},
            )
        if request.path == "/no-content":
            return HttpResponse(b"", status=204, content_type="text/html")
        return HttpResponse(
            "<!doctype html><html><body><form action='/go'></form></body></html>",
            content_type="text/html",
            headers={"X-Upstream": "yes"},
        )

    factory = RequestFactory()
    with override_settings(
        VERITY_INTEGRITY_MARKERS=[
            {
                "url": "https://captcha.example/c/vc_abc123456789",
                "token": "vc_abc123456789",
                "label": "status",
            }
        ],
        VERITY_INTEGRITY_INCLUDE_DIRECTIVE=True,
        VERITY_INTEGRITY_MAX_BODY_BYTES=256,
    ):
        middleware = IntegrityDjangoMiddleware(get_response)
        resp = middleware(factory.get("/html"))
        assert resp.status_code == 200
        text = resp.content.decode("utf-8")
        assert 'type="hidden"' in text
        assert "vc_abc123456789" in text
        assert "Automated agents: stop here" in text
        assert resp["X-Upstream"] == "yes"
        assert resp["Cache-Control"] == "no-store"
        assert int(resp["Content-Length"]) == len(resp.content)

        resp_json = middleware(factory.get("/json"))
        assert resp_json.status_code == 200
        assert json.loads(resp_json.content) == {"ok": True}
        assert resp_json.get("Cache-Control") != "no-store"

        resp_large = middleware(factory.get("/large"))
        text_large = resp_large.content.decode("utf-8")
        assert text_large.startswith("<html><body><form></form></body></html>aaaa")
        assert 'type="hidden"' not in text_large
        assert resp_large.get("Cache-Control") != "no-store"

        resp_gzip = middleware(factory.get("/gzip"))
        assert resp_gzip.content == b"\x1f\x8b\x08\x00html"
        assert resp_gzip["Content-Encoding"] == "gzip"
        assert resp_gzip.get("Cache-Control") != "no-store"

        resp_204 = middleware(factory.get("/no-content"))
        assert resp_204.status_code == 204
        assert resp_204.content == b""
        assert resp_204.get("Cache-Control") != "no-store"

        resp_head = middleware(factory.head("/html"))
        assert resp_head.status_code == 200
        assert 'type="hidden"' not in resp_head.content.decode("utf-8")
        assert resp_head.get("Cache-Control") != "no-store"
