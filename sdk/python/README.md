# Verity Python SDK

Server-side token verification and Verity v3.1 admin device passport helpers
for Verity CAPTCHA. Mirrors the Go SDK's behaviour and API contract.

- Standard library only in the core (`http.client`); no required runtime
  dependencies.
- Framework integrations import their framework lazily and are optional extras.
- `siteverify` requests are sent to `POST {server_url}/api/v1/siteverify`.
- `AdminDevicesClient` manages v3.1 gate device passports using a full-scope
  admin API key (`vak_...`) with `Authorization: Bearer`.
- Tokens, admin keys and device credentials are never logged or included in
  error responses.

## Install

```bash
pip install ./sdk/python                # core client only
pip install "./sdk/python[flask]"       # + Flask extension
pip install "./sdk/python[django]"      # + Django middleware
pip install "./sdk/python[fastapi]"     # + pure ASGI middleware (FastAPI/Starlette)
```

Python 3.9+ is required.

## Client

```python
import os
from verity import VerityClient, VerityError

client = VerityClient(
    os.environ["VERITY_SECRET_KEY"],          # vsk_...
    server_url=os.environ["VERITY_SERVER_URL"],  # https://captcha.example.com
    timeout=5.0,
)

resp = client.siteverify(token_from_browser, remote_ip="203.0.113.10", action="signup")
if not resp.success:
    # Error codes are returned even for HTTP 200 success=false responses.
    # resp.error_codes: ["timeout-or-duplicate"] etc.
    print(resp.to_error())
else:
    # Compare action and hostname yourself for direct client use.
    assert resp.action == "signup"
```

`VerityClient`:

```python
VerityClient(
    secret_key,                  # required, non-empty vsk_...
    *,
    server_url,                  # required absolute http(s) URL; trailing slashes trimmed
    timeout=5.0,                 # seconds; total request deadline, default 5.0
    action=None,                 # expected action used by middleware integrations (None = any)
    hostname=None,               # expected hostname used by middleware integrations (None = any)
)
```

`siteverify(token, remote_ip=None, action=None)` sends `action` when non-empty
(defaults to the client's configured `action`) and returns a `SiteVerifyResponse`:

| Field | Type | Meaning |
|---|---|---|
| `success` | `bool` | Siteverify result |
| `sitekey` | `str` | Public site key |
| `action` | `str` | Action bound to the token |
| `hostname` | `str` | Hostname bound to the token |
| `challenge_ts` | `str \| None` | Challenge completion timestamp |
| `challenge_type` | `str` | Challenge type |
| `error_codes` | `list[str]` | Raw siteverify `error-codes` |
| `assurance` | `int` | 0 passive, 1 pow, 2 interactive, 3 strong (agent_policy = 1) |
| `access` | `str` | Empty for humans, `"full"` or `"limited"` for agent_policy tokens |
| `agent` | `dict \| None` | `{"class", "crawler", "verified"}` for agent tokens |
| `raw` | `dict` | Full parsed JSON body |

A `success: false` response is returned normally (no exception); call
`response.to_error()` to map it to a typed `VerityError`. Transport failures,
timeouts, HTTP 429 and other non-2xx responses raise a `VerityError` subclass.

`timeout` is an overall deadline for the whole siteverify request (connect,
send, response headers and body), not a per-socket-operation timeout. A slow
or trickling server raises `ServerUnreachableError` once the deadline passes.
Malformed or truncated HTTP responses raise `InvalidServerResponseError`.

Direct token checking with the shared middleware semantics:

```python
from verity import verify_token

resp, err = verify_token(
    client, token, remote_ip, action="signup", hostname="app.example.com",
    require_assurance=2, allow_limited=False,
)
if err is not None:
    print(err.code, err.message, err.status_code)
```

## Admin device passports (v3.1)

`AdminDevicesClient` calls `/api/v1/admin/devices` with an admin API key. The
key must have scope `full` (read/site-scoped keys get `403 scope_forbidden`);
keys are sent as `Authorization: Bearer <vak_...>` and never appear in `repr`
or errors.

```python
import os
from verity import AdminDevicesClient, CreateDeviceRequest

admin = AdminDevicesClient(
    os.environ["VERITY_ADMIN_API_KEY"],          # full-scope vak_...
    server_url=os.environ["VERITY_SERVER_URL"],  # https://captcha.example.com
)

devices = admin.list_devices()                   # GET /api/v1/admin/devices
dev = admin.create_device(CreateDeviceRequest(
    label="Living room TV",
    host="media.example.com",                    # hostname only, no scheme/port/path
    mode="url",                                  # "url" or "header"
    expires_days=90,                             # 1..3650
))                                               # POST -> 201 {"device": {...}}
revoked = admin.revoke_device(dev.id)            # DELETE -> {"device": {...}}, credential=""
```

`AdminDevicesClient(api_key, *, server_url, timeout=5.0)` uses the same total
deadline transport and error mapping as `VerityClient` (HTTP 429 ->
`RateLimitedError`, 5xx/transport -> `ServerUnreachableError`, other error
envelopes keep the server code such as `unauthorized`, `scope_forbidden`,
`not_found` or `validation_failed`; malformed bodies raise
`InvalidServerResponseError`). `create_device` accepts a
`CreateDeviceRequest` or a dict containing `label`, `host`, `mode` and
`expires_days`.

`Device` mirrors the server JSON fields: `id`, `label`, `host`, `mode`,
`credential`, `created_at`, `expires_at`, `revoked_at`, `last_seen_at`, plus
derived `url` and `token` fields and `raw`. `credential` is
`https://<host>/d/<vd_...>/` in `url` mode or the raw `vd_...` token in
`header` mode, and is empty for revoked/expired devices. Device passport
values are admin-issued **capabilities** that bypass the gate's login
protection (the app must still authenticate users normally): store them as
secrets and never log them; prefer `header` mode because URL-mode tokens can
leak through browser history and proxy/CDN logs. Revocation is immediate or
takes effect within the gate's device-check cache TTL.

## Token extraction

The middleware extracts the token in this order:

1. Custom extractor (when configured; an empty result falls through).
2. `X-Verity-Token` header.
3. `Authorization: Bearer <token>` header (scheme matched case-insensitively).
4. Form body field for non-JSON bodies, then query field named `verity_token`
   (configurable with `token_field`).

JSON requests (`application/json` or `*+json`) never have their body or query
parsed for tokens; send the token in a header. Form bodies are limited to
1 MiB; declared-length and chunked/unknown-length bodies over the cap fail
closed. Buffered form bodies are restored for downstream handlers.

Framework-neutral helpers live in `verity.extract`: `token_from_headers`,
`token_from_form_body`, `token_from_query`, `extract_token`,
`extract_token_from_environ`, `read_bounded_body`.

## WSGI middleware

```python
from verity import VerityWSGIMiddleware

app = VerityWSGIMiddleware(
    app,
    os.environ["VERITY_SECRET_KEY"],
    server_url=os.environ["VERITY_SERVER_URL"],
    action="signup",
)

# Inside the wrapped app, the verified result is available at:
# environ["verity.result"]  (verity.RESULT_ENVIRON_KEY)
```

On success the handler runs with the request untouched. On failure the handler
is never called and the middleware returns JSON
`{"error":{"code":"...","message":"..."}}` with `Content-Type: application/json`
and `Cache-Control: no-store`.

Options: `secret_key`, `server_url`, `action`, `hostname`, `timeout=5.0`,
`token_field="verity_token"`, `token_extractor(environ)`,
`remote_ip(environ)`, `on_error(error, environ, start_response)`,
`error_handler` (alias of `on_error`), `format_error(error) -> dict`,
`attach_result=True`, `client=<VerityClient>`, `max_form_bytes=1<<20`,
`require_assurance=None`, `allow_limited=False`. Limited tokens are rejected
with 403 `limited_access` unless `allow_limited=True`; tokens below
`require_assurance` are rejected with 403 `insufficient_assurance`.

`on_error` may write the response via `start_response` and return an iterable
of bytes, or return `True` if it already started/wrote the response. Returning
`False`/`None` falls back to the default JSON body (or `format_error`).

`token_extractor` receives the WSGI `environ`; `remote_ip` receives the WSGI
`environ` (default: `REMOTE_ADDR`).

## Flask

```python
from flask import Flask, g, jsonify
from verity.flask_ext import Verity, require_verity

app = Flask(__name__)
verity = Verity()
verity.init_app(
    app,
    secret_key=os.environ["VERITY_SECRET_KEY"],
    server_url=os.environ["VERITY_SERVER_URL"],
    action="signup",
)

@app.post("/signup")
@verity.protect()          # or @require_verity(), or bare @require_verity
def signup():
    # g.verity_result holds the SiteVerifyResponse
    return jsonify(ok=True, action=g.verity_result.action)
```

`init_app` reads explicit arguments first, then `app.config`, then environment
variables:

| Explicit / Flask config | Environment | Default |
|---|---|---|
| `secret_key` / `VERITY_SECRET_KEY` | `VERITY_SECRET_KEY` | required |
| `server_url` / `VERITY_SERVER_URL` (or `VERITY_BASE_URL`) | `VERITY_SERVER_URL` / `VERITY_BASE_URL` | required |
| `action` / `VERITY_ACTION` | `VERITY_ACTION` | any |
| `hostname` / `VERITY_HOSTNAME` | `VERITY_HOSTNAME` | any |
| `timeout` / `VERITY_TIMEOUT` | `VERITY_TIMEOUT` | `5.0` |
| `token_field` / `VERITY_TOKEN_FIELD` | `VERITY_TOKEN_FIELD` | `verity_token` |
| `on_error` / `VERITY_ON_ERROR` | — | default JSON |
| `format_error` / `VERITY_FORMAT_ERROR` | — | standard error body |
| `token_extractor` / `VERITY_TOKEN_EXTRACTOR` | — | built-in order |
| `remote_ip` / `VERITY_REMOTE_IP` | — | `request.remote_addr` |
| `attach_result` / `VERITY_ATTACH_RESULT` | — | `True` |
| `require_assurance` / `VERITY_REQUIRE_ASSURANCE` | `VERITY_REQUIRE_ASSURANCE` | off |
| `allow_limited` / `VERITY_ALLOW_LIMITED` | `VERITY_ALLOW_LIMITED` | `False` |

Hooks in Flask: `on_error(error, request)` returns a Flask response or `None`
to fall back to the default/`format_error` response.

## Django

```python
# settings.py
MIDDLEWARE = [
    "verity.django_ext.VerityMiddleware",
    # ... other middleware
]
VERITY_SECRET_KEY = os.environ["VERITY_SECRET_KEY"]
VERITY_SERVER_URL = os.environ["VERITY_SERVER_URL"]
VERITY_ACTION = "signup"
# VERITY_HOSTNAME = "app.example.com"
```

The middleware verifies every request and fails closed. On success the result
is attached to the request as `request.verity_result`. Settings (with
environment fallbacks): `VERITY_SECRET_KEY` (`VERITY_SECRET_KEY`),
`VERITY_SERVER_URL` (`VERITY_SERVER_URL` / `VERITY_BASE_URL`), `VERITY_ACTION`,
`VERITY_HOSTNAME`, `VERITY_TIMEOUT`, `VERITY_TOKEN_FIELD`,
`VERITY_TOKEN_EXTRACTOR(request)`, `VERITY_REMOTE_IP(request)` (default
`REMOTE_ADDR`), `VERITY_ON_ERROR(error, request)` / `VERITY_ERROR_HANDLER`
(alias; return a Django response or `None`), `VERITY_FORMAT_ERROR(error)`,
`VERITY_ATTACH_RESULT`, `VERITY_MAX_FORM_BYTES`, `VERITY_REQUIRE_ASSURANCE`,
`VERITY_ALLOW_LIMITED`.

To protect only selected views, either scope the middleware to routes your URL
configuration chooses or use a path check in `VERITY_TOKEN_EXTRACTOR`; the
middleware itself always verifies.

## FastAPI / Starlette (ASGI)

```python
from fastapi import FastAPI, Request
from verity.asgi import VerityMiddleware

app = FastAPI()
app.add_middleware(
    VerityMiddleware,
    secret_key=os.environ["VERITY_SECRET_KEY"],
    server_url=os.environ["VERITY_SERVER_URL"],
    action="signup",
    hostname="app.example.com",  # optional
)

@app.post("/signup")
async def signup(request: Request):
    return {"action": request.state.verity.action}
```

The middleware is pure ASGI and offloads the blocking siteverify call to a
worker thread with `asyncio.to_thread`, so slow verification does not block the
event loop. On success the result is stored at
`scope["state"]["verity"]` (accessible as `request.state.verity`). For form
requests it buffers the body (bounded to 1 MiB) and replays it downstream;
JSON bodies are never read. Options mirror the WSGI middleware, with
`token_extractor(scope)`, `remote_ip(scope)`, `on_error(error, scope)`
(return `(status, body)` or `(status, body, headers)`, an ASGI response
callable such as `JSONResponse`, or `None`; may be async) and
`format_error(error) -> dict`, plus `require_assurance` and `allow_limited`.

## Integrity markers

Mirrors the Go SDK's `IntegrityMiddleware`: injects randomized hidden fields
before every `</form>`, decoy links before the last `</body>`, and an optional
harmless hidden agent directive. Only `text/html` responses up to
`MaxBodyBytes` (default 2 MiB) are rewritten; other content types and larger
responses pass through untouched. Rewritten responses get
`Cache-Control: no-store` and a recalculated `Content-Length`.

```python
from verity.integrity import (
    IntegrityMarker,
    IntegrityOptions,
    inject_integrity_markers,
    IntegrityWSGIMiddleware,
    IntegrityFlaskMiddleware,
    IntegrityDjangoMiddleware,
    IntegrityASGIMiddleware,
)

markers = [IntegrityMarker(url="https://captcha.example/c/vc_...", token="vc_...")]
opts = IntegrityOptions(include_directive=False)  # max_body_bytes=2 MiB, field_name_prefix="x-svc-"

# Pure helper (str in -> str out, bytes in -> bytes out):
html = inject_integrity_markers("<form></form>", markers, opts)

# WSGI:
app = IntegrityWSGIMiddleware(app, markers, opts)

# Flask (registers an after_request hook and returns a Response with rewritten body):
integrity = IntegrityFlaskMiddleware(markers, opts)
integrity.init_app(flask_app)

# ASGI (FastAPI/Starlette):
app.add_middleware(IntegrityASGIMiddleware, markers=markers, options=opts)
```

Django (`MIDDLEWARE` path `verity.integrity.IntegrityDjangoMiddleware`) reads
`VERITY_INTEGRITY_MARKERS` (list of `IntegrityMarker`/dicts),
`VERITY_INTEGRITY_OPTIONS` (`IntegrityOptions`/dict), or
`VERITY_INTEGRITY_MAX_BODY_BYTES`, `VERITY_INTEGRITY_INCLUDE_DIRECTIVE`,
`VERITY_INTEGRITY_FIELD_NAME_PREFIX`; constructor arguments override settings.
Options may also be passed as `markers`/`options` keyword arguments to the
other middlewares. Markers with blank URL and token are ignored; with no valid
markers responses pass through untouched. Large streaming bodies switch to
pass-through once the cap is exceeded (buffered prefix is flushed unchanged);
Flask streaming responses and Django streaming/huge bodies are left untouched.
`IntegrityMiddleware` is an alias for `IntegrityWSGIMiddleware`.

## Error codes

| Code | Typed exception | Cause | Middleware HTTP status |
|---|---|---|---|
| `missing_token` | `MissingTokenError` | No token on request, or `missing-input-response` | 403 |
| `invalid_token` | `InvalidTokenError` | `invalid-input-response` | 403 |
| `token_expired_or_used` | `TokenExpiredOrUsedError` | `timeout-or-duplicate` | 403 |
| `action_mismatch` | `ActionMismatchError` | `action-mismatch` or configured `action` differs from response | 403 |
| `hostname_mismatch` | `HostnameMismatchError` | Configured `hostname` differs from response | 403 |
| `ip_mismatch` | `IPMismatchError` | `ip-mismatch` | 403 |
| `missing_remoteip` | `MissingRemoteIPError` | `missing-input-remoteip` | 403 |
| `insufficient_assurance` | `InsufficientAssuranceError` | Response assurance below `require_assurance` | 403 |
| `limited_access` | `LimitedAccessError` | `access == "limited"` and `allow_limited=False` | 403 |
| `invalid_secret` | `InvalidSecretError` | `missing-input-secret` / `invalid-input-secret` | 502 |
| `verification_failed` | `VerificationFailedError` | Other/missing `error-codes` | 403 |
| `rate_limited` | `RateLimitedError` | HTTP 429 from siteverify | 429 |
| `server_unreachable` | `ServerUnreachableError` | Transport/timeout error (including total request deadline) or HTTP 5xx | 502 |
| `invalid_server_response` | `InvalidServerResponseError` | Malformed/truncated HTTP response, malformed 2xx JSON, or unexpected non-JSON non-429/5xx | 502 |
| `invalid_config` | `InvalidConfigError` | Missing secret/server URL or non-absolute URL | 500 |
| other server code | `VerityError` | Non-2xx JSON error envelope with another code | 502 |

`VerityError` exposes `.code`, `.message`, `.status_code`, `.error_codes`
(raw siteverify codes) and `.to_dict()`.

## Reverse proxies

`remote_ip` is advisory (the server never trusts it). Behind a reverse proxy,
supply a `remote_ip` hook that reads only a header your proxy sets/overwrites
(for example `X-Real-IP`). `X-Forwarded-For` is not trusted by default.

## Tests

```bash
python3 -m pytest sdk/python/tests -q
# or with optional integrations:
/tmp/verity-py-venv/bin/python -m pytest sdk/python/tests -q
```

Framework tests skip automatically when Flask/Django/FastAPI are not
installed. All tests use a local `http.server` stub and require no external
Verity server.
## Verity v3.1 protocol notes

Server-side verification is unchanged (`POST /api/v1/siteverify` with `secret`,
`response`, optional `action`/`remoteip`), and `assurance`/`access`/`agent`
semantics are unchanged. The browser widget handles memory-bound Argon2id
proof of work (`argon2id-memory-bound-v1`, lazy `widget-pq.wasm`) and single-use
tickets with decimal `ticket_nonce`; this SDK passes `assurance`, `access` and
`agent` verdicts through so applications can enforce floors. Verity v3.1 adds
procedural cognitive puzzles (seven families: `hidden_clicks`, `path_trace`,
`rotate_match`, `click_order`, `dot_count`, `block_fit`, `slider_fit`) and
signed app device passports. Verifiers do not need the cognitive family names
and need no siteverify changes; the v3.1 SDK addition is `AdminDevicesClient`
documented above.
