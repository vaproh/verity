# Verity Rust SDK

Server-side token verification and Verity v3.1 admin device passport helpers
for Verity CAPTCHA. Mirrors the Go SDK's behaviour and API contract.

- Crate `verity-captcha`, library name `verity`, edition 2021, MIT.
- Blocking client using `ureq` (rustls TLS), no async runtime required for the
  core.
- Optional framework features: `axum` (axum 0.8 Tower layer) and `actix-web`
  (actix-web 4 middleware).
- `AdminClient` manages v3.1 gate device passports with a full-scope admin API
  key (`vak_...`) using `Authorization: Bearer`; it is feature-free.
- `Cargo.lock` is committed for reproducible builds.

## Install

```toml
[dependencies]
verity-captcha = { path = "../verity/sdk/rust" }
# or from crates.io once published:
# verity-captcha = "0.2"

# Optional framework integrations:
# verity-captcha = { path = "../verity/sdk/rust", features = ["axum"] }
# verity-captcha = { path = "../verity/sdk/rust", features = ["actix-web"] }
```

## Client

```rust
use std::time::Duration;
use verity::{Client, Error};

let client = Client::builder()
    .secret_key(std::env::var("VERITY_SECRET_KEY")?) // vsk_...
    .server_url(std::env::var("VERITY_SERVER_URL")?) // https://captcha.example.com
    .timeout(Duration::from_secs(5))
    .action("signup")
    .hostname("app.example.com")
    .build()?;

let response = client.siteverify(token_from_browser, Some("203.0.113.10"))?;
if response.is_success() {
    // Compare action/hostname yourself for direct client use.
    assert_eq!(response.action, "signup");
} else {
    // success=false is returned as Ok(response); map it when needed.
    let error: Error = response.to_error().unwrap();
    eprintln!("{}: {}", error.code(), error.message());
}
```

`Client::new(secret_key, server_url)` is a shortcut for the defaults (5s
timeout, any action/hostname). `server_url` must be an absolute `http(s)` URL;
trailing slashes are trimmed. Invalid configuration returns
`Error::InvalidConfig`.

`siteverify(token, remote_ip: Option<&str>) -> Result<SiteVerifyResponse, Error>`:

- Sends `POST {server_url}/api/v1/siteverify` with
  `{"secret":"vsk_...","response":"vfy_...","remoteip":"...","action":"..."}`;
  `remoteip` is omitted when `None` or empty, and the configured client
  `action` is sent when set. Use `siteverify_with_action(token, remote_ip,
  action)` to send an explicit action (an empty action is omitted).
- `success: true` or `success: false` both return `Ok(response)`. Check
  `response.is_success()` / `response.error_codes`, or call
  `response.to_error()`.
- Transport failures, timeouts and HTTP 5xx return
  `Error::ServerUnreachable { message, status_code }` (`status_code == 0` for
  transport/timeout, actual status for 5xx). `timeout` is an overall request
  deadline covering connect, send, response headers and reading the body; slow
  or trickling servers fail once it elapses.
- HTTP 429 returns `Error::RateLimited { message, status_code: 429 }`.
- Other non-2xx with `{"error":{"code","message"}}` returns
  `Error::Api { code, message, status_code }`; without a parseable envelope
  returns `Error::InvalidServerResponse`.
- Malformed 2xx JSON returns `Error::InvalidServerResponse`.

`SiteVerifyResponse` fields: `success`, `sitekey`, `action`, `hostname`,
`challenge_ts: Option<String>`, `challenge_type`, `error_codes` (renamed from
`error-codes`), `assurance: Option<u8>`, `access: String`, and
`agent: Option<AgentInfo>` (`class`, `crawler`, `verified`).

`verity::check_response(&response, action, hostname) -> Result<(), Error>`
applies the same success/action/hostname checks used by the middleware.
`check_response_with_options(&response, action, hostname, require_assurance,
allow_limited)` additionally enforces assurance and rejects `access="limited"`
unless `allow_limited` is true.

## Admin device passports (v3.1)

`AdminClient` calls `/api/v1/admin/devices` with an admin API key. The key
must have scope `full` (read/site-scoped keys get `403 scope_forbidden`); it is
sent as `Authorization: Bearer <vak_...>`, and `Debug` output redacts it.

```rust
use verity::{AdminClient, CreateDeviceRequest, Error};

let admin = AdminClient::builder()
    .api_key(std::env::var("VERITY_ADMIN_API_KEY")?) // full-scope vak_...
    .server_url(std::env::var("VERITY_SERVER_URL")?) // https://captcha.example.com
    .build()?;

let devices = admin.list_devices()?;                 // GET /api/v1/admin/devices
let device = admin.create_device(&CreateDeviceRequest::new(
    "Living room TV",
    "media.example.com",                             // hostname only, no scheme/port/path
    "url",                                           // "url" or "header"
    90,                                              // expires_days 1..3650
))?;                                                 // POST -> 201 {"device": {...}}
let revoked = admin.revoke_device(&device.id)?;      // DELETE -> {"device": {...}}, credential=""
```

`AdminClient::new(api_key, server_url)` uses the default 5s timeout (trailing
slash trimmed, absolute `http(s)` URL required); `AdminClient::builder()` adds
`.timeout(Duration)`. `create_device(&CreateDeviceRequest)` takes a reference
to the typed request body `{label, host, mode, expires_days}`.

`Device` mirrors the server JSON fields: `id`, `label`, `host`, `mode`,
`credential`, `created_at`, `expires_at`, `revoked_at`, `last_seen_at`, plus
derived `url` and `token` fields. `credential` is
`https://<host>/d/<vd_...>/` in `url` mode or the raw `vd_...` token in
`header` mode, and is empty for revoked/expired devices. Device passport
values are admin-issued **capabilities** that bypass the gate's login
protection (the app must still authenticate users normally): store them as
secrets and never log them; prefer `header` mode because URL-mode tokens can
leak through browser history and proxy/CDN logs. Revocation is immediate or
takes effect within the gate's device-check cache TTL.

Errors reuse `verity::Error`: API error envelopes keep the server code
(`unauthorized`, `scope_forbidden`, `not_found`, `validation_failed`) as
`Error::Api`; HTTP 429 maps to `RateLimited`; HTTP 5xx and transport/timeout
failures map to `ServerUnreachable`; malformed 2xx JSON or bodies raise
`InvalidServerResponse`.

## Token extraction

`verity::extract` mirrors the Go SDK:

1. `X-Verity-Token` header.
2. `Authorization: Bearer <token>` (scheme matched case-insensitively).
3. Form body field for non-JSON bodies (`application/x-www-form-urlencoded` or
   `multipart/form-data`), then query field named `verity_token` (configurable).

JSON requests (`application/json` or `*+json`) never have their body or query
parsed for tokens. Form bodies are capped at 1 MiB. Use
`extract_token(headers, content_type, body, query, token_field)` with buffered
parts, or `read_bounded_body(reader, content_length, MAX_FORM_BODY_BYTES)` for
streams; it returns `Ok(None)` when the declared or actual body exceeds the cap
(fail closed).

Helpers: `token_from_headers`, `token_from_form_body`, `token_from_query`,
`is_json_content_type`, `is_form_content_type`, `normalize_remote_ip`,
`MAX_FORM_BODY_BYTES`, `DEFAULT_TOKEN_FIELD`.

## Error codes

| `Error::code()` | Cause | Middleware HTTP status |
|---|---|---|
| `missing_token` | No token on request, or `missing-input-response` | 403 |
| `invalid_token` | `invalid-input-response` | 403 |
| `token_expired_or_used` | `timeout-or-duplicate` | 403 |
| `action_mismatch` | `action-mismatch` or configured `action` differs from response | 403 |
| `hostname_mismatch` | Configured `hostname` differs from response | 403 |
| `ip_mismatch` | `ip-mismatch` | 403 |
| `missing_remoteip` | `missing-input-remoteip` | 403 |
| `insufficient_assurance` | Response assurance below `require_assurance` | 403 |
| `limited_access` | `access == "limited"` and `allow_limited == false` | 403 |
| `invalid_secret` | `missing-input-secret` / `invalid-input-secret` | 502 |
| `verification_failed` | Other/missing `error-codes` | 403 |
| `rate_limited` | HTTP 429 from siteverify | 429 |
| `server_unreachable` | Transport/timeout error or HTTP 5xx | 502 |
| `invalid_server_response` | Malformed 2xx JSON or unexpected non-JSON response | 502 |
| `invalid_config` | Missing secret/server URL or non-absolute URL | 500 |
| other server code | Non-2xx JSON envelope with another code | 502 |

All codes are exported as `verity::CODE_*` constants. `Error` exposes
`code()`, `message()`, `status_code()`, `error_codes()`, and
`status_for_code(code)`. Errors never include the token or secret.

Failure responses use `{"error":{"code":"...","message":"..."}}` with
`Content-Type: application/json` and `Cache-Control: no-store`.

## Axum (feature `axum`, axum 0.8)

```rust
use axum::{routing::post, Extension, Router};
use verity::axum::VerityLayer;
use verity::{Client, SiteVerifyResponse};

let client = Client::builder()
    .secret_key("vsk_...")
    .server_url("https://captcha.example.com")
    .action("signup")
    .build()?;

let app = Router::new()
    .route("/signup", post(signup))
    .layer(VerityLayer::new(client));

async fn signup(Extension(result): Extension<SiteVerifyResponse>) -> String {
    format!("verified for {}", result.action)
}
```

`VerityLayer::new(client)` is a Tower `Layer`/`Service`. The blocking
siteverify call is offloaded with `tokio::task::spawn_blocking` so async
workers are not stalled. It enforces
`client.action()` and `client.hostname()` when set, reads
`ConnectInfo<SocketAddr>` from request extensions for `remoteip` when present,
buffers form bodies (bounded to 1 MiB, replayed downstream; chunked/oversized
forms fail closed) and inserts the `SiteVerifyResponse` into request
extensions on success. Options: `.token_field("captcha")`,
`.max_form_bytes(...)`, `.on_error(|err| Response)` /
`.error_handler(...)` (custom failure response). The default error helper is
`verity::axum::error_response(&Error)`, `.require_assurance(level)`,
`.allow_limited(true)`. Limited tokens are rejected by default. JSON bodies are
never read. Handler extensions can also be read with
`verity::axum::verified(&Request)`.

## actix-web (feature `actix-web`, actix-web 4)

```rust
use actix_web::{web, App, HttpMessage, HttpRequest, HttpResponse, HttpServer};
use verity::actix::Verity;
use verity::{Client, SiteVerifyResponse};

let client = Client::builder()
    .secret_key("vsk_...")
    .server_url("https://captcha.example.com")
    .action("signup")
    .build()?;

let app = App::new()
    .wrap(Verity::new(client))
    .route("/signup", web::post().to(signup));

async fn signup(req: HttpRequest) -> HttpResponse {
    let result = req.extensions().get::<SiteVerifyResponse>().cloned();
    HttpResponse::Ok().json(result.map(|value| value.action))
}
```

`Verity::new(client)` implements `Transform`/`Service` with the same checks,
token extraction bounds, and result insertion into request extensions. The
blocking siteverify call is offloaded with `web::block` so actix-web workers
are not stalled.
Request peering address (`peer_addr`) is used for `remoteip`. Options:
`.token_field(...)`, `.max_form_bytes(...)`, `.on_error(|err| HttpResponse)` /
`.error_handler(...)`, `.require_assurance(level)`, `.allow_limited(true)`.
Limited tokens are rejected by default. Default JSON error helper:
`verity::actix::error_response(&Error)`. Form bodies are restored to the
request payload for downstream handlers.

## Integrity markers

Mirrors the Go SDK's `IntegrityMiddleware`: injects randomized hidden fields
before every `</form>`, decoy links before the last `</body>`, and an optional
harmless hidden agent directive. Only `text/html` responses up to
`max_body_bytes` (default 2 MiB) are rewritten; other content types and larger
responses pass through untouched. Rewritten responses get
`Cache-Control: no-store` and a recalculated `Content-Length`.

```rust
use verity::{
    inject_integrity_markers, IntegrityMarker, IntegrityOptions,
    axum::IntegrityLayer,
};

let markers = [IntegrityMarker {
    url: "https://captcha.example/c/vc_...".into(),
    token: "vc_...".into(),
    label: String::new(),
}];
let opts = IntegrityOptions {
    max_body_bytes: 2 * 1024 * 1024,
    include_directive: false,
    field_name_prefix: "x-svc-".into(),
};

// Pure helper:
let rewritten = inject_integrity_markers(b"<form></form>", &markers, &opts);

// axum (feature "axum"):
let app = axum::Router::new()
    .route("/signup", axum::routing::get(handler))
    .layer(IntegrityLayer::with_options(markers.clone(), opts.clone()));

// actix-web (feature "actix-web"):
let app = actix_web::App::new().wrap(verity::actix::Integrity::with_options(markers, opts));
```

`IntegrityLayer::new(markers)` / `Integrity::new(markers)` use default options;
`.options(IntegrityOptions { .. })` overrides them after construction.
Markers with blank URL and token are ignored; with no valid markers responses
pass through untouched. Axum streams oversized bodies through after the cap
(buffer prefix + remaining stream, no bytes lost). Actix-web leaves
streaming/unknown-length HTML untouched, and only rewrites bodies whose size
hint is known and within the cap (declared/known larger bodies pass through).
Both preserve status and other headers on rewritten responses.

## Reverse proxies

`remoteip` is advisory (the server never trusts it). Behind a reverse proxy,
the peer address is the proxy's; use the response fields you need, and don't
trust client-supplied forwarding headers for token security.

## Tests

```bash
cd sdk/rust
cargo test                              # core + client integration stub
cargo test --features axum              # + axum middleware tests
cargo test --all-features               # + actix-web middleware tests
```

All HTTP tests use a local `std::net::TcpListener` stub; no external Verity
server or network is required at test time.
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
and need no siteverify changes; the v3.1 SDK addition is `AdminClient`
documented above.
