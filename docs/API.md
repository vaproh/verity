# Verity HTTP API

Base URL: `https://<your-verity-host>/api/v1`

All request and response bodies are JSON unless noted. Errors always use the shape:

```json
{ "error": { "code": "invalid_request", "message": "field 'sitekey' is required" } }
```

Common error codes: `invalid_request` (400), `invalid_sitekey` (400), `origin_not_allowed` (403), `session_mismatch` (403), `challenge_not_found` (404), `challenge_expired` (410), `challenge_exhausted` (410), `already_verified` (409), `verification_in_progress` (409), `invalid_state` (409), `payload_too_large` (413), `unsupported_media_type` (415), `rate_limited` (429), `risk_blocked` (429), `internal_error` (500). Admin endpoints additionally use `unauthorized` (401), `csrf_failed` (403), `invalid_credentials` (401), `challenge_required` (403), `invalid_challenge` (403), `rate_limited` (429), `not_found` (404), `duplicate_asset` (409) and `validation_failed` (422).

Timestamps on the wire are Unix seconds unless stated. IDs are opaque strings.

## Public endpoints

### Per-install route prefix

Every public route below is also available under `/v/<alias>/...` (for example `GET /v/<alias>/widget.js`, `GET /v/<alias>/widget-pq.wasm`, `GET /v/<alias>/api/v1/sites/{public_key}/config`, `GET /v/<alias>/api/v1/arena/stats`, `POST /v/<alias>/api/v1/challenges`, `POST /v/<alias>/api/v1/siteverify`, `GET /v/<alias>/c/{token}`, `GET /v/<alias>/health`). `<alias>` is the installation's 12-character lowercase base32 route alias derived from its server secret; root paths stay unchanged for compatibility. Admin endpoints (`/admin/`, `/api/v1/admin/...`) are never exposed under the alias prefix. The widget derives `apiBase` as `<origin>/v/<alias>` when its script URL is `/v/<alias>/widget.js` and no explicit `apiBase` is passed.

### `GET /health` and `GET /api/v1/health`

```json
{ "status": "ok" }
```

A minimal liveness/readiness probe (`Cache-Control: no-store`). It deliberately does not disclose the binary version, server time or database details. Returns `503` with `{ "status": "error" }` when the database is unreachable.

### `GET /.well-known/security.txt`

RFC 9116 security contact information (`text/plain`): the GitHub private security advisory URL, an `Expires` date one year out, `Preferred-Languages` and a canonical link to the security docs.

### `GET /api/v1/arena/stats`

Unauthenticated, coarse 24-hour aggregate counters used by the showcase Arena. No site, user, session or IP detail is returned, and the hidden internal admin sign-in site is excluded.

```json
{
  "window": "24h",
  "challenges_created": 123,
  "challenges_verified": 100,
  "tokens_verified": 87,
  "blocked": 12,
  "agent_blocked": 2,
  "agent_limited": 5,
  "integrity_hits": 1,
  "generated_at": "2026-12-26T08:00:00Z"
}
```

Field meanings (counts are at or after `generated_at` minus 24 hours):

- `challenges_created`: challenges created in the window, all providers.
- `challenges_verified`: non-passive challenges verified in the window (passive approvals are excluded; they are reflected in `tokens_verified` when redeemed).
- `tokens_verified`: verification tokens consumed by siteverify in the window.
- `blocked`: `risk.blocked` audit events in the window.
- `agent_blocked`: `agent.blocked` audit events in the window.
- `agent_limited`: `agent.policy_decision` audit events whose `access` is `limited`, in the window.
- `integrity_hits`: `integrity.canary_hit` audit events in the window.

Response headers: `Cache-Control: public, max-age=30` and `Access-Control-Allow-Origin: *`. `OPTIONS` preflight allows `GET`. Counts are computed by SQL aggregate queries and no raw audit rows are returned.

### `GET /api/v1/sites/{public_key}/config`

Returns what the widget needs to render. Never contains secrets, risk thresholds or answers.

```json
{
  "sitekey": "pub_...",
  "widget": {
    "theme": "auto", "size": "normal", "verification_mode": "checkbox",
    "trigger": "inline", "density": "comfortable", "shape": "rounded", "position": "bottom-right",
    "accent": "", "success_animation": true,
    "branding": true, "locale": "auto",
    "colors": { "primary": "#6366f1", "background": "#ffffff", "text": "#18181b", "border": "#e4e4e7", "muted": "#71717a", "success": "#16a34a", "error": "#dc2626" },
    "font": "", "radius": 12, "logo": "", "background": ""
  },
  "challenges": {
    "interactive": ["arithmetic", "image", "text"],
    "audio_available": true,
    "audio_alternative": true,
    "pow_difficulty": 8
  },
  "storage_tag": "k7m2p9q4"
}
```

`storage_tag` is an 8-character per-installation namespace tag. The widget stores its client id under `<storage_tag>.client.<sitekey>` in `localStorage` (falling back to `verity.client.<sitekey>` when the field is absent).

### `POST /api/v1/challenges`

Creates a challenge for a site, or returns a token immediately when the adaptive policy chooses passive approval.

Request body:

```json
{
  "sitekey": "pub_...",
  "action": "signup",
  "hostname": "app.example.com",
  "preferred_type": "audio",
  "session": "ses_...",
  "browser": { "js": true, "webcrypto": true, "worker": true, "init_ms": 14 }
}
```

- `sitekey` (required), `action` (optional, `[A-Za-z0-9_.:-]{1,64}`, default `default`).
- `hostname`: page hostname. The server prefers the `Origin` header when present.
- `preferred_type`: optional provider hint (for example `audio`). Honoured only when that provider is in the order chosen for the request's risk band (or is `audio` with `audio_alternative` enabled). A client cannot downgrade its band's challenge — for example requesting `pow` during an interactive band is ignored.
- `session`: previous session token. Also accepted via the `X-Verity-Session` header. Public endpoints never set or read cookies.
- `browser`: optional, privacy-preserving client telemetry (`js`, `webcrypto`, `worker`, `init_ms`). It is an unverified claim: a missing or implausible report adds friction (for example moving a clean browser profile into the silent PoW monitor band), while a plausible report only waives that friction. It never overrides server-observed signals — if those alone place a request at 20 or above, no report can lower it back into the passive band.

Responses (`200`):

```json
{
  "status": "challenge",
  "session": "ses_...",
  "challenge": {
    "id": "chl_...",
    "type": "arithmetic",
    "expires_at": 1767225600,
    "expires_in": 120,
    "max_attempts": 3,
    "payload": { "expression": "47 + 28" }
  }
}
```

```json
{ "status": "verified", "session": "ses_...", "token": "vfy_...", "expires_at": 1767225720, "expires_in": 120 }
```

`429` `rate_limited` or `risk_blocked`; `403` `origin_not_allowed`; `400` `invalid_sitekey`.

Public payloads by provider (`challenge.payload`):

| Type | Payload | `answer` in verify |
|---|---|---|
| `pow` | `{"algorithm":"argon2id-memory-bound-v1","challenge":"<b64url>","difficulty":8,"expires_at":1767225600,"session":"<session row id>","salt":"<b64url>","m_kib":16384,"time":2,"threads":1}` | decimal proof string |
| `arithmetic` | `{"expression":"47 + 28"}` | integer or numeric string |
| `image` | `{"mode":"select_category"\|"odd_one_out"\|"pairs","category":"animals","prompt":"...","columns":3,"tiles":[{"id":"t0","image":"/api/v1/assets/ast_.../image"}]}` | array of selected tile ids |
| `text` | `{"image":"data:image/png;base64,...","width":260,"height":84,"prompt":"..."}` | string, case-insensitive |
| `audio` | `{"audio":"data:audio/wav;base64,...","language":"en","length":5,"prompt":"..."}` | digit string |
| `cognitive` | `{"steps":[{"family":"hidden_clicks","kind":"points","prompt":"...","image":"data:image/png;base64,...","width":420,"height":300},…]}`; a `sequence_recall` step uses `kind:"sequence"`, an animated `data:image/gif;base64,...` image, `grid_rows:3`, `grid_cols:3`, `sequence_length:n` and `duration_ms` | `{"steps":[{"points":[[x,y],…]}]}` for click/ordered/point steps, `{"steps":[{"count":5}]}` for counting, `{"steps":[{"choice":2}]}` for pattern choice, `{"steps":[{"angle":95}]}` for rotation, `{"steps":[{"x":0.62}]}` for slider, `{"steps":[{"sequence":[4,0,7]}]}` for sequence recall; `x`,`y` normalized 0..1, max 2 steps |

Proof of work (`argon2id-memory-bound-v1`): `difficulty` is the Argon2id
memory-cost exponent (validation range 4..12, default 8 = 16 MiB, 2 passes,
1 lane). Password bytes are UTF-8 of
`verity-pow-v3:<challenge>:<session>:<expires_at>`, salt is base64url
`PowSalt` (16 bytes derived with SHAKE256 from binding
`<challenge>:<session>`; the payload also carries `salt`/`m_kib`/`time`/`threads`
for browser/WASM implementations), output is 32 bytes, and the answer is the
decimal unsigned big-endian uint64 of the first 8 output bytes. Server-side
verification is bounded to 4 concurrent proofs (`internal/pq` semaphore). If
WebAssembly is unavailable the widget shows a localized error and there is no
fallback.

Image modes:

- `grid_size` (4, 6 or 9) controls the tile count for `select_category`. `odd_one_out` and `pairs` always use 6 tiles. Tiles never share identical image content within one challenge.
- `select_category`: select every tile whose image belongs to `category`.
- `odd_one_out`: select the one tile that does not belong with the others.
- `pairs`: select the two tiles that show the same image.

### Cognitive puzzles (provider `cognitive`)

- `hidden_clicks` (`kind: "points"`): a raster scene with overlapping stylized cat faces and camouflage backgrounds; click every **fully visible** eye (prompt: “Click every fully visible eye on the cats.”). Eyes covered by later faces are excluded from targets. The public payload never contains target coordinates or a target count. `answer` is `{"steps":[{"points":[[x,y],…]}]}` with normalized image coordinates; tolerance is ±16 px with one-to-one matching.
- `path_trace` (`kind: "point"`): crossing colored Bézier paths from left to endpoint dots with a matching color swatch at the top; follow the named color from the left and click its endpoint dot. `points` has exactly one normalized coordinate; tolerance is ±26 px.
- `rotate_match` (`kind: "rotate"`): an asymmetric pattern pre-rotated by a random angle plus an upright `reference` data URI; drag the 0–359° slider until the subject matches. `answer` is `{"steps":[{"angle":95}]}`; tolerance is ±7°.
- `click_order` (`kind: "order"`): scattered shapes with decoys and occluders; the prompt names a shape and direction (`smallest to largest` or reverse). Click the matching shapes in order. `answer` is `{"steps":[{"points":[[x,y],…]}]}` in click order; tolerance is 18 px per point and the count/order must be exact.
- `dot_count` (`kind: "count"`): many colored shapes with same-color shape decoys and some target shapes completely covered by opaque foreground shapes; the prompt asks how many of a named color+shape are visible. `answer` is `{"steps":[{"count":5}]}` (non-negative integer, exact).
- `block_fit` (`kind: "choose"`): a 3×3 visual matrix with one missing cell (pattern of 3 shapes × 3 colors, Latin-square style) and four `options` image choices; click the completing tile. `answer` is `{"steps":[{"choice":2}]}` (zero-based index into `options`); public JSON never contains the correct index.
- `slider_fit` (`kind: "slider"`): a busy noisy mosaic background with one matching gap (and decoy gaps); public step has `image`, transparent `piece` PNG, `width`/`height`, `piece_width`/`piece_height`; drag the slider to move the piece horizontally into the gap. `answer` is `{"steps":[{"x":0.62}]}` (piece center as normalized horizontal fraction); tolerance is ±18 px. Prompt variants are randomized; the target gap coordinates are never in the public payload.
- `sequence_recall` (`kind: "sequence"`): a one-shot animated 420×300 GIF (`LoopCount:-1`, no Netscape loop extension, comments or metadata; 3×3 dark tiles on a camouflage/noise scene) lights 3–4 tiles in a random order on the first step, or 4–5 tiles on step 1 of a 2-step chain; order, cells, colors and tile styling vary every instance. Public step fields: `family:"sequence_recall"`, `kind:"sequence"`, `prompt`, `image` (base64 GIF data URI), `width:420`, `height:300`, `grid_rows:3`, `grid_cols:3`, `sequence_length:n`, `duration_ms` (animation length; the widget unlocks the tile grid until it elapses). No ordered answer, target indices or `sequence` key appears in the public payload. `answer` is `{"steps":[{"sequence":[row-major cell index,…]}]}` (unique indices `0..8` in exact observed order; exact match, no tolerance); the server-side secret step stores `sequence` plus `grid_rows`/`grid_cols`. Widget behavior: autoplay GIF, locked 3×3 tappable overlay until `duration_ms`, ordered numbered pins, ignore repeated or extra taps, Clear, Replay (restarts the GIF and clears pins), preserves clicks across a failed verify, keyboard accessible, six locales.
- `steps` contains 1 or 2 puzzles, mixing families freely. Adaptive chaining raises it to 2 in the strong band, under suspicious browser telemetry, after a policy `harder`/escalated traffic mode, or when a verified client is past its cheap-token quota. All steps share the challenge state and attempts; every step must be correct. Images are PNG data URIs rasterized server-side (plus a one-shot animated GIF data URI for `sequence_recall`), generated fresh per challenge with crypto randomness (shapes, colors, positions, prompt direction, answer values and tile sequences vary every time). All scenes use procedural camouflage/noise backgrounds (mosaic patches, dots, stripes and speckle) to resist clean-visual segmentation; `rotate_match` references are rendered at a different resolution and with independent noise so raw pixel alignment does not solve them. No semantic DOM labels or asset IDs are exposed.
- `challenge.cognitive` config: `families` (subset of `hidden_clicks`, `path_trace`, `rotate_match`, `click_order`, `dot_count`, `block_fit`, `slider_fit`, `sequence_recall`; empty = all eight, at most 8 unique entries), `chain` (`1` or `2`, default `1`; the engine may raise it to 2), `max_attempts` 1–5 (default 3).

### `POST /api/v1/challenges/{id}/verify`

Send the session token in `X-Verity-Session` (preferred) or body `session`. No cookie is used; cross-origin access never grants credentialed CORS.

```json
{ "answer": "75" }
```

Responses:

- `200` `{"status":"verified","token":"vfy_...","expires_at":1767225720,"expires_in":120}`
- `200` `{"status":"failed","attempts_left":2}` — wrong answer, challenge may be retried
- `409` `already_verified` / `verification_in_progress`
- `410` `challenge_expired` / `challenge_exhausted`
- `403` `session_mismatch`, `404` `challenge_not_found`

### `POST /api/v1/siteverify`

Server-to-server token redemption. Accepts JSON or `application/x-www-form-urlencoded`:

```json
{ "secret": "vsk_...", "response": "vfy_...", "remoteip": "203.0.113.10" }
```

`remoteip` is accepted for client compatibility but never trusted: rate limiting and reuse tracking always use the connecting client address. Every valid request gets HTTP `200` with reCAPTCHA-style semantics; malformed JSON or an oversized body gets `400`/`413`, rate limiting gets `429`, and internal storage failures get `500` (never disguised as a bad token):

```json
{ "success": true, "sitekey": "pub_...", "action": "signup", "hostname": "app.example.com", "challenge_ts": "2026-01-01T00:00:00Z", "challenge_type": "image", "error-codes": [] }
```

Failure codes: `missing-input-secret`, `invalid-input-secret`, `missing-input-response`, `invalid-input-response`, `timeout-or-duplicate`. Tokens are single-use: only the first of any number of concurrent redemptions succeeds. This endpoint is server-to-server only: it sends no CORS headers and answers `OPTIONS` preflights with `404`, so browser scripts cannot read it even if a secret were mistakenly placed in frontend code.

### `POST /api/v1/gate/device-check`

Server-to-server endpoint used by `verity-gate` (never CORS-preflighted). Body `{"token":"vd_..."}`; returns `200 {"active":true|false}` with `Cache-Control: no-store`. A token must carry a valid HMAC-SHA3-512 signature under `gate.device_secret`, have a matching unrevoked DB record, matching `id`/`host`/`mode`, and not be expired. Active checks update `last_seen_at`. Requires `gate.device_secret` (`VERITY_GATE_DEVICE_SECRET`, 32–512 non-whitespace chars, not a placeholder), otherwise 503.

Device passport token format: `vd_<base64url(payload JSON)>.<base64url(HMAC-SHA3-512(secret,"verity-gate-device-v1:"+payloadB64))>` with payload `{"id","host","label","exp","mode"}` (exp in Unix seconds). Dashboard displays `https://<host>/d/<token>/` for `url` mode or the raw token for `header` mode.

### `GET /api/v1/assets/{id}/image`

Serves a built-in or uploaded image (`image/png`, `image/jpeg` or `image/webp`) with `ETag` and long-lived cache headers. Asset IDs are unguessable (`ast_` + 128-bit random for uploads). Never upload sensitive images: anyone holding the URL can view it.

### `GET /widget.js`, `GET /api/v1/widget.js`, `GET /widget.css`, `GET /api/v1/widget.css`, `GET /widget-pq.wasm`

The embeddable widget runtime (`widget.js`, 126.46 KiB / 129,490 bytes raw / 33.06 KiB gzip), its optional standalone stylesheet (`widget.css`, 648 B raw) and the lazy Argon2id proof-of-work WebAssembly module (`widget-pq.wasm`, 12.32 KB raw / 4.61 KiB gzip). `widget-pq.wasm` is served at `/widget-pq.wasm`, `/api/v1/widget-pq.wasm` and under `/v/<alias>/widget-pq.wasm`, `/v/<alias>/api/v1/widget-pq.wasm`. The widget fetches the module lazily on the first ticket/PoW solve; serve it from the same origin as `widget.js`.

## Admin endpoints

All admin endpoints live under `/api/v1/admin`. When `admin.host` is configured, admin API requests on other hostnames return `404` and admin pages redirect to the canonical host. Authentication is a cookie session created by `POST /login` (`verity_admin`, `HttpOnly`, `SameSite=Strict`, `Secure` in production, 12 hour absolute lifetime and 30 minutes of inactivity). Expired or idle sessions return `401 unauthorized`. Every mutating request must send the CSRF token returned by login (or `GET /me`) in the `X-CSRF-Token` header.

| Method | Path | Purpose |
|---|---|---|
| GET | `/admin/login/config` | Unauthenticated: `{challenge_required, sitekey}` for the sign-in screen (`Cache-Control: no-store`, lightly rate-limited per IP) |
| POST | `/admin/login` | `{username,password,verity_token?}` → `{username, csrf_token}` + cookie |
| POST | `/admin/logout` | End session |
| GET | `/admin/me` | Current admin, `csrf_token`, non-secret server info |
| POST | `/admin/password` | `{current_password,new_password}` |
| GET | `/admin/sites` | List sites with active public key (internal sign-in site hidden) |
| POST | `/admin/sites` | `{name}` → site, default config, key pair (secret returned once) |
| GET | `/admin/sites/{id}` | Site, keys (public only), config, 24h stats |
| PATCH | `/admin/sites/{id}` | `{name?, config?}`; `config` is a JSON merge patch |
| DELETE | `/admin/sites/{id}` | Delete site and cascade its data |
| GET | `/admin/sites/{id}/keys` | Key history (public keys, timestamps, revocation) |
| POST | `/admin/sites/{id}/keys/rotate` | Revoke active keys, create a new key pair |
| GET | `/admin/analytics?site_id=&range=24h\|7d\|30d` | Aggregated analytics (all-sites totals exclude the internal site) |
| GET | `/admin/risk/decisions?site_id=&limit=` | Recent risk decisions with signals |
| GET | `/admin/assets?site_id=&scope=&category=&q=&limit=&offset=` | List built-in and site assets |
| POST | `/admin/assets` | Multipart upload: `file` (image or ZIP, optionally with `pack.json`), `site_id`, `category`, `pack`, `label` |
| DELETE | `/admin/assets/{id}?site_id=` | Delete an uploaded asset (built-ins are read-only) |
| GET | `/admin/security` | Server security posture and recent audit log |
| GET | `/admin/policies/presets` | Built-in policy presets (`balanced`, `strict`, `privacy`, `permissive`) |
| POST | `/admin/sites/{id}/policies/evaluate` | Read-only policy/expression evaluation preview (`policy` draft, `request`, optional `expression`) |
| POST | `/admin/security/login-challenge` | `{enabled}` — enable/disable the optional Verity challenge on admin sign-in |
| GET | `/admin/devices` | List enrolled native/app device passports (requires cookie session or API key scope `full`; `credential` is blank for revoked/expired devices) |
| POST | `/admin/devices` | `{label, host, mode: "url"|"header", expires_days: 1..3650}` → 201 `{device:{id,label,host,mode,credential,created_at,expires_at,revoked_at,last_seen_at}}`; requires `gate.device_secret` (else 503) |
| DELETE | `/admin/devices/{id}` | Revoke immediately → `{device:{…}}` with `credential:""` |

### Admin account protection

- **Password policy:** passwords are 12–200 characters (runes), must contain at least two of four character classes (lower case, upper case, digits, symbols/other), must not contain the admin username (case-insensitive, when the username is at least 3 characters) and must not be a common/placeholder password. Production configuration rejects plaintext `admin.password` / `VERITY_ADMIN_PASSWORD` that fails this policy; a pre-computed `admin.password_hash` must be an Argon2id PHC string (`$argon2id$v=19$m=65536,t=3,p=2$...`, generated with `verity hash-password --username <name>`). Development mode stays relaxed for local use.
- **Change password:** `POST /admin/password` validates `new_password` with the same policy and returns `422 validation_failed` with a specific message when it fails; `new_password` must also differ from `current_password`. Inputs over 200 characters return `422`.
- **Login lockout:** after 10 consecutive failed password attempts for the same client IP hash (resolved with the trusted-proxy-aware client IP helper), sign-in for that IP is locked for 15 minutes. While locked, `POST /admin/login` returns `429 rate_limited` with a `Retry-After` header and JSON error. A successful login resets the counter. Lock events are audited as `auth.login_locked` (throttled per IP so repeated attempts do not flood the audit log). The per-minute login rate limiter remains active in addition to the lockout.
- **Session idle timeout:** admin sessions expire after 30 minutes of inactivity (sliding on authenticated requests) in addition to the 12 hour absolute lifetime. Expired and idle sessions return `401 unauthorized` and are removed.
- **Optional Verity challenge on sign-in:** disabled by default. `POST /admin/security/login-challenge` with `{ "enabled": true }` creates (on first enable) a hidden internal site and key pair, stores the setting and the internal site id in `meta`, and audits `admin.login_challenge_updated`. The internal site is pinned to stricter risk thresholds (`passive_approve=1`, `monitor=2`, `challenge=9`, `strong=90`) so fresh visitors receive an interactive challenge rather than a passive token; it is excluded from `GET /admin/sites`, analytics totals, the audit view, asset routes and normal site routes (`GET`/`PATCH`/`DELETE` `/admin/sites/{id}`, key listing and rotation return `404`), while its public key still serves `GET /api/v1/sites/{sitekey}/config` so the widget can render. Enabling again upgrades an older internal site to these thresholds. When enabled, `POST /admin/login` requires `verity_token` issued for that internal site with action `admin_login` before checking the password: a missing token returns `403 challenge_required`; an invalid, expired, replayed, wrong-site or wrong-action token returns `403 invalid_challenge`. Verification consumes the token atomically even when the password is then wrong, so the next attempt needs a fresh challenge; no admin cookie is issued unless verification and credentials both succeed. `GET /admin/login/config` returns `{"challenge_required": true, "sitekey": "pub_..."}` while enabled and `{"challenge_required": false, "sitekey": ""}` while disabled (and when no setting exists).

### Site config

`config` is a JSON document validated server-side. Defaults:

```json
{
  "widget": {
    "theme": "auto", "size": "normal", "verification_mode": "checkbox",
    "trigger": "inline", "density": "comfortable", "shape": "rounded", "position": "bottom-right",
    "accent": "", "success_animation": true,
    "branding": true, "locale": "auto",
    "colors": { "primary": "#6366f1", "background": "#ffffff", "text": "#18181b", "border": "#e4e4e7", "muted": "#71717a", "success": "#16a34a", "error": "#dc2626" },
    "font": "", "radius": 12, "logo": "", "background": ""
  },
  "challenge": {
    "passive_approval": true,
    "force_challenge": "",
    "interactive_order": ["arithmetic", "image", "text"],
    "strong_order": ["cognitive", "image", "text"],
    "audio_alternative": true,
    "pow": { "difficulty": 8 },
    "arithmetic": { "operations": ["add", "sub", "mul"], "difficulty": "easy" },
    "image": { "mode": "mixed", "categories": ["animals","vehicles","food","nature","objects","architecture","household"], "packs": [], "grid_size": 9, "max_attempts": 3 },
    "text": { "length": 5, "font": "sans", "background": "light", "max_attempts": 3 },
    "audio": { "language": "en", "length": 5, "max_attempts": 3 },
    "cognitive": { "families": [], "chain": 1, "max_attempts": 3 }
  },
  "risk": {
    "thresholds": { "passive_approve": 20, "monitor": 40, "challenge": 70, "strong": 90 },
    "collectors": { "useragent": true, "headers": true, "browser": true, "session": true, "behavior": true, "network": false },
    "weight_overrides": {}
  },
  "origins": [],
  "hostnames": []
}
```

- `thresholds` are exclusive upper bounds: score `< passive_approve` → passive approval, `< monitor` → silent proof of work, `< challenge` → interactive challenge, `< strong` → stronger challenge, otherwise block. The risk block band always wins before site `policies` rules are evaluated.
- `policies`: optional ordered first-match policy rules document (`version: 1`; version `0`/absent disables the rules engine). Shape, expression language, actions (`allow`, `challenge`, `block`, `flag`, `harder`, `limited`, `maze`, `weigh`), shared lists and presets are documented in [POLICY_RULES.md](POLICY_RULES.md). Evaluation preview: `POST /api/v1/admin/sites/{id}/policies/evaluate`; presets: `GET /api/v1/admin/policies/presets`.
- `widget.trigger`: `inline` (default; embedded card in place) or `floating` (fixed corner button opens the card/popup in a panel anchored to `widget.position`; its close control collapses back to the button). `default` is accepted as an alias for `inline`.
- `widget.density`: `compact`, `comfortable` (default) or `spacious`. `widget.shape`: `rounded` (12 px, default), `square` (0) or `pill` (999 px). `widget.position`: `bottom-right` (default), `bottom-left`, `top-right` or `top-left`. `widget.accent`: optional hex color alias for `colors.primary`. `widget.success_animation`: boolean (default `true`), disables the success check animation when false. Widget animations and micro-interactions also respect `prefers-reduced-motion` and the `reducedMotion` render option.
- `challenge.pow.difficulty`: Argon2id memory-cost exponent 4–12 (default 8 = 16 MiB; 4 = 1 MiB … 12 = 256 MiB, 2 passes, 1 lane). Monitor challenges use it as-is and step up by one in the strong band; production tickets use `traffic.ticket_difficulty` (default 8, validation 4–12) with adaptive steps clamped to 12.
- `force_challenge`: optional manual override, empty by default (adaptive). When set, every request in a non-blocked band must complete a challenge even if the risk score would allow passive approval or the silent monitor flow; the risk score, band and decision log are still computed and recorded unchanged. Values:
  - `""` — off (normal adaptive behaviour);
  - `"auto"` — any interactive challenge from `interactive_order` (the strong order is still used for the strong band);
  - `"arithmetic"`, `"image"`, `"text"`, `"audio"`, `"cognitive"` — always that specific provider (regardless of the order lists; `"audio"` requires `audio_alternative: true`);
  - `"pow"` — always the silent proof-of-work challenge.
  Requests in the block band (score at or above the strong threshold) are still blocked; forcing never bypasses a block. The `challenge.issued` audit entry includes `force_challenge` when the override was used.
- `interactive_order` / `strong_order`: the providers allowed for that band. One of the listed providers is selected **at random** for each challenge; new sites default `strong_order` to `["cognitive","image","text"]` so procedural puzzles lead strong challenges. Forced strong paths (new clients, scripted agents, quota-exceeded verified clients) use the first registered configured strong provider, falling back to `image` when cognitive is not registered.
- `image.packs`: optional asset-pack allowlist for image challenges (empty = every available pack and upload). Names are the built-in packs (`animals`, `vehicles`, `food`, `nature`, `objects`, `architecture`, `household`) or packs uploaded/imported to the site (for example `photos-cc0`, `kenney-cc0`, or a custom `pack` name from the Assets upload form). Up to 20 names, each 1–40 letters/digits/`-`/`_`, unique. When set, every challenge tile comes from one of the selected packs; the configured `image.categories` still applies as an additional filter. Packs must exist for that site when the config is saved (`PATCH` returns `422 validation_failed` for an unknown pack). `GET /admin/sites/{id}` returns the site's available pack names as `packs`.
- `widget.verification_mode`: `checkbox` (default) or `inline`. `checkbox` shows an "I'm not a bot" checkbox; clicking it starts verification and every challenge (image, text, arithmetic, audio, cognitive puzzles, proof of work) opens in a modal popup (`role="dialog"`, `aria-modal="true"`); passive approval completes inline without a popup. `inline` starts verification automatically when the widget loads and renders challenges inside the widget. This is the same value as the widget's `verificationMode` option, which overrides the site config per embed.
- `origins`: allowed browser origins (`https://app.example.com`). Empty allows any origin for this public site key. Non-browser requests without an `Origin` header are unaffected.
- `hostnames`: optional extra hostnames to accept when `Origin` is absent.
- `weight_overrides`: multiplier per signal name (`0` removes a signal's contribution). Because config updates are JSON merge-patches, removing an override requires sending `null` for that key (for example `{"ua.crawler": null}`); sending an empty object keeps existing overrides.
- `widget.font`: at most 120 characters from `A-Z a-z 0-9 space , " ' - . _`. `widget.background`: at most 240 characters, no `url()`, `expression()`, `javascript:` or `< > { } ; \`. These are the same rules the widget applies.
- `network` collector needs a server-side reputation feed (`risk.network` in `verity.yaml`); without one it stays unavailable and unavailability never raises risk.

### Analytics response

```json
{
  "range": "24h", "from": 1767139200000, "to": 1767225600000, "interval": "hour",
  "totals": { "requests": 1240, "challenges_issued": 730, "passive_approved": 450, "verified": 600, "failed": 44, "success_rate": 0.9317, "blocked": 12, "rate_limited": 8 },
  "series": [ { "t": 1767222000000, "requests": 14, "verified": 9, "failed": 1, "blocked": 0, "rate_limited": 0 } ],
  "challenge_types": [ { "type": "image", "issued": 240, "verified": 198, "failed": 12, "avg_verify_ms": 1.8, "p50_completion_ms": 4200, "p95_completion_ms": 9800 } ],
  "risk_bands": [ { "band": "passive", "count": 450 } ],
  "latency": { "verify_p50_ms": 1.2, "verify_p95_ms": 3.8 },
  "completion": { "p50_ms": 4100, "p95_ms": 9600 },
  "rate_limit_events": 8,
  "top_actions": [ { "action": "signup", "count": 320 } ]
}
```

All analytics values are computed on demand from indexed tables, off the verification hot path.

### Upload rules

- Accepted image types: JPEG, PNG, WebP — detected from content, not file name.
- Limits (configurable): 5 MiB per image, 4096 px per dimension, 500 assets per site, ZIP up to 20 MiB with at most 200 entries and 60 MiB decompressed.
- Rejected: SVG, executables, archives nested inside ZIPs, encrypted entries, path traversal, symlinks, entries over the limits.

### Pack archives (`pack.json`)

A ZIP collection may carry a pack manifest at its root (or inside a single top-level folder): `pack.json` with format `verity-pack/1`. It lets one archive install a curated, multi-category pack with per-image metadata. Without a manifest, every image in the ZIP lands in the `category` form field and labels come from file names.

```json
{
  "format": "verity-pack/1",
  "pack": "photos-cc0",
  "title": "CC0 Photos",
  "description": "Free-text description shown in the manifest only.",
  "license": "CC0 1.0",
  "attribution": "Free-text attribution notice for the pack.",
  "assets": [
    {
      "file": "tiles/animals/cat.webp",
      "label": "Cat",
      "category": "animals",
      "license": "CC0 1.0",
      "source": "https://example.org/photo/123"
    }
  ]
}
```

- `format` must be `verity-pack/1`; `pack` becomes the stored pack name (letters, digits, `-`, `_`, at most 40 characters); unknown JSON fields are rejected.
- Each `assets[]` entry maps one archive file to `category` (one of the seven built-in categories or `custom`), `label` (≤60 chars) and optional `license` / `source` (stored as the asset's `license` and `provenance`, defaulting to the manifest-level `license` and `Verity pack <pack>`).
- Images not listed in `assets[]` still import using the form `category`, the manifest's `pack` and its default `license`. Listed files missing from the archive are ignored. `pack.json`, `CREDITS.md`, `ATTRIBUTION.md`, `README.md`, `LICENSE`, `LICENSE.md` and `LICENSE.txt` are skipped silently as metadata.
- Limits: `pack.json` ≤ 512 KiB, at most 1000 listed assets, unique files; unsafe paths (`../`, absolute, drive-qualified) and unknown categories reject the archive with `422 validation_failed` before anything is imported.
- An invalid manifest rejects the whole archive — no images from it are imported.

### Admin response shapes

- `POST /admin/sites` → `201 { "site": {id,name,created_at,updated_at}, "config": {…}, "keys": {"key_id","public_key","secret_key"} }` — `secret_key` is shown only here (512-bit `vsk_`; only its SHA3-512 hash is stored).
- `GET /admin/sites` → `{ "sites": [ {id,name,created_at,updated_at,public_key,active_key_id,stats:{requests_24h,verified_24h,passive_24h}} ] }`
- `GET /admin/sites/{id}` → `{ "site": {…}, "config": {…}, "keys": [ {id,site_id,public_key,created_at,revoked_at} ], "stats": {…}, "packs": ["animals", …] }` — never contains secret keys or hashes; `packs` lists the asset pack names available to the site (built-in packs plus its uploads), for `challenge.image.packs`.
- `PATCH /admin/sites/{id}` → `{ "site": {…}, "config": {…} }`
- `POST /admin/sites/{id}/keys/rotate` → `201 { "keys": {"key_id","public_key","secret_key"}, "revoked": 1 }`
- `DELETE /admin/sites/{id}` → `204`; deletes the site, its keys, sessions, challenges, tokens, assets rows and uploaded asset files.
- `GET /admin/sites/{id}/keys` → `{ "keys": [ … ] }` (newest first)
- `GET /admin/assets` → `{ "assets": [ {id,site_id,pack,category,label,mime,width,height,size_bytes,digest,license,provenance,created_at,builtin,url} ], "total": 154, "limit": 50, "offset": 0, "quota": {"used": 0, "limit": 500} }` — `digest` is the lowercase hex SHA3-512 content digest (renamed from the v2 hash field; ETags use SHA3-512 too).
- `POST /admin/assets` → `201 { "imported": 1, "skipped": 0, "assets": [ … ], "errors": [] }`; ZIP imports report per-entry `errors: [{file, message}]`. Additional errors: `409 duplicate_asset`, `413 payload_too_large`, `415 unsupported_media_type`, `422 validation_failed | quota_exceeded | no_valid_assets`.
- `DELETE /admin/assets/{id}?site_id=…` → `204`; built-ins return `403 builtin_asset_readonly`.
- `GET /admin/risk/decisions` → `{ "decisions": [ {ts,site_id,session_id,challenge_id,action,score,band,signals:[{name,category,value,confidence,available,explanation,disposition,points}],summary} ] }`
- `GET /admin/security` → `{ "posture": {environment,base_url,tls_mode,https,admin_username,admin_password_source,token_ttl_seconds,session_ttl_seconds,trusted_proxies (count),cookie_secure,cookie_samesite,rate_limits:{challenge_per_minute_ip,challenge_per_minute_session,verify_per_minute_session,verify_per_minute_ip,siteverify_per_minute,admin_login_per_minute},audit_retention_days,version,network_feeds,login_challenge_enabled}, "audit": [ {id,ts,site_id,actor,event,level,message,data} ] }`
- `GET /admin/login/config` → `{ "challenge_required": false, "sitekey": "" }` or `{ "challenge_required": true, "sitekey": "pub_..." }` (`Cache-Control: no-store`)
- `POST /admin/security/login-challenge` → `{ "login_challenge_enabled": true|false, "sitekey": "pub_..."|"" }`
- `POST /admin/login` with the sign-in challenge enabled: missing token → `403 challenge_required`; invalid/expired/replayed/wrong-site/wrong-action token → `403 invalid_challenge`; oversized body → `413 payload_too_large`; password >200 characters or wrong credentials → `401 invalid_credentials`; lockout/per-minute limit → `429 rate_limited` with `Retry-After`.
- `GET /admin/me` → `{username, csrf_token, version, environment, base_url}`
- `POST /admin/login` → `{username, csrf_token}` and the `verity_admin` cookie (`HttpOnly; SameSite=Strict; Path=/; Max-Age=43200`, `Secure` on HTTPS). Request body: `{username, password, verity_token?}`.
- `POST /admin/password` → `200 {"ok": true}` or `422 validation_failed` with the password-policy message; wrong current password → `401 invalid_credentials`.

## Widget JavaScript API

```html
<script src="https://captcha.example.com/widget.js"></script>
<div id="captcha"></div>
<script>
  const widget = Verity.render("#captcha", {
    sitekey: "pub_...",
    action: "signup",
    theme: "auto",
    callback(token) { document.querySelector("#token").value = token; },
    expired() { /* token expired */ },
    error(err) { /* { code, message } */ }
  });
  // widget.reset(), widget.destroy(), widget.getResponse(), widget.execute()
</script>
```

Global helpers: `Verity.render(target, options)`, `Verity.reset(target)`, `Verity.destroy(target)`, `Verity.getResponse(target)`.

Render options: `sitekey` (required), `action`, `theme` (`auto|light|dark`), `size` (`compact|normal|expanded`), `verificationMode` (`checkbox` = "I'm not a bot" checkbox then modal popup for every challenge; `inline` = auto-start and render challenges inside the widget), `trigger` (`inline|floating`), `density` (`compact|comfortable|spacious`), `shape` (`rounded|square|pill`), `position` (`bottom-right|bottom-left|top-right|top-left`), `colors`, `accent` (hex alias for `colors.primary`), `success_animation` (boolean, default true), `radius`, `font`, `logo`, `background`, `branding`, `locale` (`auto|en|hi|es|fr|de|pt`), `apiBase`, `preferredType`, `reducedMotion`, `preview` (render the verified state with no network requests, for previews), `callback(token)`, `expired()`, `error(err)`.

With the default `checkbox` flow the widget fetches the site config on mount but sends **no** `/challenges` request until the visitor clicks **I'm not a bot** (or the host calls `widget.execute()`). Passive approval then completes inline without a popup; every real challenge opens in a popup dialog (`role="dialog"`, `aria-modal="true"`); Close/Escape returns to the idle checkbox, and `reset()` clears the token and shows the checkbox again. In `inline` mode verification starts automatically and `reset()` starts a fresh challenge. With `trigger: "floating"` the widget renders a fixed corner button; activating it opens the card/popover anchored to the configured corner and the close control collapses it back to the button (both verification modes work). Animations, success check and micro-interactions are disabled under `reducedMotion: true` or `prefers-reduced-motion: reduce`. Ticket and proof-of-work solving lazily loads `widget-pq.wasm` from the same script origin; if WebAssembly or the module is unavailable the widget reports a localized error (`wasm_unavailable`) and never falls back to a legacy primitive.

Options override values from `GET /sites/{sitekey}/config`. `verificationMode` overrides `widget.verification_mode`. Styling uses CSS custom properties (`--v-primary`, `--v-background`, `--v-text`, `--v-border`, `--v-radius`, `--v-font`, ...) that can also be set on the container element. The widget isolates its DOM and styles in a Shadow DOM and never creates global variables other than `window.Verity`.

## Go SDK

```go
package main

import (
    "net/http"
    "time"

    "github.com/vaproh/verity/sdk/go/verity"
)

func main() {
    cfg := verity.Config{
        SecretKey: "vsk_...",
        Action:    "signup",
        ServerURL: "https://captcha.example.com",
        Timeout:   5 * time.Second,
    }
    mux := http.NewServeMux()
    mux.Handle("/protected", verity.Middleware(cfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
        w.Write([]byte("Verified"))
    })))
    http.ListenAndServe(":3000", mux)
}
```

The middleware reads the token from the `X-Verity-Token` header, an `Authorization: Bearer vfy_...` header, or a form/query field named `verity_token` (configurable with `TokenSource`). It calls `POST /api/v1/siteverify`, enforces the configured action and returns `403` JSON errors for missing, invalid, expired, replayed or wrong-action tokens. `verity.Client` exposes `SiteVerify(ctx, token, remoteIP)` for custom flows.

## Agent-hardened protocol

Verity ships an agent-hardened profile that is active when `env: production`.
It adds pre-challenge proof-of-work tickets, signed client identities,
action policies, persistent budgets, traffic modes, crawler/agent policy and
integrity markers (canaries). Names in the public protocol are intentionally
generic.

### Challenge creation fields

`POST /api/v1/challenges` accepts the existing fields plus:

| Field | Description |
|---|---|
| `client_id` | Signed opaque client identity (`vcid_…`) previously returned by a `ticket_required` response; safe to store in `localStorage`. |
| `ticket` | Opaque `vt_…` ticket returned by `ticket_required`. Single use. |
| `ticket_nonce` | Decimal unsigned big-endian uint64 of the first 8 bytes of the 32-byte Argon2id output for `argon2id-memory-bound-v1` with password `verity-ticket-v3:<ticket>`, binding `ticket:<ticket>` (salt is the payload's `ticket.salt`). |
| `fingerprint` | Privacy-preserving environment vector from the widget (locale, timezone, screen bucket, canvas/WebGL hashed digest, `webdriver`, etc.). Only a keyed short-lived hash is stored; raw values are never persisted. |

In production, a new/unknown client, an untrusted/suspicious fingerprint
(`webdriver`, headless platform), or a site in `under_attack` mode receives:

```http
HTTP/1.1 403 Forbidden
```
```json
{
  "error": {"code": "ticket_required", "message": "verification ticket required"},
  "ticket": {
    "ticket": "vt_…",
    "algorithm": "argon2id-memory-bound-v1",
    "difficulty": 8,
    "expires_at": 1767225720,
    "salt": "<b64url>",
    "m_kib": 16384,
    "time": 2,
    "threads": 1
  },
  "client_id": "vcid_…"
}
```

`ticket` is signed and bound to site/client; `difficulty` is the Argon2id
memory-cost exponent (4..12; default 8 = 16 MiB), `salt` is the base64url
SHAKE256-derived binding salt (`ticket:<ticket>`), `m_kib`/`time`/`threads`
mirror the Argon2id parameters. Solve the ticket (password
`verity-ticket-v3:<ticket>`), then repeat the challenge request with
`client_id`, `ticket` and `ticket_nonce`. Tickets expire after two minutes and
can be used once. If WebAssembly cannot load, the widget surfaces a localized
error instead of falling back. In development mode (`env: development`) the gate is relaxed for local
integrations.

Additional challenge errors: `agent_blocked` (403), `traffic_blocked` (429),
`agent_quota_exceeded` (429), `rate_limited` (429 with `Retry-After`, now also
used for per-action mint budgets and subnet budgets).

### `siteverify` action, assurance and verdicts

`POST /api/v1/siteverify` (JSON or form) accepts:

| Field | Description |
|---|---|
| `secret`, `response` | Unchanged. |
| `action` | Optional expected action (`^[A-Za-z0-9_.:-]{1,64}$`; malformed or longer returns `400 invalid_request`). When present and different from the token's action → `action-mismatch`. SDK middleware sends this automatically. |
| `remoteip` | End-user IP used only for tokens with IP binding enabled (`exact` or `subnet`). Falls back to the socket IP when omitted. |

Successful responses keep every existing field and may include:

```json
{
  "success": true,
  "sitekey": "pub_…",
  "action": "signup",
  "hostname": "app.example.com",
  "challenge_ts": "2026-01-01T00:00:00Z",
  "challenge_type": "image",
  "assurance": 2,
  "error-codes": [],
  "access": "limited",
  "agent": {"class": "ai_search", "crawler": "oai-searchbot", "verified": true}
}
```

- `assurance`: `0` passive, `1` proof of work / policy token, `2` interactive (arithmetic, image, text, audio, cognitive), `3` strong-band or strong-forced challenge.
- `access`: omitted for normal tokens, `full` for policy-`allow`, `limited` for policy-`limited`.
- `agent`: present on crawler/agent policy tokens.
- New failure codes: `action-mismatch`, `ip-mismatch`, `missing-input-remoteip`.

### Admin endpoints

All require the existing admin session cookie; mutating calls require the
`X-CSRF-Token` header.

| Method | Path | Body / result |
|---|---|---|
| `GET` | `/api/v1/admin/sites/{id}/integrity` | `{"items":[{id,label,kind,token,url,hits,created_at,expires_at}]}` |
| `POST` | `/api/v1/admin/sites/{id}/integrity` | `{"label":"repo-marker","kind":"marker"}` (`field`, `link` or `marker`) → 201 `{"item":{…}}` |
| `DELETE` | `/api/v1/admin/sites/{id}/integrity/{itemId}` | 204 |
| `PUT` | `/api/v1/admin/sites/{id}/traffic` | `{"mode":"normal"|"guarded"|"under_attack"|"block_new"|""}`; empty returns to automatic escalation → `{"traffic":{"mode":"normal","auto":true}}` |
| `POST` | `/api/v1/admin/sites/{id}/policies/evaluate` | Body `{"policy":<optional draft>,"request":{…},"expression":"<optional>"}`; validates/evaluates read-only. With `expression` returns `{"expression","matched","expression_error"?}`; otherwise `{"decision":{action,matched,rule_id,challenge_provider,harder,limits,trace,score}}`. 422 `validation_failed` on invalid policy. |
| `GET` | `/api/v1/admin/policies/presets` | `{"presets":{"balanced":{…},"strict":{…},"privacy":{…},"permissive":{…}}}` |

`GET /api/v1/admin/sites/{id}` now also returns
`"traffic":{"mode":"normal","auto":true}`.

Integrity marker URLs are `GET /c/{token}` on the public origin. Requests are
rate-limited per client IP (30/min); inside that cap, processed hits (at most
5/minute per marker/IP) record an `integrity.canary_hit` audit event, increment
the marker, feed the IP-hash abuse counter and can escalate the site's traffic
mode. Every request always answers a generic 404 with `Cache-Control: no-store`.

Well-known public markers may be used in documentation decoys; hits are
audited as `integrity.public_marker_hit` and rate-limited (five audit rows per
minute per IP hash). They are not admin-registered markers, create no marker
item and always return the same generic 404.

### Site config additions

```json
{
  "action_policy": {
    "default": {
      "min_assurance": "pow",
      "token_ttl_seconds": 120,
      "bind_remoteip": "off",
      "max_per_minute": 60,
      "max_per_hour": 1000,
      "max_per_day": 10000
    },
    "actions": {
      "checkout": {
        "min_assurance": "interactive",
        "token_ttl_seconds": 45,
        "bind_remoteip": "subnet",
        "max_per_minute": 5,
        "max_per_hour": 100,
        "max_per_day": 1000
      }
    }
  },
  "agent_policy": {
    "enabled": true,
    "default_action": "challenge",
    "default_challenge_provider": "pow",
    "rules": [
      {"match":{"category":"ai_training"},"action":"block"},
      {"match":{"category":"ai_search","verified":false},"action":"challenge","challenge_provider":"pow"},
      {"match":{"category":"search_engine","verified":false},"action":"challenge","challenge_provider":"pow"},
      {"match":{"category":"ai_search","verified":true},"action":"limited","limits":{"per_minute":60,"per_day":10000}},
      {"match":{"category":"search_engine","verified":true},"action":"limited","limits":{"per_minute":60,"per_day":10000}}
    ]
  },
  "traffic": {
    "auto_escalate": true,
    "ticket_difficulty": 8,
    "guarded_abuse_per_min": 30,
    "attack_abuse_per_min": 120
  },
  "policies": {
    "version": 1,
    "default_action": "challenge",
    "rules": [],
    "shared_lists": {},
    "weights": {}
  }
}
```

Automatic transitions and the five-minute cool-down persist in SQLite.
Integrity marker hits are throttled per marker/IP (5/min) and `/c/{token}` is
rate-limited per IP (30/min); public repo markers are audited but never
escalate traffic modes. `GET /api/v1/arena/stats` is cached server-side for
30 seconds and limited to 60 requests/minute/IP.

Agent rule `limits` of `0` or omitted default to 60/minute and 10,000/day.
`traffic.auto_escalate: false` disables automatic escalation for the site.

Validation bounds: assurance `any|pow|interactive|strong`; TTL 5–900 s; IP
binding `off|exact|subnet`; quotas 0–1,000,000 (0 = unlimited); up to 50 action
overrides and 50 agent rules; rule categories `ai_search`, `ai_training`,
`ai_crawler_other`, `search_engine`, `browser_automation`, `scanner`,
`http_library`, `unknown_agent`; agent actions `allow|limited|challenge|block`;
rule `verified` is optional; ticket difficulty and `challenge.pow.difficulty` are memory-cost exponents 4–12 (default 8). See [POLICY_RULES.md](POLICY_RULES.md) for `policies` validation (`version` 0/1, actions, `harder` 0–4, limits, shared lists).

### Agent simulator and traffic summary

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/v1/admin/agents/catalog` | Categories, actions, providers and verified crawler IDs known to this build. |
| `POST` | `/api/v1/admin/agents/simulate` | Body `{"site_id","user_agent","ip"}`. Classifies the UA/IP (`class`, `crawler`, `verified`, `hosting`, `proxy`), evaluates the site's agent policy (`action`, `challenge_provider`, `matched_rule_index`, optional `limits`) and reports the current `traffic` mode. No challenge, token or audit row is created. |
| `GET` | `/api/v1/admin/sites/{id}/agents/summary` | Counts of agent policy outcomes in the last 24 hours: `{"blocked","limited","challenged","allowed"}`. |

Simulation is read-only and requires an admin session. Invalid IPs or missing
fields return `422 validation_failed`.

### Policy rules and evaluation

Site config `policies` stores an ordered first-match rules document
(`version: 1`; absent/0 disables rule evaluation). The risk block band
(`risk_blocked` / 429) still wins before any site policy rule is evaluated.
Actions: `allow`, `challenge`, `block`, `flag`, `harder`, `limited`, `maze`,
`weigh`; expressions are a CEL-like subset over `req.*` fields with string
methods, `cidr(...)` and `in_list(...)`. `POST
/api/v1/admin/sites/{id}/policies/evaluate` previews an unsaved draft or the
saved policy against a supplied request context without storage writes,
challenges or rate-limit consumption; `GET /api/v1/admin/policies/presets`
returns `balanced`, `strict`, `privacy` and `permissive`. Full schema,
validation, expression reference, presets and examples live in
[POLICY_RULES.md](POLICY_RULES.md).

### Opaque image tile URLs and client state

Image challenges never expose raw asset IDs: each tile URL uses a randomized,
HMAC-signed `alt_…` alias under `/api/v1/assets/{alias}/image` (dual `ast_…`
URLs remain accepted for compatibility). Identical pair tiles therefore get
different opaque URLs, so scripts cannot match duplicates by URL.

New client identities move through server-side states in SQLite
(`client_states`): an unconsumed identity is unknown, consuming a ticket marks
it `new`, and a successful challenge verification marks it `verified`. Only
`verified` clients follow the site's normal action policy. The widget sends
`client_id` on `/challenges/{id}/verify` so this transition happens; first
visits in production get a strong challenge from the site's `strong_order`
(default `["cognitive","image","text"]`; image challenges use unlabeled
odd-one-out on `mixed` image sites) after the ticket.

### Browser evidence and first-visit tier (production)

In `production` mode, challenge creation for non-policy callers requires a
browser-shaped request body: a `browser` report with JS enabled and a
`fingerprint` object with at least three fields (including `v`). Requests
without that shape receive `403 browser_required`. This is a friction/schema
check, not a proof of humanity — a script can forge the JSON; the enforced
layers are the signed client state machine, ticket PoW, strong challenge and
budgets below. The widget always supplies the fields.

A brand-new client identity must:
1. solve a signed, single-use pre-challenge ticket PoW (difficulty is raised
   for automation classes and during escalated traffic modes), then
2. clear a strong interactive challenge (the site's `strong_order`, default
   `["cognitive","image","text"]`; image challenges use unlabeled odd-one-out
   on `mixed` image sites) on its first token.

Client state is tracked per site (`client_states`): consuming a ticket marks
the identity `new` (never downgrading `verified`), and verification promotes
it to `verified` only when the request carries the matching `client_id` bound
to that challenge and the challenge assurance is at least 2 (strong challenges
issue `assurance: 3`). Returning `verified` clients follow the site's
`action_policy` (default minimum assurance `pow`) within a cheap-token quota of
3/min and 10/hour per client; past the quota they must clear another strong
challenge. Known crawler/agent traffic handled by an `allow`/`limited`/`block`
rule that matches a verified crawler skips the browser check (verified
`allow`/`limited` skips the ticket, except during `under_attack`); policy
tokens honor the action floor (a floor of `interactive` or `strong`
turns the rule into a strong challenge), TTL and remote-IP binding. Unverified
`allow`/`limited` matches, `challenge` rules and scripted/automation classes
get a ticket and strong visual challenge.

Verification requests may include `client_id` (the signed id stored by the
widget). After a successful challenge verification the server marks that
client identity as `verified`; subsequent requests from it follow the site's
normal action policy instead of the first-visit strong tier.
