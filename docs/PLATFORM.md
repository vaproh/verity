# Operator & distribution platform

Verity v3 ships operator/distribution features on top of the existing admin
API and SQLite store, including v3.1 device passports for `verity-gate`. All
hashing, MACs, randomness, password hashing and post-quantum signatures go
through `internal/pq` (SHA3-512, HMAC-SHA3-512, Argon2id, ML-DSA-65).

## Scoped admin API keys

`vak_` bearer tokens authenticate against `/api/v1/admin/*` without cookies or
CSRF. Only the SHA3-512 token hash is stored (`admin_api_keys`); the plaintext
is returned once at creation.

| Scope | Allowed requests |
|---|---|
| `read` | `GET` admin endpoints only. |
| `site` | `GET /api/v1/admin/sites` (filtered to the key's site) and any method on `/api/v1/admin/sites/{siteID}/...` for the key's `site_id`. Everything else is denied. |
| `full` | All admin endpoints, like an admin session (no CSRF needed for bearer). |

Endpoints (admin session with CSRF, or a bearer key with sufficient scope):

- `GET /api/v1/admin/api-keys` — list keys (no hashes or tokens).
- `POST /api/v1/admin/api-keys` — `{name, scope: "read"|"site"|"full", site_id?}`; returns `{api_key, token}` once (`token` starts with `vak_`). `site_id` is required for `site`.
- `DELETE /api/v1/admin/api-keys/{id}` — revoke (subsequent bearer requests get `401`).
- Audit events: `admin.api_key_created`, `admin.api_key_revoked` (never contain token material).

Use `Authorization: Bearer vak_...`. Invalid/revoked keys get `401`; scope
violations get `403 scope_forbidden`.

## Webhooks

Admin CRUD over `webhooks` (`secret` is stored plaintext in the admin-only
SQLite database, returned once at creation, and never listed again):

- `GET /api/v1/admin/webhooks?site_id=` — list (secrets omitted).
- `POST /api/v1/admin/webhooks` — `{url, site_id?, events?}`; returns `{webhook, secret}` (`whsec_...`). Empty `events` subscribes to all types.
- `PATCH /api/v1/admin/webhooks/{id}` — `{enabled?, events?}`; pauses/resumes delivery or replaces the event subscription (disabled webhooks are skipped by the dispatcher).
- `DELETE /api/v1/admin/webhooks/{id}` — delete.

Supported event types: `challenge.blocked` (engine `risk.blocked`),
`agent.blocked`, `agent.policy_decision`, `traffic.mode_changed`,
`integrity.canary_hit`, `integrity.public_marker_hit`, `auth.login_locked`,
`poison.hit`, `policy.match`. The engine emits the events it produces from its
audit stream (`SetWebhookSink`); admin audit events emit matching types such as
`auth.login_locked`.

Delivery is asynchronous and best-effort (bounded in-memory queue of 256
events; overflow drops with a warning log). Each receiver gets `POST` JSON
`{"event","site_id","ts","data"}` with headers:

- `Verity-Event: <event>`
- `Verity-Signature: t=<unix>,v1=<hex hmac>`

`v1` is HMAC-SHA3-512 (`pq.MAC`) over `<t>.<raw-request-body>` using the
webhook secret bytes. Retry backoff: immediate, then 1s, 5s, 30s (4 attempts
total); 2xx is success. Redirects are not followed.

## Share links and exports

Read-only public snapshots (`share_links`, token stored hashed, scope
`analytics` or `audit`):

- `POST /api/v1/admin/share-links` — `{site_id, scope, expires_in_seconds?}` (default 24h, 60s–30d); returns `{share_link, token, url}` once.
- `GET /api/v1/admin/share-links?site_id=` — list.
- `DELETE /api/v1/admin/share-links/{id}` — revoke.
- Dashboard-aligned site-scoped aliases: `GET/POST /api/v1/admin/sites/{id}/share-links` (POST `{label?, scope?, expires_in_days? | expires_in_seconds?}` returns `{link, token, url}`) and `DELETE /api/v1/admin/sites/{id}/share-links/{linkId}`. Labels are optional (≤64 chars) and shown in the console.
- `GET /share/{token}` — unauthenticated JSON snapshot, rate-limited per IP (60/min), `404` when missing/expired/revoked. Analytics snapshot covers the last 24h with hourly buckets; audit snapshot returns the latest 200 entries for the site.
- `GET /share/{token}?format=csv` — same data as CSV download.

Admin exports and audit events (all GET, admin auth, filters `site_id`/`event`/`range`):

- `GET /api/v1/admin/analytics/export?site_id=&range=24h|7d|30d&format=csv|ndjson` — CSV series rows or NDJSON `AnalyticsPoint` lines.
- `GET /api/v1/admin/audit/export?site_id=&event=&limit=` — CSV.
- `GET /api/v1/admin/audit/events?site_id=&event=&limit=&format=json|csv` — JSON `{events}` or CSV.
- `GET /api/v1/admin/config/export` — redacted JSON of server settings (`admin.password` and `admin.password_hash` cleared; admin-only download).
- `GET /api/v1/admin/sites/{id}/config/export` — site config bundle JSON.
- `POST /api/v1/admin/sites/{id}/config/import` — `{config: {...}}`; validates via `domain.MergeConfig` over defaults (unknown keys rejected, image packs checked), then `UpdateSiteConfig`. Audit `site.config_imported`.

CSV files contain `id,ts,site_id,actor,event,level,message,data` for audit, and
`bucket,requests,verified,failed,blocked,rate_limited` for analytics.

## Accounts (beta)

Table `accounts` stores only a keyed site-scoped pseudonym
(`account_hash = Engine.AccountHash(siteID, accountID)`, HMAC-SHA3-512 from the
installation seed) and risk flags, never raw account ids or passwords.

- `GET /api/v1/admin/accounts?site_id=` — list (up to 500, newest seen first; internal sites hidden).
- `POST /api/v1/admin/accounts/report` — `{site_id, action: "login"|"signup", account_id, ip, user_agent, risk_flags[]}`; returns `{verdict, reasons, score, action, site_id, account_hash, account}`.

Heuristic: flag weights `credential_stuffing`, `spraying`, `impossible_travel`
= 2; `disposable_email`, `new_device`, unknown flags = 1. Score >= 3 → `deny`,
score == 2 → `challenge`, otherwise `allow` (no flags gives `reasons:
["no_risk_flags"]`). Reports upsert the account's `last_seen_at` and latest
flags. Verdicts are advisory only: accounts are never auto-locked. Audit
`account.reported` stores the hash, verdict, score and IP hash.

## Devices (gate passports)

Global admin-issued device enrollments for `verity-gate` protect native,
mobile, TV and app clients without changing the app. They require the shared
32–512-character `gate.device_secret` (`VERITY_GATE_DEVICE_SECRET`, no
whitespace, not a placeholder) on the Verity server and the same secret on the
gate; without it enrollment returns `503`. Device management is cookie-session
or `full`-scope bearer only (`401`/`403` otherwise).

- `GET /api/v1/admin/devices` — list devices; `credential` is blank for
  revoked/expired entries.
- `POST /api/v1/admin/devices` — `{label, host, mode: "url"|"header", expires_days: 1..3650}` → `201 {device:{id,label,host,mode,credential,created_at,expires_at,revoked_at,last_seen_at}}`. `url` mode returns `https://<host>/d/<token>/`; `header` mode returns the raw `vd_...` token for `X-Verity-Device`.
- `DELETE /api/v1/admin/devices/{id}` — revoke immediately (returns the device with `credential:""`).

`credential` is shown only while active; treat it like a password and use
HTTPS. The gate validates the HMAC-SHA3-512 signature, host, mode and expiry
locally and confirms revocation through `POST /api/v1/gate/device-check` (no
cookies/CORS, `{"token":"vd_..."}` → `{"active":true|false}`, cached by token
hash for a short TTL). Device passports only bypass the gate's login/onboarding
protection — the app still authenticates its own credentials. Setup, profiles,
URL rewriting and caveats are in [PAGE_GATE.md](PAGE_GATE.md); request/response
shapes are in [API.md](API.md).

## Form proxy

Admin configuration per site (`form_destinations`, one row per site):

- `GET /api/v1/admin/sites/{id}/form-proxy` — `{form_proxy}` or `null`.
- `PUT /api/v1/admin/sites/{id}/form-proxy` — `{dest_url, allowlist?}`; destination must be a public `https://` URL without userinfo (literal private/loopback/link-local IPs and `localhost` rejected). When a non-empty `allowlist` of plain hostnames is supplied it must include the destination host, and the request path re-checks it against the stored list. Returns the stored destination including the admin-only `forward_secret` (generated once and kept across updates). Updating preserves the secret.
- `DELETE /api/v1/admin/sites/{id}/form-proxy` — remove.

Public endpoint `POST /api/v1/form/{sitekey}` accepts
`application/x-www-form-urlencoded` or `multipart/form-data` bodies capped at
64 KiB:

1. Looks up the site by public key (internal sites hidden) and validates the
   `Origin` header against the site's origin allowlist.
2. Applies an in-memory token-bucket limit per IP+site (burst 10, refill
   30/min; `429` + `Retry-After`).
3. Requires `verity_token` and consumes it atomically for the site (`ConsumeToken`);
   `verity_action` defaults to `form` and must match the token action. Token
   remote-IP bindings (`exact`/`subnet`) are enforced. Errors: `missing_token`,
   `invalid_token`, `token_used`, `token_expired`, `action_mismatch`,
   `ip_mismatch`.
4. Strips `verity_token` and `verity_action`, re-encodes the remaining text
   fields as urlencoded form data (multipart file parts are not forwarded), and
   POSTs to the destination with `X-Verity-Forward-Sig: t=<unix>,v1=<hex hmac>`
   where `v1 = pq.MAC(forward_secret, "<t>.<body>")`.
5. Returns the upstream status and up to 64 KiB of body. Redirects are not
   followed (`3xx` becomes `502 upstream_error`). Audit `form.forwarded`
   (without form contents).

SSRF defenses: `https` only, no userinfo, literal private/loopback/link-local/
multicast/unspecified/reserved IPs rejected at save and request time, hostnames
including `localhost` rejected; the outbound client ignores proxies, disables
keep-alives, re-resolves DNS on every dial and rejects the request if **any**
resolved address is non-public (blocks DNS rebinding), and refuses redirects.
Admin-configured destinations are trusted for webhooks (webhooks may target
internal receivers); the form proxy is the untrusted-input path and uses the
safe client.

## Edge tokens and MCP

The dashboard edge-verification card reads `GET /api/v1/admin/sites/{id}/edge`, which returns the installation ML-DSA-65 public key, algorithm, verification URL and header name; minting remains `POST /api/v1/admin/sites/{id}/edge-token`.

- `GET /api/v1/edge/keys` — public `{alg: "ML-DSA-65", public_key}` (base64url).
  The signer seed is generated lazily with `pq.NewRandomEdgeSigner` and stored
  in `meta.edge_signing_seed`.
- `POST /api/v1/admin/sites/{id}/edge-token` — `{sub?, action?, ttl_seconds?}`
  (defaults `sub=edge`, `action=default`, TTL 3600s, 60s–30d); returns
  `{token, claims, expires_at, public_key}`.
- Token format: `edge_<b64url(claims JSON)>.<b64url(ML-DSA-65 signature)>`,
  signed over the base64url payload text. Claims: `{sub, site, action,
  aud: "edge", iat, exp}` (Unix seconds).
- Verify: fetch `/api/v1/edge/keys`, split the token after `edge_` at `.`, decode
  the payload, check `aud == "edge"`, `exp`/`iat` and `site`/`action`, then
  verify the signature with `pq.VerifyEdgeSignature` (ML-DSA-65 over the
  base64url payload bytes).

`cmd/verity-mcp` is a read-only stdio MCP (JSON-RPC 2.0, newline-delimited)
server. Set `VERITY_URL` and `VERITY_ADMIN_API_KEY` (a scoped `vak_` bearer key;
no OAuth). Tools: `list_sites`, `get_site_config`, `traffic_mode`,
`agents_summary` (all accept `site_id` except `list_sites`; backed by admin GET
endpoints). Supports `initialize`, `notifications/initialized`, `ping`,
`tools/list`, `tools/call`.

## Privacy preferences

`POST /api/v1/admin/security/retention` accepts `{audit_retention_days: 7..365, ip_anonymization: bool}` and returns the updated security posture (same shape as `GET /api/v1/admin/security`, now including `ip_anonymization`). **Shortcut:** the values are persisted in `meta` and reflected in the security posture; the background cleanup interval still comes from startup configuration and stored events always keep keyed IP hashes, so toggling anonymization does not start storing raw IPs.

## Health probes

- `GET /health/live` — no dependencies, always `{"status":"ok"}` (also under `/v/<alias>/health/live`).
- `GET /health/ready` — pings SQLite, `200 {"status":"ok"}` or `503 {"status":"error"}` (also aliased).
- Existing `/health` and `/api/v1/health` remain readiness probes; all set `Cache-Control: no-store` and disclose only status.

## Shortcuts and limitations

- Webhook signing secrets and form `forward_secret`s are stored plaintext in the
  admin-only SQLite database (same trust boundary as `meta.server_secret`).
  Protect the database file and backups accordingly.
- Webhook dispatch is in-memory and best-effort: queue overflow or process
  restart drops pending deliveries; there is no delivery log/dead-letter store.
- Share link analytics snapshots are fixed to the last 24h; audit snapshots are
  capped at the latest 200 rows. Share/public export CSV/NDJSON outputs are
  simple row dumps without extra aggregation.
- Account verdicts are deterministic flag heuristics, not a persistent case
  management system; no auto-lock is intentional.
- Form proxy forwards text form fields only as urlencoded data; uploaded files
  are ignored, response bodies are capped at 64 KiB, and multipart parsing uses
  the same 64 KiB total body cap.
- Webhook `poison.hit` and `policy.match` are accepted subscription types; the
  current engine emits `challenge.blocked` (mapped from `risk.blocked`),
  `agent.*`, `traffic.mode_changed`, and `integrity.*`.
- Edge tokens are self-contained signed credentials; the pre-existing
  `edge_tokens` table is not populated by minting (no server-side revocation
  list for edge tokens).
- MCP is stdio only and exposes read-only tools over admin GET endpoints; there
  is no HTTP MCP transport.
