# Page Gate (`verity-gate`)

`cmd/verity-gate` is a small, dependency-free reference reverse proxy that puts
a Verity verification wall in front of an existing web app's raw HTML pages.
It is for sites that cannot easily add the widget to every page: the gate sits
between the browser and the upstream app, serves a verification wall for
unverified page navigations, and proxies everything else straight through.

The gate is a reference implementation. Read [Security notes](#security-notes)
and [Limitations](#limitations) before exposing it to the internet.

## Architecture

```
Browser ──▶ Caddy / TLS terminator ──▶ verity-gate :8080 ──▶ app :3000
                                             │
                                             └──▶ Verity /api/v1/siteverify
```

- **HTML page requests** without a valid signed `vg_session` cookie get a
  self-contained verification wall (`200`, `Cache-Control: no-store`). A
  `GET`/`HEAD` with `Accept: text/html`, or an extensionless path when
  `Accept` is empty or `*/*`, is answered with the wall without contacting the
  upstream app. Other unauthenticated `GET`/`HEAD` requests are proxied, but if
  the upstream response `Content-Type` is `text/html` (or
  `application/xhtml+xml`) the gate discards the upstream body and returns the
  wall instead. This also covers arbitrary page URLs requested with
  `Accept: application/json` or a non-page extension.
- **Non-HTML requests** (CSS, JS, images, fonts, API calls returning JSON, and
  all non-GET/HEAD methods such as `POST`, `PUT`, `DELETE`) are proxied without
  a gate check.
- **`POST /__gate/verify`** receives the widget token from the wall, redeems it
  server-to-server at Verity `POST {verityUrl}/api/v1/siteverify` with the
  configured secret, action and client IP, and on success sets a short-lived
  signed `HttpOnly; SameSite=Lax` cookie. The wall then reloads the page.
- **Proxy** preserves method, path, query, headers and streams the request and
  response body through Go's `httputil.ReverseProxy`. Hop-by-hop headers are
  handled by `ReverseProxy`. The gate preserves the public `Host`, strips its
  own `vg_session` cookie while forwarding all other cookies, strips any
  client-supplied `Forwarded` header, rewrites `X-Forwarded-For` and
  `X-Real-IP` to the resolved client IP, and sets `X-Forwarded-Host` and
  `X-Forwarded-Proto`.

```
1. GET /dashboard        (Accept: text/html, no cookie) ──▶ wall (200, no-store)
2. widget renders         ──▶ Verity challenge ──▶ token (vfy_…)
3. POST /__gate/verify    { "token": "vfy_…" }          ──▶ gate calls siteverify
4. siteverify success     ──▶ Set-Cookie: vg_session=<exp>.<hmac>; Ok
5. page reloads           ──▶ GET /dashboard + cookie  ──▶ proxied upstream HTML
```

The cookie value is `<expiry-unix-seconds>.<hex HMAC-SHA3-512(secret, expiry)>` (v3; see [PQC.md](PQC.md)).
It contains no session data and expires after `VERITY_GATE_TTL_SECONDS`
(default 300 s). `Secure` is set when the request arrived over TLS or carries
`X-Forwarded-Proto: https`.

## Configuration

All settings are environment variables; every variable also has a flag
(`verity-gate --help` prints usage). Flags override environment values.

| Environment variable | Default | Description |
|---|---|---|
| `VERITY_GATE_UPSTREAM` | required | Upstream app origin to proxy, e.g. `http://127.0.0.1:3000` (or `http://app:3000` in Compose). |
| `VERITY_GATE_LISTEN` | `:8080` | Gate listen address. |
| `VERITY_GATE_VERITY_URL` | required | Verity base URL used for siteverify and the default widget script, e.g. `https://verity.example.com`. |
| `VERITY_GATE_SITE_KEY` | required | Public Verity site key (`pub_…`) rendered into the wall. |
| `VERITY_GATE_SECRET_KEY` | required | Secret Verity key (`vsk_…`) used for siteverify. Keep it server-side; prefer the environment over the CLI flag so it does not appear in process listings. |
| `VERITY_GATE_COOKIE_SECRET` | random per startup | HMAC key for `vg_session`, at least 32 bytes. If empty, a random key is generated at startup (all sessions are invalidated on restart). Set it explicitly to keep sessions across restarts or across replicas. |
| `VERITY_GATE_TTL_SECONDS` | `300` | Gate cookie lifetime and `Max-Age` in seconds. |
| `VERITY_GATE_ACTION` | `page` | Action passed to both the widget and siteverify. Must match the action policy/site configuration in Verity. |
| `VERITY_GATE_WIDGET_URL` | `{verityUrl}/widget.js` | Optional widget script URL override, e.g. a first-party per-install alias. |
| `VERITY_GATE_VERITY_API_BASE` | `verityUrl` | Optional widget `apiBase` override for a per-install alias. |
| `VERITY_GATE_ALLOW_LIMITED` | `false` | Accept siteverify responses with `access: "limited"`. By default only `access` omitted or `"full"` are accepted. |
| `VERITY_GATE_TRUSTED_PROXY` | `false` | Trust the right-most (last) non-empty `X-Forwarded-For` value as the client IP for siteverify, forwarded headers and upstream requests. Proxies such as Caddy append the real client IP to the right of any client-supplied chain, so the left-most values are untrusted. `TRUSTED_PROXY` is read as a fallback name. Only enable when every request reaches the gate through your proxy. When false, `X-Forwarded-For` is ignored and the TCP peer address is used. In both modes client-supplied `Forwarded` and `X-Real-IP` are stripped and `X-Forwarded-For`/`X-Real-IP` are rewritten to the resolved client IP. |

Flags: `-upstream`, `-listen`, `-verity-url`, `-site-key`, `-secret-key`,
`-cookie-secret`, `-ttl-seconds`, `-action`, `-widget-url`, `-api-base`,
`-allow-limited`, `-trusted-proxy`.

### Verification rules

- siteverify must return HTTP `200` with `success: true`.
- `assurance` must be at least `1` (proof-of-work/policy or interactive).
  Passive approval (`assurance: 0`) is rejected: a passive token proves no
  deliberate interaction, so it is not sufficient to unlock a page.
- `access` must be omitted or `"full"`. `"limited"` is rejected unless
  `VERITY_GATE_ALLOW_LIMITED=true`. Any other value is rejected.
- Any siteverify or network failure returns a generic `403 {"ok":false}`; the
  token is never logged or echoed back.
- The client IP sent as `remoteip` is the TCP peer when
  `VERITY_GATE_TRUSTED_PROXY` is false, or the right-most (last) non-empty
  `X-Forwarded-For` address when true. If that value is not a valid IP address
  the gate falls back to the TCP peer. Verity uses `remoteip` only for tokens
  with IP binding enabled.

### Gate endpoints

| Endpoint | Behavior |
|---|---|
| `POST /__gate/verify` | Same-origin JSON only (`Content-Type: application/json`, body ≤ 4 KB, `{ "token": "…" }`). Cross-origin `Origin`/`Sec-Fetch-Site: cross-site` requests are rejected; no CORS headers are ever set. Returns `200 {"ok":true}` with the cookie, or generic `403 {"ok":false}`. `415` for non-JSON, `413` for oversized bodies, `405` for other methods. |
| `GET /__gate/health` | `200 ok` (`text/plain`, `no-store`). |
| `/__gate/logout` | `GET` or `POST`; clears `vg_session` (`Max-Age=0`). |
| `/__gate/*` | Unknown paths return `404` and are never proxied. |

## Running

```bash
go build -o bin/verity-gate ./cmd/verity-gate   # or: make build-gate

VERITY_GATE_UPSTREAM=http://127.0.0.1:3000 \
VERITY_GATE_LISTEN=127.0.0.1:8080 \
VERITY_GATE_VERITY_URL=http://127.0.0.1:8081 \
VERITY_GATE_SITE_KEY=pub_… \
VERITY_GATE_SECRET_KEY=vsk_… \
VERITY_GATE_COOKIE_SECRET="$(openssl rand -hex 32)" \
./bin/verity-gate
```

Create a site in Verity with your public app origin in its `origins` allowlist
and use its `pub_…` / 512-bit `vsk_…` pair. Keep the widget and `verity-gate` on v3; `widget.js` lazily fetches sibling `widget-pq.wasm` from the Verity origin for Argon2id PoW/tickets, so CSP must allow `worker-src blob:` and `'wasm-unsafe-eval'` (see [MIGRATION_V3.md](MIGRATION_V3.md)). The widget `action` and the gate's
`VERITY_GATE_ACTION` must match what your site/action policy expects.

## Caddy deployment

Caddy terminates TLS and forwards the public app host to the gate. The gate
strips/replaces forwarding headers from untrusted clients, so only enable
`VERITY_GATE_TRUSTED_PROXY=true` when the gate is reachable solely through
Caddy (the example Compose file publishes only Caddy).

```caddyfile
{$APP_DOMAIN} {
	encode zstd gzip
	reverse_proxy gate:8080 {
		header_up X-Forwarded-Proto {scheme}
	}
	header {
		-Server
	}
}

{$CAPTCHA_DOMAIN} {
	reverse_proxy verity:8080
	header {
		-Server
	}
}
```

A ready-to-adapt example lives in
[`deployments/Caddyfile.gate`](https://github.com/vaproh/verity/blob/main/deployments/Caddyfile.gate),
[`deployments/docker-compose.gate.yml`](https://github.com/vaproh/verity/blob/main/deployments/docker-compose.gate.yml)
and [`deployments/Dockerfile.gate`](https://github.com/vaproh/verity/blob/main/deployments/Dockerfile.gate). The
Compose stack launches Verity, a placeholder upstream app, the gate and Caddy.
Set `VERITY_BASE_URL`, `VERITY_ADMIN_PASSWORD`, `VERITY_SITE_PUBLIC_KEY`,
`VERITY_SITE_SECRET_KEY`, `VERITY_GATE_COOKIE_SECRET`, `APP_DOMAIN` and
`CAPTCHA_DOMAIN`, then:

```bash
docker compose --env-file .env -f deployments/docker-compose.gate.yml up -d --build
```

Caddy must preserve the public `Host` header: the verify endpoint's same-origin
check compares `Origin` with `Host` and the forwarded scheme. Do not publish the
upstream app directly; otherwise visitors can bypass the gate by connecting to
the app port or hostname.

### Cloudflare in front of Caddy

- Put Cloudflare in front of the Caddy host (or terminate TLS at Cloudflare and
  use a Tunnel to Caddy) and set the app origin to `https://<public host>`.
- Cloudflare sends `X-Forwarded-Proto: https` and `X-Forwarded-For`; keep
  `VERITY_GATE_TRUSTED_PROXY=true` only if the origin is reachable solely via
  Cloudflare (firewall the origin to Cloudflare IP ranges or use a Tunnel).
- Do not cache HTML at the edge. The gate sends `Cache-Control: no-store` on
  the wall, `/__gate/*`, and `Cache-Control: private, no-store` + `Vary: Cookie`
  on proxied HTML, but a Cloudflare Cache Rule that caches "everything" can
  override origin headers. Add a bypass rule for `/__gate/*` and HTML page
  paths if you use aggressive edge caching. Static assets keep their upstream
  cache headers.
- Cloudflare's "Always Use HTTPS" is recommended so the `Secure` cookie is set
  and never sent over plain HTTP.

## Security notes

- **This gate protects HTML page loads only.** It is not an authorization or
  bot-defense layer for APIs. `POST/PUT/PATCH/DELETE` requests, form
  submissions, JSON/GraphQL calls, static assets and WebSocket upgrades pass
  straight through; unauthenticated `GET`/`HEAD` requests are only blocked when
  the response is HTML. Sensitive writes and APIs still need normal
  authentication, CSRF protection, and Verity token verification with the
  [Go SDK](https://github.com/vaproh/verity/blob/main/sdk/go/verity/verity.go) middleware or a server-side
  `siteverify` call (see [INTEGRATIONS.md](INTEGRATIONS.md)).
- **The cookie is a short-lived proof of passing the wall**, not an identity.
  It is not encrypted, is valid for any path on the host, is not bound to IP or
  user agent, and cannot be revoked individually before expiry. Use a short
  TTL. Rotate `VERITY_GATE_COOKIE_SECRET` to invalidate every session.
- **`/__gate/verify` is same-origin JSON only.** It never sets CORS headers,
  rejects cross-origin `Origin` / `Sec-Fetch-Site: cross-site` requests, and
  requires `Content-Type: application/json`. Browser `fetch` from another
  origin would need a CORS preflight, which is not granted. The token is
  redeemed server-side; it is never logged or returned to the client.
- **Keep secrets server-side.** `VERITY_GATE_SECRET_KEY` and
  `VERITY_GATE_COOKIE_SECRET` stay in the gate process. Prefer environment
  variables over flags to avoid leaking secrets through process listings.
- **Forwarded headers must come from your proxy.** Only set
  `VERITY_GATE_TRUSTED_PROXY=true` when the gate cannot be reached directly.
  When enabled, the gate takes the right-most non-empty `X-Forwarded-For`
  entry (the address appended by your edge proxy), not the client-controlled
  left side of the chain. Regardless of the setting, the gate removes
  client-supplied `Forwarded` and `X-Real-IP` headers and rewrites
  `X-Forwarded-For` and `X-Real-IP` to the single resolved client IP before
  forwarding upstream. `X-Forwarded-Proto` is trusted for the `Secure` cookie
  flag and upstream forwarding so TLS-terminating proxies work; terminate plain
  HTTP at the edge or redirect it to HTTPS.
- **Per-install widget alias / no third-party supply chain.** The wall loads
  `widget.js` from `VERITY_GATE_WIDGET_URL`, or from `VERITY_GATE_VERITY_URL`
  if unset. Point `VERITY_GATE_WIDGET_URL` and `VERITY_GATE_VERITY_API_BASE`
  at a first-party alias you operate (for example `https://static.example.com`)
  if you do not want the browser to contact the Verity origin directly. The
  alias must serve `/widget.js` and proxy `/api/v1/*` to Verity, and the app's
  public origin must still be allowed in the Verity site `origins`. The wall
  has no CDN dependencies, fonts or analytics; its CSP uses a per-response
  nonce for inline scripts and allows `'unsafe-inline'` only for widget styles.
- **CSP:** the wall sends `default-src 'none'` with explicit exceptions for the
  widget script origin, the widget API origin (connect/image/media), inline
  styles and `worker-src blob:` (proof-of-work). If the alias origin differs
  from the API origin, both overrides are needed.
- **Caching:** wall responses are `no-store`; proxied HTML responses are
  rewritten to `Cache-Control: private, no-store` with `Vary: Cookie` so a
  shared cache cannot hand verified HTML to an unverified visitor. Unverified
  HTML responses intercepted after contacting upstream are discarded and
  replaced with the `no-store` wall. Non-HTML responses pass through with
  upstream cache headers unchanged.
- **Bind the app to the gate.** The upstream should listen only on a private
  interface/network reachable by the gate. If the app is directly reachable,
  the gate is advisory.

## Limitations

- **Reference, single-process gate.** No built-in rate limiting on the wall or
  `/__gate/verify`, no session store, no admin UI. Put rate limiting at
  Caddy/Cloudflare or your ingress if needed. With the random default cookie
  secret, a restart logs everyone out.
- **Proxy streaming** uses `httputil.ReverseProxy`, so request and response
  bodies are streamed without buffering and long-lived responses work. There
  is no size cap on proxied bodies (only `/__gate/verify` is capped at 4 KB).
- **WebSocket/HTTP upgrades** are not gated: the handshake is not an HTML
  navigation and bypasses the wall, but `ReverseProxy` forwards the upgrade to
  the upstream. Protect WebSocket endpoints with application authentication.
- **HTML detection uses request hints and response `Content-Type`.** Direct
  wall responses happen before contacting upstream for `GET`/`HEAD` requests
  that look like page navigations (`Accept: text/html`, or extensionless paths
  with empty/`*/*` `Accept`). Every other unauthenticated `GET`/`HEAD` response
  whose upstream `Content-Type` is `text/html` or `application/xhtml+xml` is
  replaced with the wall, so API JSON and static assets still pass through
  while HTML served at arbitrary paths or with a non-HTML `Accept` header is
  still gated. HTML served on non-GET/HEAD methods (for example `POST`) is not
  gated, and a `HEAD` request that is replaced with the wall still contacts the
  upstream to read its response headers.
- **Siteverify scope:** the gate checks `success`, `assurance >= 1`, `access`
  and sends the configured `action`; it does not separately check `hostname`
  or `sitekey` in the response. Use one site key pair per protected deployment
  and the same action for the widget and gate.
- **No TLS listener.** Run behind Caddy/Cloudflare/your ingress for HTTPS. The
  gate is not a general-purpose WAF, load balancer or session manager.
