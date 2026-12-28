# Page Gate (`verity-gate`)

`cmd/verity-gate` is a small, dependency-free reference reverse proxy that puts
a Verity verification wall in front of an existing web app's raw HTML pages.
It is for sites that cannot easily add the widget to every page: the gate sits
between the browser and the upstream app, serves a verification wall for
unverified page navigations, and proxies everything else straight through.

v3.1 also lets the gate front multiple self-hosted apps by host
(`VERITY_GATE_APPS_FILE`), protects common app login/signup/install/Quick
Connect endpoints through built-in profiles (`generic`, `jellyfin`, `gitea`),
and accepts admin-issued signed device passports for native, mobile and TV
clients (`/d/vd_.../` device URLs or `X-Verity-Device` headers). See
[Apps, device passports and native clients](#apps-device-passports-and-native-clients).

The gate is a reference implementation. Read [Security notes](#security-notes)
and [Limitations](#limitations) before exposing it to the internet.

## Architecture

```
Browser ──▶ Caddy / TLS terminator ──▶ verity-gate :8080 ──▶ app :3000
                                             │
                                             └──▶ Verity /api/v1/siteverify
```

- **HTML page requests** without a valid signed `vg_session_v3` cookie get a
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
  a wall check, except login/onboarding endpoints matched by the configured app
  profile or `protected_paths`, which require a device passport, gate cookie or
  network-window grant (see
  [Apps, device passports and native clients](#apps-device-passports-and-native-clients)).
- **`POST /__gate/verify`** receives the widget token from the wall, redeems it
  server-to-server at Verity `POST {verityUrl}/api/v1/siteverify` with the
  configured secret, action and client IP, and on success sets a short-lived
  signed `HttpOnly; SameSite=Lax` cookie. The wall then reloads the page.
- **Proxy** preserves method, path, query, headers and streams the request and
  response body through Go's `httputil.ReverseProxy`. Hop-by-hop headers are
  handled by `ReverseProxy`. The gate preserves the public `Host`, strips its
  own `vg_session_v3` cookie while forwarding all other cookies, strips any
  client-supplied `Forwarded` header, rewrites `X-Forwarded-For` and
  `X-Real-IP` to the resolved client IP, sets `X-Forwarded-Host` and
  `X-Forwarded-Proto`, strips all client-supplied `X-Verity-Gate*` headers and
  adds the signed `X-Verity-Gate` / `X-Verity-Gate-Sig` decision headers (see
  [Signed decision headers](#signed-decision-headers)).
- **Policy, trusted lists, AI robots, maze and poison frontier** extend the
  reference flow without changing these defaults. See the sections below.

```
1. GET /dashboard        (Accept: text/html, no cookie) ──▶ wall (200, no-store)
2. widget renders         ──▶ Verity challenge ──▶ token (vfy_…)
3. POST /__gate/verify    { "token": "vfy_…" }          ──▶ gate calls siteverify
4. siteverify success     ──▶ Set-Cookie: vg_session_v3=<exp>.<hmac>; Ok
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
| `VERITY_GATE_COOKIE_SECRET` | random per startup | HMAC-SHA3-512 key for `vg_session_v3` and signed decision headers, at least 32 bytes. If empty, a random key is generated at startup (all sessions and decisions are invalidated on restart). Set it explicitly to keep sessions across restarts or across replicas. |
| `VERITY_GATE_TTL_SECONDS` | `300` | Gate cookie lifetime and `Max-Age` in seconds. |
| `VERITY_GATE_ACTION` | `page` | Action passed to both the widget and siteverify. Must match the action policy/site configuration in Verity. |
| `VERITY_GATE_WIDGET_URL` | `{verityUrl}/widget.js` | Optional widget script URL override, e.g. a first-party per-install alias. |
| `VERITY_GATE_VERITY_API_BASE` | `verityUrl` | Optional widget `apiBase` override for a per-install alias. |
| `VERITY_GATE_ALLOW_LIMITED` | `false` | Accept siteverify responses with `access: "limited"`. By default only `access` omitted or `"full"` are accepted. |
| `VERITY_GATE_TRUSTED_PROXY` | `false` | Trust the right-most (last) non-empty `X-Forwarded-For` value as the client IP for siteverify, forwarded headers and upstream requests. Proxies such as Caddy append the real client IP to the right of any client-supplied chain, so the left-most values are untrusted. `TRUSTED_PROXY` is read as a fallback name. Only enable when every request reaches the gate through your proxy. When false, `X-Forwarded-For` is ignored and the TCP peer address is used. In both modes client-supplied `Forwarded` and `X-Real-IP` are stripped and `X-Forwarded-For`/`X-Real-IP` are rewritten to the resolved client IP. |
| `VERITY_GATE_MODE` | `wall` | `wall` serves the inline verification wall; `decision` (alias `forward_auth`) never serves an inline wall for normal requests and forwards each with signed decision headers. See [Decision / forward-auth mode](#decision-forward-auth-mode). |
| `VERITY_GATE_MAZE` | `false` | Generate decoy maze pages (`internal/maze`) instead of wall/403 for matching block, challenge and maze policy decisions. See [Maze pages](#maze-pages). |
| `VERITY_GATE_MAZE_ON_BLOCK` | `false` | When maze is enabled, a `block` action serves a maze page even for HTML page requests. |
| `VERITY_GATE_POLICY_FILE` | unset | Optional YAML or JSON policy file. Ordered rules, first match wins. See [Policy file](#policy-file). |
| `VERITY_GATE_TRUSTED_PATHS` | unset | Comma-separated path prefixes that bypass policy and wall (e.g. `/health,/static/`). |
| `VERITY_GATE_TRUSTED_AGENTS` | unset | Comma-separated user-agent substrings that bypass the wall only when policy allows (default or `allow`); they never override `challenge`, `block` or `maze`. |
| `VERITY_GATE_TRUSTED_IPS` | unset | Comma-separated client CIDRs (bare IPs become /32 or /128) that bypass policy and wall. Uses the resolved client IP, so read `VERITY_GATE_TRUSTED_PROXY` first. |
| `VERITY_GATE_AI_ROBOTS_FILE` | unset | Optional `ai.robots.txt`-style `User-agent` / `Allow` / `Disallow` file. Polled (mtime and size) on requests and reloaded when changed. See [AI robots list](#ai-robots-list). |
| `VERITY_GATE_ALLOWED_HOSTS` | unset | Comma-separated `Host` allowlist. Empty allows every Host. Mismatched requests get `421 Misdirected Request` before any endpoint, policy or upstream handling; upstream `421` responses are passed through raw. |
| `VERITY_GATE_FIREWALL_LOG` | unset | Optional file path. Append JSON lines `{"ip":"…","time":"RFC3339","reason":"…"}` for poison, policy block/maze/challenge denials and host mismatches, suitable for fail2ban or your own tooling. |
| `VERITY_GATE_APPS_FILE` | unset | Optional YAML or JSON multi-app file (`apps:` with `host`, `upstream`, `profile`, optional `protected_paths`). Routes by request `Host` and answers unknown hosts with `421`. When unset, the single `VERITY_GATE_UPSTREAM` is used as before. |
| `VERITY_GATE_DEVICE_SECRET` | unset | Shared secret for signed device passports (`vd_` tokens); must match Verity server `gate.device_secret`. Empty disables device passports. |
| `VERITY_GATE_DEVICE_CHECK_URL` | `{verityUrl}/api/v1/gate/device-check` | Device revocation check endpoint (`POST {"token":"…"}`, expects `{"active":true}`). Set `off` (or empty config field) to only verify the local signature. |
| `VERITY_GATE_DEVICE_CHECK_TTL_SECONDS` | `30` | Per-token (hashed) cache TTL for the device-check result; non-200/network errors fail closed for new tokens and are not cached. |
| `VERITY_GATE_NETWORK_WINDOW_SECONDS` | `0` | After a successful wall verification, remember the client IP for this many seconds and allow protected login endpoints from it without a device token (`0` disables). |

Flags: `-upstream`, `-listen`, `-verity-url`, `-site-key`, `-secret-key`,
`-cookie-secret`, `-ttl-seconds`, `-action`, `-widget-url`, `-api-base`,
`-allow-limited`, `-trusted-proxy`, `-mode`, `-maze`, `-maze-on-block`,
`-policy-file`, `-trusted-paths`, `-trusted-agents`, `-trusted-ips`,
`-ai-robots-file`, `-allowed-hosts`, `-firewall-log`, `-apps-file`,
`-device-secret`, `-device-check-url`, `-device-check-ttl-seconds`,
`-network-window-seconds`.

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
| `POST /__gate/verify` | Same-origin JSON only (`Content-Type: application/json`, body ≤ 4 KB, `{ "token": "…" }`). Cross-origin `Origin`/`Sec-Fetch-Site: cross-site` requests are rejected; no CORS headers are ever set. Returns `200 {"ok":true}` with the cookie, or generic `403 {"ok":false}`. `415` for non-JSON, `413` for oversized bodies, `405` for other methods. `421` when `VERITY_GATE_ALLOWED_HOSTS` rejects the request Host. |
| `GET /__gate/health` | `200 ok` (`text/plain`, `no-store`). |
| `/__gate/logout` | `GET` or `POST`; clears `vg_session_v3` (`Max-Age=0`). |
| `GET`/`POST /__gate/decision` | `auth_request`/`forward_auth` endpoint. Returns `204` when the session cookie is valid or policy/trusted lists allow the target request; `401` with `X-Gate-Location: <wall-url>` for an unverified page challenge; `403` for policy `block`/`maze`; `405` for other methods. Uses `X-Original-URL` / `X-Original-URI` / `X-Forwarded-Uri` and `X-Original-Method` / `X-Forwarded-Method` when present (otherwise it evaluates the page path `/`). Sets `X-Gate-Decision`. |
| `GET`/`HEAD /__gate/wall` | Explicit verification wall page used behind `X-Gate-Location` in decision mode. Accepts a same-origin relative `next` path and redirects there after successful verification (open redirects are rejected). |
| `/__gate/*` | Unknown paths return `404` and are never proxied. The poison frontier traps are intercepted before this namespace and are intentionally not listed as a public endpoint. |

### Policy file

`VERITY_GATE_POLICY_FILE` is loaded once at startup as YAML (JSON is accepted
because it is valid YAML). Its top level is either `rules: [...]` or a bare
list of rules. Rule match criteria are ANDed; rules are evaluated in order and
the **first match wins**. If no rule matches, the gate uses its default `allow`
decision, which retains the normal verification-wall behavior for unverified
HTML page requests.

```yaml
rules:
  - match:
      user_agent_contains: [GPTBot, "ClaudeBot"]   # scalar or list, case-insensitive substring
      path_prefix: /crawl                           # scalar or list, path prefix
      method: GET                                   # scalar or list; "*" matches any method
    action: maze
  - match:
      country: BR                                   # CF-IPCountry / X-Country-Code (trusted proxy only)
      cidr: [10.0.0.0/8, 203.0.113.7]              # CIDRs or bare IPs
      header:
        X-Api-Key: secret                           # exact first value; "*" only requires presence
      path_prefix: /admin
    action: block
  - path_prefix: /public                            # flat match fields are also accepted
    action: allow
  - path_prefix: /app
    action: challenge
```

Matching fields:

- `user_agent_contains`: case-insensitive substring(s) of `User-Agent`.
- `path_prefix`: prefix(es) matched against the decoded request path.
- `method`: HTTP method (case-insensitive); `*` matches any method.
- `country`: ISO country code from `CF-IPCountry` or `X-Country-Code`, matched
  case-insensitively **only when `VERITY_GATE_TRUSTED_PROXY=true`**. Without a
  trusted proxy the gate has no geo database and `country` rules never match.
- `cidr`: client IP (right-most XFF only with trusted proxy) inside any CIDR or
  bare IP. Invalid values fail startup.
- `header`: mapping of header name to exact first value (`*` means the header
  must be present), or a scalar `"Name: value"` / `"Name=value"`. Header values
  are client-controlled unless your edge strips/replaces them.

Actions:

- `allow`: explicit allow rule bypasses the wall and proxies upstream with the
  signed `allowed` decision (this also makes matching requests eligible for
  `VERITY_GATE_TRUSTED_AGENTS`). A valid session yields `verified`.
- `challenge`: require a valid session cookie. Unverified HTML pages get the
  wall; unverified non-HTML requests get a maze when `VERITY_GATE_MAZE=true`,
  otherwise the wall. A valid cookie passes with `verified`.
- `maze`: serve a maze page when `VERITY_GATE_MAZE=true`; otherwise `403`.
- `block`: `403` by default. With `VERITY_GATE_MAZE=true` a non-HTML request
  (for example an API call or script) gets a maze instead; HTML page requests
  still get `403` unless `VERITY_GATE_MAZE_ON_BLOCK=true`. An explicit
  `block`/`maze` policy action is enforced even with a session cookie.

`VERITY_GATE_TRUSTED_PATHS` and `VERITY_GATE_TRUSTED_IPS` are evaluated before
the policy and bypass both policy and wall (they are an explicit allowlist).
`VERITY_GATE_TRUSTED_AGENTS` only bypasses when the policy action is `allow`
(including the default unmatched `allow`); it never overrides `challenge`,
`block` or `maze`.

### AI robots list

`VERITY_GATE_AI_ROBOTS_FILE` accepts a simple `ai.robots.txt`-style file:

```txt
# generated ai.robots.txt
User-agent: GPTBot
User-agent: CCBot
Disallow: /

User-agent: AllowedCrawler
Allow: /
```

The file is read at startup and `os.Stat`-polled on requests; a changed mtime or
size triggers a live reload. Entries are case-insensitive user-agent
substrings (`*` matches any UA; the longest matching substring wins). A group
with a non-empty `Disallow:` produces a synthetic `block` decision; `Allow:`
produces a synthetic explicit `allow`; if a group contains both, `Disallow`
wins. Policy rules take precedence over the robots list. A missing file simply
disables the list until it appears, and deleting it clears the cached list.

### Decision / forward-auth mode

`VERITY_GATE_MODE=decision` (or its alias `forward_auth`) changes normal
request handling: the gate **never serves an inline wall, maze or 403 for
normal paths**. It forwards every non-gate request upstream and attaches the
signed decision headers below:

- valid `vg_session_v3` cookie (and policy not `block`/`maze`): `verified`
- explicit policy `allow`, trusted path/IP/agent, or default-allow non-page
  request: `allowed`
- policy `block` or an unverified page navigation that would otherwise
  challenge: `blocked`
- policy `maze` (or block/challenge that would serve a maze): `maze`

`POST /__gate/verify` still works and issues the cookie from the wall. The
`/__gate/decision` endpoint is meant for nginx `auth_request` or Caddy
`forward_auth` subrequests: pass the original URI and method in
`X-Original-URL`/`X-Original-URI`/`X-Forwarded-Uri` and
`X-Original-Method`/`X-Forwarded-Method` and forward cookies. It returns:

| Outcome | Status | Headers |
|---|---|---|
| valid cookie or policy/trusted allow | `204 No Content` | `X-Gate-Decision: verified\|allowed` |
| unverified challenge | `401 Unauthorized` | `X-Gate-Location: <scheme>://<host>/__gate/wall?next=<encoded-request-uri>`, `X-Gate-Decision: blocked` |
| policy `block`/`maze` | `403 Forbidden` | `X-Gate-Decision: blocked\|maze` |

Your edge or upstream must turn the `401` + `X-Gate-Location` into a redirect
or challenge view (for example Caddy/njs or nginx `error_page`). The explicit
`/__gate/wall` route serves the normal verification wall with a `next` target;
after `/__gate/verify` succeeds the wall navigates to the validated relative
`next` path. Decision mode assumes the **consumer** enforces the signed
decision headers; if you enable decision mode without upstream/edge
middleware, blocked decisions are forwarded with a signed `blocked`/`maze`
header rather than being refused by the gate.

### Signed decision headers

Every request forwarded upstream carries:

- `X-Verity-Gate`: one of `verified`, `allowed`, `maze`, `blocked`.
- `X-Verity-Gate-Sig`: lowercase hex HMAC-SHA3-512 (`pq.MAC`) over
  `method + "\n" + path + "\n" + decision`, keyed with
  `VERITY_GATE_COOKIE_SECRET`.

The gate strips every client-supplied header whose name begins with
`X-Verity-Gate` before setting its own. A middleware consumer can verify with
the same secret and `pq.MAC` / `pq.Equal` (constant-time compare):

```go
want := pq.MAC(secret, r.Method+"\n"+r.URL.Path+"\n"+r.Header.Get("X-Verity-Gate"))
ok := pq.Equal([]byte(r.Header.Get("X-Verity-Gate-Sig")), []byte(want))
```

Only trust these headers when the request came through the gate (bind the app
to the gate network) and the signature verifies. In wall mode, requests that
are walled, blocked or mazed are not proxied, so upstream sees only `verified`
and `allowed`; in decision mode upstream can also receive `maze`/`blocked` and
must enforce them itself or via the edge.

### Maze pages

With `VERITY_GATE_MAZE=true`, `internal/maze` generates deterministic,
stateless decoy HTML pages: absolute same-origin `<a href>` links under
randomized paths, Markov/wordlist titles and body text, minimal inline CSS and
no scripts or external assets. Each page is seeded by HMAC-SHA3-512
(`pq.Derive`/`pq.MAC`) over the gate seed, variant, Host, scheme, path and raw
query, bounded to 64 KiB by default. The same inputs produce the same page
(apart from freshly generated poison IDs); there is no shared mutable
generator state, cache or persistence. Maze responses are `Cache-Control:
no-store`, `default-src 'none'` CSP with inline styles only, and never touch
the upstream app. Poison hits serve a generic maze page with status `404`
(when maze is enabled) instead of proxying.

### Poison frontier

Wall pages and maze pages inject small invisible same-origin decoy links and
per-request poison IDs generated with the CSPRNG (`pq.Random`); nothing is
stored per request. Both a hidden path-prefix trap and a hidden query-parameter
trap are emitted. Any request that follows one is intercepted before policy,
trusted lists, endpoints or upstream proxying, logs a structured line
`POISON_HIT ip=<ip> id=<id>` to the gate's stderr (log tokens are sanitized and
truncated), and receives a generic maze/404 page. `POISON_HIT` logging is
rate-limited in memory to 30 lines per client IP per minute (a different IP
logs immediately; the generic response is still returned after the limit).
The exact trap path prefix and parameter name are intentionally not exposed as
endpoints in health or these docs; `/__gate/health` stays `ok`. A colliding
real query parameter with the trap's name is sacrificed to the frontier.

Optional `VERITY_GATE_FIREWALL_LOG` appends one JSON line per logged poison,
policy block/maze/challenge denial and host mismatch:
`{"ip":"192.0.2.1","time":"2026-01-02T15:04:05Z","reason":"poison"}`. Reasons
include `poison`, `policy_block`, `policy_maze`, `policy_challenge`,
`robots_disallow` and `host_mismatch`. Poison entries share the per-IP log
rate limit. The gate does not embed nftables, iptables or any host firewall
rule; feeding the log to fail2ban or your firewall is your operational step.

## Apps, device passports and native clients

The gate can front multiple self-hosted apps without modifying them and issue
signed device passports for native API/app clients. Configure a multi-app file
with `VERITY_GATE_APPS_FILE` (YAML or JSON):

```yaml
apps:
  - host: media.example.com
    upstream: http://127.0.0.1:8096
    profile: jellyfin       # generic | jellyfin | gitea
    protected_paths: []     # optional extra path prefixes
```

Requests are routed by `Host` to the matching upstream; unknown hosts get
`421 Misdirected Request`. `VERITY_GATE_ALLOWED_HOSTS`, if also set, must
accept the host too. Without `VERITY_GATE_APPS_FILE` the single
`VERITY_GATE_UPSTREAM` behavior is unchanged.

Device passports are manually issued from the Verity dashboard's Devices view
(the server signs with `gate.device_secret`, configured to the same string as
`VERITY_GATE_DEVICE_SECRET`) as either a `/d/<token>/` base URL for URL-mode
apps or an `X-Verity-Device: <token>` header for header-mode clients. Token
format is `vd_` + unpadded base64url JSON payload
`{"id","host","label","exp","mode"}` + `.` + unpadded base64url
HMAC-SHA3-512 of `verity-gate-device-v1:<payload-b64>` with the shared secret.
The gate checks shape, signature in constant time, `exp`, optional exact
case-insensitive host (ports stripped), presentation mode and the revocation
endpoint (`POST {"token":"…"}`, expects `{"active":true}`, cached by token hash
for `VERITY_GATE_DEVICE_CHECK_TTL_SECONDS`, failed checks deny new tokens). A
valid passport bypasses the HTML wall and lets protected login endpoints
through; the gate strips any client-supplied `X-Verity-Device` before upstream.

For URL-mode clients `/d/<token>/<rest>` strips the prefix before proxying
(upstream sees `/<rest>` or `/`), rewrites root-relative, same-app absolute and
relative upstream `Location` redirects with the prefix (for example Jellyfin's
`/` → `web/`, including when a client omits the trailing slash), and redacts the
token in gate logs. Header-mode clients send `X-Verity-Device`. Protected login/onboarding
requests without a device passport, valid gate cookie or network-window grant
return `403` JSON `{"error":{"code":"verification_required","message":"verification required"}}`
with `Cache-Control: no-store`; browser HTML navigations still get the normal
wall. Profiles protect:

- `generic`: POST `/login`, `/signin`, `/auth/login`, `/api/login`,
  `/api/auth/login`, `/session`, `/users/login`, `/user/login`,
  `/users/authenticate`, `/users/authenticatebyname`, `/users/signup`,
  `/signup`, `/register`, `/install`, `/setup` (exact or suffix,
  case-insensitive; browser/client paths like `/admin/login` match), plus
  configured `protected_paths` prefixes for any method.
- `jellyfin`: `/Users/AuthenticateByName`, `/Users/Authenticate`,
  `/Users/StartForgotPasswordProcess`, `/Users/ForgotPassword`,
  `/Users/Register`; `/QuickConnect/Initiate`, `/QuickConnect/Connect` and
  `/QuickConnect/Status` pass for polling, while `/QuickConnect/Authorize`
  (browser approval) and other `/QuickConnect/*` paths require a gate cookie
  or device passport.
- `gitea`: `/user/login`, `/user/sign_up`, `/install`, POST `/user/logout`,
  `/api/v1/users/*/tokens`, plus configured `protected_paths`.

As a browser fallback, `VERITY_GATE_NETWORK_WINDOW_SECONDS` remembers the
resolved client IP for that window after a successful wall verification on an
app host; protected login endpoints from that IP are allowed without a device
token, while HTML navigation still requires the wall cookie. The map is
in-memory, bounded and per process.

Caveats: root-relative SPA assets/API bases must live under the app's own
hostname (or use the normal browser wall, since `/d/<token>/` cannot rewrite
arbitrary HTML/JS URLs); media, WebSockets and SSE requests pass through the
proxy unchanged; revocation may lag by up to the check cache TTL; device tokens
in URL paths can appear in browser history and edge/CDN logs, so prefer header
mode where possible and redact at the edge; SSH and other non-HTTP protocols
are out of scope. Extensionless `GET` requests with no `Accept` header or
`Accept: */*` are treated as page navigations and get the wall before reaching
the upstream app; this includes `git` smart-HTTP `/info/refs` requests and
extensionless API calls from clients that omit `Accept`, so use a device
passport or an explicit non-HTML `Accept` header (for example
`Accept: application/json`).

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

- **This gate protects HTML page loads and configured login/onboarding endpoints — not arbitrary APIs.** `POST/PUT/PATCH/DELETE` requests, form submissions, JSON/GraphQL calls, static assets and WebSocket upgrades pass straight through except for the login/signup/install/Quick Connect paths protected by the app profile (or `protected_paths`), which require a device passport, network-window grant or gate cookie and otherwise return generic `403 verification_required`. Unauthenticated `GET`/`HEAD` requests are blocked only when the response is HTML. Sensitive writes and APIs still need normal authentication, CSRF protection, and Verity token verification with the [Go SDK](https://github.com/vaproh/verity/blob/main/sdk/go/verity/verity.go) middleware or a server-side `siteverify` call (see [INTEGRATIONS.md](INTEGRATIONS.md)).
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
- **Signed decisions and decision-mode endpoints.** The signature only binds
  the decision to method, path and value; it does not cover headers, query or
  body, so the upstream/edge must still apply normal authentication and
  authorization. Never expose the upstream app directly or a client can forge
  `X-Verity-Gate` without the cookie secret. Verify the signature with
  constant-time comparison before trusting a decision header. Restrict
  `/__gate/decision` to your trusted edge (or ensure the edge overwrites
  `X-Original-*` / `X-Forwarded-*` headers) so clients cannot probe policy
  decisions; it does not issue cookies, but it reveals policy outcomes.
- **Host allowlist.** `VERITY_GATE_ALLOWED_HOSTS` is a cache-poisoning guard,
  not DNS control: it rejects mismatched `Host` headers with `421` and leaves
  upstream `421` responses untouched. Caddy/Cloudflare must preserve the public
  `Host`. An empty allowlist accepts any Host.
- **Poison frontier and maze caveats.** Poison links are hidden decoys meant
  for crawlers/bots; do not rely on them as authentication, and be aware that
  edge/CDN access logs may record the trap URLs. A real site query parameter
  with the trap's parameter name is swallowed; hidden links are also present in
  wall pages served to humans. Maze pages are deterministic decoys, not real
  application pages: verified users following generated links will reach the
  upstream app or a 404 unless the policy keeps them in maze mode. Poison and
  policy rate limiting is in-memory and per process, resets on restart, and is
  not shared across replicas.
- **Policy, robots and trusted lists.** The policy file is parsed once at
  startup; changing it requires a restart. Only the AI robots file polls mtime
  and size per request (a stat syscall on every policy lookup) and reloads
  lazily. `country` rules and client CIDRs depend on `VERITY_GATE_TRUSTED_PROXY`
  and correct edge headers; without a trusted proxy `country` never matches.
  Header matches can be spoofed unless the edge strips/replaces the header.
  Trusted paths and IPs bypass policy blocks on purpose, and trusted user-agent
  substrings are spoofable (they only bypass when policy allows).
- **Firewall log privacy and fail2ban.** `VERITY_GATE_FIREWALL_LOG` writes
  plaintext client IPs and timestamps to disk; protect, rotate and retain it
  under your privacy policy. It is only an append-only hint for fail2ban or
  your own tooling; the gate embeds no nftables/iptables rules and installs no
  bans.

## Limitations

- **Reference, single-process gate.** No built-in rate limiting on the wall or
  `/__gate/verify` beyond the in-memory poison log limit, no session store, no
  admin UI, no GeoIP database, and no embedded nftables/host firewall rules.
  Put rate limiting and bans at Caddy/Cloudflare/your ingress or feed the
  optional firewall JSON log to fail2ban. With the random default cookie
  secret, a restart logs everyone out and resets poison log rate-limit buckets.
- **Compatibility profile.** This is Verity's v3 compatibility profile for
  gate/maze/deception features inspired by iocaine, Anubis and Cap, but it is
  not a drop-in replacement for them and not wire-compatible with their
  configs/APIs. It accepts only `vg_session_v3` cookies signed with
  HMAC-SHA3-512; old v2 `vg_session` / legacy HMAC cookies and signatures are
  rejected, and external verifiers expecting the legacy hash will not validate
  the new signatures. Maze content is deterministic decoy HTML, not localized pages or
  a full CMS, and does not modify `robots.txt` or `sitemap.xml`.
- **Policy and robots scope.** Policy actions are evaluated per request from
  static startup config; there is no hot reload for the policy file. The AI
  robots list matches user-agent substrings only (no per-path robots semantics
  beyond simple Allow/Disallow groups), and a missing file silently disables
  it. `block`/`maze` decisions suppress the HTML wall in decision mode instead
  of refusing the request locally, so decision mode is only safe when the
  edge/upstream enforces signed decisions.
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
  still gated. HTML served on other non-GET/HEAD methods (for example a POST
  returning HTML) is not wall-gated unless it matches a configured app-profile
  login/install endpoint or `protected_paths`, and a `HEAD` request that is
  replaced with the wall still contacts the upstream to read its response
  headers. Device passport checks apply to protected login endpoints and to
  HTML walls; they are not a replacement for the app's own authentication.
- **Siteverify scope:** the gate checks `success`, `assurance >= 1`, `access`
  and sends the configured `action`; it does not separately check `hostname`
  or `sitekey` in the response. Use one site key pair per protected deployment
  and the same action for the widget and gate.
- **No TLS listener.** Run behind Caddy/Cloudflare/your ingress for HTTPS. The
  gate is not a general-purpose WAF, load balancer or session manager.
