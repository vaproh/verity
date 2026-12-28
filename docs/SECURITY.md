# Verity Security

## Reporting a vulnerability

Open a private security advisory on GitHub (`Security → Report a vulnerability`). Do not open a public issue for vulnerabilities.

## Threats considered

| Threat | Mitigation |
|---|---|
| Challenge answer extraction | Answers live only in the server-side challenge row (`payload`); public payloads contain only what the challenge needs (for cognitive puzzles: prompts, PNG/GIF data URIs and randomized options, never target coordinates, counts, choices, angles, slider targets or ordered tile sequences). No endpoint returns secret payloads. |
| Token replay | Tokens are single-use and consumed with an atomic conditional `UPDATE`. Only one concurrent redemption can succeed. |
| Token theft / cross-site use | 384-bit random opaque tokens, stored as SHA3-512 hashes, short-lived (120 s default), bound to site, session, action and hostname. Siteverify requires the matching 512-bit site secret (stored as a SHA3-512 hash). |
| Challenge replay / concurrent verify | State machine guarded by conditional updates; a challenge issues at most one token (`UNIQUE(challenge_id)`). |
| Brute force on answers | Attempt limits enforced server-side, short expiry, rate limits, behavior signals. |
| Client-forged approval | Risk is computed from server-observed data (user agent, headers, session, behavior, optional network feeds). The browser telemetry object is an unverified claim that can only add friction when missing or implausible; it never overrides server-observed risk and cannot move a request whose server-observed score is 20 or more into the passive band. |
| Secret leakage | Secret keys are stored as SHA3-512 hashes and only returned once (creation/rotation). Admin endpoints never return hashes, secrets or challenge answers. |
| Admin CSRF | SameSite=Strict cookie plus per-session CSRF token required on every mutating request. |
| Admin brute force | Per-minute login rate limit plus IP-hash lockout (10 consecutive failures → 15 minute lockout with `Retry-After`), constant-time compare of password verifier, generic error messages, throttled `auth.login_locked` audit. |
| XSS in dashboard/widget | Shadow DOM for the widget; dashboard escapes all data (no `innerHTML` with server data); strict CSP on dashboard responses (with `'wasm-unsafe-eval'` for the sign-in challenge widget's WebAssembly PoW); only raster images accepted as uploads. |
| Malicious uploads | Content-based MIME detection, full decode, no SVG/executables, size and dimension limits, ZIP bombs bounded by entry count and decompressed byte caps, traversal/symlink/encryption rejection. |
| Spoofed client IP | `X-Forwarded-For` is only honoured when the direct peer is inside `trusted_proxies`; right-most untrusted address is used. |
| SQL injection | Prepared statements with bound parameters everywhere. |
| DoS | Per-IP verify limiting happens before any lookup or abuse-event write; rate-limited and abuse events are throttled; body limits, rate limits, bounded worker/connection limits, HTTP timeouts, PoW difficulty cap, request deadlines; verification attempts are finished on a detached context so a disconnect cannot wedge a challenge. |
| Path traversal | Asset storage keys are server-generated from random IDs and SHA3-512 digests; upload filenames are never used as paths. |

## Production safety

When `env: production` (the default), Verity refuses to start if:

- the admin password (plaintext or `VERITY_ADMIN_PASSWORD`) is missing, outside 12–200 characters, mixes fewer than two of lower case / upper case / digits / symbols, contains the admin username (case-insensitive, username at least 3 characters), or is a common/placeholder password (anything matching `change-me`, `change-this`, `use-a-long-random`, `replace-me`, `your-password`, `example-password`, `password123`, `admin123`, `qwerty`, `letmein` and similar, ignoring case and punctuation). A pre-computed `admin.password_hash` is accepted as-is;
- `base_url` is not `https://` or contains credentials;
- `trusted_proxies` contains an invalid CIDR;
- limits, timeouts, ZIP caps or retention intervals are outside their allowed ranges (so a zero value cannot silently disable protection).

Development mode (`env: development`) prints a warning and allows plain HTTP on localhost. Never expose a development instance to the internet.

## Public surface hardening

- **Health probe:** `GET /health` and `/api/v1/health` return only `{"status":"ok"}` (or `503 {"status":"error"}`); the version, time and database state are not disclosed.
- **Admin host pinning:** the optional `admin.host` setting (or `VERITY_ADMIN_HOST`) confines `/admin` and `/api/v1/admin/*` to one canonical hostname. Requests for admin pages on an alias host get a redirect to the canonical host; admin API requests on other hosts return `404`. Public endpoints keep working on aliases.
- **CORS:** the widget endpoints (`/api/v1/sites/{key}/config`, `/api/v1/challenges`, `/api/v1/challenges/{id}/verify`) reflect allowed origins without `Access-Control-Allow-Credentials` and never use cookies. `/api/v1/siteverify` is server-to-server and has no CORS preflight or CORS headers. `GET /api/v1/arena/stats` is public read-only with wildcard CORS (`Access-Control-Allow-Origin: *`), no credentials and no cookies.
- **Public Arena stats:** `GET /api/v1/arena/stats` returns only coarse 24-hour aggregate counters (challenge, token, block, agent-policy and canary-hit totals) with no site, user, session or IP identifiers, excludes the internal admin sign-in site, is cached for 30 seconds and is computed with SQL `COUNT` queries rather than returning audit rows. It reveals only approximate platform-wide activity levels; operators who consider even those totals sensitive can avoid advertising the endpoint.
- **Console assets:** `/admin/` is `no-cache` with a strict CSP (`script-src 'self' 'wasm-unsafe-eval'` so the sign-in challenge can compile `widget-pq.wasm`); its JS/CSS URLs are content-versioned (`?v=<hash>`) and cached immutably so a deploy can never mix old assets with a new console.
- **Responsible disclosure:** `/.well-known/security.txt` points to the private advisory channel and the security docs.

## Admin account protection

- **Password policy:** 12–200 characters (runes), at least two of four character classes (lower case, upper case, digits, symbols/other), must not contain the admin username (case-insensitive, when the username is ≥3 characters), and must not be a common/placeholder password. Enforced for production config plaintext passwords/env overrides and for `POST /api/v1/admin/password`; the dashboard Security form mirrors the same checks and shows server errors. Login request bodies are capped (`4 KiB`) and passwords over 200 characters are rejected as `401 invalid_credentials` before Argon2id runs. Admin passwords are stored only as Argon2id PHC strings (`$argon2id$v=19$m=65536,t=3,p=2$...`) in config or SQLite `meta`; v2 hashes are rejected at startup.
- **Lockout:** after 10 consecutive failed password attempts from the same trusted-proxy-aware client IP hash, sign-in for that IP is locked for 15 minutes. While locked, login returns `429 rate_limited` with `Retry-After`; the lock event is audited as `auth.login_locked` at most once per minute per IP so repeated attempts cannot flood the audit log. A successful sign-in resets the failure counter. The per-minute login rate limiter stays in place. State is in memory (bounded, pruned) and resets on restart.
- **Idle sessions:** admin sessions have a 12 hour absolute lifetime and a sliding 30 minute inactivity timeout. Every authenticated request refreshes the idle deadline; expired or idle sessions return `401 unauthorized` and are removed.
- **Optional Verity challenge on admin sign-in:** opt-in (disabled by default), toggled from Security → Sign-in protection. When enabled, the login form renders the real Verity widget for a hidden internal site and requires a valid `admin_login` verification token **before** the password is checked. The token is bound server-side to the internal site and action, stored hashed, single-use and consumed atomically; missing/invalid/expired/replayed/wrong-site/wrong-action tokens return `403 challenge_required` / `403 invalid_challenge` and never issue a cookie. A wrong password after a valid token still consumes that token (the next attempt needs a fresh challenge). The hidden internal site is pinned to a stricter risk policy (`thresholds: {passive_approve: 1, monitor: 2, challenge: 9, strong: 90}`, empty origins so the same-origin dashboard works) and inherits the agent-hardened profile: a first-time sign-in (new client identity) pays the ticket PoW and clears a strong interactive challenge, a verified returning browser follows the action policy (quota-limited PoW), and 90+ is blocked. The internal site is excluded from site listings, analytics totals, audit views, asset routes and normal admin site routes (`404`); only its public key is exposed via `GET /api/v1/admin/login/config` for the widget. The challenge is not a substitute for a strong password, per-IP rate limiting, lockout and TLS. The setting applies to the next sign-in.

## Tokens and cryptography

| Value | Construction | Stored as |
|---|---|---|
| Verification token | `vfy_` + 48 bytes CSPRNG (384-bit, base64url) | SHA3-512 hex |
| Public site key | `pub_` + 20 bytes CSPRNG | plaintext (not secret) |
| Secret site key | `vsk_` + 64 bytes CSPRNG (512-bit) | SHA3-512 hex |
| Session token | `ses_` + 36 bytes CSPRNG | SHA3-512 hex |
| Challenge ID | `chl_` + 16 bytes CSPRNG | plaintext |
| Asset ID | `ast_` + 16 bytes CSPRNG (uploads) | plaintext (metadata `digest` = SHA3-512 content hash) |
| Admin password | Argon2id PHC (`v=19`, m=65536 KiB, t=3, p=2, 16-byte salt, 32-byte key) | PHC string in config or `meta` table |
| Admin cookie | HMAC-SHA3-512 signed opaque session ID | in-memory session record |
| IP address | HMAC-SHA3-512 with per-installation secret | hex hash only |
| Proof of work / tickets | Argon2id memory-bound (`argon2id-memory-bound-v1`); difficulty = memory exponent 4–12 (default 8 = 16 MiB, 2 passes, 1 lane); SHAKE256 salt; decimal first-8-bytes proof; server semaphore max 4 | not stored raw; challenge/ticket rows store binding data only |
| TLS strict default | ML-KEM-1024 key exchange, ML-DSA-87 CA / ML-DSA-65 leaf, `TLS_AES_256_GCM_SHA384` via `deployments/pq-tls` OpenSSL terminator (`tls.profile: pq-strict`); Go direct pins ML-KEM-1024/ML-DSA certs but cannot pin cipher | certificates on disk/config |

All randomness comes from `crypto/rand`. Verification tokens live 120 seconds by default and are never written to logs. Raw tokens are not stored anywhere.

## Risk and privacy

- Public API endpoints set no cookies. The widget carries its opaque session token in request bodies / `X-Verity-Session`; only the dashboard uses a first-party `verity_admin` cookie. Cross-origin responses never allow credentials.
- The widget sends a bounded environment vector (timezone, languages, screen/DPR bucket, hardware hints, `webdriver`, hashed canvas/WebGL digests) plus aggregate interaction summaries. The server stores only a per-install salted keyed hash for a short window; raw values are never persisted, there are no cross-site identifiers and no third-party calls. These claims are additive risk only: they can raise friction but never lower a score or grant passive approval. There is no audio probing, font enumeration or accessibility gating.
- Raw IPs and raw user agents are not stored in the database. IPv6 addresses are grouped by /64 for hashing and rate limiting, because one client typically controls an entire /64.
- Session records store a hash of the IP, a hash of the User-Agent and counters.
- `audit_logs` keep decisions, scores, reasons and signal summaries for administrator visibility and are pruned by the retention job (default 30 days). They never contain cookies, session tokens or full headers. Non-critical audit rows are written from an in-memory queue in small batches (20 ms); admin actions and abuse events are synchronous. A hard crash can lose the last few milliseconds of queued audit rows — never tokens, rate limits or consumption state.
- Deleting a site removes its uploaded asset files from disk as well as all database rows, and the maintenance job prunes abandoned `VERIFYING` challenges.

## Secure deployment checklist

1. Run behind HTTPS (Caddy, nginx or a load balancer) or configure TLS in `verity.yaml`.
2. Set `base_url` to the public HTTPS origin.
3. Set a strong admin password via a secret manager (`VERITY_ADMIN_PASSWORD` / `VERITY_ADMIN_PASSWORD_HASH`).
4. List the reverse proxy address in `trusted_proxies` — never trust `X-Forwarded-For` from the whole internet.
5. Restrict each site with `origins`.
6. Keep `/data` on a persistent volume with restrictive permissions (sessions/keys live in SQLite; uploads live in `/data/assets`).
7. Back up `/data/verity.db` (using `sqlite3 .backup` or the built-in `verity backup` command) and `/data/assets`.
8. Monitor `rate_limited`, `risk_blocked` and `token_reuse` events in the dashboard audit log.
9. Rotate site keys from the dashboard if a secret key leaks. Old keys are revoked immediately.
10. Send `trusted_proxies` only the reverse proxy addresses; otherwise clients can spoof their IP for rate limiting and risk analysis.
11. Keep the admin password in `VERITY_ADMIN_PASSWORD` or a strong `VERITY_ADMIN_PASSWORD_HASH` Argon2id PHC string (generate with `verity hash-password`), or change it from the dashboard (stored as an Argon2id hash in the database).
12. Consider enabling **Security → Sign-in protection** so admin sign-in also requires a Verity verification challenge; sign out to test the next sign-in. Watch `auth.login_locked` and `admin.login_challenge_updated` in the audit log. A CAPTCHA is a cost-raiser, not a bot-proof gate: determined attackers can solve image/text challenges with OCR or vision models, so keep the password strong and rate limits/lockout in place. For higher assurance put `/admin/` and `/api/v1/admin/*` behind Cloudflare Access, mTLS or a VPN; ECC-based hardware/passkey flows are excluded in v3 — the post-quantum [`examples/step-up`](https://github.com/vaproh/verity/tree/main/examples/step-up) uses a one-time code plus ML-DSA-65 token instead.
13. Set `admin.host` (or `VERITY_ADMIN_HOST`) to the hostname that should serve the console when the instance is reachable on multiple names; the other names redirect admin pages and hide the admin API.
14. Leave `health` responses as the minimal `{"status":"ok"}`; monitor the binary version through your deployment tooling instead of a public endpoint.

## Out of scope

- Multi-admin accounts, SSO, RBAC.
- Multi-region / replicated SQLite.
- Third-party reputation lookups that phone home by default.
- Malware scanning of uploaded images beyond content validation and full decode.
- Protection against an attacker who controls the victim's browser or network.

## Post-quantum cryptography and policy rules (v3)

All first-party cryptography goes through `internal/pq`: SHA3-512 hashes,
ETags and manifests; HMAC-SHA3-512 MACs, cookies and versioned key derivation;
SHAKE256 salts; Argon2id PHC admin passwords; and memory-bound Argon2id proof
of work (`argon2id-memory-bound-v1`) with lazy `widget-pq.wasm`, a 4-way
server verification semaphore and a localized error (never a legacy fallback)
when WebAssembly is unavailable. v3 has no legacy hash, password KDF or ECC/RSA
primitive in first-party code. Boundaries are in [PQC.md](PQC.md): external toolchains (`go.sum`, Git/OCI digests, GitHub/CDN infrastructure, Go linked standard library code paths) remain; the strict `pq-strict` TLS profile uses ML-KEM-1024, ML-DSA and `TLS_AES_256_GCM_SHA384` via `deployments/pq-tls`, while `tls.profile: compat` is an explicit **non-quantum-safe** opt-in for mainstream browsers, CDNs and GitHub Pages. The breaking v2→v3 cutover and rollback are in [MIGRATION_V3.md](MIGRATION_V3.md).

Per-site `policies` rules (`internal/policy`, [POLICY_RULES.md](POLICY_RULES.md))
add ordered first-match allow/challenge/block/flag/harder/limited/maze/weigh
actions with a small CEL-like expression language, shared lists, weighted
rules and presets (`balanced`, `strict`, `privacy`, `permissive`). Rules are
validated before save; preview/evaluate endpoints are authenticated read-only
and never drive enforcement. The risk block band always wins before policy
evaluation; client-supplied risk or unvalidated drafts can never bypass live
gating. Operator platform features (scoped admin API keys, webhooks, exports,
accounts, form proxy, edge tokens/MCP) are documented in [PLATFORM.md](PLATFORM.md).

## Threats considered (agent-hardened profile)

Verity's production agent-hardened profile treats automated agents as the
default threat, including real browser agents that can solve CAPTCHAs, stealth
browsers (Camoufox/Camoucat/Camouwolf, patched Chromium/Firefox, humanised
input) and proxy-rotated farms.
No CAPTCHA can prove a human: the goal is to make abuse expensive, cap its
throughput, and narrow what a token can do.

Active by default in production (`env: production`) on all sites:

- **Pre-challenge ticket PoW** for new/untrusted clients, suspicious
  fingerprints and `under_attack` sites. Client identities (`vcid_…`) are
  server-signed opaque tokens; creating a new one consumes IP, /24-/64-prefix
  and site budgets.
- **Action policy** floors assurance (`pow` default for verified returning
  clients within a small per-client cheap-token quota of 3/min and 10/hour;
  first visits, the quota step-up and any `interactive`/`strong` floor require
  a visual strong challenge, and passive approval is off), shortens token
  TTLs, optionally binds a token to the client IP (`exact` or subnet /24-ish
  /64), and enforces per-action mint quotas (minute, hour, day) plus prefix
  budgets in SQLite.
- **Datacenter/hosting reputation** from embedded offline CIDR feeds
  (`internal/netrep`): hosting IPs are raised to the strong band (with an
  explained `network.hosting` signal) and combined with `webdriver` are
  blocked. Tor exits and proxy ranges raise network reputation. No external
  DNS or network lookup happens on the request path.
- **Automatic traffic modes** per site: `normal → guarded → under_attack`
  driven by measured abuse (rate limits, budget denials, admin canary hits)
  with a persisted five-minute cool-down, plus admin manual override (survives
  restarts) and a `block_new` freeze. `traffic.auto_escalate: false` disables
  automatic escalation per site. Transitions are audited
  (`traffic.mode_changed`).
- **Crawler/agent policy**: generated UA catalogue plus embedded verified
  crawler IP ranges. Balanced preset: AI-training crawlers blocked; verified
  AI search and search engines get short-lived `limited` tokens with
  per-minute/day quotas; unverified or spoofed crawlers are challenged with
  proof of work; human browsers are untouched.
- **Privacy-friendly fingerprints**: the widget sends a small environment
  vector; the server stores only a salted, keyed hash and never raw values or
  cross-site identifiers. `webdriver`/headless signals are additive only —
  they raise friction, never lower risk or grant passive approval.
- **Integrity markers (canaries)**: randomized `vc_…` links served under
  `/c/{token}`. The endpoint is rate-limited per IP, per-marker processing is
  throttled (5 hits/minute/IP), and a processed hit records
  `integrity.canary_hit`, counts three abuse events and can escalate the
  traffic mode. It always returns a generic 404.
- **Public documentation markers**: repository files may contain harmless
  public marker links (`vc_pub_…`) with legacy-looking verifier keys. These
  are not real credentials and need no admin registration or server-side
  state. Detection only fires when an agent actually follows one: the hit is
  audited as `integrity.public_marker_hit` (at most five rows per minute per
  IP hash) against the first non-internal site when one exists, and always
  returns the same generic 404. Because their tokens are public, they **do
  not** auto-escalate traffic modes; otherwise anyone could force
  `under_attack` at will. Anyone who reads the source or docs can recognize
  them, so they catch automated repo-scraping agents that act on
  documentation rather than passive readers. The token string is the
  version: rotating a decoy means shipping a new `vc_pub_…` constant and
  updating the documentation URLs.
- **Solver-farm resistance**: single-use short-lived action-scoped tokens,
  optional action/IP binding enforced on `siteverify`, persistent budgets by
  IP / prefix / action / site, and audit visibility. Verified checks are
  atomic and answers never leave the server.

### Browser evidence and first-visit tier

Production challenge creation for non-policy callers requires a browser report
and privacy fingerprint. Requests without that JSON shape get
`403 browser_required`. This is a friction and schema check, not a proof of
humans: a script can forge the fields. The enforced layers are server-side.
Client identities are signed, scoped per site and tracked as unknown → `new`
(after a consumed ticket) → `verified` (only after solving a bound challenge
of assurance ≥ 2 with the matching `client_id`). A new identity solves a
single-use ticket PoW and then a strong challenge (the default `strong_order`
leads with procedural `cognitive` puzzles and falls back to `image`/`text`;
mixed image sites use unlabeled odd-one-out) on first use. Verified returning
clients get the site's action policy (`pow` default) only within a small
per-client cheap-token quota (3/min, 10/hour); past it they must clear another
strong visual challenge, so an agent cannot amortize one vision solve across
many tokens or clone verified IDs. Agent policy `allow`/`limited` tokens
require a verified match, honor the action assurance floor (above 1 falls back
to a strong challenge), TTL and remote-IP binding, require a ticket during
`under_attack`, and are throttled per crawler. `block` rules take precedence;
`challenge` rules require a ticket, with scripted classes escalated to the
strong visual challenge. Interactivity still cannot stop a vision-capable
browser agent or human solver. Those are bounded by token economics, budgets
and backend assurance.

### Open source and white-label

The repository is public: assume an attacker reads every line. Security does
not depend on secrecy of the algorithm; it depends on per-install secrets
(ticket/client/canary signatures, IP/fingerprint salts), server-side budgets,
traffic modes, and operational controls. Runtime branding is configurable:
disable `widget.branding` and set `widget.logo` (or host a custom build) so a
deployment can present a neutral custom verification wall without advertising
its backend. Public responses omit vendor/version strings, the health endpoint
returns only status, and endpoints use neutral names (`challenges`,
`tickets`, `integrity`, `traffic`). Obscurity only slows commodity scanners; a
dedicated attacker who reads the source and probes behaviour is contained by
economics and policy, not by hiding the code.

### Per-install alias and derived keys

The `/v/<alias>/...` route prefix and widget `storage_tag` are derived from the per-install `server_secret` stored in SQLite `meta` (not an external KMS). They are deterministic identifiers, not secrets: the alias appears in script URLs and public API paths, while the master secret stays only in the database on the server. Derivation uses HMAC-SHA3-512 with versioned domain-separated labels (`verity/v3/<label>`, including `ip-hash/v1`, `fingerprint/v1`, `client-id/v1`, `ticket/v1`, `remoteip-bind/v1`, `route-alias/v1`, `storage/v1`) from the 64-byte `server_secret` (`crypto_version=3`). The alias is an obscurity and namespacing convenience for white-label embeds, never an access-control boundary; root routes remain available for compatibility, and all protection still comes from per-install keyed signatures, hashes, budgets, rate limits and tokens. Back up and protect the database file accordingly; anyone who obtains `server_secret` can reproduce the derived values and signatures.

### Limits

- A real browser driven by a competent automation stack, or a human solving
  one token, can pass a single challenge. Isolated trials against production
  hardening blocked HTTP-only scripts (`browser_required`). A multimodal agent
  driving real Chromium passed a static image challenge in ~70–120 s, while
  cognitive puzzles with two-step chains slowed a generic vision agent to
  20–111 s per cycle and minutes for one token. Tailored CV scripts can still
  solve `rotate_match` and `slider_fit` in seconds, and a dedicated script can
  decode the one-shot GIF frames of `sequence_recall`. Human baseline error
  rates across cognitive families are not yet measured (see
  `docs/ATTACK_LAB.md`). High-value actions should still require account
  authentication, business rate limits and a post-quantum step-up (one-time
  code + ML-DSA-65 token; see `examples/step-up`). ECC-based passkey flows are
  excluded in v3. Use SDK `WithRequireAssurance` / `RequireAssurance` /
  `allow_limited=false` so `limited` or low-assurance tokens cannot perform
  writes.
- Residential/mobile proxies defeat datacenter feeds; subnet/ASN/site budgets,
  tickets and canaries carry that tier.
- Simple image/text CAPTCHAs are solvable by OCR/LLM solvers; treat them as
  cost raisers only. Cognitive puzzles raise the number of screenshot/reason/act
  cycles but are not a proof of humanity: generic vision agents still solve
  them slowly, tailored CV solvers can solve the geometric `rotate_match` /
  `slider_fit` families, a dedicated script can decode the `sequence_recall`
  GIF frames, and human baseline error rates are unmeasured. Proof of work and
  mint quotas are the primary toll.
- Automatic traffic escalation state is per process with a 5-minute cool-down;
  manual overrides and mode transitions persist in SQLite and reload after
  restart.
- Canary links only detect parties that actually follow/use them; they cannot
  detect a passive reader of a public repository.


## Cognitive puzzles, chains and app devices (v3.1)

- **Vision-agent economics, not bot-proofing:** cognitive puzzles are procedural raster challenges with server-only answers; they target localization/counting/topology/orientation/temporal sequence memory and are chained (two independent puzzles) under strong/risky conditions. A determined vision-capable browser agent can still solve individual instances; the goal is more reasoning cycles and cost per token, bounded by budgets, traffic modes and short token TTLs. Tailored CV scripts can solve `rotate_match` and `slider_fit` (geometric families) once adapted, while generic agents are much slower; human baseline error rates per family are unmeasured. Do not put a cognitive puzzle as the only recovery path for accessibility-critical flows; keep the audio/text alternative and measure human false positives before raising difficulty.
- **Sequence recall (v3.2.1):** `sequence_recall` presents a one-shot animated 420×300 GIF (`LoopCount:-1`, no comments/metadata) of 3×3 dark tiles lighting 3–4 tiles (4–5 on the second step of a 2-step chain) in random order, then unlocks a 3×3 tappable overlay after the public `duration_ms`. The ordered row-major tile sequence is server-only and never appears in the public payload; the widget autoplays the GIF, records ordered numbered pins, ignores repeats/extras, provides Clear and Replay (restart GIF and clear pins), preserves clicks across a failed verify, works by keyboard and is localized in six locales. The essential GIF animation still plays under reduced motion. Residual limit: a dedicated script can fetch and decode the GIF frames to recover the order — this family raises multimodal temporal reasoning cost, it is not a proof of humanity.
- **No answer leakage:** public payloads contain prompts and PNG/GIF data URIs only; coordinates, target counts, rotation angles, choices, slider targets and ordered tile sequences never appear in HTML/DOM IDs/URLs. Puzzle generation uses crypto randomness; images are rasterized server-side and the sequence GIF omits comments/metadata and loop extensions.
- **Device passports are capabilities, not app login:** a passport only lets a client reach the app's own login/API; the app still authenticates credentials. The token is shown once per active device in the admin console (which is Verity-protected), stored in the admin-only database, signed with HMAC-SHA3-512 under `gate.device_secret` (32–512 non-whitespace chars, not a placeholder; configured via `gate.device_secret` / `VERITY_GATE_DEVICE_SECRET`), bound to host/mode/expiry and revocable. Treat the credential like a password: HTTPS only, redact `/d/<token>/` in gate logs, rotate `gate.device_secret` to invalidate all devices. `siteverify` and app sessions are never exposed to the token automatically.
- **Gate check hardening:** `/api/v1/gate/device-check` takes no cookies, sends no CORS headers, returns only a boolean and is not useful without a valid signed token; invalid/tampered tokens short-circuit before any DB lookup. The gate caches active results for a short TTL and fails closed on check errors; remote revocation is bounded by that TTL.
- **Native app login protection:** `verity-gate` covers login/signup/install endpoints per profile; network-window grants are opt-in (`VERITY_GATE_NETWORK_WINDOW_SECONDS`), time-boxed, IP-bound and only authorize login attempts, never HTML wall bypass or existing sessions. Quick Connect polling is open by protocol, while browser authorization requires the gate cookie. Without device passport/window/cookie, protected login requests return generic `verification_required`.
