# Verity Architecture

Verity is a single Go binary with three independently usable parts:

1. **verity-core** (`internal/engine`, `internal/providers`, `internal/risk`, `internal/token`) handles the verification lifecycle, challenge providers, risk scoring and token issuing. It has no dependency on HTTP handlers, HTML, CSS or SQLite.
2. **verity-server** (`internal/api`, `internal/storage`, `internal/assets`, `cmd/verity`) provides the JSON API, SQLite persistence, admin surface and asset storage.
3. **verity-widget** (`web/widget`) is the standalone TypeScript browser widget, isolated in a Shadow DOM. It only knows the public HTTP API. In its default `checkbox` verification mode it first fetches the public site config, shows an "I'm not a bot" checkbox and sends no challenge request until the visitor clicks it. Interactive challenges (image, text, arithmetic, audio, cognitive puzzles with all eight interaction kinds and chained steps) and proof of work then open in an accessible modal popup (`role="dialog"`, `aria-modal="true"`), with a close button or Escape returning to the idle checkbox. Passing `inline` (site config `widget.verification_mode` or render option `verificationMode`) restores the auto-start inline panel.

Everything is embedded into the binary: widget, dashboard, database migrations, built-in image packs, audio samples and Go fonts. Node.js is only needed for development.

## Request flow

```
Browser widget ──POST /challenges──▶ API ─▶ Engine ─▶ rate limit ─▶ session ─▶ risk collectors ─▶ risk engine
                                                   │                                              │
                                                   │                         action by score band ┘
                                                   ▼
                              passive token ◀── band ──▶ provider.Create() ──▶ challenge row (CREATED → ISSUED)
                                                   │
Browser widget ──POST /challenges/{id}/verify──▶ Engine ──▶ atomic BEGIN verify (ISSUED|FAILED → VERIFYING)
                                                   │            ├─ wrong: FAILED or EXHAUSTED
                                                   │            └─ right: VERIFIED + verification token (same tx)
Your backend ──POST /siteverify──▶ Engine ──▶ atomic single-use token consumption (site-bound, action-bound)
```

## Risk bands and actions

| Score | Band | Action |
|---|---|---|
| 0–19 | passive | issue a verification token after server-side assessment, no interaction |
| 20–39 | monitor | silent proof-of-work solved in a Web Worker |
| 40–69 | challenge | random interactive challenge from `interactive_order` |
| 70–89 | strong | random stronger challenge from `strong_order` |
| 90–100 | block | reject with `429 risk_blocked` |

The image provider asks the engine's `AssetSource` for categories and tiles filtered by `challenge.image.packs` (when non-empty) as well as `challenge.image.categories`, so a site can draw only from selected asset packs (built-in packs or uploaded/imported packs such as `photos-cc0`). Pack names are validated on save against the packs available to the site (`Store.AssetPacks`).

Each site can also set `challenge.force_challenge` to always require a specific provider (`image`, `text`, `arithmetic`, `audio`, `cognitive`, `pow`) or `auto` (any interactive challenge). When set, passive approval and the silent monitor flow are skipped for non-blocked requests, while the risk score, band and decision log are still computed and stored as usual; block-band requests remain blocked. The `challenge.issued` audit entry records `force_challenge` when the override changed the decision.

Scores are sums of deterministic rule contributions (`points × confidence × weight`). Every signal records name, category, value, confidence, availability, disposition (`normal`, `suspicious`, `confirmed_abuse`, `unknown`) and explanation. Unavailable signals contribute zero; missing evidence never increases risk by itself. Rules live in `internal/risk/policies`; collectors live in `internal/risk/collectors`.

The user-agent collector parses the User-Agent server-side only: mainstream browsers, OS and mobile/Chromium flags are detected directly (with `mssola/useragent` as fallback), HTTP libraries and CLI clients are matched from a token list, automation markers (headless Chrome, Puppeteer, Playwright, Selenium, WebDriver, Cypress, HtmlUnit, jsdom, …) are matched from a short list, and known crawlers/bots — including AI crawlers such as GPTBot, ClaudeBot, PerplexityBot, CCBot, Bytespider, Amazonbot and Meta-ExternalAgent — are matched from ~380 lowercase literal tokens generated from the MIT-licensed `crawler-user-agents` dataset (`scripts/gen-crawlers.mjs` → `internal/risk/collectors/useragent/crawlers_gen.go`). The token sets are bucketed by first byte and scanned in one pass (~11 µs for a clean browser UA on the reference host). Client-side browser reports are never used for classification and can only add risk.

Client telemetry (`browser` object) is a claim, never proof: it can only be one low-weight signal and can never directly approve a request. The server never accepts a client-supplied score.

## Challenge lifecycle

`CREATED → ISSUED → VERIFYING → VERIFIED | FAILED`, with `FAILED → VERIFYING` while attempts remain, `FAILED → EXHAUSTED` when attempts run out, and `ISSUED | FAILED → EXPIRED` on timeout. Transitions are guarded by conditional SQL `UPDATE ... WHERE state = ?`, so concurrent verifies cannot both win.

Once `BeginChallengeVerify` commits, the rest of verification runs on a detached context (up to 10 s) so a client disconnect cannot lose the claimed attempt; if the process still fails mid-verification, a deferred `AbortChallengeVerify` moves the row to `FAILED`/`EXHAUSTED`, and a `VERIFYING` row older than 30 s is treated as abandoned and released on the next verify attempt. The cleanup job also removes abandoned `VERIFYING` rows.

## Providers

| Provider | Type | Answer | Notes |
|---|---|---|---|
| Proof of work | `pow` | decimal proof | Memory-bound Argon2id (`argon2id-memory-bound-v1`), bound to `verity-pow-v3:<challenge>:<session>:<expires_at>` with binding `<challenge>:<session>`, SHAKE256 salt, 2 passes, difficulty = memory exponent 4–12 (default 8, +1 strong); solved in a Web Worker through lazy `widget-pq.wasm`; server verifier semaphore max 4; no fallback when WebAssembly is unavailable |
| Arithmetic | `arithmetic` | integer | add/sub/mul, configurable difficulty, keyboard input |
| Image selection | `image` | tile ids | modes `select_category`, `odd_one_out`, `pairs` over built-in and per-site assets (154 original PNG illustrations + uploads) |
| Text recognition | `text` | string | PNG rendered server-side with embedded Go fonts, noise and lines; never exposes the code in the payload |
| Audio | `audio` | digits | concatenated embedded TTS digit samples with noise; no runtime TTS dependency |
| Cognitive puzzles | `cognitive` | normalized points / count / choice / angle / slider x / ordered tile sequence | eight randomized procedural families (`hidden_clicks`, `path_trace`, `rotate_match`, `click_order`, `dot_count`, `block_fit`, `slider_fit`, `sequence_recall`; raster PNGs plus a one-shot animated GIF for sequence recall), server-only answers, optional 1–2 step chains; see [Cognitive puzzles and app device passports](#cognitive-puzzles-and-app-device-passports-v31) |

Providers implement one interface:

```go
type Provider interface {
    Type() string
    Create(ctx context.Context, in CreateInput) (*CreateResult, error)
    Verify(ctx context.Context, in VerifyInput) (VerifyResult, error)
}
```

`Create` returns a public payload and a secret payload. Only the public payload is ever sent to the browser. The orchestrator owns expiry, attempt limits, state transitions and token issuance.

## Storage

SQLite (pure-Go `modernc.org/sqlite`, WAL, foreign keys, busy timeout, bounded connections). Tables: `sites`, `site_keys`, `site_configs`, `challenges`, `verification_tokens`, `assets`, `sessions`, `rate_limits`, `audit_logs`, plus hardening/platform tables (`tickets_used`, `usage_counters`, `site_traffic`, `integrity_markers`, `admin_api_keys`, `webhooks`, `share_links`, `accounts`, `form_destinations`, `gate_devices`) and `schema_migrations` / `meta`. Image bytes live on the filesystem (`<data>/assets/uploads/...`); built-in packs are embedded and read-only. Migrations are embedded SQL files applied in order inside a transaction.

## Security model (summary)

- Verification tokens: `vfy_` + 48 random bytes (384-bit, base64url), stored only as SHA3-512 hashes, 120 s lifetime, bound to site, session, action and hostname, consumed with one atomic conditional `UPDATE`. Secret site keys (`vsk_`) are 64 random bytes (512-bit) stored as SHA3-512 hashes and shown once at creation/rotation. Widget session tokens are 36-byte random values stored hashed with SHA3-512.
- Admin authentication uses an Argon2id PHC password hash (`$argon2id$v=19$m=65536,t=3,p=2$...`), an in-memory session store and a per-session CSRF token; cookies are HMAC-SHA3-512 authenticated.
- All first-party cryptography lives in `internal/pq`: SHA3-512 hashing/ETags/manifests, HMAC-SHA3-512 MACs and `verity/v3/<label>` key derivation from a 64-byte install secret, SHAKE256 salts, Argon2id passwords and memory-bound Argon2id PoW, ML-DSA PKI, ML-KEM-1024 strict TLS. See [PQC.md](PQC.md) and [POLICY_RULES.md](POLICY_RULES.md) for the policy engine and the first-party vs external-toolchain boundaries.
- Client IPs come from `RemoteAddr` unless the peer is inside a configured trusted-proxy CIDR. IPs are stored only as HMAC-SHA3-512 hashes with a per-installation secret.
- Uploads are validated by content sniffing and full decode; ZIP imports are bounded and reject traversal; asset content digests are SHA3-512 (`digest` column).

See [SECURITY.md](SECURITY.md) for the full model and operational guidance, [PQC.md](PQC.md) for v3 cryptography, [MIGRATION_V3.md](MIGRATION_V3.md) for the breaking cutover, and [PLATFORM.md](PLATFORM.md) for operator APIs (scoped keys, webhooks, exports, accounts, form proxy, edge tokens/MCP).

## Performance and write path

Design choices that keep the hot path small: single process, no ORM, no external cache, in-memory rate limiting, indexed SQLite queries, embedded immutable assets and a pure-Go binary. `docs/PERFORMANCE.md` records measured numbers and how to reproduce them.

The hot path uses three write patterns:

1. **Create (passive or interactive)** — one transaction (`CreatePassiveVerification` or `CreateIssuedChallenge`) inserts the new session if any, the challenge, its lifecycle state, the token (passive), session counters and the per-request audit rows.
2. **Verify** — `BeginChallengeVerify` atomically claims the attempt, then `CompleteChallengeVerify` or `FailChallengeVerify` finishes it (and inserts a token on success) in one transaction.
3. **Redeem (`siteverify`)** — `ConsumeToken` is a single conditional `UPDATE`.

Non-critical audit rows (risk decisions, challenge events, token events) are queued and written by a background goroutine in batches (up to 128 rows or every 20 ms) off the request path. If the queue is full the write happens synchronously instead of dropping data. Admin audit entries and rate-limit/abuse events are written synchronously. `Engine.Close` drains the queue during graceful shutdown.

## Policy rules and platform extensions (v3)

Per-site configuration includes a `policies` document evaluated by
`internal/policy` (ordered first-match rules; actions `allow`, `challenge`,
`block`, `flag`, `harder`, `limited`, `maze`, `weigh`; expression fields
`req.*`, string methods, `cidr(...)` and `in_list(...)`; shared lists, weights
and presets `balanced`/`strict`/`privacy`/`permissive`). The risk block band
still wins before policy evaluation. Admin preview endpoints
(`POST /api/v1/admin/sites/{id}/policies/evaluate`,
`GET /api/v1/admin/policies/presets`) are read-only. Full reference:
[POLICY_RULES.md](POLICY_RULES.md). Operator platform features (scoped `vak_`
admin API keys, webhooks, share links/exports, accounts, form proxy, ML-DSA-65
edge tokens, `verity-mcp`, health probes) are documented in
[PLATFORM.md](PLATFORM.md). v3 crypto details live in [PQC.md](PQC.md).

## Known limitations

- Single replica only. SQLite and filesystem assets are not replicated; network filesystems are not supported.
- No email, multi-user admin accounts or RBAC: one administrator credential.
- Built-in images are original vector illustrations generated by this project; they are not photographs.
- Audio uses pre-generated eSpeak NG voice samples (en, hi, es, fr, de, pt); it is an accessibility alternative, not a high-security challenge.
- Network reputation is an optional static feed; no third-party reputation API is required or called.

## Agent-hardened layer (v2)

Added components and flow when `env: production`:

1. **Gate** (`internal/engine/hardening.go`): after origin/rate checks, known
   crawlers/agents are classified (`internal/netrep`: embedded crawler table
   with `ai_search`, `ai_training`, `search_engine`, `ai_crawler_other` plus
   verified CIDR ranges for Googlebot/Bingbot/OpenAI/Perplexity; local UA
   table adds browser-automation and HTTP-library classes). Matched agents
   bypass the browser ticket gate and go through `agent_policy` after risk
   evaluation (risk block band still wins; then agent block/limited/allow/
   challenge; then action assurance floor; then challenge/band selection).
2. **Tickets and identity**: browser clients without a valid signed
   `vcid_…` client id, with a suspicious fingerprint, or during
   `under_attack` receive a signed `vt_…` ticket (`tickets_used` table, single
   use, 120 s). New client ids charge persistent `usage_counters` for IP,
   /24 or /64 prefix, and site-day budgets.
3. **Budgets**: `usage_counters` (SQLite UPSERT … RETURNING) backs per-action
   mint quotas, prefix quotas and agent limited quotas. Minute-window request
   limits remain in the in-memory limiter; counters are pruned with cleanup.
4. **Action policy**: per-action assurance (`any/pow/interactive/strong`; default `pow` for returning clients),
   TTL cap, optional remote-IP binding (HMAC of exact IP or /24-/64 prefix),
   and quotas. Guarantees are written into `verification_tokens` and
   `siteverify` enforces expected `action` and IP binding.
5. **Traffic modes**: per-site `site_traffic` row plus in-memory tracker.
   Abuse events escalate `normal → guarded → under_attack` from configurable
   thresholds with a 5-minute cool-down; admin `PUT …/traffic` pins/releases a
   manual mode; `block_new` rejects challenge creation.
6. **Integrity markers**: `integrity_markers` rows (`vc_…` tokens, kinds
   `field|link|marker`). `GET /c/{token}` records hits through the engine,
   feeds abuse counters and returns a generic 404. The admin API/UI exposes
   list/create/delete.
7. **Fingerprints**: the widget posts a bounded environment vector; the engine
   derives a keyed hash for audit/explanation and uses only `webdriver`,
   headless platform and hosting signals as additive friction.
8. **Storage**: migration `0003_hardening.sql` adds token metadata columns,
   `usage_counters`, `tickets_used`, `site_traffic`, `integrity_markers`.
9. **SDKs**: Go/Python/Rust middlewares send the configured `action`, parse
   `assurance`/`access`/`agent`, and can require a minimum assurance or reject
   limited tokens.

Public endpoints stay neutral (`/api/v1/challenges`, `/api/v1/siteverify`,
`/c/{token}`); the widget supports `widget.branding=false` and custom
`widget.logo` for white-label deployments.

## Per-install seed derivation and route alias

`internal/installseed` wraps the per-installation master secret stored in SQLite `meta` (`server_secret`; 64 random bytes generated on first v3 start, `crypto_version=3`) and derives domain-separated subkeys with `HMAC-SHA3-512(master, "verity/v3/" + label)`. Derivation is deterministic and stable across restarts, not a CSPRNG: unpredictable values (tokens, IDs, keys) still come from `crypto/rand`. Labels are versioned (`v1`) so a construction can be rotated by adding a new label. See [PQC.md](PQC.md) and [MIGRATION_V3.md](MIGRATION_V3.md).

The engine uses purpose-separated subkeys instead of the raw master for IP hashing (`ip-hash/v1`), fingerprint hashing (`fingerprint/v1`), client-id signatures (`client-id/v1`), ticket signatures (`ticket/v1`) and remote-IP binding (`remoteip-bind/v1`); wire formats and the `server_secret` storage key are unchanged. From the same seed it derives a 12-character lowercase base32 `InstallAlias()` (`route-alias/v1`) and an 8-character `StorageTag()` (`storage/v1`).

All public routes are registered both at their original root paths and under `/v/<alias>/...` (widget JS/CSS, config, arena stats, challenges, verify, siteverify, assets, canary, health, security.txt). Admin routes stay at the root only. The public `GET /api/v1/arena/stats` endpoint exposes coarse 24-hour aggregate counters (challenges created/verified, tokens verified, blocked, agents blocked/limited, integrity hits) with no per-site or visitor detail and excludes the internal admin sign-in site; the showcase Arena fetches it when an endpoint is configured and otherwise keeps its sample table. Public site config includes `storage_tag`; the widget namespaces its client-id `localStorage` key as `<storage_tag>.client.<sitekey>` and, when `apiBase` is not supplied, infers `/v/<alias>` from a script loaded at `/v/<alias>/widget.js`. Root `/widget.js` keeps using the page origin.

### Review-hardening details

- Client state is stored per `(site_id, client_hash)` and only moves
  forward (unknown → `new` on ticket use → `verified` on a successful bound
  verification of assurance ≥ 2); tickets never downgrade a verified client.
- Challenges store their bound `client_hash` and computed `assurance`;
  `siteverify` reports the assurance recorded at verification time (`3` for
  strong challenges, `1` for policy/PoW tokens, `2` interactive).
- Traffic modes reload persisted manual overrides before recording abuse,
  respect `traffic.auto_escalate`, persist cool-down transitions and are
  reported from the engine to the admin API.
- Integrity markers are rate-limited per IP and per marker/IP; public repo
  markers record audit rows but do not escalate traffic modes.
- Agent summary outcomes are aggregated in SQL from audit events; challenge
  decisions are audited as `agent.policy_decision` as well as allow/limited.


## Cognitive puzzles and app device passports (v3.1)

### Vision-agent-resistant strong challenges

The `cognitive` provider (`internal/providers/cognitive`) generates fresh raster puzzles per challenge instead of picking from a fixed image corpus. Eight families target fine-grained localization, counting, topology, ordering, pattern reasoning, interactive orientation, slider fitting and temporal sequence memory:

- `hidden_clicks` — click every **fully visible** eye on overlapping stylized cat faces (targets hidden by later faces are not counted; prompt asks for fully visible eyes).
- `path_trace` — follow one named-color Bézier path through crossings and click its endpoint.
- `rotate_match` — rotate a pre-rotated asymmetric tile with a slider until it matches the upright reference.
- `click_order` — click scattered matching shapes in smallest-to-largest (or reverse) order; decoys and layout/color/size vary every time.
- `dot_count` — count visible target color+shape among decoys and opaque foreground occluders that completely hide some targets; target color/shape/count vary each instance.
- `block_fit` — choose the tile that completes a 3×3 shape/color pattern matrix from four randomized tile options; matrix rule, palette and missing cell vary.
- `slider_fit` — slide a transparent puzzle piece horizontally into the matching gap among decoy gaps over a noisy mosaic background; target gap x is server-only.
- `sequence_recall` — watch a one-shot animated 420×300 GIF (`LoopCount:-1`, no comments/metadata) light 3–4 tiles in a random order on a 3×3 grid over camouflage/noise (4–5 tiles on step 1 of a 2-step chain), then click the tiles back in the same order. Public step fields are `family`, `kind:"sequence"`, `prompt`, GIF `image` data URI, `width`/`height`, `grid_rows`/`grid_cols`, `sequence_length` and `duration_ms`; the ordered row-major tile indices stay in the server-only `sequence` secret. The widget autoplays the GIF, keeps the overlay grid locked until `duration_ms`, records ordered numbered pins, ignores repeated/extra taps, offers Clear and Replay (restart GIF and clear pins), preserves picks across a failed verify, is keyboard accessible and localized in six locales; the essential GIF animation still plays under reduced motion.

All eight are generated fresh from crypto randomness (no fixed answer corpus), and mixed-family 1–2 step chains are supported. Backgrounds and scenes use procedural camouflage (mosaic patches, stripes, dots, speckle). `rotate_match` renders its reference at a different raster scale with an independent noisy background, so raw pixel-correlation solvers do not apply directly. `hidden_clicks` covers non-target eyes completely and asks for fully visible eyes.

Public payloads carry only `steps[]` with prompts, PNG data URIs (plus a one-shot animated GIF data URI for sequence recall, `reference` for rotation and randomized `options` images for pattern choice). Seeds, answer coordinates, target counts, choices, angles, slider targets and ordered tile sequences stay in the server-side challenge payload. The widget renders click markers, ordered pins, count input, option tiles, the rotation slider, the slide-to-fit slider and the animated sequence grid with unlock timing, numbered pins, Clear and Replay in the existing challenge popup, chains steps with a Next button, and submits `{"steps":[...]}`. A two-step chain asks two independent puzzles in one challenge (`challenge.cognitive.chain`, max 2); the engine raises the chain from 1 to 2 when the request is strong-band or suspicious, a policy makes it harder, or a verified client has spent its cheap-token quota. The block band still wins before puzzle selection. All strong-order defaults lead with `cognitive` (`["cognitive","image","text"]`); operators can remove it or restrict families, and the audio alternative remains available for accessibility (including on forced cognitive/strong paths). Static image, text and audio providers are unchanged and still act as fallbacks when the cognitive provider is not registered or image assets are unusable. Limits: generic vision agents still solve cognitive instances slowly, tailored CV solvers can solve `rotate_match`/`slider_fit`, a dedicated script can decode the one-shot GIF frames of `sequence_recall`, and human baseline error rates per family are unmeasured (see [ATTACK_LAB.md](ATTACK_LAB.md)).

### Native/mobile/TV apps without app changes

`verity-gate` protects browser HTML navigations with the existing wall cookie and now also protects app login/native access through signed **device passports** managed in the dashboard Devices page (`GET/POST/DELETE /api/v1/admin/devices`, `gate.device_secret` shared with the gate):

- A human opens the already-Verity-protected dashboard, creates a device for a host and method (`url` or `header`), and copies the credential. There is no captcha inside the TV/mobile app and no Quick Connect requirement.
- **Device URL** (`https://<host>/d/vd_.../`) is set as the app server URL; the gate validates the HMAC-SHA3-512 token, optionally confirms revocation via `POST /api/v1/gate/device-check` with a short cache, strips the prefix, strips spoofed headers and proxies to upstream. **Header** mode uses `X-Verity-Device: vd_...` and strips it before upstream.
- Login/onboarding endpoints are protected per app profile (`generic`, `jellyfin`, `gitea`): unauthenticated native login POSTs get `403 verification_required` unless they carry a valid device passport, a short-lived network-window grant after a browser wall pass on the same IP, or the browser gate cookie. Jellyfin Quick Connect TV polling endpoints stay open while browser approval needs the gate session.
- Revocation in the dashboard is audited (`gate.device.created`/`gate.device.revoked`); the gate denies immediately on local expiry/host mismatch and within the check-cache TTL for revocation.
- Media streams, WebSockets, SSE and already-authenticated app APIs are not re-challenged; SSH and other non-HTTP protocols remain outside the HTTP gate. See [PAGE_GATE.md](PAGE_GATE.md) for env vars and caveats.
