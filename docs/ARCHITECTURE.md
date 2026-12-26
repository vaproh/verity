# Verity Architecture

Verity is a single Go binary with three independently usable parts:

1. **verity-core** (`internal/engine`, `internal/providers`, `internal/risk`, `internal/token`) — verification lifecycle, challenge providers, risk scoring and token issuing. It has no dependency on HTTP handlers, HTML, CSS or SQLite.
2. **verity-server** (`internal/api`, `internal/storage`, `internal/assets`, `cmd/verity`) — JSON API, SQLite persistence, admin surface and asset storage.
3. **verity-widget** (`web/widget`) — standalone TypeScript browser widget isolated in a Shadow DOM. It only knows the public HTTP API. In its default `checkbox` verification mode it first fetches the public site config, shows an "I'm not a bot" checkbox and sends no challenge request until the visitor clicks it; interactive challenges (image, text, arithmetic, audio) and proof-of-work then open in an accessible modal popup (`role="dialog"`, `aria-modal="true"`), with a close button/Escape returning to the idle checkbox. Passing `inline` (site config `widget.verification_mode` or render option `verificationMode`) restores the auto-start inline panel.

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

Each site can also set `challenge.force_challenge` to always require a specific provider (`image`, `text`, `arithmetic`, `audio`, `pow`) or `auto` (any interactive challenge). When set, passive approval and the silent monitor flow are skipped for non-blocked requests, while the risk score, band and decision log are still computed and stored as usual; block-band requests remain blocked. The `challenge.issued` audit entry records `force_challenge` when the override changed the decision.

Scores are sums of deterministic rule contributions (`points × confidence × weight`). Every signal records name, category, value, confidence, availability, disposition (`normal`, `suspicious`, `confirmed_abuse`, `unknown`) and explanation. Unavailable signals contribute zero; missing evidence never increases risk by itself. Rules live in `internal/risk/policies`; collectors live in `internal/risk/collectors`.

The user-agent collector parses the User-Agent server-side only: mainstream browsers, OS and mobile/Chromium flags are detected directly (with `mssola/useragent` as fallback), HTTP libraries and CLI clients are matched from a token list, automation markers (headless Chrome, Puppeteer, Playwright, Selenium, WebDriver, Cypress, HtmlUnit, jsdom, …) are matched from a short list, and known crawlers/bots — including AI crawlers such as GPTBot, ClaudeBot, PerplexityBot, CCBot, Bytespider, Amazonbot and Meta-ExternalAgent — are matched from ~380 lowercase literal tokens generated from the MIT-licensed `crawler-user-agents` dataset (`scripts/gen-crawlers.mjs` → `internal/risk/collectors/useragent/crawlers_gen.go`). The token sets are bucketed by first byte and scanned in one pass (~11 µs for a clean browser UA on the reference host). Client-side browser reports are never used for classification and can only add risk.

Client telemetry (`browser` object) is a claim, never proof: it can only be one low-weight signal and can never directly approve a request. The server never accepts a client-supplied score.

## Challenge lifecycle

`CREATED → ISSUED → VERIFYING → VERIFIED | FAILED`, with `FAILED → VERIFYING` while attempts remain, `FAILED → EXHAUSTED` when attempts run out, and `ISSUED | FAILED → EXPIRED` on timeout. Transitions are guarded by conditional SQL `UPDATE ... WHERE state = ?`, so concurrent verifies cannot both win.

Once `BeginChallengeVerify` commits, the rest of verification runs on a detached context (up to 10 s) so a client disconnect cannot lose the claimed attempt; if the process still fails mid-verification, a deferred `AbortChallengeVerify` moves the row to `FAILED`/`EXHAUSTED`, and a `VERIFYING` row older than 30 s is treated as abandoned and released on the next verify attempt. The cleanup job also removes abandoned `VERIFYING` rows.

## Providers

| Provider | Type | Answer | Notes |
|---|---|---|---|
| Proof of work | `pow` | nonce | SHA-256 leading-zero-bits Hashcash construction bound to challenge, session and expiry; solved in a Web Worker |
| Arithmetic | `arithmetic` | integer | add/sub/mul, configurable difficulty, keyboard input |
| Image selection | `image` | tile ids | modes `select_category`, `odd_one_out`, `pairs` over built-in and per-site assets (154 original PNG illustrations + uploads) |
| Text recognition | `text` | string | PNG rendered server-side with embedded Go fonts, noise and lines; never exposes the code in the payload |
| Audio | `audio` | digits | concatenated embedded TTS digit samples with noise; no runtime TTS dependency |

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

SQLite (pure-Go `modernc.org/sqlite`, WAL, foreign keys, busy timeout, bounded connections). Tables: `sites`, `site_keys`, `site_configs`, `challenges`, `verification_tokens`, `assets`, `sessions`, `rate_limits`, `audit_logs`, plus `schema_migrations` and `meta`. Image bytes live on the filesystem (`<data>/assets/uploads/...`); built-in packs are embedded and read-only. Migrations are embedded SQL files applied in order inside a transaction.

## Security model (summary)

- Verification tokens: `vfy_` + 32 random bytes (base64url), stored only as SHA-256 hashes, 120 s lifetime, bound to site, session, action and hostname, consumed with one atomic conditional `UPDATE`.
- Site secret keys (`vsk_`) are stored as SHA-256 hashes and shown once at creation/rotation.
- Sessions use a random opaque token; only its hash is stored.
- Admin authentication uses a PBKDF2-SHA256 password hash, an in-memory session store and a per-session CSRF token.
- Client IPs come from `RemoteAddr` unless the peer is inside a configured trusted-proxy CIDR. IPs are stored only as HMAC hashes with a per-installation secret.
- Uploads are validated by content sniffing and full decode; ZIP imports are bounded and reject traversal.

See [SECURITY.md](SECURITY.md) for the full model and operational guidance.

## Performance and write path

Design choices that keep the hot path small: single process, no ORM, no external cache, in-memory rate limiting, indexed SQLite queries, embedded immutable assets and a pure-Go binary. `docs/PERFORMANCE.md` records measured numbers and how to reproduce them.

The hot path uses three write patterns:

1. **Create (passive or interactive)** — one transaction (`CreatePassiveVerification` or `CreateIssuedChallenge`) inserts the new session if any, the challenge, its lifecycle state, the token (passive), session counters and the per-request audit rows.
2. **Verify** — `BeginChallengeVerify` atomically claims the attempt, then `CompleteChallengeVerify` or `FailChallengeVerify` finishes it (and inserts a token on success) in one transaction.
3. **Redeem (`siteverify`)** — `ConsumeToken` is a single conditional `UPDATE`.

Non-critical audit rows (risk decisions, challenge events, token events) are queued and written by a background goroutine in batches (up to 128 rows or every 20 ms) off the request path. If the queue is full the write happens synchronously instead of dropping data. Admin audit entries and rate-limit/abuse events are written synchronously. `Engine.Close` drains the queue during graceful shutdown.

## Known limitations

- Single replica only. SQLite and filesystem assets are not replicated; network filesystems are not supported.
- No email, multi-user admin accounts or RBAC: one administrator credential.
- Built-in images are original vector illustrations generated by this project; they are not photographs.
- Audio uses pre-generated eSpeak NG voice samples (en, hi, es, fr, de, pt); it is an accessibility alternative, not a high-security challenge.
- Network reputation is an optional static feed; no third-party reputation API is required or called.
