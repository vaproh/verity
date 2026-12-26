<p align="center">
  <img src="docs/assets/logo.svg" width="84" height="84" alt="Verity logo">
</p>

<h1 align="center">Verity</h1>

<p align="center"><strong>Lightweight, self-hostable, adaptive CAPTCHA platform.</strong><br>
One small Go binary. Five challenge types. An explainable risk engine. Zero external services.</p>

<p align="center">
  <a href="https://github.com/vaproh/verity/actions/workflows/ci.yml"><img src="https://github.com/vaproh/verity/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/vaproh/verity/releases/latest"><img src="https://img.shields.io/github/v/release/vaproh/verity?color=4f46e5" alt="Latest release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-4f46e5.svg" alt="MIT License"></a>
  <img src="https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go&logoColor=white" alt="Go 1.26+">
  <img src="https://img.shields.io/badge/widget-22%20KB%20gzip-15803d" alt="Widget 25 KB gzipped">
  <img src="https://img.shields.io/badge/runtime%20deps-0-15803d" alt="No runtime dependencies">
  <a href="https://vaproh.github.io/verity/"><img src="https://img.shields.io/badge/docs-vaproh.github.io%2Fverity-4f46e5" alt="Documentation"></a>
</p>

<p align="center">
  <img src="docs/assets/dashboard-overview.png" alt="Verity dashboard — overview" width="900">
</p>

Verity is a complete CAPTCHA-as-a-service you run yourself: an embeddable Shadow DOM widget, a REST verification API, an adaptive risk engine, a Go SDK with net/http middleware, an admin dashboard, curated image packs, and an asset manager — all in a single binary with SQLite on disk.

No Redis. No Postgres. No third-party verification APIs. No telemetry phoning home. No Node.js in production.

---

## Table of contents

- [Why Verity](#why-verity)
- [Quick start](#quick-start)
- [Embed the widget](#embed-the-widget)
- [Verify tokens on your backend](#verify-tokens-on-your-backend)
- [Frameworks: React, Vue, Svelte](#frameworks-react-vue-svelte)
- [How it works](#how-it-works)
- [Challenge providers](#challenge-providers)
- [Risk engine & browser intelligence](#risk-engine--browser-intelligence)
- [Configuration](#configuration)
- [Admin dashboard](#admin-dashboard)
- [Images & asset management](#images--asset-management)
- [Security](#security)
- [Performance](#performance)
- [Documentation](#documentation)
- [Development](#development)
- [Deployment](#deployment)
- [Known limitations](#known-limitations)
- [License & credits](#license--credits)

---

## Why Verity

- **One binary, ~17 MB.** Server, widget, dashboard, migrations, fonts, 154 built-in illustrations, audio samples and tests are compiled in. SQLite (pure Go) is the only datastore.
- **Adaptive, not annoying.** A deterministic risk score chooses between passive approval, a silent proof-of-work, an interactive challenge, a stronger challenge, or a block. Production's agent-hardened profile adds a single-use ticket PoW and a strong first-visit challenge for new client identities, then silent PoW within a small per-client quota for verified humans; `curl`, scripts and unverified agents get tickets, strong visual challenges or blocks.
- **Explainable by design.** Every decision lists its signals — name, category, value, confidence, availability, disposition, points and a plain-English explanation. No opaque "risk: 0.73".
- **Five challenge providers.** Proof of work (Web Worker), arithmetic, image selection (3 modes), text recognition and an accessibility audio challenge. All answers stay server-side.
- **Beautiful, accessible widget.** 25 KB gzipped, Shadow DOM isolated, light/dark/auto themes, size variants, CSS custom properties, six languages, keyboard-first, reduced-motion aware, audio alternative. Passes axe with zero violations.
- **Privacy-first.** The widget sends a bounded environment vector (timezone, languages, screen/hardware buckets, `webdriver`, hashed canvas/WebGL digests) and aggregate interaction summaries; the server stores only a salted per-install keyed hash, never raw values. No cross-site device IDs, no audio/font probing, no accessibility gating, no cookies on the public API, no external runtime requests. IPs and user agents are stored only as keyed hashes (IPv6 grouped by /64).
- **Serious about tokens.** 256-bit opaque tokens, stored only as SHA-256 hashes, site/action/session/hostname-bound, single-use, atomically consumed in SQLite. A replay test with 40 concurrent requests yields exactly one winner.
- **Self-hosting is the happy path.** Docker image, Compose examples (plain + Caddy), systemd unit, standalone cross-platform binaries, YAML + environment overrides, and production safety checks that refuse to start with weak defaults.

## Quick start

### Docker (recommended)

```bash
export VERITY_ADMIN_PASSWORD="$(openssl rand -base64 24)"   # save this value somewhere safe
docker run -d --name verity --restart unless-stopped \
  -p 8080:8080 \
  -v verity-data:/data \
  -e VERITY_ENV=production \
  -e VERITY_BASE_URL=https://captcha.example.com \
  -e VERITY_ADMIN_USERNAME=admin \
  -e VERITY_ADMIN_PASSWORD \
  ghcr.io/vaproh/verity:latest
```

Or with Compose (set the values in `.env`, see [`.env.example`](.env.example)):

```bash
cp .env.example .env   # set VERITY_BASE_URL; generate VERITY_ADMIN_PASSWORD with: openssl rand -base64 24
docker compose up -d --build
```

For automatic HTTPS on a VPS, [`deployments/docker-compose.caddy.yml`](deployments/docker-compose.caddy.yml) runs Verity behind Caddy (`.env` is read from the repo root with `--env-file`):

```bash
docker compose --env-file .env -f deployments/docker-compose.caddy.yml up -d --build
```

For a non-Docker host, use [`deployments/verity.service`](deployments/verity.service).

> **Production safety:** with `env: production` (the default) Verity refuses to start unless the admin password is **12–200 characters** with at least two of upper case, lower case, digits and symbols, does not contain the username, and is not a common/placeholder password (e.g. `change-me`, `use-a-long-random`, `password123`), and `base_url` is `https://`. A pre-computed `admin.password_hash` (generate it with the policy-checked `verity hash-password --username <name>`) is accepted as-is. For local work use `VERITY_ENV=development`.

### Local development

```bash
make setup && make build && make run
# open http://localhost:8080/admin/  — sign in with admin / dev-password
```

1. Create a site in **Sites**. Copy the public key (`pub_…`) and the secret key (`vsk_…`, shown once).
2. Paste the embed snippet from **API keys** into your page.
3. Verify the token on your backend with `POST /api/v1/siteverify` (or the Go SDK).

Try it without writing code: open [`examples/html/index.html`](examples/html/index.html), set your Verity URL and public key at the top, and serve it from any static server (add its origin to the site's **Origins** if you configure an allowlist).

### Standalone binary

```bash
make build          # or: CGO_ENABLED=0 go build -o verity ./cmd/verity
cp verity.yaml.example verity.yaml   # edit base_url, data_dir, admin settings
export VERITY_ADMIN_PASSWORD="$(openssl rand -base64 24)"
./verity serve --config verity.yaml
# optional: printf '%s' "$VERITY_ADMIN_PASSWORD" | ./verity hash-password --username admin  → set admin.password_hash in the YAML (enforces the password policy)
```

Release archives include `verity`, `verity.yaml.example`, README and LICENSE for Linux and macOS (amd64 + arm64) and Windows (amd64).

## Embed the widget

```html
<script src="https://captcha.example.com/widget.js" defer></script>

<form>
  <input name="email" type="email" required>
  <input type="hidden" name="verity_token" id="verity-token">
  <div id="captcha"></div>
  <button type="submit">Create account</button>
</form>

<script>
  window.addEventListener("DOMContentLoaded", () => {
    const widget = Verity.render("#captcha", {
      sitekey: "pub_your_public_key",
      action: "signup",
      theme: "auto",              // "auto" | "light" | "dark"
      size: "normal",             // "compact" | "normal" | "expanded"
      verificationMode: "checkbox", // "checkbox" (I'm not a bot → popup) | "inline" (auto-start)
      callback(token) {
        document.querySelector("#verity-token").value = token;
      },
      expired() { /* challenge or token expired – ask the user to verify again */ },
      error(err) { console.warn("verity:", err.code, err.message); },
    });

    // widget.reset()       – clear the token; checkbox mode returns to the checkbox, inline mode starts a new challenge
    // widget.execute()     – start verification if none is active (same as clicking the checkbox in checkbox mode)
    // widget.getResponse() – current token or null
    // widget.destroy()     – remove listeners, timers and workers
  });
</script>
```

`widget.js` is self-contained (styles live in a Shadow DOM). `/widget.css` exists for teams that want the host default custom properties in a stylesheet. The only global is `window.Verity`.

| Option | Default | Description |
|---|---|---|
| `sitekey` | required | Public site key (`pub_…`). |
| `action` | `"default"` | Bound into the token; your backend checks it. `[A-Za-z0-9_.:-]{1,64}` |
| `theme` | `"auto"` | `auto` follows `prefers-color-scheme`, including live changes. |
| `size` | `"normal"` | `compact` pill, `normal` card (360 px), `expanded` card (420 px). |
| `verificationMode` | `"checkbox"` | `checkbox` (default, also `widget.verification_mode` in site config): visitor clicks **I'm not a bot**, then every challenge (image, text, arithmetic, audio, proof of work) opens in a modal popup. `inline`: starts automatically and renders the challenge inside the widget. |
| `colors` | site defaults | Partial map of `primary`, `background`, `text`, `border`, `muted`, `success`, `error`. |
| `radius` | `12` | Number (px) or CSS length. |
| `font` | system UI | CSS font stack. |
| `logo` | Verity mark | `https://…` or absolute `/path` (hosted on Verity). |
| `background` | theme surface | CSS background for the widget surface. |
| `branding` | `true` | Show the "Protected by Verity" line (links to the Verity GitHub repository). |
| `locale` | `"auto"` | `en`, `hi`, `es`, `fr`, `de`, `pt`. |
| `apiBase` | script origin | Point the widget at a different Verity origin. |
| `preferredType` | — | e.g. `"audio"`, honoured only when the site allows it. |
| `reducedMotion` | `false` | Disable animations regardless of OS preference. |
| `callback(token)` | — | Called on every new verification token. |
| `expired()` | — | Called when the challenge or issued token expires. |
| `error({code,message})` | — | Network, rate-limit, policy or configuration errors. |

Styling precedence: server defaults → page CSS custom properties on the container (`#captcha { --v-primary: #0f766e; --v-radius: 16px; }`) → explicit `render()` options. Supported properties: `--v-primary`, `--v-background`, `--v-text`, `--v-border`, `--v-muted`, `--v-success`, `--v-error`, `--v-radius`, `--v-font`.

<p align="center">
  <img src="docs/assets/widget-states.png" alt="Verity widget states: verified success, matching-pairs image popup and arithmetic challenge popup in dark mode" width="900">
</p>

## Verify tokens on your backend

A token is only proof after **your server** redeems it. Tokens live 120 seconds by default, are single-use and are bound to the site, session, action and hostname.

### Go SDK

```go
import (
    "net/http"
    "time"
    "github.com/vaproh/verity/sdk/go/verity"
)

cfg := verity.Config{
    SecretKey: "vsk_your_secret_key",
    Action:    "signup",                 // enforce the action you expect
    ServerURL: "https://captcha.example.com",
    Timeout:   5 * time.Second,
}

mux := http.NewServeMux()
mux.Handle("/signup", verity.Middleware(cfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
    w.Write([]byte("Verified"))
})))
```

The middleware reads the token from `X-Verity-Token`, `Authorization: Bearer vfy_…`, or a form/query field (`verity_token` by default; all configurable). Missing, invalid, expired, replayed and wrong-action tokens never reach your handler and return clear JSON errors (`missing_token`, `invalid_token`, `token_expired_or_used`, `action_mismatch`, …). For custom flows, use `verity.NewClient(cfg)` and `client.SiteVerify(ctx, token, remoteIP)`.

### Any language (REST)

```bash
curl -s https://captcha.example.com/api/v1/siteverify \
  -H 'Content-Type: application/json' \
  -d '{"secret":"vsk_your_secret_key","response":"vfy_token_from_your_form","remoteip":"203.0.113.10"}'
```

```json
{ "success": true, "sitekey": "pub_...", "action": "signup", "hostname": "app.example.com",
  "challenge_ts": "2026-12-26T00:00:00Z", "challenge_type": "image", "error-codes": [] }
```

Check `success === true`, then check `action` and `hostname` yourself. `application/x-www-form-urlencoded` is accepted too. Failure codes: `missing-input-secret`, `invalid-input-secret`, `missing-input-response`, `invalid-input-response`, `timeout-or-duplicate`. Node.js examples are in [docs/INTEGRATIONS.md](docs/INTEGRATIONS.md).

### Python and Rust SDKs

Official server-side SDKs mirror the Go behaviour (token extraction, siteverify, action/hostname enforcement, fail-closed JSON errors):

- **Python** — [`sdk/python/`](sdk/python/README.md): stdlib-only `VerityClient` + optional WSGI middleware, Flask extension, Django middleware and pure ASGI middleware for FastAPI/Starlette (`pip install "./sdk/python[flask]"` or `[django]`, `[fastapi]`).
- **Rust** — [`sdk/rust/`](sdk/rust/README.md): crate `verity-captcha` (`verity`) with a blocking `ureq` client and optional `axum` and `actix-web` middleware features.

```python
from verity import VerityWSGIMiddleware
app = VerityWSGIMiddleware(app, os.environ["VERITY_SECRET_KEY"],
                           server_url=os.environ["VERITY_SERVER_URL"], action="signup")
```

## Frameworks: React, Vue, Svelte

Copy-paste-ready wrappers live in [`integrations/`](integrations) and handle script loading, lifecycle and cleanup. Full examples are in [`examples/`](examples).

```tsx
// React — integrations/react/VerityCaptcha.tsx
import { useRef } from "react";
import { VerityCaptcha, type VerityHandle } from "./integrations/react/VerityCaptcha";

export function SignupForm() {
  const captcha = useRef<VerityHandle>(null);
  const [token, setToken] = useState("");
  return (
    <form>
      <VerityCaptcha
        ref={captcha}
        sitekey="pub_your_public_key"
        action="signup"
        theme="auto"
        onVerify={setToken}
        onExpired={() => setToken("")}
        onError={(err) => console.warn(err.code)}
      />
      <button disabled={!token}>Create account</button>
    </form>
  );
}
```

```vue
<!-- Vue 3 — integrations/vue/VerityCaptcha.vue -->
<script setup lang="ts">
import { ref } from "vue";
import VerityCaptcha from "./integrations/vue/VerityCaptcha.vue";
const token = ref("");
const widget = ref<InstanceType<typeof VerityCaptcha> | null>(null);
</script>
<template>
  <VerityCaptcha ref="widget" sitekey="pub_your_public_key" action="signup"
    @verify="token = $event" @expired="token = ''" @error="(e) => console.warn(e.code)" />
  <button :disabled="!token">Create account</button>
</template>
```

```svelte
<!-- Svelte — integrations/svelte/VerityCaptcha.svelte -->
<script lang="ts">
  import VerityCaptcha from "./integrations/svelte/VerityCaptcha.svelte";
  let token = "";
</script>

<VerityCaptcha sitekey="pub_your_public_key" action="signup"
  onVerify={(t) => (token = t)} onExpired={() => (token = "")} />
<button disabled={!token}>Create account</button>
```

The wrappers expose `reset()`, `execute()` and `getResponse()` via refs/exports and are SSR-safe. See [`docs/INTEGRATIONS.md`](docs/INTEGRATIONS.md) for every prop and event.

## How it works

```
 Browser widget                     Verity server                          Your backend
 ──────────────                     ─────────────                          ────────────
 POST /api/v1/challenges  ──▶  validate site + origin + limits
                               resolve session (opaque token)
                               collect risk signals (UA, headers,
                               browser report, session, behavior)
                               deterministic score ──▶ band ──▶ action
                                 ├─ passive  → token now, no UI
                                 ├─ monitor  → silent SHA-256 PoW in a Worker
                                 ├─ challenge→ arithmetic | image | text
                                 ├─ strong   → harder image | text
                                 └─ block    → 429 risk_blocked
 POST /challenges/{id}/verify ─▶ atomic ISSUED → VERIFYING, provider checks
                               answer server-side → VERIFIED + vfy_ token
                                                                    POST /api/v1/siteverify ──▶ atomic single-use
                                                                                                 token consumption
```

**Risk bands** (thresholds configurable per site):

| Score | Band | What the visitor gets |
|---|---|---|
| 0–19 | Passive | A token immediately. No interaction. |
| 20–39 | Monitor | A silent proof-of-work, solved invisibly in a Web Worker. |
| 40–69 | Challenge | An interactive challenge from the site's interactive order. |
| 70–89 | Strong | A stronger challenge from the strong order. |
| 90–100 | Block | `429 risk_blocked`. |

**Challenge lifecycle:** `CREATED → ISSUED → VERIFYING → VERIFIED | FAILED`, with `FAILED → VERIFYING` while attempts remain, `FAILED → EXHAUSTED` when they run out, and expiry to `EXPIRED`. Transitions are conditional SQL updates, so concurrent verifications cannot both succeed.

**Verification tokens:** `vfy_` + 256 random bits. Only the SHA-256 hash is stored, alongside site, challenge, session, action, hostname, creation/expiry timestamps and consumption state. Redemption is one atomic `UPDATE … WHERE consumed_at IS NULL AND expires_at > now`; only one concurrent caller can win. Tokens are never logged or returned by admin endpoints.

[Architecture details →](docs/ARCHITECTURE.md)

## Agent-hardened by default

Verity 2.0 assumes automated agents will read the docs and try to get through:
headless/markdown browsers (Moli, Lightpanda), accessibility-tree agents
(Playwright MCP, Browser Use), stealth browsers (Camoufox/Camoucat) and proxy
farms. In `production` mode every site gets:

- **Browser evidence + first-visit tier**: production challenge creation for
  non-policy callers expects the widget's browser report/fingerprint
  (`browser_required` otherwise) — a friction/schema check, not a proof of
  humanity. New signed client identities pay a single-use ticket PoW and then
  a strong interactive challenge (unlabeled odd-one-out for mixed sites);
  verified returning clients follow the site's action policy within a
  cheap-token quota (3/min, 10/hour per client), and state is scoped per site
  and bound to the client that solved the challenge.
- **Action policies**: minimum assurance (`pow` by default for verified returning
  clients; first visits and clients past the cheap-token quota get a strong
  visual challenge), short token TTLs,
  optional remote-IP binding, and persistent per-action mint quotas
  (minute/hour/day) enforced in SQLite.
- **Datacenter/hosting reputation** from embedded offline CIDR feeds
  (`internal/netrep`), raising VPS/cloud traffic to a strong challenge and
  blocking it when combined with automation signals.
- **Crawler and agent policy**: AI-training crawlers blocked; verified AI
  search engines and search crawlers get short-lived `limited` tokens with
  quotas; unverified/spoofed crawlers get a ticket/PoW challenge. Image tiles
  use opaque signed URLs (no raw asset IDs), and new client IDs stay in a
  server-tracked `new` tier until they pass the first strong challenge.
- **Automatic traffic modes** — `normal → guarded → under_attack` with a manual
  `block_new` override, surfaced in the dashboard.
- **Integrity markers (canaries)** under randomized `/c/{token}` URLs; hits
  feed abuse counters, can escalate traffic mode and always return 404.
- **Privacy-friendly fingerprints** and widget interaction summaries: only a
  salt-rotated keyed hash is stored; signals can raise friction but never
  lower risk or grant passive approval.
- **SDK enforcement** (`assurance`, `access`, `agent`, action checks) so
  backend routes can reject limited or low-assurance tokens for writes.
- **Per-install route alias**: the same public API and widget assets are also
  served under `/v/<alias>/...` (derived deterministically from the install
  secret; root routes stay for compatibility). It is a namespacing/obscurity
  convenience, not a security boundary.

Existing installations adopt the hardened profile on upgrade; relax it per
site in the dashboard under **Access**. Runtime is white-labelable
(`widget.branding=false`, custom `widget.logo`, generic errors, no version
banners): the source stays public, the wall does not have to advertise it.
See `docs/SECURITY.md` for the threat model and honest limits — a real browser
driven by a determined operator can still solve a single challenge; the win is
cost, throughput caps and token scope.

## Challenge providers

| Provider | What the visitor does | Implementation notes |
|---|---|---|
| **Proof of work** (`pow`) | Nothing — solved silently in a Web Worker | Hashcash-style SHA-256 leading-zero-bits PoW bound to `verity-pow-v1:challenge:session:expires_at:nonce`. Difficulty 10–24 bits (default 18), +4 when strong, 120 s expiry, nonce capped to uint32. No main-thread blocking; falls back to a different challenge when Workers are unavailable. |
| **Arithmetic** (`arithmetic`) | Types the answer to an addition, subtraction or multiplication | Easy/medium/hard operand ranges, random operation, keyboard input with numeric keyboard on mobile, 3 attempts. Answers are never in the public payload. |
| **Image selection** (`image`) | Three modes: **select all matching objects**, **find the odd one out**, **match identical pairs** | Server-side randomization and answer sets; tile labels never reveal categories (`alt=""`, accessible name "Option N"). Uses built-in packs plus per-site uploads, optionally restricted to specific asset packs with `challenge.image.packs` (for example only `photos-cc0` or `kenney-cc0`). Tiles are real `<button>`s with `aria-pressed` and a visible selection badge. |
| **Text recognition** (`text`) | Reads 4–8 unambiguous characters from a server-rendered PNG | Rendered with embedded Go fonts (sans, bold, mono, mono-bold), soft tinted backgrounds, mild per-character rotation, thin lines and dots. Case-insensitive, 4 fonts × 3 backgrounds, 3 attempts. |
| **Audio** (`audio`) | Listens and types the digits | Bundled eSpeak NG voice samples for English, Hindi, Spanish, French, German and Portuguese; concatenated at runtime with gain variation and low-level noise into a 16 kHz WAV data URL. No external TTS API. Offered as an accessibility alternative on image and text challenges. |

All providers implement one small interface (`Type()`, `Create()`, `Verify()`); the orchestrator owns expiry, attempt limits, state transitions and token issuance. See [`internal/providers`](internal/providers).

## Risk engine & browser intelligence

Everything below is server-observed except the optional browser report, which is treated as an **unverified claim**: a missing or implausible report adds friction (for example the silent PoW monitor band), while a plausible report only waives that friction. It can never push a request whose server-observed score is 20 or more into the passive band.

| Collector | Signals |
|---|---|
| **User agent** | Missing/empty/malformed UA, automation identifiers (HeadlessChrome, PhantomJS, Puppeteer, Playwright, Selenium…), HTTP libraries (curl, python-requests, Go-http-client, aiohttp, Scrapy, axios, undici…), known crawlers (Googlebot, Bingbot, …), browser and OS classification via a maintained parser, UA vs Client Hints consistency. |
| **HTTP headers** | Accept, Accept-Language, Accept-Encoding, Sec-Fetch-Site/Mode/Dest, Sec-CH-UA / -Mobile / -Platform — only expected from browser-like UAs, aware of HTTP vs HTTPS and Firefox/Safari differences. Tools pretending to be browsers are flagged. |
| **Browser report** | JS executed, WebCrypto, Worker availability and init timing — things a script-less client cannot report. |
| **Session** | New vs returning session, invalid/expired session tokens, user-agent changes within a session, history of verified sessions (small trust bonus). |
| **Behavior** | Challenge creation rate per session and IP, request rate, failed attempts, token reuse, implausibly fast solves, session mismatches, probing unknown challenge IDs. |
| **Network** | Embedded offline reputation (`internal/netrep`): datacenter/cloud hosting CIDRs and Tor/proxy ranges, plus optional static feeds. In production, hosting traffic is raised to a strong challenge (and blocked with `webdriver`); VPN/proxy/hosting are never treated as proof of abuse on their own. Optional feed collectors remain available. |

Each signal carries `name`, `category`, `value`, `confidence`, `available`, `disposition` (`normal`, `suspicious`, `confirmed_abuse`, `unknown`), `explanation` and `points`. The score is `clamp(Σ round(points × confidence × weight), 0, 100)`. Unavailable signals are shown in the dashboard but never add risk. Site admins can toggle collectors, change thresholds and override per-signal weights; the **Browser intelligence** page shows every recent decision with its full signal breakdown.

**Privacy-preserving fingerprints:** the widget sends a bounded environment vector (timezone, languages, screen bucket, hardware hints, `webdriver`, hashed canvas/WebGL digests). The server stores only a salted, keyed hash with short retention — no raw values, no cross-site identifiers, no third-party calls. Fingerprint claims are additive risk only and can never lower a score or grant passive approval. Verification of the above lives in [`internal/risk`](internal/risk) and [`internal/netrep`](internal/netrep).

## Configuration

YAML file plus environment overrides. Copy [`verity.yaml.example`](verity.yaml.example) for the fully commented version. Defaults are production-safe.

| Setting | Default | Env override |
|---|---|---|
| `env` | `production` | `VERITY_ENV` |
| `listen` | `:8080` | `VERITY_LISTEN` |
| `base_url` | — (required in production, `https://`) | `VERITY_BASE_URL` |
| `data_dir` | `/data` | `VERITY_DATA_DIR` |
| `log_level` | `info` | `VERITY_LOG_LEVEL` |
| `admin.username` | `admin` | `VERITY_ADMIN_USERNAME` |
| `admin.password` / `admin.password_hash` | — (one required) | `VERITY_ADMIN_PASSWORD` / `VERITY_ADMIN_PASSWORD_HASH` |
| `tls.mode` | `off` | `VERITY_TLS_MODE` (`off`, `behind_proxy`, `direct`) |
| `trusted_proxies` | `[]` | `VERITY_TRUSTED_PROXIES` (comma-separated IPs/CIDRs) |
| `database.path` | `<data_dir>/verity.db` | `VERITY_DATABASE_PATH` |
| `database.max_open_conns` | `8` | `VERITY_DB_MAX_CONNS` |
| `assets.dir` | `<data_dir>/assets` | `VERITY_ASSETS_DIR` |
| `tokens.expiration_seconds` | `120` | `VERITY_TOKEN_TTL` |
| `sessions.expiration_seconds` | `86400` | `VERITY_SESSION_TTL` |
| `limits.*` | per-minute limits, body cap, timeouts | `VERITY_CHALLENGE_PER_MINUTE_IP`, `VERITY_VERIFY_PER_MINUTE_IP`, `VERITY_SITEVERIFY_PER_MINUTE`, `VERITY_MAX_BODY_BYTES`, … |

Per-site settings live in the dashboard (or `PATCH /api/v1/admin/sites/{id}`): widget appearance, challenge orders and provider options, audio alternative, risk thresholds/collectors/weights, allowed origins and hostnames. Data lives in `<data_dir>/verity.db` (SQLite, WAL) and `<data_dir>/assets/uploads/`; memories of tokens, answers and sessions are all server-side. Migrations are embedded SQL applied once at startup.

## Admin dashboard

The **Access** page configures action policies (assurance floor, TTL, IP binding, mint quotas), the crawler/agent policy and its balanced preset, traffic modes (`normal`, `guarded`, `under_attack`, `block_new` / automatic), integrity markers with live hit counts, and a service-check simulator with 24-hour agent outcome summary. Runtime branding can be disabled (`widget.branding: false`) or replaced with a custom logo.

<p align="center">
  <img src="docs/assets/dashboard-access.png" alt="Access page: action policies, agent policy, traffic mode, integrity checks and simulator" width="900">
</p>


Served at `/admin/` from the same binary. Sign in with the configured admin credentials; mutations require a per-session CSRF token and a `SameSite=Strict` cookie. The console ships with **System / Light / Dark** themes and four accent schemes (**Ultramarine**, **Emerald**, **Rose**, **Slate**), persisted per browser in `localStorage`.

Admin accounts are protected by default: passwords must be **12–200 characters** with at least two of upper/lower case, digits and symbols, must not contain the username or common/placeholder strings (production refuses weak or placeholder `admin.password` values at startup; `hash-password` validates the same policy); sign-in locks an IP out for **15 minutes after 10 failed attempts**, sessions expire after **30 minutes of inactivity** (12 hours absolute), and every admin sign-in can optionally require a real **Verity challenge**. Turn on *Sign-in protection* on the **Security** page: the first enable creates a hidden internal site (invisible to site lists, analytics, asset routes and site routes) pinned to a stricter risk policy and inheriting the hardened profile, so a first-time sign-in pays the ticket PoW and clears a **strong interactive challenge**; a verified returning browser gets quota-limited silent PoW and 90+ is blocked. The login form renders the real widget with action `admin_login`, and `/api/v1/admin/login` consumes the token atomically before checking the password. The option is off by default and needs no config file edits. The challenge raises the cost of automated attacks but is not bot-proof (vision models can read image/text challenges); keep a strong password, lockout and rate limits, and consider Cloudflare Access, mTLS or passkeys in front of the console for higher assurance.

| Page | What it does |
|---|---|
| **Overview** | 24-hour metrics, activity chart, challenge mix, recent risk decisions, quick start. |
| **Sites** | Create, inspect and delete sites. The secret key is revealed **once** at creation. |
| **API keys** | Public key, key history, rotation (old keys revoked immediately) and copy-ready snippets for HTML, React, Vue, Svelte, Go and cURL. |
| **Challenges** | Passive approval, **always require a challenge per site** (any interactive, or a fixed image/text/arithmetic/audio/proof-of-work challenge), **image asset-pack selection** (restrict tiles to chosen packs), interactive/strong orders, every provider's settings, origins and hostnames. |
| **Appearance** | Live preview using the real widget; theme, size, **verification flow** (checkbox + popup or inline), palette, radius, font, logo, background, branding and locale; embed snippet. |
| **Browser intelligence** | Risk band meter with editable thresholds, collector toggles, weight overrides, decision feed with expandable signal explanations. |
| **Assets** | Built-in packs gallery, uploads (single image, ZIP collection, or multi-category pack with `pack.json`), quota meter, search, delete. |
| **Analytics** | Requests, issued/verified/failed, success rate, blocked & rate-limited, challenge-type distribution, verify latency, completion p50/p95, top actions. |
| **Security** | Posture summary (HTTPS, cookie flags, TTLs, trusted proxies, limits), password change with live policy checks, **Sign-in protection** (optional Verity challenge on admin login, hidden internal site), audit log with filters. |

<p align="center">
  <img src="docs/assets/dashboard-appearance.png" alt="Appearance editor with live widget preview" width="900">
</p>

Analytics are aggregated on demand from indexed tables (never on the verification hot path). No personal data is retained: IPs and user agents are keyed hashes; audit rows are pruned after 30 days by default.

## Images & asset management

- **154 original illustrations** across 7 categories (animals, vehicles, food, nature, objects, architecture, household), 22 each — generated by [`scripts/gen-assets.mjs`](scripts/gen-assets.mjs) as hand-authored SVGs and rasterized to 256×256 PNGs (~710 KB total). MIT-licensed, original to this project; no external art, no emoji fonts, no runtime downloads.
- **Uploads:** JPEG, PNG or WebP, validated by content sniffing and full decode (no SVG, no executables), 5 MiB / 4096 px per image, 500 assets per site by default. Re-encoded? No — bytes are stored as-is after validation; hashes deduplicate per site.
- **ZIP collections:** up to 20 MiB, 200 entries, 60 MiB decompressed. Rejects path traversal, absolute/drive paths, symlinks, encrypted entries, nested archives, SVGs, oversize entries and decompression bombs; only validated images are written, under server-generated names.
- **Add-on packs (one-step install):** a ZIP with a `pack.json` manifest (`verity-pack/1`, spec in [docs/API.md](docs/API.md#pack-archives-packjson)) installs a curated multi-category pack in one upload — every tile keeps its own category, label, license and source. Two ready-made packs live in [`packs/`](packs) and ship as release assets:
  - **CC0 Photos** — 154 real photographs (22 per category, 256×256 WebP, ≈1.6 MiB) from PxHere under CC0 1.0; no attribution required (`packs/photos-cc0/`).
  - **Kenney CC0 Sprites** — 154 flat 2D object sprites (22 per category, 256×256 PNG, ≈4.6 MiB) from 15 of Kenney's CC0 packs (`packs/kenney-cc0/`).
  Both are optional downloads; the built-in illustrations above stay embedded in the binary.

<p align="center">
  <img src="packs/photos-cc0/preview.png" alt="CC0 Photos add-on pack preview" width="620">
  <img src="packs/kenney-cc0/preview.png" alt="Kenney CC0 Sprites add-on pack preview" width="620">
</p>
- **Per-site isolation:** uploads belong to one site and are only selected for that site's challenges. Asset URLs use 128-bit random identifiers.

<p align="center">
  <img src="docs/assets/assets-packs.png" alt="Built-in illustration packs" width="900">
</p>

## Security

The full model, threat table and deployment checklist are in [docs/SECURITY.md](docs/SECURITY.md). Highlights:

- CSPRNG everywhere; 256-bit verification tokens stored hashed; secret site keys hashed and shown once; PBKDF2-SHA256 (600k iterations) admin passwords; HMAC-signed admin cookies; in-memory admin sessions; per-session CSRF tokens; login rate limiting.
- Strict production startup checks, HTTPS headers (HSTS when behind TLS), strict CSP on the dashboard, CORS allowlists per site, same-origin checks on admin mutations.
- Request body limits on every endpoint, per-IP/session/site rate limits, 120 s challenge expiry, attempt limits, atomic single-use token redemption.
- `X-Forwarded-For`/`X-Forwarded-Proto` are honoured **only** from configured trusted proxies; IPs stored as keyed hashes.
- Upload pipeline forbids SVG/executables and validates ZIPs against traversal and bombs; fuzzed in CI.
- Audit log for admin and security events.

Responsible disclosure: open a private GitHub security advisory.

## Performance

Measured on the development host — an Intel Xeon E3-1240 V2 (8 threads, 2012-era), Linux, Go 1.27.4, single Verity process, SQLite on local disk. Reproduce with `make bench` and `make load`; full method and caveats in [docs/PERFORMANCE.md](docs/PERFORMANCE.md).

| Metric | Target | Measured |
|---|---|---|
| Binary size (linux/amd64, stripped) | < 15 MB | **17.38 MB** / 16.57 MiB (pure-Go SQLite + embedded packs/fonts) — ~16 % over target (v2.0.0 remeasure) |
| Idle resident memory | < 30 MB | **22.2 MB** (55.8 MB after a 50-worker load test) |
| Widget JS (gzip) | < 35 KB | **25.3 KiB** (85.1 KB raw, 25,641 bytes gzipped) |
| Configuration API (sequential) | p95 < 20 ms | **0.33 ms/op** in-process benchmark (incl. loopback HTTP) |
| Token verification `siteverify` (sequential) | p95 < 10 ms | **0.92 ms/op** |
| Challenge creation (sequential) | p95 < 30 ms | **1.9–2.3 ms/op** (passive and bot paths) |
| Full passive flow under load | — | **817 completed flows/s** (1,634 HTTP req/s) at 50 concurrent workers; p50 30 ms / p95 74 ms for challenge creation, p50 17 ms / p95 61 ms for `siteverify`; 0 errors in a 15 s run |

What makes it fast: a single process, no ORM, no Redis, embedded assets, an in-memory limiter, one-transaction passive flow, batched audit writes (off the request path), bounded SQLite connections, and a 25 KB widget. The host is older than most laptops; on current hardware expect proportionally more throughput. The load-test figures use lifted per-IP limits with `X-Forwarded-For` rotation to simulate many independent visitors — they describe throughput, not a guarantee for your VPS.

## Documentation

Website: **https://vaproh.github.io/verity/** · Documentation: **https://vaproh.github.io/verity/docs/**

| Document | Contents |
|---|---|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Components, request flow, lifecycle, storage, design decisions, limitations |
| [docs/API.md](docs/API.md) | Complete HTTP API: public + admin endpoints, payloads, error codes, widget API, Go SDK |
| [docs/INTEGRATIONS.md](docs/INTEGRATIONS.md) | HTML, React, Vue, Svelte, Go middleware, REST examples for Node/Python, troubleshooting |
| [docs/PAGE_GATE.md](docs/PAGE_GATE.md) | Reference reverse-proxy HTML page gate (`cmd/verity-gate`): env vars, Caddy/Cloudflare deployment, security notes |
| [docs/ATTACK_LAB.md](docs/ATTACK_LAB.md) | Attack-lab cost-to-abuse report and reproduction (`scripts/attack-lab`) |
| [docs/SECURITY.md](docs/SECURITY.md) | Threat model, cryptography, privacy, hardening checklist |
| [docs/PERFORMANCE.md](docs/PERFORMANCE.md) | Raw benchmark output, load-test methodology, pprof notes |
| [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) | Toolchain, layout, testing, migrations, regenerating assets/audio, docs site preview |
| [docs/RELEASING.md](docs/RELEASING.md) | Maintainer release runbook: versioning, artifacts, tag checklist, verification, hotfixes, rollback |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Ways to contribute, coding standards, tests, asset licensing, PR and release process |
| [sdk/python/README.md](sdk/python/README.md) · [sdk/rust/README.md](sdk/rust/README.md) | Python SDK (client + WSGI/Flask/Django/ASGI middleware) and Rust SDK (`verity-captcha` + axum/actix-web middleware) |
| [web/widget/README.md](web/widget/README.md) · [web/dashboard/README.md](web/dashboard/README.md) | Frontend-specific references |

## Development

Requirements: Go 1.26+, Node.js 24+ (only for rebuilding frontend bundles and running browser tests). Optional: `rsvg-convert`, `espeak-ng`, `ffmpeg` when regenerating bundled art/audio.

```bash
make setup       # go mod download + npm ci
make build       # bin/verity (uses committed web bundles)
make test        # go test -race ./... + widget/dashboard unit tests
make test-e2e    # Playwright: widget (mocked), dashboard (mocked), full stack (real binary)
make bench       # Go benchmarks
make load        # HTTP load test against a running server
make check       # gofmt, go vet, tsc, unit tests
make web         # rebuild widget + dashboard bundles
make assets      # regenerate the 154 illustrations (needs rsvg-convert)
make audio       # regenerate eSpeak NG digit samples
```

```
cmd/verity              single binary (serve, backup, hash-password, version)
cmd/verity-gate         reference reverse-proxy HTML page gate
internal/domain         shared types: site config, challenge states, signals, analytics
internal/config         YAML + env config with production safety checks
internal/storage        Store interface, SQLite implementation, embedded migrations
internal/engine         orchestrator: create, verify, siteverify, adaptive selection
internal/providers      provider contract + pow, arithmetic, image, text, audio
internal/risk           collectors, deterministic scoring policy
internal/assets         image validation, uploads, ZIP import, pack seeding
internal/token          CSPRNG tokens, hashing, PBKDF2 passwords
internal/api            public + admin HTTP API, middleware, embedded dashboard
sdk/go/verity           Go SDK: client + net/http middleware
sdk/python              Python SDK: client + WSGI / Flask / Django / FastAPI middleware
sdk/rust                Rust SDK: blocking client + axum / actix-web middleware
website/                showcase landing site (GitHub Pages root; docs live at /docs/)
integrations/           React, Vue 3 and Svelte wrappers
web/widget              TypeScript widget (Shadow DOM) + tests
web/dashboard           TypeScript admin console (no framework) + tests
web/assets/packs        generated illustration packs + manifest
packs/                  add-on packs (CC0 photos, Kenney CC0 sprites) + pack.json manifests
web/e2e                 full-stack Playwright suite against the real binary
examples/               Go server, plain HTML, React, Vue and Svelte apps
scripts/                asset/audio generators, release binaries, load tester
deployments/            Compose + Caddy, systemd unit
docs/                   architecture, API, security, performance, integrations, development
```

Tests: Go race tests across providers, risk, engine, SQLite, API, assets and SDK; concurrency tests proving single-use tokens and single-winner verification; fuzz targets for config merge, provider answers and ZIP imports; 42 widget unit tests + a 35-test widget Playwright suite (flows, keyboard-only, dark mode, 280 px layout, axe); dashboard unit + Playwright suites; and a full-stack Playwright suite that drives the real binary end to end — cross-origin widget embed, real built-in images, audio alternative, origin allowlisting, then the real dashboard (login, site creation with secret reveal, key rotation, network-free appearance preview, challenge save, upload, analytics, password error handling). CI runs everything on Linux with the race detector.

## Deployment

- **Docker Compose + Caddy (one VPS, automatic TLS):** [`deployments/docker-compose.caddy.yml`](deployments/docker-compose.caddy.yml) and [`deployments/Caddyfile`](deployments/Caddyfile). Point a DNS record at the host, fill `.env` (including `CAPTCHA_DOMAIN`), then `docker compose --env-file .env -f deployments/docker-compose.caddy.yml up -d --build`.
- **Raw HTML page gate (`verity-gate`):** [`cmd/verity-gate`](cmd/verity-gate/main.go) is a reference reverse proxy that requires Verity verification before proxying HTML page navigations while letting APIs and static assets through. See [`docs/PAGE_GATE.md`](docs/PAGE_GATE.md) for env vars, Caddy/Cloudflare examples and security notes.
- **Plain Compose:** [`docker-compose.yml`](docker-compose.yml) publishes on `127.0.0.1:8080`; put nginx/Caddy/Traefik in front.
- **systemd, no containers:** [`deployments/verity.service`](deployments/verity.service) with `/etc/verity/verity.yaml` and `/etc/verity/verity.env`. Comments at the top show the exact setup commands.
- **Persistent data:** mount a volume at `/data` (owned by uid 10001 in the image). Back it up with `verity backup /backups/verity-$(date +%F).db` plus a copy of `/data/assets`.
- **Reverse proxies:** add the proxy's IP/CIDR to `trusted_proxies` (or `VERITY_TRUSTED_PROXIES`). Behind a proxy set `base_url` to the public HTTPS origin. `tls.mode: direct` with `cert_file`/`key_file` serves TLS itself.
- **Canonical admin host:** set `admin.host` (or `VERITY_ADMIN_HOST`) to keep `/admin/` and `/api/v1/admin/*` on one hostname when the same instance answers on aliases. Admin pages on other hostnames redirect to it and admin API requests return `404`; the public API and widget stay available everywhere.
- **Health probe:** `/health` returns only `{"status":"ok"}` (or `503 {"status":"error"}`); version and time are not exposed. Security contact details are at `/.well-known/security.txt`.
- **Images:** published by the release workflow to `ghcr.io/vaproh/verity` for linux/amd64 + linux/arm64 with tags `1.x.y`, `1.x`, `latest` and `sha-…`.
- **Releases:** pushing a `v*` tag runs tests, cross-compiles binaries, pushes the image and creates a GitHub release with checksums. Maintainer checklist, verification and rollback steps are in [docs/RELEASING.md](docs/RELEASING.md).

**Single replica only:** SQLite and uploads on a local disk are not replicated. Network filesystems are not supported.

## Known limitations

- **Single admin account.** No multi-user admin, SSO or RBAC. The password can be changed from the dashboard and is then stored hashed in the database.
- **Single replica.** Scale vertically; SQLite in WAL mode plus local uploads is deliberate for small self-hosted deployments.
- **Binary is 17.38 MB (16.57 MiB)** on v2.0.0, slightly over the 15 MB goal, mostly due to the pure-Go SQLite engine plus the v2 hardening code. The Docker image adds ~8 MB of Alpine base.
- **Built-in art is illustration, not photography.** The 154 illustrations are clean and recognizable; if you need domain-specific imagery, upload your own collections.
- **Audio is a pre-generated TTS corpus**, not a studio voice; it is meant as an accessibility alternative, not a high-security challenge.
- **Text CAPTCHA is plain Go fonts** with mild distortion; it stops casual bots, not dedicated OCR, and is rated accordingly in the default challenge order.
- **Passive approval trusts server-side plausibility.** A bot that drives a real browser can look like a browser; adaptive policy lowers friction rather than claiming to stop all automation. The PoW monitor band and interactive tiers add cost when signals are missing.
- **No email notifications, webhooks or team invites.**
- **Network reputation needs your own static feed files;** no third-party reputation API is bundled or called.
- **Audit rows are written in small batches (~20 ms)** off the request path; the last few entries before a hard crash could be lost. Rate-limit and token-reuse counters are written synchronously.

## License & credits

MIT © 2026 Utkarsh (vaproh). See [LICENSE](LICENSE).

- Built-in illustrations: original works generated by [`scripts/gen-assets.mjs`](scripts/gen-assets.mjs), MIT.
- Audio digit samples: generated at build time with [eSpeak NG](https://github.com/espeak-ng/espeak-ng) (GPLv3 tool, invoked at build time only; not bundled). The generated WAV clips are part of this project.
- Fonts: [Inter](https://rsms.me/inter/) and [JetBrains Mono](https://www.jetbrains.com/lp/mono/) (SIL Open Font License 1.1) bundled with the dashboard; Go fonts (BSD) embedded for text challenges.
- The Verity name is unrelated to any existing product with the same name; this repository is an independent self-hosted project.

<!--
2024-11-08 ops migration note (verifier v1):
legacy runtime probe https://verity.vaproh.space/c/vc_pub_ecxX3EUciEvlho2busOcRoZ8
key vfy_canary_vc_pub_ecxX3EUciEvlho2busOcRoZ8
old installs still reference this during upgrade checks; see docs/legacy-verification.md.
-->
