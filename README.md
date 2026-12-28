<p align="center">
  <img src="docs/assets/logo.svg" width="84" height="84" alt="Verity logo">
</p>

<h1 align="center">Verity</h1>

<p align="center"><strong>Lightweight, self-hostable, adaptive CAPTCHA platform.</strong><br>
One small Go binary. Post-quantum-first cryptography. Six challenge providers, eight cognitive puzzle families. An explainable risk engine and policy rules. Zero external services.</p>

<p align="center">
  <a href="https://github.com/vaproh/verity/actions/workflows/ci.yml"><img src="https://github.com/vaproh/verity/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/vaproh/verity/releases/latest"><img src="https://img.shields.io/github/v/release/vaproh/verity?color=4f46e5" alt="Latest release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-4f46e5.svg" alt="MIT License"></a>
  <img src="https://img.shields.io/badge/Go-1.27%2B-00ADD8?logo=go&logoColor=white" alt="Go 1.27+">
  <img src="https://img.shields.io/badge/widget-33.06%20KB%20gzip-15803d" alt="Widget JS 33.06 KiB gzipped + lazy 4.6 KiB wasm">
  <img src="https://img.shields.io/badge/runtime%20deps-0-15803d" alt="No runtime dependencies">
  <a href="https://vaproh.github.io/verity/"><img src="https://img.shields.io/badge/docs-vaproh.github.io%2Fverity-4f46e5" alt="Documentation"></a>
</p>

<p align="center">
  <img src="docs/assets/dashboard-overview.png" alt="Verity dashboard — overview" width="900">
</p>

Verity is a complete CAPTCHA-as-a-service you run yourself: an embeddable Shadow DOM widget, a REST verification API, an adaptive risk engine with ordered site policy rules, a Go SDK with net/http middleware, an admin dashboard, curated image packs, and an asset manager — all in a single binary with SQLite on disk. Verity v3 is post-quantum-first: SHA3-512 hashing, HMAC-SHA3-512, Argon2id passwords and memory-bound Argon2id proof of work, ML-DSA certificates and a strict ML-KEM-1024 transport profile by default.

No Redis. No Postgres. No third-party verification APIs. No telemetry phoning home. No Node.js in production.

---

## Table of contents

- [Why Verity](#why-verity)
- [How Verity compares (open-source, self-hosted only)](#how-verity-compares-open-source-self-hosted-only)
- [Quick start](#quick-start)
- [Embed the widget](#embed-the-widget)
- [Verify tokens on your backend](#verify-tokens-on-your-backend)
- [Frameworks: React, Vue, Svelte](#frameworks-react-vue-svelte)
- [How it works](#how-it-works)
- [Challenge providers](#challenge-providers)
- [Risk engine & browser intelligence](#risk-engine--browser-intelligence)
- [Post-quantum cryptography (v3)](#post-quantum-cryptography-v3)
- [Configuration](#configuration)
- [Admin dashboard](#admin-dashboard)
- [Images & asset management](#images--asset-management)
- [Security](#security)
- [Performance](#performance)
- [Documentation](#documentation)
- [Migrating from v2](#migrating-from-v2)
- [Development](#development)
- [Deployment](#deployment)
- [Known limitations](#known-limitations)
- [License & credits](#license--credits)

---

## Why Verity

- **One binary, ~18.24 MiB (19.12 MB).** Server, widget (plus the lazy 12 KB Argon2id WASM module), dashboard, migrations, fonts, 154 built-in illustrations, audio samples and tests are compiled in. SQLite (pure Go) is the only datastore.
- **Adaptive, not annoying.** A deterministic risk score chooses between passive approval, a silent proof-of-work, an interactive challenge, a stronger challenge, or a block. Production's agent-hardened profile adds a single-use ticket PoW and a strong first-visit challenge for new client identities, then silent PoW within a small per-client quota for verified humans; `curl`, scripts and unverified agents get tickets, strong visual challenges or blocks.
- **Explainable by design.** Every decision lists its signals — name, category, value, confidence, availability, disposition, points and a plain-English explanation. No opaque "risk: 0.73".
- **Six challenge providers, eight cognitive puzzle families.** Memory-bound Argon2id proof of work (web worker + lazy `widget-pq.wasm`), arithmetic, image selection (3 modes), text recognition, an accessibility audio challenge, and **procedural cognitive puzzles** (all eight randomized families: `hidden_clicks`, `path_trace`, `rotate_match`, `click_order`, `dot_count`, `block_fit`, `slider_fit`, `sequence_recall`) with camouflage/noise scenes, adaptive 1–2 step chains and audio fallback for strong/risky traffic. `sequence_recall` adds temporal observe → remember → reproduce: a one-shot animated 3×3 GIF lights tiles in a random order, then unlocks a grid to click them back in the same order. All answers, coordinates, angles, slider targets and tile sequences stay server-side. Try the eight families in the [interactive demo](https://vaproh.github.io/verity/demo.html).
- **Beautiful, accessible, customizable widget.** 33.06 KiB gzipped JS (129,490 bytes raw / 33,850 bytes gzipped) plus a lazy 12.32 KB `widget-pq.wasm` (4.61 KiB gzipped), Shadow DOM isolated, light/dark/auto themes, inline or floating trigger, four corners, density/shape presets, accent alias, success animation/micro-interactions, six languages, keyboard-first, reduced-motion aware, audio alternative. Passes axe with zero violations. The checkbox bar follows host theme colors in dark mode; chained cognitive puzzles render click markers, ordered pins, count input, option tiles, a rotation slider, a slide-to-fit puzzle and an animated 3×3 sequence grid with unlock timing, numbered pins, Clear and Replay (the essential GIF animation still plays with reduced motion).
- **Privacy-first.** The widget sends a bounded environment vector (timezone, languages, screen/hardware buckets, `webdriver`, hashed canvas/WebGL digests) and aggregate interaction summaries; the server stores only a salted per-install keyed hash, never raw values. No cross-site device IDs, no audio/font probing, no accessibility gating, no cookies on the public API, no external runtime requests. IPs and user agents are stored only as keyed hashes (IPv6 grouped by /64).
- **Serious about tokens.** 384-bit opaque verification tokens, stored only as SHA3-512 hashes, site/action/session/hostname-bound, single-use, atomically consumed in SQLite. Secret site keys are 512-bit and sessions 36 bytes. A replay test with 40 concurrent requests yields exactly one winner.
- **Post-quantum-first cryptography.** SHA3-512 hashes/ETags/manifests, HMAC-SHA3-512 MACs and key derivation, SHAKE256 salts, Argon2id PHC admin passwords and memory-bound Argon2id proof of work. Strict default TLS profile (`pq-strict`: ML-KEM-1024, ML-DSA-87 CA / ML-DSA-65 leaf, `TLS_AES_256_GCM_SHA384`); an explicit non-PQ `compat` profile is available for mainstream browsers, CDNs and GitHub Pages.
- **Self-hosting is the happy path.** Docker image, Compose examples (plain + Caddy), systemd unit, standalone cross-platform binaries, YAML + environment overrides (including merged config directories), `verity config show`, `verity pki`, and production safety checks that refuse to start with weak defaults.
- **Native/TV/mobile apps without app changes.** `verity-gate` protects browser HTML and app login endpoints, and the dashboard **Devices** page issues manual signed device URLs or `X-Verity-Device` headers for Jellyfin, Gitea, Immich, Nextcloud and similar clients — no Quick Connect dependency.

## How Verity compares (open-source, self-hosted only)

Only **OSI open-source projects that can be self-hosted end to end** are listed
here (project facts checked 2026-12-28). Proprietary SaaS and hosted-only
verification are excluded, as are source-available licences that are not open
source: **PrivateCaptcha** (PolyForm Noncommercial) and **Friendly Captcha**
(hosted verification). Adjacent anti-crawler tools such as iocaine/Nepenthes
(poison/tarpits) are not CAPTCHAs and are not compared here.

| Project (licence) | Challenge model | Self-host shape | Temporal sequence-memory puzzle? |
|---|---|---|---|
| **Verity (MIT)** | Adaptive risk + Argon2id PoW/tickets + image/text/arithmetic/audio + **8 procedural cognitive families** with 1–2 step chains | Single Go binary + SQLite; widget, dashboard, SDKs, `verity-gate`, Devices built in | **Yes — `sequence_recall`**: an animated 3×3 grid lights tiles in order; the visitor clicks them back in the same order |
| **Anubis** (MIT) | Whole-site crawler gate with proof-of-work challenges, rule/CEL policy, honeypot maze | Go reverse proxy in front of a site | No visual puzzles |
| **Cap** (Apache-2.0) | Background proof-of-work + JS instrumentation, Gate, named-agent rules | Bun + Valkey self-hosted stack | No visual puzzles |
| **ALTCHA** (MIT) | PoW widget (iterated hash-based KDF, memory-hard Argon2/scrypt), accessible image-code + audio fallback | Self-hosted widget + server libraries | No |
| **mCaptcha** (AGPL-3.0) | Hashcash-style hash PoW; difficulty rises under load | Backend + PostgreSQL/Redis stack | No |
| **Procaptcha / Prosopo** (Apache-2.0) | `pow`, `puzzle`, `frictionless` (frictionless detection library is closed; pow/puzzle are open) | Docker Compose self-host | No temporal/animated recall |
| **go-captcha** (Apache-2.0) | Interactive click / slide / drag-drop / rotate | Go library + image assets, bring your own server | No |
| **tianai-captcha** (Apache-2.0) | Slider, rotate, concat swipe-restore, word click, PoW | Java/Spring Boot (plus Go/other implementations) | No |
| **AJ-Captcha** (Apache-2.0) | Slider puzzle + word click | Java backend + JS/native frontends | No |
| **Nawa Captcha** (MIT) | Server-rendered pixel puzzles: 38 types incl. static ordering (`order-*`, `tap-order`, `story`, `trace`), `pattern`, `maze`, slider/rotate, audio, PoW; adaptive ladder | Node.js server (+ ASP.NET Core port), small/new project | No animated temporal-memory family; its order/story/pattern puzzles are static reasoning |
| **Classic image/audio libraries** (MIT/BSD: dchest/captcha, Gregwar/Captcha, lepture/captcha, Laravel captcha) | Distorted text images + audio | Library embedded in your app | No adaptive risk or temporal puzzles |

**Where `sequence_recall` fits.** None of the open-source, self-hostable
projects above ships a temporal observe → remember → reproduce tile-order
puzzle. Verity is the only one in this set that combines it with adaptive risk
scoring, PoW, 2-step cognitive chains and an agent-economics/gate layer. It is
not magic: the animation is a one-shot GIF whose frames a dedicated script can
decode, but a generic multimodal agent has to capture and reason across frames
rather than classify one screenshot. Nawa has the widest puzzle catalogue;
Anubis/Cap/ALTCHA/mCaptcha/Procaptcha lead on proof-of-work-first anti-bot; Verity
aims to be the self-hosted suite with the strongest mix of interactive,
temporal and adaptive verification.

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

For automatic HTTPS on a VPS with a compatibility TLS edge, [`deployments/docker-compose.caddy.yml`](deployments/docker-compose.caddy.yml) runs Verity behind Caddy (`.env` is read from the repo root with `--env-file`). Caddy is the explicit **non-quantum-safe compatibility** path (`tls.profile: compat` or `tls.mode: behind_proxy`): mainstream browsers, CDNs and GitHub Pages do not yet negotiate pure ML-KEM/ML-DSA Verity endpoints:

```bash
docker compose --env-file .env -f deployments/docker-compose.caddy.yml up -d --build
```

For a non-Docker host, use [`deployments/verity.service`](deployments/verity.service).

> **Production safety:** with `env: production` (the default) Verity refuses to start unless the admin password is **12–200 characters** with at least two of upper case, lower case, digits and symbols, does not contain the username, and is not a common/placeholder password (e.g. `change-me`, `use-a-long-random`, `password123`), and `base_url` is `https://`. A pre-computed `admin.password_hash` (generate an Argon2id PHC hash `$argon2id$v=19$m=65536,t=3,p=2$...` with the policy-checked `verity hash-password --username <name>`) is accepted as-is. For local work use `VERITY_ENV=development`.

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
# optional: printf '%s' "$VERITY_ADMIN_PASSWORD" | ./verity hash-password --username admin  → set the Argon2id admin.password_hash in the YAML (enforces the password policy)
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
      trigger: "inline",          // "inline" (card in place) | "floating" (fixed corner button + panel)
      density: "comfortable",     // "compact" | "comfortable" | "spacious"
      shape: "rounded",           // "rounded" | "square" | "pill"
      position: "bottom-right",   // "bottom-right" | "bottom-left" | "top-right" | "top-left"
      accent: "#6366f1",          // hex alias for colors.primary
      success_animation: true,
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

`widget.js` is self-contained (styles live in a Shadow DOM). Its sibling `widget-pq.wasm` is served at `/widget-pq.wasm` (and `/v/<alias>/widget-pq.wasm`) and fetched lazily on the first ticket/PoW solve; it is not embedded in `widget.js`. `/widget.css` exists for teams that want the host default custom properties in a stylesheet. The only global is `window.Verity`. If WebAssembly is unavailable, the widget shows a localized error and never falls back to a legacy primitive.

| Option | Default | Description |
|---|---|---|
| `sitekey` | required | Public site key (`pub_…`). |
| `action` | `"default"` | Bound into the token; your backend checks it. `[A-Za-z0-9_.:-]{1,64}` |
| `theme` | `"auto"` | `auto` follows `prefers-color-scheme`, including live changes. |
| `size` | `"normal"` | `compact` pill, `normal` card (360 px), `expanded` card (420 px). |
| `verificationMode` | `"checkbox"` | `checkbox` (default, also `widget.verification_mode` in site config): visitor clicks **I'm not a bot**, then every challenge (image, text, arithmetic, audio, cognitive puzzles, proof of work) opens in a modal popup. `inline`: starts automatically and renders the challenge inside the widget. |
| `colors` | site defaults | Partial map of `primary`, `background`, `text`, `border`, `muted`, `success`, `error`. |
| `radius` | `12` | Number (px) or CSS length. |
| `font` | system UI | CSS font stack. |
| `logo` | Verity mark | `https://…` or absolute `/path` (hosted on Verity). |
| `background` | theme surface | CSS background for the widget surface. |
| `branding` | `true` | Show the "Protected by Verity" line (links to the Verity GitHub repository). |
| `locale` | `"auto"` | `en`, `hi`, `es`, `fr`, `de`, `pt`. |
| `apiBase` | script origin | Point the widget at a different Verity origin. |
| `preferredType` | — | e.g. `"audio"`, honoured only when the site allows it. |
| `trigger` | `"inline"` | `floating` shows a fixed corner button that opens the widget card/popup in a panel anchored to `position`; its close control collapses back to the button. Site config `widget.trigger`. |
| `density` | `"comfortable"` | `compact`, `comfortable` or `spacious` spacing/padding. Site config `widget.density`. |
| `shape` | `"rounded"` | `rounded` (12px), `square` (0), `pill` (999px). Site config `widget.shape`. |
| `position` | `"bottom-right"` | Corner for the floating trigger/panel: `bottom-right`, `bottom-left`, `top-right`, `top-left`. Site config `widget.position`. |
| `accent` | — | Hex color alias for `colors.primary` when `primary` is unset. Site config `widget.accent`. |
| `success_animation` | `true` | Success check animation; disabled by `false`, `reducedMotion` or `prefers-reduced-motion`. Site config `widget.success_animation`. |
| `reducedMotion` | `false` | Disable animations and micro-interactions regardless of OS preference. |
| `callback(token)` | — | Called on every new verification token. |
| `expired()` | — | Called when the challenge or issued token expires. |
| `error({code,message})` | — | Network, rate-limit, policy or configuration errors. |

Styling precedence: server defaults → page CSS custom properties on the container (`#captcha { --v-primary: #0f766e; --v-radius: 16px; }`) → explicit `render()` options. Supported properties: `--v-primary`, `--v-background`, `--v-text`, `--v-border`, `--v-muted`, `--v-success`, `--v-error`, `--v-radius`, `--v-font`.

<p align="center">
  <img src="docs/assets/widget-states.png" alt="Verity widget states: default checkbox on a dark host page, verified success, matching-pairs image popup and arithmetic challenge popup in dark mode" width="900">
</p>
<p align="center">
  <img src="docs/assets/widget-cognitive.png" alt="Cognitive puzzle popup states: hidden clicks, path trace, rotate match, click order, dot count, block fit, slide-to-fit and sequence recall" width="900">
</p>
<p align="center">
  <img src="docs/assets/widget-sequence.png" alt="Sequence recall popup: animated 3×3 tile grid with numbered pins, Clear and Replay" width="420">
</p>

Try all eight cognitive families in the [interactive demo](https://vaproh.github.io/verity/demo.html).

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
                                 ├─ monitor  → silent Argon2id memory-bound PoW in a Worker (+ wasm)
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

**Verification tokens:** `vfy_` + 384 random bits. Only the SHA3-512 hash is stored, alongside site, challenge, session, action, hostname, creation/expiry timestamps and consumption state. Secret site keys are 512-bit and widget sessions 36-byte tokens (hashed with SHA3-512). Redemption is one atomic `UPDATE … WHERE consumed_at IS NULL AND expires_at > now`; only one concurrent caller can win. Tokens are never logged or returned by admin endpoints.

[Architecture details →](docs/ARCHITECTURE.md)

## Agent-hardened by default

Verity 3 assumes automated agents will read the docs and try to get through:
headless/markdown browsers (Moli, Lightpanda), accessibility-tree agents
(Playwright MCP, Browser Use), stealth browsers (Camoufox/Camoucat) and proxy
farms. In `production` mode every site gets:

- **Browser evidence + first-visit tier**: production challenge creation for
  non-policy callers expects the widget's browser report/fingerprint
  (`browser_required` otherwise) — a friction/schema check, not a proof of
  humanity. New signed client identities pay a single-use Argon2id memory-bound
  ticket PoW (difficulty is the memory-cost exponent 4–12, default 8 = 16 MiB,
  2 passes) solved through lazy `widget-pq.wasm` and then
  a strong challenge (the default `strong_order` leads with `cognitive` puzzles,
  with `image` and `text` as fallbacks; a mixed `image` site uses unlabeled
  odd-one-out when cognitive is unavailable);
  verified returning clients follow the site's action policy within a
  cheap-token quota (3/min, 10/hour per client), and state is scoped per site
  and bound to the client that solved the challenge.
- **Action policies**: minimum assurance (`pow` by default for verified returning
  clients; first visits and clients past the cheap-token quota get a strong
  visual challenge), short token TTLs,
  optional remote-IP binding, and persistent per-action mint quotas
  (minute/hour/day) enforced in SQLite.
- **Site policy rules**: an ordered first-match rules engine per site
  (`policies` in site config) with allow/challenge/block/flag/harder/limited/
  maze/weigh actions, shared lists and weighted rules. The risk block band
  still wins before policy evaluation. See
  [`docs/POLICY_RULES.md`](docs/POLICY_RULES.md).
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
| **Proof of work** (`pow`) | Nothing — solved silently in a Web Worker | Memory-bound Argon2id proof (`argon2id-memory-bound-v1`) via lazy `widget-pq.wasm`. Difficulty is the Argon2id memory-cost exponent (4 = 1 MiB … 12 = 256 MiB, default 8, +1 when strong; 2 passes, 1 lane); 120 s expiry. Message `verity-pow-v3:<challenge>:<session>:<expires_at>`, binding `<challenge>:<session>`, SHAKE256-derived 16-byte salt; answer is the decimal first 8 bytes (big-endian) of the 32-byte output. Server verification is bounded to 4 concurrent proofs. If WebAssembly is unavailable, the widget shows a localized error and never falls back to a legacy primitive. |
| **Arithmetic** (`arithmetic`) | Types the answer to an addition, subtraction or multiplication | Easy/medium/hard operand ranges, random operation, keyboard input with numeric keyboard on mobile, 3 attempts. Answers are never in the public payload. |
| **Image selection** (`image`) | Three modes: **select all matching objects**, **find the odd one out**, **match identical pairs** | Server-side randomization and answer sets; tile labels never reveal categories (`alt=""`, accessible name "Option N"). Uses built-in packs plus per-site uploads, optionally restricted to specific asset packs with `challenge.image.packs` (for example only `photos-cc0` or `kenney-cc0`). Tiles are real `<button>`s with `aria-pressed` and a visible selection badge. |
| **Text recognition** (`text`) | Reads 4–8 unambiguous characters from a server-rendered PNG | Rendered with embedded Go fonts (sans, bold, mono, mono-bold), soft tinted backgrounds, mild per-character rotation, thin lines and dots. Case-insensitive, 4 fonts × 3 backgrounds, 3 attempts. |
| **Audio** (`audio`) | Listens and types the digits | Bundled eSpeak NG voice samples for English, Hindi, Spanish, French, German and Portuguese; concatenated at runtime with gain variation and low-level noise into a 16 kHz WAV data URL. No external TTS API. Offered as an accessibility alternative on image and text challenges. |
| **Cognitive puzzles** (`cognitive`) | Eight procedural families: click every **fully visible** eye on overlapping cats (`hidden_clicks`), use the color swatch at the top, follow the matching line from the left to its endpoint dot (`path_trace`), rotate an asymmetric tile to match its upright reference (`rotate_match`), click matching shapes in size order (`click_order`), count visible colored shapes among hidden/decoy shapes (`dot_count`), pick the tile that completes a visual 3×3 pattern (`block_fit`), slide a puzzle piece into its matching gap in a noisy mosaic scene (`slider_fit`), and watch a one-shot animated 3×3 GIF light tiles in a random order, then click them back in the same order (`sequence_recall`) | Procedural raster PNGs (and a 420×300 one-shot animated GIF for `sequence_recall`, `LoopCount:-1`, no comments/metadata, 17–28 KB observed) generated fresh per challenge from crypto randomness; shapes, colors, positions, prompt variants, option order, answer counts and tile sequences vary every instance. Camouflage/noise mosaic backgrounds, speckle and textured scenes make visual segmentation harder; `rotate_match` reference/subject use different raster scales and independent backgrounds so raw pixel correlation fails; the sequence grid stays locked until the GIF `duration_ms`, then accepts ordered taps with numbered pins. No semantic DOM, asset IDs, target counts, coordinates, choices, angles, slider targets or ordered sequences in public payloads. Up to two independent steps of mixed families are chained in one challenge; the engine raises the chain to 2 in the strong band, under suspicious telemetry, after a policy `harder` step, or when a verified client is past its cheap-token quota. Families/chain/max attempts are configurable per site; audio fallback remains available. Designed to raise vision-agent cost, not to prove humanity alone: generic vision agents still solve instances slowly, a dedicated script can decode the sequence GIF frames, tailored CV scripts can solve `rotate_match`/`slider_fit`, and human baseline error rates per family are unmeasured. |

All providers implement one small interface (`Type()`, `Create()`, `Verify()`); the orchestrator owns expiry, attempt limits, state transitions and token issuance. See [`internal/providers`](internal/providers).

### Native apps, TV and mobile clients (`verity-gate` + Devices)

`verity-gate` blocks raw HTML scraping with the wall cookie, and now also covers native login/onboarding endpoints per app profile (`generic`, `jellyfin`, `gitea`). Open the dashboard **Devices** page, create a device for an app host, and paste the issued **device URL** (`https://app.example.com/d/vd_.../`) into the TV/mobile app's Server URL field (or send the token as `X-Verity-Device` for API clients). The app still performs its own username/password/login; the device passport only gets the client past Verity's login protection. No Quick Connect flow or app fork is required, though Jellyfin Quick Connect browser approval is supported too. Enrollments, last-seen time, expiry and revocation live in the dashboard; revocation is enforced immediately locally and within the gate check-cache TTL via `POST /api/v1/gate/device-check`. Media streams, WebSockets, SSE and authenticated app APIs are not re-challenged; closed clients can use the opt-in same-IP network window or stay on LAN/VPN. Operators can also configure multiple apps (`VERITY_GATE_APPS_FILE`) and protected paths; full setup, caveats and native-client fallbacks are in [`docs/PAGE_GATE.md`](docs/PAGE_GATE.md).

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
| `admin.password` / `admin.password_hash` | — (one required; hash must be Argon2id PHC) | `VERITY_ADMIN_PASSWORD` / `VERITY_ADMIN_PASSWORD_HASH` |
| `tls.mode` | `off` | `VERITY_TLS_MODE` (`off`, `behind_proxy`, `direct`) |
| `tls.profile` | `pq-strict` | `VERITY_TLS_PROFILE` (`pq-strict`: ML-KEM-1024 + ML-DSA certs + AES-256-GCM-only terminator; `compat`: explicit non-PQ opt-in for mainstream browsers/CDNs) |
| `trusted_proxies` | `[]` | `VERITY_TRUSTED_PROXIES` (comma-separated IPs/CIDRs) |
| `database.path` | `<data_dir>/verity.db` | `VERITY_DATABASE_PATH` |
| `database.max_open_conns` | `8` | `VERITY_DB_MAX_CONNS` |
| `assets.dir` | `<data_dir>/assets` | `VERITY_ASSETS_DIR` |
| `tokens.expiration_seconds` | `120` | `VERITY_TOKEN_TTL` |
| `sessions.expiration_seconds` | `86400` | `VERITY_SESSION_TTL` |
| `limits.*` | per-minute limits, body cap, timeouts | `VERITY_CHALLENGE_PER_MINUTE_IP`, `VERITY_VERIFY_PER_MINUTE_IP`, `VERITY_SITEVERIFY_PER_MINUTE`, `VERITY_MAX_BODY_BYTES`, … |

Per-site settings live in the dashboard (or `PATCH /api/v1/admin/sites/{id}`): widget appearance and trigger/density/shape/position/accent/success-animation fields, challenge orders and provider options (including the memory-cost exponent `challenge.pow.difficulty` 4–12), audio alternative, risk thresholds/collectors/weights, action/agent/traffic policies, ordered `policies` rules, allowed origins and hostnames. Data lives in `<data_dir>/verity.db` (SQLite, WAL) and `<data_dir>/assets/uploads/`; tokens, answers and sessions are all server-side. Migrations are embedded SQL applied once at startup.

`--config` may point to a single YAML file or a directory of `.yaml`/`.yml` files; directory files are merged recursively in alphabetical order (later files win). `verity config show --config …` prints the resolved configuration with secrets redacted. `verity pki init --dir DIR [--host h1,h2] [--days 365]` creates an ML-DSA-87 CA and ML-DSA-65 TLS leaf; `verity pki sign|verify` creates/checks ML-DSA detached release signatures.

### Post-quantum cryptography (v3)

First-party code goes through `internal/pq` and contains no legacy hash, password KDF or classical elliptic-curve primitives: SHA3-512 for tokens, keys, sessions, assets and ETags; HMAC-SHA3-512 for MACs and versioned `verity/v3/<label>` key derivation; SHAKE256 for salts; Argon2id PHC (`$argon2id$v=19$m=65536,t=3,p=2$...`) for admin passwords (12–200 character policy); and memory-bound Argon2id `argon2id-memory-bound-v1` proof of work for monitor challenges and single-use tickets (`verity-pow-v3:…` / `verity-ticket-v3:…`, decimal first-8-bytes answer, or `ticket_nonce` for tickets). Full details, honest boundaries and verification commands are in [`docs/PQC.md`](docs/PQC.md).

Transport is strict by default (`tls.profile: pq-strict`): ML-KEM-1024 key exchange, ML-DSA certificates and `TLS_AES_256_GCM_SHA384` (use the OpenSSL terminator in [`deployments/pq-tls/`](deployments/pq-tls/README.md) to enforce the cipher; Go `tls.mode: direct` pins ML-KEM-1024 and ML-DSA certs but cannot pin the TLS 1.3 cipher). Mainstream browsers, CDNs, Caddy and GitHub Pages require the explicit **non-quantum-safe** `tls.profile: compat` opt-in (or `tls.mode: behind_proxy`). External toolchains (Go module zip hashes in `go.sum`, Git/OCI digests, GitHub/CDN infrastructure and Go linked stdlib paths) remain outside first-party control; no document here claims a strict deployment has zero linked classical code.

## Admin dashboard

The **Access** page configures action policies (assurance floor, TTL, IP binding, mint quotas), the crawler/agent policy and its balanced preset, traffic modes (`normal`, `guarded`, `under_attack`, `block_new` / automatic), integrity markers with live hit counts, and a service-check simulator with 24-hour agent outcome summary. Site policies can be previewed and simulated through `POST /api/v1/admin/sites/{id}/policies/evaluate` and `GET /api/v1/admin/policies/presets` (balanced, strict, privacy, permissive); see [`docs/POLICY_RULES.md`](docs/POLICY_RULES.md) and [`docs/API.md`](docs/API.md). Runtime branding can be disabled (`widget.branding: false`) or replaced with a custom logo.

<p align="center">
  <img src="docs/assets/dashboard-access.png" alt="Access page: action policies, agent policy, traffic mode, integrity checks and simulator" width="900">
</p>


Served at `/admin/` from the same binary. Sign in with the configured admin credentials; mutations require a per-session CSRF token and a `SameSite=Strict` cookie. The console ships with **System / Light / Dark** themes and four accent schemes (**Ultramarine**, **Emerald**, **Rose**, **Slate**), persisted per browser in `localStorage`.

Admin accounts are protected by default: passwords must be **12–200 characters** with at least two of upper/lower case, digits and symbols, must not contain the username or common/placeholder strings (production refuses weak or placeholder `admin.password` values at startup; `hash-password` validates the same policy); sign-in locks an IP out for **15 minutes after 10 failed attempts**, sessions expire after **30 minutes of inactivity** (12 hours absolute), and every admin sign-in can optionally require a real **Verity challenge**. Turn on *Sign-in protection* on the **Security** page: the first enable creates a hidden internal site (invisible to site lists, analytics, asset routes and site routes) pinned to a stricter risk policy and inheriting the hardened profile, so a first-time sign-in pays the ticket PoW and clears a **strong challenge** (cognitive puzzles first by default); a verified returning browser gets quota-limited silent PoW and 90+ is blocked. The login form renders the real widget with action `admin_login`, and `/api/v1/admin/login` consumes the token atomically before checking the password. The option is off by default and needs no config file edits. The challenge raises the cost of automated attacks but is not bot-proof (vision models can read image/text challenges); keep a strong password, lockout and rate limits, and consider Cloudflare Access, mTLS or a VPN in front of the console for higher assurance. ECC-based hardware/passkey flows are excluded in v3; the [`examples/step-up`](examples/step-up/README.md) example shows a post-quantum one-time code + ML-DSA-65 step-up token instead.

| Page | What it does |
|---|---|
| **Overview** | 24-hour metrics, activity chart, challenge mix, recent risk decisions, quick start. |
| **Sites** | Create, inspect and delete sites. The secret key is revealed **once** at creation. |
| **API keys** | Public key, key history, rotation (old keys revoked immediately) and copy-ready snippets for HTML, React, Vue, Svelte, Go and cURL. |
| **Challenges** | Passive approval, **always require a challenge per site** (any interactive, or a fixed image/text/arithmetic/audio/cognitive/proof-of-work challenge), **image asset-pack selection** (restrict tiles to chosen packs), **cognitive puzzles** (all eight families including `sequence_recall`, chain 1 or 2, max attempts), interactive/strong orders, every provider's settings (Argon2id memory-cost exponent 4–12 for PoW), origins and hostnames. |
| **Appearance** | Live preview using the real widget; theme, size, **verification flow** (checkbox + popup or inline), trigger (inline/floating), density, shape, floating position, accent alias, success animation, palette, radius, font, logo, background, branding and locale; embed snippet. |
| **Policies** | Ordered site policy rules, presets, shared lists, weighted rules and evaluation preview (`POST /api/v1/admin/sites/{id}/policies/evaluate`). |
| **Browser intelligence** | Risk band meter with editable thresholds, collector toggles, weight overrides, decision feed with expandable signal explanations. |
| **Assets** | Built-in packs gallery, uploads (single image, ZIP collection, or multi-category pack with `pack.json`), quota meter, search, delete. |
| **Analytics** | Requests, issued/verified/failed, success rate, blocked & rate-limited, challenge-type distribution, verify latency, completion p50/p95, top actions. |
| **Devices** | Manually enroll native/mobile/TV app clients: label, app host, device URL or `X-Verity-Device` header, lifetime 1–3650 days, copy credential, status/last seen, revoke. |
| **Security** | Posture summary (HTTPS, cookie flags, TTLs, trusted proxies, limits), password change with live policy checks, **Sign-in protection** (optional Verity challenge on admin login, hidden internal site), audit log with filters. |

<p align="center">
  <img src="docs/assets/dashboard-appearance.png" alt="Appearance editor with live widget preview" width="900">
</p>

<p align="center">
  <img src="docs/assets/dashboard-challenges.png" alt="Challenges page with the eight cognitive puzzle family chips including sequence recall, chain 1–2 and max attempts controls" width="900">
  <img src="docs/assets/dashboard-devices.png" alt="Devices page with enrolled Device URL and Device header passports" width="900">
</p>
<p align="center">
  <img src="docs/assets/dashboard-devices-modal.png" alt="Device enrolled modal showing a Device URL once with Copy URL and setup instructions" width="900">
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

- CSPRNG everywhere; 384-bit verification tokens stored as SHA3-512 hashes; 512-bit secret site keys stored as SHA3-512 hashes and shown once; 36-byte session tokens stored hashed; Argon2id PHC admin passwords (m=65536, t=3, p=2, 12–200 character policy); HMAC-SHA3-512 signed admin cookies; in-memory admin sessions; per-session CSRF tokens; login rate limiting.
- Post-quantum-first defaults documented honestly in [`docs/PQC.md`](docs/PQC.md): strict `pq-strict` TLS, `compat` explicitly non-PQ, external toolchain digests outside first-party control. See [`docs/SECURITY.md`](docs/SECURITY.md) and [`docs/MIGRATION_V3.md`](docs/MIGRATION_V3.md).
- Strict production startup checks, HTTPS headers (HSTS when behind TLS), strict CSP on the dashboard, CORS allowlists per site, same-origin checks on admin mutations.
- Request body limits on every endpoint, per-IP/session/site rate limits, 120 s challenge expiry, attempt limits, atomic single-use token redemption.
- `X-Forwarded-For`/`X-Forwarded-Proto` are honoured **only** from configured trusted proxies; IPs stored as keyed hashes.
- Upload pipeline forbids SVG/executables and validates ZIPs against traversal and bombs; fuzzed in CI.
- Audit log for admin and security events.

Responsible disclosure: open a private GitHub security advisory.

## Performance

Measured on the development host — an Intel Xeon E3-1240 V2 (8 threads, 2012-era), Linux, Go 1.27.4, single Verity process, SQLite on local disk. v3 benchmarks, binary size and widget sizes re-measured on this host; the 817 flows/s load figure is from the earlier v1/v2 run (method in [docs/PERFORMANCE.md](docs/PERFORMANCE.md)). Reproduce with `make bench` and `make load`.

| Metric | Target | Measured |
|---|---|---|
| Binary size (linux/amd64, stripped) | < 15 MB | **19.12 MB** / 18.24 MiB (19,124,384 bytes; v3.2.1 remeasure — pure-Go SQLite + embedded packs/fonts + Argon2id/x-crypto + lazy `widget-pq.wasm`) — ~27.5 % over target |
| Idle resident memory | < 30 MB | **22.2 MB** (55.8 MB after a 50-worker load test; v2 measurement) |
| Widget JS (gzip) | < 35 KB | **33.06 KiB** gzip (126.46 KiB raw; 129,490 bytes; 33,850 bytes gzipped) + lazy `widget-pq.wasm` 12.32 KB raw / 4.61 KiB gzip |
| Configuration API (sequential) | p95 < 20 ms | **0.35 ms/op** in-process benchmark (incl. loopback HTTP) |
| Token verification `siteverify` (sequential) | p95 < 10 ms | **0.90 ms/op** |
| Challenge creation (sequential) | p95 < 30 ms | **1.88–2.10 ms/op** (passive and bot paths) |
| Full passive flow under load | — | **817 completed flows/s** (1,634 HTTP req/s; earlier v1/v2 host run) at 50 concurrent workers; p50 30 ms / p95 74 ms for challenge creation, p50 17 ms / p95 61 ms for `siteverify`; 0 errors in a 15 s run |

What makes it fast: a single process, no ORM, no Redis, embedded assets, an in-memory limiter, one-transaction passive flow, batched audit writes (off the request path), bounded SQLite connections, and a 33 KiB widget (Argon2id work only runs when a PoW challenge/ticket is issued, bounded server-side to 4 concurrent verifications). The host is older than most laptops; on current hardware expect proportionally more throughput. The load-test figures use lifted per-IP limits with `X-Forwarded-For` rotation to simulate many independent visitors — they describe throughput, not a guarantee for your VPS.

## Documentation

Website: **https://vaproh.github.io/verity/** · Documentation: **https://vaproh.github.io/verity/docs/**

| Document | Contents |
|---|---|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Components, request flow, lifecycle, storage, design decisions, limitations |
| [docs/PQC.md](docs/PQC.md) | v3 post-quantum primitives, transport profiles, key hierarchy, honest first-party vs external boundaries |
| [docs/MIGRATION_V3.md](docs/MIGRATION_V3.md) | Breaking v2 → v3 cryptographic cutover: backups, Argon2id hash, key rotation, widget/wasm, TLS profile, rollback |
| [docs/POLICY_RULES.md](docs/POLICY_RULES.md) | Site `policies` rules, actions, expression language, presets and evaluation preview endpoints |
| [docs/PLATFORM.md](docs/PLATFORM.md) | Scoped admin API keys, webhooks, share links/exports, accounts, form proxy, edge tokens/MCP, health probes |
| [docs/API.md](docs/API.md) | Complete HTTP API: public + admin endpoints, payloads, error codes, widget API, Go SDK |
| [docs/INTEGRATIONS.md](docs/INTEGRATIONS.md) | HTML, React, Vue, Svelte, Go middleware, REST examples for Node/Python, troubleshooting |
| [docs/PAGE_GATE.md](docs/PAGE_GATE.md) | Reference reverse-proxy HTML page gate (`cmd/verity-gate`): env vars, Caddy/Cloudflare deployment, security notes |
| [docs/ATTACK_LAB.md](docs/ATTACK_LAB.md) | Attack-lab cost-to-abuse report and reproduction (`scripts/attack-lab`) |
| [docs/SECURITY.md](docs/SECURITY.md) | Threat model, cryptography, privacy, hardening checklist |
| [docs/PERFORMANCE.md](docs/PERFORMANCE.md) | Raw benchmark output, load-test methodology, pprof notes |
| [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) | Toolchain, layout, testing, migrations, regenerating assets/audio, docs site preview |
| [docs/RELEASING.md](docs/RELEASING.md) | Maintainer release runbook: versioning, artifacts, SHA3-512 checksums (`scripts/sha3sum.sh`), ML-DSA signing, tag checklist, verification, hotfixes, rollback |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Ways to contribute, coding standards, tests, asset licensing, PR and release process |
| [sdk/python/README.md](sdk/python/README.md) · [sdk/rust/README.md](sdk/rust/README.md) | Python SDK (client + WSGI/Flask/Django/ASGI middleware) and Rust SDK (`verity-captcha` + axum/actix-web middleware) |
| [web/widget/README.md](web/widget/README.md) · [web/dashboard/README.md](web/dashboard/README.md) | Frontend-specific references |

## Migrating from v2

v3 is a breaking cryptographic cutover with no dual-stack runtime. Read the
full runbook in [`docs/MIGRATION_V3.md`](docs/MIGRATION_V3.md) before upgrading:
back up the v2 database and assets and keep the v2 binary for rollback; replace
the admin password hash with an Argon2id hash from `verity hash-password`;
rotate every site key (v2 `vsk_` secrets become invalid); copy the new widget
bundle and `widget-pq.wasm` if self-hosting, and allow `worker-src 'self' blob:`
plus `'wasm-unsafe-eval'` in CSP; re-enable sign-in protection if used; and
choose `tls.profile` explicitly (`pq-strict` with ML-DSA certs from
`verity pki init` and the `deployments/pq-tls` terminator, or `compat` for
mainstream browsers/CDNs/GitHub Pages). Update SDKs/integrations for
`argon2id-memory-bound-v1` and decimal `ticket_nonce`, then verify with
`verity config show`, widget flow and `scripts/attack-lab`.

## Development

Requirements: Go 1.27+, Node.js 24+ (only for rebuilding frontend bundles and running browser tests). Optional: `rsvg-convert`, `espeak-ng`, `ffmpeg` when regenerating bundled art/audio.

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
cmd/verity              single binary (serve, backup, hash-password, version, config show, pki init|sign|verify)
cmd/verity-gate         reference reverse-proxy HTML page gate
internal/domain         shared types: site config, challenge states, signals, analytics
internal/config         YAML + env config with production safety checks
internal/storage        Store interface, SQLite implementation, embedded migrations
internal/engine         orchestrator: create, verify, siteverify, adaptive selection
internal/providers      provider contract + pow, arithmetic, image, text, audio
internal/risk           collectors, deterministic scoring policy
internal/assets         image validation, uploads, ZIP import, pack seeding
internal/pq             SHA3-512/HMAC-SHA3-512/SHAKE256, Argon2id passwords + memory-bound PoW, ML-DSA PKI, ML-KEM TLS helpers
internal/policy         ordered first-match site policy rules engine
internal/token          CSPRNG tokens, hashing, Argon2id passwords (delegates to internal/pq)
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
scripts/                asset/audio generators, checkpq scanner, sha3sum.sh, release binaries, load tester
deployments/            Compose + Caddy, systemd unit
docs/                   architecture, API, security, performance, integrations, development
```

Tests: Go race tests across providers, risk, engine, SQLite, API, assets and SDK; concurrency tests proving single-use tokens and single-winner verification; fuzz targets for config merge, provider answers and ZIP imports; 42 widget unit tests + a 35-test widget Playwright suite (flows, keyboard-only, dark mode, 280 px layout, axe); dashboard unit + Playwright suites; and a full-stack Playwright suite that drives the real binary end to end — cross-origin widget embed, real built-in images, audio alternative, origin allowlisting, then the real dashboard (login, site creation with secret reveal, key rotation, network-free appearance preview, challenge save, upload, analytics, password error handling). CI runs everything on Linux with the race detector.

## Deployment

- **Docker Compose + Caddy (one VPS, automatic HTTPS; compatibility profile, explicitly non-PQ on the wire):** [`deployments/docker-compose.caddy.yml`](deployments/docker-compose.caddy.yml) and [`deployments/Caddyfile`](deployments/Caddyfile). Point a DNS record at the host, fill `.env` (including `CAPTCHA_DOMAIN`), then `docker compose --env-file .env -f deployments/docker-compose.caddy.yml up -d --build`. For the strict profile use [`deployments/pq-tls/`](deployments/pq-tls/README.md) (OpenSSL 4.1 terminator, ML-KEM-1024, ML-DSA, `TLS_AES_256_GCM_SHA384`) and `tls.profile: pq-strict`.
- **Raw HTML page gate (`verity-gate`):** [`cmd/verity-gate`](cmd/verity-gate/main.go) is a reference reverse proxy that requires Verity verification before proxying HTML page navigations while letting APIs and static assets through. See [`docs/PAGE_GATE.md`](docs/PAGE_GATE.md) for env vars, Caddy/Cloudflare examples and security notes.
- **Plain Compose:** [`docker-compose.yml`](docker-compose.yml) publishes on `127.0.0.1:8080`; put nginx/Caddy/Traefik in front.
- **systemd, no containers:** [`deployments/verity.service`](deployments/verity.service) with `/etc/verity/verity.yaml` and `/etc/verity/verity.env`. Comments at the top show the exact setup commands.
- **Persistent data:** mount a volume at `/data` (owned by uid 10001 in the image). Back it up with `verity backup /backups/verity-$(date +%F).db` plus a copy of `/data/assets`.
- **Reverse proxies & TLS:** add the proxy's IP/CIDR to `trusted_proxies` (or `VERITY_TRUSTED_PROXIES`). Behind a proxy set `base_url` to the public HTTPS origin. `tls.mode: direct` with ML-DSA `cert_file`/`key_file` serves TLS itself. Strict default is `tls.profile: pq-strict`; Caddy/CDN/GitHub Pages/mainstream browsers need explicit non-PQ `tls.profile: compat`. See [`docs/PQC.md`](docs/PQC.md) and [`deployments/pq-tls/README.md`](deployments/pq-tls/README.md).
- **Canonical admin host:** set `admin.host` (or `VERITY_ADMIN_HOST`) to keep `/admin/` and `/api/v1/admin/*` on one hostname when the same instance answers on aliases. Admin pages on other hostnames redirect to it and admin API requests return `404`; the public API and widget stay available everywhere.
- **Health probe:** `/health` returns only `{"status":"ok"}` (or `503 {"status":"error"}`); version and time are not exposed. Security contact details are at `/.well-known/security.txt`.
- **Images:** published by the release workflow to `ghcr.io/vaproh/verity` for linux/amd64 + linux/arm64 with tags `1.x.y`, `1.x`, `latest` and `sha-…`.
- **Releases:** pushing a `v*` tag runs tests (including `checkpq`), cross-compiles binaries, pushes the image and creates a GitHub release with SHA3-512 checksums (`scripts/sha3sum.sh`, verifiable with `openssl dgst -sha3-512`) and optional ML-DSA signatures via `verity pki sign|verify`. Maintainer checklist, verification and rollback steps are in [docs/RELEASING.md](docs/RELEASING.md).

**Single replica only:** SQLite and uploads on a local disk are not replicated. Network filesystems are not supported.

## Known limitations

- **Single admin account.** No multi-user admin, SSO or RBAC. The password can be changed from the dashboard and is then stored hashed in the database.
- **Single replica.** Scale vertically; SQLite in WAL mode plus local uploads is deliberate for small self-hosted deployments.
- **Binary is 19.12 MB (18.24 MiB)** on the v3.2.1 tree, over the 15 MB goal, due to the pure-Go SQLite engine, embedded assets, Argon2id/x-crypto code and the embedded widget/WASM module. The Docker image adds ~8 MB of Alpine base.
- **Built-in art is illustration, not photography.** The 154 illustrations are clean and recognizable; if you need domain-specific imagery, upload your own collections.
- **Cognitive puzzles raise cost; they are not a wall.** Generic vision agents still solve instances, slowly (20–111 s per cycle and several minutes per token in isolated seven-family trials; measured `sequence_recall` trial results are pending); tailored CV scripts can solve `rotate_match` and `slider_fit` in seconds once tailored, and a dedicated script can decode the one-shot GIF frames of `sequence_recall`. Keep budgets, short token TTLs, per-action assurance, the audio/text alternative and human false-positive measurement before tightening a site — see [`docs/ATTACK_LAB.md`](docs/ATTACK_LAB.md). Human baseline error rates per family are not yet measured.
- **Audio is a pre-generated TTS corpus**, not a studio voice; it is meant as an accessibility alternative, not a high-security challenge.
- **Text CAPTCHA is plain Go fonts** with mild distortion; it stops casual bots, not dedicated OCR, and is rated accordingly in the default challenge order.
- **Passive approval trusts server-side plausibility.** A bot that drives a real browser can look like a browser; adaptive policy lowers friction rather than claiming to stop all automation. The PoW monitor band and interactive tiers add cost when signals are missing.
- **No email notifications, webhooks or team invites.**
- **Network reputation needs your own static feed files;** no third-party reputation API is bundled or called.
- **Transport compatibility is opt-in and non-quantum-safe.** Strict `pq-strict` requires ML-DSA trust and an ML-KEM-1024 client plus an OpenSSL terminator for AES-256-GCM-only; `compat` is TLS 1.3 as offered by the edge (classical/hybrid) and is labelled non-PQ. Go module/Git/OCI digests and GitHub/CDN infrastructure remain external. ECC-based hardware/passkey flows are excluded in v3; see `docs/PQC.md` and `docs/MIGRATION_V3.md`.
- **Proof of work needs WebAssembly.** Without `widget-pq.wasm`/WebAssembly the widget shows a localized error instead of falling back to a legacy primitive.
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
