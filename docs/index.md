# Verity

**Lightweight, self-hostable, adaptive CAPTCHA platform.**

One Go binary. Post-quantum-first v3 cryptography. Six challenge providers, eight cognitive puzzle families. An explainable risk engine and ordered policy rules. No external services.

[Interactive demo](https://vaproh.github.io/verity/demo.html){ .md-button .md-button--primary }
[Quick start](#quick-start){ .md-button }
[GitHub](https://github.com/vaproh/verity#readme){ .md-button }

![Verity dashboard overview](assets/dashboard-overview.png)

Verity is a self-hosted CAPTCHA service: an embeddable Shadow DOM widget, a REST
verification API, an adaptive risk engine, a Go SDK with `net/http` middleware,
an admin dashboard, curated image packs and an asset manager, all in a single
binary backed by SQLite.

No Redis. No Postgres. No third-party verification APIs. No telemetry phoning
home. No Node.js in production.

## Why Verity

- **One binary, ~18.24 MiB (19.12 MB).** Server, widget (plus the lazy 12 KB Argon2id WASM
  module), dashboard, migrations, fonts, 154 built-in illustrations, audio
  samples and tests are compiled in. SQLite (pure Go) is the only datastore.
- **Adaptive risk scoring.** A deterministic score chooses between passive
  approval, silent proof of work, an interactive challenge, a stronger
  challenge, or a block. In the production agent-hardened profile, a new client
  pays a ticket PoW and clears one strong first-visit challenge. Verified
  humans then get silent PoW within a small quota, while scripts and unverified
  agents face tickets, strong visual challenges or blocks. Per-site ordered
  `policies` rules can allow, challenge, block, flag, step up, limit, send a
  deterministic maze or weigh decisions; the risk block band still wins.
- **Decisions you can inspect.** Every decision lists its signals: name,
  category, value, confidence, availability, disposition, points and a
  plain-English explanation. There is no opaque "risk: 0.73".
- **Six challenge providers, eight cognitive puzzle families.** Memory-bound
  Argon2id proof of work (Web Worker and lazy `widget-pq.wasm`), arithmetic,
  image selection (3 modes), text recognition, an audio accessibility challenge
  and procedural cognitive puzzles. The eight randomized families are
  `hidden_clicks`, `path_trace`, `rotate_match`, `click_order`, `dot_count`,
  `block_fit`, `slider_fit` and `sequence_recall`, with camouflage/noise scenes,
  1–2 step chains and audio fallback. `sequence_recall` adds temporal
  observe → remember → reproduce: a one-shot animated 3×3 GIF lights tiles in
  random order, then unlocks the grid to click them back in the same order.
  Answers, coordinates, angles, slider targets and tile sequences stay
  server-side.
- **Accessible, configurable widget.** 33.06 KiB gzipped JS (129,490 bytes raw
  / 33,850 bytes gzipped) plus lazy 12.32 KB `widget-pq.wasm` (4.61 KiB
  gzipped). Shadow DOM isolation, light/dark/auto themes, inline or floating
  trigger, four corners, density and shape presets, accent alias, success
  animation and micro-interactions, CSS custom properties, six languages,
  keyboard-first controls, reduced-motion support and audio. The default
  checkbox mode opens every challenge in a popup; cognitive renderers cover
  click markers, ordered pins, count input, option tiles, a rotation slider, a
  slide-to-fit slider and an animated 3×3 sequence grid with unlock timing,
  numbered pins, Clear and Replay (the sequence GIF still plays under reduced
  motion). Passes axe with zero violations.
- **Privacy-first data handling.** Bounded environment fingerprints and
  interaction summaries are stored only as per-install salted hashes: no raw
  values, no cross-site device IDs, no cookies on the public API and no
  external runtime requests. IPs and user agents are stored only as keyed
  hashes.
- **Single-use tokens.** 384-bit opaque tokens are stored only as SHA3-512
  hashes, bound to site, action, session and hostname, single-use and consumed
  atomically. Secret site keys are 512-bit and session tokens are 36 bytes. A
  replay test with 40 concurrent requests produces one winner.
- **Post-quantum-first cryptography (v3).** SHA3-512 hashes, ETags and manifests,
  HMAC-SHA3-512 MACs and derivation, SHAKE256 salts, Argon2id PHC admin
  passwords (12–200 policy) and memory-bound Argon2id PoW
  (`argon2id-memory-bound-v1`, difficulty = memory-cost exponent 4–12, default
  8; 1 MiB–256 MiB, 2 passes, lazy 12 KB wasm, server semaphore max 4).
  The strict default TLS profile `pq-strict` uses ML-KEM-1024, an ML-DSA-87 CA
  / ML-DSA-65 leaf via `verity pki init`, and `TLS_AES_256_GCM_SHA384` via
  `deployments/pq-tls`. The explicit non-PQ `compat` profile covers
  Caddy/CDN/GitHub Pages/mainstream browsers. Boundaries are documented in
  [PQC](PQC.md): no "quantum-proof" claims; external toolchains (go.sum,
  git/OCI, GitHub/CDN, Go linked stdlib) remain, and ECC-based hardware/passkey
  flows are excluded. See also [Migrating v2 → v3](MIGRATION_V3.md).
- **Self-hosting first.** Docker image, Compose examples, systemd unit,
  standalone binaries, YAML plus environment config, and production startup
  checks that refuse weak defaults.

## How Verity compares (open-source, self-hosted only)

Only OSI open-source projects that can be self-hosted end to end are compared
(project facts checked 2026-12-28). Proprietary SaaS and hosted-only
verification are excluded, as are source-available licences that are not open
source: **PrivateCaptcha** (PolyForm Noncommercial) and **Friendly Captcha**
(hosted verification). Adjacent anti-crawler tools such as iocaine/Nepenthes
are not CAPTCHAs and are not compared.

Among OSI open-source, self-hostable CAPTCHA projects (Anubis, Cap, ALTCHA,
mCaptcha, Procaptcha, go-captcha, tianai-captcha, AJ-Captcha, Nawa Captcha and
classic image/audio libraries), none ships a temporal observe → remember →
reproduce tile-order puzzle. Verity is the only one in this set that combines
`sequence_recall` (an animated 3×3 grid that lights tiles in order and asks the
visitor to click them back in the same order) with adaptive risk scoring,
proof of work, two-step cognitive chains and a gate layer. The animation is a
one-shot GIF, so a dedicated script can decode its frames, while a generic
multimodal agent has to capture and reason across frames instead of classifying
one screenshot. Full table: [README comparison](https://github.com/vaproh/verity#how-verity-compares-open-source-self-hosted-only).

## Feature overview

| Area | What you get |
|---|---|
| Challenge providers | Proof of work, arithmetic, image selection (`select_category`, `odd_one_out`, `pairs`), text recognition, an audio alternative and **cognitive puzzles** (eight families: `hidden_clicks`, `path_trace`, `rotate_match`, `click_order`, `dot_count`, `block_fit`, `slider_fit`, `sequence_recall`; fresh randomized camouflage/noise raster scenes plus a one-shot animated 3×3 GIF for sequence recall, configurable families/chain 1–2/max attempts, adaptive 2-step chains for strong/risky traffic, no answer coordinates/angles/counts/choices/slider targets/tile sequences in public payloads). A per-site **always require a challenge** override can force any interactive challenge (or a fixed image/text/arithmetic/audio/cognitive/PoW challenge) even when the risk band would allow passive approval, and `image.packs` can restrict image challenges to specific asset packs (built-in or uploaded packs such as `photos-cc0`). |
| Agent-hardened profile (production default) | Single-use Argon2id memory-bound ticket PoW (solved via lazy `widget-pq.wasm`) and signed site-scoped client identities. First visits and cheap-token quota step-ups clear a strong challenge (the default `strong_order` leads with cognitive puzzles, falling back to image/text), and two-step cognitive chains escalate under strong or suspicious conditions. Verified returning humans get silent PoW within a quota (3/min, 10/hour per client). Per-action assurance floors, TTLs, optional exact/subnet IP binding and mint quotas; ordered first-match site policy rules (`policies`) with allow/challenge/block/flag/harder/limited/maze/weigh actions and preview endpoints; embedded offline hosting/proxy/crawler reputation; balanced crawler/agent policy; automatic and manual traffic modes; opaque signed image tile URLs; privacy-preserving fingerprints and behavior summaries; integrity markers and canaries, including public repo markers. See [Security](SECURITY.md), [Policy rules](POLICY_RULES.md) and [Attack lab](ATTACK_LAB.md) for limits: generic vision agents still solve static or cognitive challenges slowly (20–111 s per cycle, minutes per token); tailored CV scripts can solve `rotate_match` and `slider_fit`; a dedicated script can decode the one-shot `sequence_recall` GIF frames; and human baseline error rates per family are unmeasured. |
| Risk engine | Server-observed collectors (user agent, headers, session, behavior, network reputation) plus an additive browser report/fingerprint; per-signal weights and thresholds; full decision breakdown in the dashboard. |
| Widget | Shadow DOM isolated, 33.06 KiB gzipped JS (129,490 bytes raw / 33,850 bytes gzipped) + lazy 12.32 KB `widget-pq.wasm`, themes and sizes, trigger inline/floating, density compact/comfortable/spacious, shape rounded/square/pill, position bottom-left/right/top-left/right, accent hex alias, success animation and micro-interactions, CSS custom properties, logo/background/branding, six locales, keyboard access and reduced motion. Default **checkbox mode** (host-aware in dark themes): an "I'm not a bot" box starts verification and opens every challenge — including all eight cognitive interactions (click markers, ordered pins, count input, option tiles, rotation slider, slide-to-fit slider, animated 3×3 sequence grid with locked timing, numbered pins, Clear and Replay) and two-step chains — in a popup; `widget.verification_mode: "inline"` (or `verificationMode` render option) keeps the auto-start inline panel. Customizable in Appearance. |
| Admin dashboard | Overview, sites, API keys and rotation, challenge configuration (including the always-require-a-challenge override, all eight cognitive families including `sequence_recall`, chain and image asset-pack selection), **Access** (action policies, crawler/agent policy, traffic mode, integrity checks, service-check simulator and 24h summary), **Policies** (ordered site rules, presets and evaluation preview), appearance editor with live preview, browser intelligence, asset manager, analytics, **Devices** (manual signed device URLs / `X-Verity-Device` headers for native/TV/mobile apps), sign-in protection, security posture and audit log. Light/dark themes with four accent schemes. |
| Images and assets | 154 original MIT illustrations in seven categories, per-site uploads (JPEG/PNG/WebP), validated ZIP pack imports with `pack.json` manifests, plus optional CC0 photo and Kenney sprite packs. |
| Integrations | Plain HTML, React, Vue 3 and Svelte wrappers; Go, Python and Rust server SDKs with framework middleware; REST `siteverify` for any language; post-quantum step-up example (one-time code + ML-DSA-65 token; ECC-based passkey flows excluded); manual **Devices** passports + `verity-gate` login protection for Jellyfin, Gitea and generic apps without modifying them. |
| Security | Argon2id PHC admin passwords (`$argon2id$v=19$m=65536,t=3,p=2$...`) with a 12–200 character policy, lockout, 30-minute idle sessions, optional Verity sign-in challenge, canonical admin host, HMAC-SHA3-512 signed cookies, per-session CSRF tokens, SHA3-512 token/key/session/asset digests, strict CSP, minimal `/health`, no CORS on `siteverify`, `security.txt`, rate limits, trusted-proxy handling and content-validated uploads. Strict default TLS `pq-strict`; explicit non-PQ `compat` opt-in. |
| Operations | Docker/Compose/Caddy (explicit non-PQ compat edge), strict `deployments/pq-tls` OpenSSL terminator, systemd, cross-platform binaries, SQLite WAL with embedded migrations, backup command, `verity config show`, merged config directories, `verity pki init|sign|verify`, SHA3-512 checksums via `scripts/sha3sum.sh`, reverse-proxy HTML page gate with multi-app routing (`VERITY_GATE_APPS_FILE`), app profiles, login protection, signed device passports (`/d/vd_.../` device URLs or `X-Verity-Device` headers) and Quick Connect support (`verity-gate`), canary CLI/GitHub Action and responsive default limits. |

![Verity widget states: default checkbox on a dark host page, verified success, matching-pairs image challenge in a popup, and an arithmetic challenge popup in dark mode](assets/widget-states.png)

![Cognitive puzzle dialog states: hidden clicks, path trace, rotate match, click order, dot count, block-fit options, slide-to-fit slider and sequence recall](assets/widget-cognitive.png)

![Sequence recall popup: animated 3×3 tile grid with numbered pins, Clear and Replay](assets/widget-sequence.png)

![Challenges page with eight cognitive puzzle family chips including sequence recall, chain and max attempts controls](assets/dashboard-challenges.png)

![Devices page with enrolled device passports](assets/dashboard-devices.png)

![Devices page with the Device enrolled credential modal showing a device URL](assets/dashboard-devices-modal.png)

![Browser intelligence page with explainable risk signals](assets/dashboard-intelligence.png)

![Access page with action policies, crawler/agent policy, traffic mode and integrity checks](assets/dashboard-access.png)

![Service check simulator showing GPTBot classified as ai_training and blocked, with the 24h agent traffic summary above](assets/dashboard-access-simulator.png)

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

Or with Compose (set the values in `.env`, see `.env.example` in the repository):

```bash
cp .env.example .env   # set VERITY_BASE_URL; generate VERITY_ADMIN_PASSWORD with: openssl rand -base64 24
docker compose up -d --build
```

!!! warning "Production safety"
    With `env: production` (the default) Verity refuses to start unless the
    admin password is 12–200 characters with at least two of upper case, lower
    case, digits and symbols, does not contain the username, and is not a
    common/placeholder password, and `base_url` is `https://`. A pre-computed
    admin password hash must be Argon2id PHC (generate with
    `verity hash-password`). For local work use `VERITY_ENV=development`.
    TLS defaults to strict `pq-strict`; mainstream browsers/CDNs/GitHub Pages
    need the explicit non-PQ `tls.profile: compat` opt-in (see [PQC](PQC.md)).

### Local development

```bash
make setup && make build && make run
# open http://localhost:8080/admin/ — sign in with admin / dev-password
```

1. Open `/admin/`, create a site in **Sites** and copy the public key (`pub_…`)
   and secret key (`vsk_…`, shown once).
2. Paste the embed snippet from **API keys** into your page.
3. Verify the token on your backend with `POST /api/v1/siteverify` (or the Go SDK).

For a non-Docker host use the systemd unit in the repository; standalone
release archives exist for Linux and macOS (amd64 + arm64) and Windows (amd64).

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
    Verity.render("#captcha", {
      sitekey: "pub_your_public_key",
      action: "signup",
      theme: "auto",
      size: "normal",
      trigger: "inline",        // "inline" (card in place) | "floating" (corner button + panel)
      density: "comfortable",   // "compact" | "comfortable" | "spacious"
      shape: "rounded",         // "rounded" | "square" | "pill"
      position: "bottom-right", // "bottom-right" | "bottom-left" | "top-right" | "top-left"
      accent: "#6366f1",        // hex alias for colors.primary
      success_animation: true,
      callback(token) {
        document.querySelector("#verity-token").value = token;
      },
    });
  });
</script>
```

`widget.js` lazily fetches its sibling `widget-pq.wasm` from the same origin
(`/widget-pq.wasm`, or `/v/<alias>/widget-pq.wasm`) for Argon2id tickets and
proof of work; serve it beside `widget.js`. If WebAssembly is unavailable, the
widget shows a localized error and does not fall back to a legacy primitive.
CSP pages need `worker-src 'self' blob:` and `'wasm-unsafe-eval'` in
`script-src`.

A token is only proof after your server redeems it:

```bash
curl -s https://captcha.example.com/api/v1/siteverify \
  -H 'Content-Type: application/json' \
  -d '{"secret":"vsk_your_secret_key","response":"vfy_token_from_your_form","remoteip":"203.0.113.10"}'
```

Check `success === true`, then check `action` and `hostname` yourself. Tokens
are single-use and live 120 seconds by default. They carry 384 random bits and
only their SHA3-512 hash is stored.

## Explore the documentation

| Page | Contents |
|---|---|
| [API](API.md) | Complete HTTP API: public and admin endpoints, payloads, error codes, widget JavaScript API, Go SDK |
| [Architecture](ARCHITECTURE.md) | Components, request flow, challenge lifecycle, storage, design decisions and limitations |
| [Security](SECURITY.md) | Threat model, cryptography, privacy, production safety and deployment checklist |
| [Post-quantum cryptography (v3)](PQC.md) | SHA3-512, HMAC-SHA3-512, SHAKE256, Argon2id passwords/PoW, ML-DSA/ML-KEM TLS, first-party vs external boundaries |
| [Migrating v2 → v3](MIGRATION_V3.md) | Breaking crypto cutover, backups, Argon2id hash, key rotation, widget/wasm, TLS choice, rollback |
| [Policy rules](POLICY_RULES.md) | Site `policies` schema, rule actions, expression language, presets, preview endpoints; risk block band still wins |
| [Platform](PLATFORM.md) | Scoped admin API keys, webhooks, share links/exports, accounts, form proxy, edge tokens/MCP, health probes |
| [Page gate](PAGE_GATE.md) | Reference reverse-proxy HTML page gate (`verity-gate`), multi-app routing, app profiles, login protection, device passports, deployment and security notes |
| [Attack lab](ATTACK_LAB.md) | Cost-to-abuse measurements and limits |
| [Releasing](RELEASING.md) | Maintainer release runbook, SHA3-512 checksums, `verity pki` signing, rollback |
| [Integrations](INTEGRATIONS.md) | Plain HTML, React, Vue, Svelte, Go middleware, REST examples for Node/Python, CSP and troubleshooting |
| [Performance](PERFORMANCE.md) | Benchmark output, load-test methodology, bundle sizes and pprof notes |
| [Development](DEVELOPMENT.md) | Toolchain, project layout, tests, migrations, regenerating assets/audio and demo samples, docs site preview |
| [Contributing](CONTRIBUTING.md) | Ways to contribute, coding standards, tests, licensing and asset pack policy, release and review process |

The full project overview, configuration reference, deployment guides and
examples live in the [README on GitHub](https://github.com/vaproh/verity#readme).
Releases and binaries are on the
[releases page](https://github.com/vaproh/verity/releases); container images
are published to [GHCR](https://github.com/vaproh/verity/pkgs/container/verity).

## License & credits

MIT © 2026 Utkarsh (vaproh). Built-in illustrations are original MIT works
generated by [`scripts/gen-assets.mjs`](https://github.com/vaproh/verity/blob/main/scripts/gen-assets.mjs).
Audio digit samples are generated at build time with eSpeak NG. The dashboard
bundles Inter and JetBrains Mono (SIL Open Font License 1.1); text challenges
use Go fonts (BSD).
