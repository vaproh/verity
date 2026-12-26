# Verity

**Lightweight, self-hostable, adaptive CAPTCHA platform.**

One small Go binary. Five challenge types. An explainable risk engine. Zero external services.

[Quick start](#quick-start){ .md-button .md-button--primary }
[GitHub](https://github.com/vaproh/verity#readme){ .md-button }

![Verity dashboard overview](assets/dashboard-overview.png)

Verity is a complete CAPTCHA-as-a-service you run yourself: an embeddable
Shadow DOM widget, a REST verification API, an adaptive risk engine, a Go SDK
with `net/http` middleware, an admin dashboard, curated image packs and an asset
manager — all in a single binary with SQLite on disk.

No Redis. No Postgres. No third-party verification APIs. No telemetry phoning
home. No Node.js in production.

## Why Verity

- **One binary, ~17 MB.** Server, widget, dashboard, migrations, fonts, 154
  built-in illustrations, audio samples and tests are compiled in. SQLite
  (pure Go) is the only datastore.
- **Adaptive, not annoying.** A deterministic risk score chooses between
  passive approval, a silent proof-of-work, an interactive challenge, a
  stronger challenge, or a block. In production's agent-hardened profile a
  new client pays a ticket PoW + one strong first-visit challenge; verified
  humans then get silent PoW within a small quota, while scripts and
  unverified agents face tickets, strong visual challenges or blocks.
- **Explainable by design.** Every decision lists its signals — name, category,
  value, confidence, availability, disposition, points and a plain-English
  explanation. No opaque "risk: 0.73".
- **Five challenge providers.** Proof of work (Web Worker), arithmetic, image
  selection (3 modes), text recognition and an accessibility audio challenge.
  All answers stay server-side.
- **Accessible widget.** 25 KB gzipped, Shadow DOM isolated, light/dark/auto
  themes, size variants, CSS custom properties, six languages, keyboard-first,
  reduced-motion aware and audio-capable. Passes axe with zero violations.
- **Privacy-first.** Bounded environment fingerprints and interaction summaries
  are stored only as per-install salted hashes — no raw values, no cross-site
  device IDs, no cookies on the public API. IPs and user agents are stored only
  as keyed hashes. No external requests at runtime.
- **Serious about tokens.** 256-bit opaque tokens stored only as SHA-256
  hashes, bound to site, action, session and hostname, single-use and consumed
  atomically. A replay test with 40 concurrent requests yields one winner.
- **Self-hosting is the happy path.** Docker image, Compose examples, systemd
  unit, standalone binaries, YAML + environment config and production safety
  checks that refuse weak defaults.

## Feature overview

| Area | What you get |
|---|---|
| Challenge providers | Proof of work, arithmetic, image selection (`select_category`, `odd_one_out`, `pairs`), text recognition and an audio alternative. A per-site **always require a challenge** override can force any interactive challenge (or a fixed image/text/arithmetic/audio/PoW challenge) even when the risk band would allow passive approval, and `image.packs` can restrict image challenges to specific asset packs (built-in or uploaded packs such as `photos-cc0`). Answers never appear in public payloads. |
| Agent-hardened profile (production default) | Single-use ticket PoW + signed site-scoped client identities; first visit and cheap-token quota step-up clear a strong unlabeled odd-one-out image challenge; verified returning humans get silent PoW within a quota (3/min, 10/hour per client). Per-action assurance floors, TTLs, optional exact/subnet IP binding and mint quotas; embedded offline hosting/proxy/crawler reputation; balanced crawler/agent policy; automatic + manual traffic modes; opaque signed image tile URLs; privacy-preserving fingerprints and behavior summaries; integrity markers/canaries including public repo markers. See [Security](SECURITY.md) and [Attack lab](ATTACK_LAB.md) for the honest limits (a real-browser vision agent can still solve one visual challenge in ~70–120 s). |
| Risk engine | Server-observed collectors (user agent, headers, session, behavior, network reputation) plus an additive browser report/fingerprint; per-signal weights and thresholds; full decision breakdown in the dashboard. |
| Widget | Shadow DOM isolated, 25 KB gzipped, themes and sizes, CSS custom properties, logo/background/branding, six locales, keyboard access and reduced motion. Default **checkbox mode**: an "I'm not a bot" box starts verification and opens every challenge in a popup; `widget.verification_mode: "inline"` (or `verificationMode` render option) keeps the auto-start inline panel. Customizable in Appearance. |
| Admin dashboard | Overview, sites, API keys and rotation, challenge configuration (including the always-require-a-challenge override and image asset-pack selection), **Access** (action policies, crawler/agent policy, traffic mode, integrity checks, service-check simulator and 24h summary), appearance editor with live preview, browser intelligence, asset manager, analytics, sign-in protection, security posture and audit log. Light/dark themes with four accent schemes. |
| Images and assets | 154 original MIT illustrations in seven categories, per-site uploads (JPEG/PNG/WebP), validated ZIP pack imports with `pack.json` manifests, plus optional CC0 photo and Kenney sprite packs. |
| Integrations | Plain HTML, React, Vue 3 and Svelte wrappers; Go, Python and Rust server SDKs with framework middleware; REST `siteverify` for any language. |
| Security | PBKDF2-SHA256 admin passwords with a 12–200 character policy, lockout, 30-minute idle sessions, optional Verity sign-in challenge, canonical admin host, HMAC-signed cookies, per-session CSRF tokens, strict CSP, minimal `/health`, no CORS on `siteverify`, `security.txt`, rate limits, trusted-proxy handling and content-validated uploads. |
| Operations | Docker/Compose/Caddy, systemd, cross-platform binaries, SQLite WAL with embedded migrations, backup command, reverse-proxy HTML page gate (`verity-gate`), canary CLI/GitHub Action and responsive default limits. |

![Verity widget states: verified success, matching-pairs image challenge in a popup, and an arithmetic challenge popup in dark mode](assets/widget-states.png)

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
    common/placeholder password, and `base_url` is `https://`. For local work
    use `VERITY_ENV=development`.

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
      callback(token) {
        document.querySelector("#verity-token").value = token;
      },
    });
  });
</script>
```

A token is only proof after your server redeems it:

```bash
curl -s https://captcha.example.com/api/v1/siteverify \
  -H 'Content-Type: application/json' \
  -d '{"secret":"vsk_your_secret_key","response":"vfy_token_from_your_form","remoteip":"203.0.113.10"}'
```

Check `success === true`, then check `action` and `hostname` yourself. Tokens
are single-use and live 120 seconds by default.

## Explore the documentation

| Page | Contents |
|---|---|
| [API](API.md) | Complete HTTP API: public and admin endpoints, payloads, error codes, widget JavaScript API, Go SDK |
| [Architecture](ARCHITECTURE.md) | Components, request flow, challenge lifecycle, storage, design decisions and limitations |
| [Security](SECURITY.md) | Threat model, cryptography, privacy, production safety and deployment checklist |
| [Integrations](INTEGRATIONS.md) | Plain HTML, React, Vue, Svelte, Go middleware, REST examples for Node/Python, CSP and troubleshooting |
| [Performance](PERFORMANCE.md) | Benchmark output, load-test methodology, bundle sizes and pprof notes |
| [Development](DEVELOPMENT.md) | Toolchain, project layout, tests, migrations, regenerating assets/audio, docs site preview |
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
