# Development

## Requirements

- Go 1.27+ (only for building; production needs no Go toolchain)
- Node.js 24+ and npm (widget and dashboard builds, browser tests)
- Optional for regenerating bundled data: `rsvg-convert`, `espeak-ng`, `ffmpeg`

## Quick start

```bash
make setup          # npm ci, go mod download
make build          # compile bin/verity from the committed web bundles
make web            # rebuild widget + dashboard bundles (npm run build)
make run            # run on http://localhost:8080 in development mode
make test           # go test ./... + frontend unit tests
make check          # gofmt, go vet, typecheck, Go race tests and frontend unit tests
go run ./scripts/checkpq   # enforce v3 post-quantum crypto policy (must pass)
```

First run in development mode:

```bash
cp verity.yaml.example verity.yaml   # optional; all settings also work through environment variables
VERITY_ENV=development VERITY_DATA_DIR=./data VERITY_ADMIN_PASSWORD=dev-password ./bin/verity serve --config verity.yaml
```

Open `http://localhost:8080/admin/`, sign in, create a site and copy the embed snippet from the dashboard.

## Layout

| Path | Contents |
|---|---|
| `cmd/verity` | binary entry point (`serve`, `backup`, `hash-password` Argon2id, `config show`, `pki init|sign|verify`, `version`) |
| `cmd/verity-gate` | reference reverse-proxy page gate with multi-app routing, app profiles, signed device passports and login protection |
| `internal/domain` | shared types: site config, challenge states, risk signals, analytics |
| `internal/config` | YAML config (single file or alphabetically merged `.yaml`/`.yml` config directory via `--config`) + environment overrides + validation, TLS profile (`pq-strict` default / explicit non-PQ `compat`) |
| `internal/storage` | `Store` interface, SQLite implementation and embedded migrations |
| `internal/engine` | orchestrator: challenge lifecycle, verification, token issuing |
| `internal/providers` | provider interface and registry; `pow`, `arithmetic`, `image`, `text`, `audio` and procedural `cognitive` (`hidden_clicks`, `path_trace`, `rotate_match`, `click_order`, `dot_count`, `block_fit`, `slider_fit`) |
| `internal/risk` | signal collectors, deterministic scoring policy |
| `internal/pq` | SHA3-512, HMAC-SHA3-512, SHAKE256, Argon2id passwords + memory-bound PoW, ML-DSA PKI, ML-KEM helpers |
| `internal/policy` | ordered first-match site policy rules engine |
| `internal/token` | CSPRNG token generation and hashing, Argon2id passwords (via `internal/pq`) |
| `internal/gatedevice` | signed `vd_` verity-gate device passport helpers (sign/verify, host/mode/expiry) |
| `internal/assets` | image validation, upload/ZIP import, built-in pack seeding |
| `internal/ratelimit` | in-memory fixed-window limiter |
| `internal/api` | router, public/admin handlers, middleware, platform endpoints (scoped keys, webhooks, exports, accounts, form proxy, edge tokens) |
| `sdk/go/verity` | standalone Go SDK: client + HTTP middleware |
| `sdk/python` | Python SDK (`verity-captcha`): client + WSGI / Flask / Django / ASGI middleware, pytest suite |
| `sdk/rust` | Rust SDK (`verity-captcha`): blocking client + optional axum / actix-web middleware |
| `web/widget` | TypeScript widget (Shadow DOM, floating trigger, animations), built with esbuild; commits `dist/widget.js`, `dist/widget.css` and lazy `dist/widget-pq.wasm` |
| `web/dashboard` | TypeScript admin dashboard (no framework) |
| `website/` | showcase landing page and interactive cognitive demo (`demo.html`, static HTML/CSS/JS, bundled fonts, generated puzzle samples, images and audio) deployed at the GitHub Pages root; `mkdocs.yml` builds `docs/` to `/docs/` |
| `web/assets/packs` | generated built-in illustration packs (PNG) + manifest |
| `packs` | add-on packs (CC0 photos, Kenney CC0 sprites) + `pack.json` manifests, built into `packs/dist/*.zip` |
| `integrations` | React, Vue and Svelte wrapper components |
| `examples` | Go server, plain HTML, React, Vue and Svelte apps |
| `deployments` | Docker Compose, Caddy, systemd examples |
| `docs` | architecture, API, security, PQC, migration, policy rules, platform, performance |
| `scripts` | asset/audio generators (`gen-assets.mjs`, `gen-audio.sh`, `gen-demo-assets`), `gen-crawlers.mjs`, benchmark/load tools, `checkpacks`, `checkpq`, `sha3sum.sh`, `pq-tls-probe.sh`, release binaries |

## What is committed

Frontend bundles (`web/widget/dist`, `web/dashboard/dist`) and built-in asset packs (`web/assets/packs`) are committed so `go build` and `docker build` work without Node. `make web` (or `npm run build`) regenerates the bundles; CI fails if regenerated bundles differ.

## Testing

- `make test` — `go test -race -count=1 ./...` (unit, integration and concurrency tests against real SQLite), the Go SDK example build, and the widget + dashboard unit tests. `go run ./scripts/checkpq` scans first-party code/config/docs/website for disallowed legacy crypto references (allowed migration history: `docs/PQC.md`, `docs/MIGRATION_V3.md`, `THIRD_PARTY_NOTICES.md`).
- `make test-e2e` — Playwright suites: widget against a mock API (`web/widget`), dashboard against its mock server (`web/dashboard`), and the full-stack suite (`web/e2e`) that starts the real binary, embeds the widget from a second origin, solves real challenges (arithmetic, image pairs, audio alternative), checks CORS/origin allowlists, then drives the real dashboard (site creation, key rotation, appearance preview, asset upload, security) and analytics/audit feeds.
- Fuzz targets (also run for 10 s each in CI):
  - `go test -run '^$' -fuzz FuzzMergeConfig -fuzztime 10s ./internal/domain/`
  - `go test -run '^$' -fuzz FuzzProviderVerify -fuzztime 10s ./internal/providers/`
  - `go test -run '^$' -fuzz FuzzImportZip -fuzztime 10s ./internal/assets/`
- `make bench` — Go benchmarks of the HTTP hot path (see `docs/PERFORMANCE.md`); `make load` runs `scripts/loadtest` against a server. `verity config show --config …` prints resolved config with secrets redacted; `verity pki init|sign|verify` manages ML-DSA certs/signatures.
- `npm run typecheck` — strict TypeScript for widget, dashboard and e2e suites.

## Website and documentation site

GitHub Pages serves the static showcase website in `website/` at <https://vaproh.github.io/verity/> and the MkDocs Material documentation built from `docs/` at <https://vaproh.github.io/verity/docs/>. `.github/workflows/pages.yml` builds the docs with `--strict` into `site/docs/`, copies `website/` into `site/` and deploys the assembled `site/` directory on pushes to `main` that touch `docs/`, `website/`, `mkdocs.yml`, `.github/requirements-docs.txt`, `.github/workflows/pages.yml`, `README.md` or `CONTRIBUTING.md` (GitHub Pages must be set to use "GitHub Actions" as its source).

Preview the docs locally in an isolated virtualenv (they are served under `/verity/docs/`):

```bash
python3 -m venv /tmp/mkdocs-venv
/tmp/mkdocs-venv/bin/pip install -r .github/requirements-docs.txt
/tmp/mkdocs-venv/bin/mkdocs serve          # http://127.0.0.1:8000/verity/docs/
/tmp/mkdocs-venv/bin/mkdocs build --strict -d site/docs
```

If `mkdocs` is installed on your `PATH`, `make docs-serve` and `make docs` wrap the same commands. `docs/index.md` is the documentation landing page. Key v3 pages: [PQC](PQC.md), [MIGRATION_V3](MIGRATION_V3.md), [POLICY_RULES](POLICY_RULES.md), [PLATFORM](PLATFORM.md), [PAGE_GATE](PAGE_GATE.md), [ATTACK_LAB](ATTACK_LAB.md). Use sibling links (`[API](API.md)`) and `assets/...` image paths so links work on GitHub and the docs site; link files outside `docs/` with full GitHub URLs. The showcase website is plain HTML, CSS and vanilla JS with no build step; see `website/README.md` to preview the assembled site.

The cognitive demo at `website/demo.html` uses static samples under `website/assets/demo/` generated by the real Go provider (`go run ./scripts/gen-demo-assets`), and a headless check that verifies all seven interactions, the opt-in live-widget loader, mobile overflow and axe (when installed): `node website/tests/demo-check.mjs`. The demo page makes no network requests until a visitor presses **Load live widget** and enters their own Verity URL and public sitekey.

## Database migrations

Add `internal/storage/migrations/000N_name.sql`. Migrations are embedded and applied once at startup in a transaction; `schema_migrations` tracks the current version. Never edit an applied migration.

## Regenerating bundled data

```bash
make assets        # built-in illustration packs (needs rsvg-convert)
make packs-check   # validate packs/*/pack.json + 256px tiles + upload limits (go run ./scripts/checkpacks)
make packs         # build packs/dist/<name>.zip archives for Assets -> Upload
make audio         # eSpeak NG digit samples (needs espeak-ng, ffmpeg)
go run ./scripts/gen-demo-assets  # regenerate website/assets/demo samples + answer JS from the real cognitive provider
node website/tests/demo-check.mjs # headless check of website/demo.html (all seven families, live-loader mock, mobile, axe)
node web/e2e/capture-docs.mjs   # refresh docs/assets screenshots from a real local instance (needs Pillow)
scripts/sha3sum.sh FILE...     # SHA3-512 checksums (OpenSSL dgst -sha3-512)
```

## Conventions

- Standard library first; new dependencies need a clear reason.
- Public/admin handlers return JSON errors through the shared helpers.
- Never log or return raw verification tokens, secret keys or session tokens.
- Every security-sensitive change comes with a test.


### v3.1 additions

- `internal/providers/cognitive` — procedural `hidden_clicks`, `path_trace`, `rotate_match`, `click_order`, `dot_count`, `block_fit` and `slider_fit` puzzles with camouflage/noise scenes, adaptive 1–2 step chains and raster PNG rendering; `strong_order` defaults to `["cognitive","image","text"]`.
- `internal/gatedevice` + migration `0009_gate_devices.sql` — signed verity-gate device passports; admin Devices page/API and gate revocation check (`POST /api/v1/gate/device-check`).
- `cmd/verity-gate` — multi-app routing (`VERITY_GATE_APPS_FILE`), app profiles (`generic`, `jellyfin`, `gitea`), login protection, `VERITY_GATE_NETWORK_WINDOW_SECONDS` and device passports (`VERITY_GATE_DEVICE_SECRET`, `/d/vd_.../`, `X-Verity-Device`).
- Dashboard **Devices** page and cognitive challenge controls; widget cognitive click/order/count/choose/rotate/slider/chain UI, checkbox+popup flow and dark-theme fixes.
- `scripts/gen-demo-assets` renders static samples for `website/demo.html` from the real provider; `website/tests/demo-check.mjs` checks the demo with Playwright + axe.
