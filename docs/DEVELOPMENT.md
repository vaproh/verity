# Development

## Requirements

- Go 1.26+ (only for building; production needs no Go toolchain)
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
| `cmd/verity` | binary entry point (`serve`, `backup`, `version`) |
| `cmd/verity-gate` | reference reverse-proxy HTML page gate (`verity-gate`) |
| `internal/domain` | shared types: site config, challenge states, risk signals, analytics |
| `internal/config` | YAML config + environment overrides + validation |
| `internal/storage` | `Store` interface, SQLite implementation and embedded migrations |
| `internal/engine` | orchestrator: challenge lifecycle, verification, token issuing |
| `internal/providers` | provider interface and registry; `pow`, `arithmetic`, `image`, `text`, `audio` |
| `internal/risk` | signal collectors, deterministic scoring policy |
| `internal/token` | CSPRNG token generation and hashing |
| `internal/assets` | image validation, upload/ZIP import, built-in pack seeding |
| `internal/ratelimit` | in-memory fixed-window limiter |
| `internal/api` | router, public/admin handlers, middleware |
| `sdk/go/verity` | standalone Go SDK: client + HTTP middleware |
| `sdk/python` | Python SDK (`verity-captcha`): client + WSGI / Flask / Django / ASGI middleware, pytest suite |
| `sdk/rust` | Rust SDK (`verity-captcha`): blocking client + optional axum / actix-web middleware |
| `web/widget` | TypeScript widget (Shadow DOM), built with esbuild |
| `web/dashboard` | TypeScript admin dashboard (no framework) |
| `website/` | showcase landing page (static HTML/CSS/JS, bundled fonts, images and audio) deployed at the GitHub Pages root; `mkdocs.yml` builds `docs/` to `/docs/` |
| `web/assets/packs` | generated built-in illustration packs (PNG) + manifest |
| `packs` | add-on packs (CC0 photos, Kenney CC0 sprites) + `pack.json` manifests, built into `packs/dist/*.zip` |
| `integrations` | React, Vue and Svelte wrapper components |
| `examples` | Go server, plain HTML, React, Vue and Svelte apps |
| `deployments` | Docker Compose, Caddy, systemd examples |
| `docs` | architecture, API, security, performance |
| `scripts` | asset/audio generators, `gen-crawlers.mjs` / `make crawlers` (bot-token table from crawler-user-agents, pin in the script), benchmark/load tools, `checkpacks`, release binaries |

## What is committed

Frontend bundles (`web/widget/dist`, `web/dashboard/dist`) and built-in asset packs (`web/assets/packs`) are committed so `go build` and `docker build` work without Node. `make web` (or `npm run build`) regenerates the bundles; CI fails if regenerated bundles differ.

## Testing

- `make test` — `go test -race -count=1 ./...` (unit, integration and concurrency tests against real SQLite), the Go SDK example build, and the widget + dashboard unit tests.
- `make test-e2e` — Playwright suites: widget against a mock API (`web/widget`), dashboard against its mock server (`web/dashboard`), and the full-stack suite (`web/e2e`) that starts the real binary, embeds the widget from a second origin, solves real challenges (arithmetic, image pairs, audio alternative), checks CORS/origin allowlists, then drives the real dashboard (site creation, key rotation, appearance preview, asset upload, security) and analytics/audit feeds.
- Fuzz targets (also run for 10 s each in CI):
  - `go test -run '^$' -fuzz FuzzMergeConfig -fuzztime 10s ./internal/domain/`
  - `go test -run '^$' -fuzz FuzzProviderVerify -fuzztime 10s ./internal/providers/`
  - `go test -run '^$' -fuzz FuzzImportZip -fuzztime 10s ./internal/assets/`
- `make bench` — Go benchmarks of the HTTP hot path (see `docs/PERFORMANCE.md`); `make load` runs `scripts/loadtest` against a server.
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

If `mkdocs` is installed on your `PATH`, `make docs-serve` and `make docs` wrap the same commands. `docs/index.md` is the documentation landing page. Use sibling links (`[API](API.md)`) and `assets/...` image paths so links work on GitHub and the docs site; link files outside `docs/` with full GitHub URLs. The showcase website is plain HTML, CSS and vanilla JS with no build step; see `website/README.md` to preview the assembled site.

## Database migrations

Add `internal/storage/migrations/000N_name.sql`. Migrations are embedded and applied once at startup in a transaction; `schema_migrations` tracks the current version. Never edit an applied migration.

## Regenerating bundled data

```bash
make assets        # built-in illustration packs (needs rsvg-convert)
make packs-check   # validate packs/*/pack.json + 256px tiles + upload limits (go run ./scripts/checkpacks)
make packs         # build packs/dist/<name>.zip archives for Assets -> Upload
make audio         # eSpeak NG digit samples (needs espeak-ng, ffmpeg)
node web/e2e/capture-docs.mjs   # refresh docs/assets screenshots from a real local instance (needs Pillow)
```

## Conventions

- Standard library first; new dependencies need a clear reason.
- Public/admin handlers return JSON errors through the shared helpers.
- Never log or return raw verification tokens, secret keys or session tokens.
- Every security-sensitive change comes with a test.
