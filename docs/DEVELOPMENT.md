# Development

## Requirements

- Go 1.24+ (only for building; production needs no Go toolchain)
- Node.js 20+ and npm (widget and dashboard builds, browser tests)
- Optional for regenerating bundled data: `rsvg-convert`, `espeak-ng`, `ffmpeg`

## Quick start

```bash
make setup          # npm ci, go mod download
make build          # build widget + dashboard bundles, then bin/verity
make run            # run on http://localhost:8080 in development mode
make test           # go test ./... + frontend unit tests
make check          # gofmt check, go vet, go test -race, frontend build + tests
```

First run in development mode:

```bash
VERITY_ENV=development VERITY_ADMIN_PASSWORD=dev-password VERITY_ADMIN_USERNAME=admin ./bin/verity --config verity.yaml
```

Open `http://localhost:8080/admin/`, sign in, create a site and copy the embed snippet from the dashboard.

## Layout

| Path | Contents |
|---|---|
| `cmd/verity` | binary entry point (`serve`, `backup`, `version`) |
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
| `web/widget` | TypeScript widget (Shadow DOM), built with esbuild |
| `web/dashboard` | TypeScript admin dashboard (no framework) |
| `web/assets/packs` | generated built-in illustration packs (PNG) + manifest |
| `integrations` | React, Vue and Svelte wrapper components |
| `examples` | Go server, plain HTML, React, Vue and Svelte apps |
| `deployments` | Docker Compose, Caddy, systemd examples |
| `docs` | architecture, API, security, performance |
| `scripts` | asset/audio generators, benchmark and load tools |

## What is committed

Frontend bundles (`web/widget/dist`, `web/dashboard/dist`) and built-in asset packs (`web/assets/packs`) are committed so `go build` and `docker build` work without Node. `make build` regenerates them; CI fails if regenerated bundles differ.

## Testing

- `go test -race ./...` — unit, integration and concurrency tests against real SQLite.
- `go test -run=^$ -fuzz=Fuzz -fuzztime=20s ./internal/...` — fuzz targets for untrusted inputs (verify payloads, upload validation, ZIP import, form parsing, site config merge).
- `npm test` in `web/widget` — widget state machine and rendering tests in jsdom plus Playwright browser tests when available.
- `npm run test:e2e` in `web/dashboard` — Playwright end-to-end suite (login, sites, appearance, assets, analytics).
- `scripts/bench.sh` / `scripts/loadtest` — benchmarks and load tests, see `docs/PERFORMANCE.md`.

## Database migrations

Add `internal/storage/migrations/000N_name.sql`. Migrations are embedded and applied once at startup in a transaction; `schema_migrations` tracks the current version. Never edit an applied migration.

## Regenerating bundled data

```bash
make assets        # built-in illustration packs (needs rsvg-convert)
make audio         # eSpeak NG digit samples (needs espeak-ng, ffmpeg)
```

## Conventions

- Standard library first; new dependencies need a clear reason.
- Public/admin handlers return JSON errors through the shared helpers.
- Never log or return raw verification tokens, secret keys or session tokens.
- Every security-sensitive change comes with a test.
