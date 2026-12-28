# Contributing to Verity

Thanks for wanting to make Verity better. Bug reports, providers, risk signals,
widget and dashboard work, packs, SDK wrappers and docs fixes are all welcome.
This guide covers setup, standards, tests, licensing and review.

## Ways to contribute

- **Bug reports** — include the version (`./bin/verity version` or tag), deployment
  style (Docker, binary, Compose), Go/Node/browser versions, reproduction steps
  and logs or `/health` output with tokens, keys, passwords and IPs removed.
- **Feature requests** — describe the problem and use case; open an issue for
  larger changes so scope can be agreed first.
- **Challenge providers** — implement `Provider` (`Type`, `Create`, `Verify`) in
  `internal/providers`. The orchestrator owns expiry, attempts, state and tokens;
  answers belong only in the secret payload, never public payloads, logs or
  responses. Test correct, wrong, expired and exhausted paths.
- **Risk signals** — add collectors/policies in `internal/risk` with explanation,
  confidence, disposition and weight overrides; unavailable signals contribute
  zero. Privacy fingerprints are hashed per-install and never stored raw; no
  cross-site identifiers and no third-party calls.
- **Dashboard and widget** — strict TypeScript, no framework or runtime deps;
  keep the widget Shadow DOM isolated, accessible, tested and under budget.
- **Docs and screenshots** — fixes to `docs/*.md`, `docs/index.md`, the showcase demo (`website/demo.html`) and screenshots in `docs/assets/` (see [Documentation](#documentation)).
- **Asset packs** — packs under `packs/` are validated by `make packs`; read the
  [asset and licensing policy](#assets-and-licensing) first.
- **SDKs, wrappers, examples** — Go SDK (`sdk/go/verity`), Python SDK
  (`sdk/python`, stdlib-only core plus WSGI/Flask/Django/ASGI middleware), Rust
  SDK (`sdk/rust`, blocking `ureq` client plus axum/actix-web middleware), and
  React/Vue/Svelte wrappers in `integrations/`.

## Development setup

Requirements: **Go 1.27+** and **Node.js 24+** with npm (CI uses Node 24).
Optional when regenerating bundled data: `rsvg-convert` + ImageMagick 7 for
illustrations, `espeak-ng` + `ffmpeg` for audio, Pillow for docs screenshots.

```bash
make setup        # go mod download + npm ci
make build        # compile bin/verity (uses the committed web bundles)
make run          # http://localhost:8080/admin/ (admin / dev-password)
make test         # Go race tests + widget/dashboard unit tests
make test-e2e     # Playwright: widget, dashboard and full-stack suites
make check        # gofmt, go vet, typecheck and unit tests (CI parity)
make web          # rebuild widget + dashboard bundles (npm run build)
make packs        # validate packs under packs/ (go run ./scripts/checkpacks)
make docs-serve   # preview the docs site with a local mkdocs install
go run ./scripts/checkpq   # v3 crypto policy scan (must pass; migration notes allowed only in PQC.md/MIGRATION_V3.md)
```

`make check` is the quickest pre-push gate; also run the relevant e2e suite when
touching UI or flows. [DEVELOPMENT.md](DEVELOPMENT.md) lists the full test,
fuzzing, benchmark and regeneration commands. The showcase demo has a headless
check (`node website/tests/demo-check.mjs`) that exercises all eight cognitive
families (including the animated sequence-recall GIF), the opt-in live-widget
loader, mobile overflow and axe-core.

## Project layout

| Path | Contents |
|---|---|
| `cmd/verity` | entry point (`serve`, `backup`, Argon2id `hash-password`, `config show`, `pki init|sign|verify`, `version`) |
| `internal/engine` | challenge lifecycle, verification, token issuing |
| `internal/providers` | `Provider` contract and `pow`, `arithmetic`, `image`, `text`, `audio`, procedural `cognitive` (all 8 families incl. `sequence_recall`) |
| `internal/risk` | signal collectors and deterministic scoring policies |
| `internal/assets`, `internal/storage` | image validation, uploads, packs; `Store`, SQLite, embedded migrations |
| `internal/gatedevice` | signed `vd_` verity-gate device passport helpers |
| `internal/api` | public/admin HTTP handlers, middleware, embedded dashboard, platform endpoints |
| `internal/pq`, `internal/policy` | v3 post-quantum crypto facade (`docs/PQC.md`) and ordered policy rules engine (`docs/POLICY_RULES.md`) |
| `sdk/go/verity`, `sdk/python`, `sdk/rust` | Go, Python and Rust server SDKs (clients + framework middleware) |
| `web/widget`, `web/dashboard` | TypeScript widget (Shadow DOM) and admin console |
| `website/`, `mkdocs.yml` | showcase landing page and interactive cognitive demo at the GitHub Pages root and the MkDocs Material docs site (`/docs/`) |
| `web/assets/packs`, `packs/` | built-in MIT illustrations; optional CC0 add-on packs (`photos-cc0`, `kenney-cc0`) with `pack.json` manifests |
| `integrations/`, `examples/` | React/Vue/Svelte wrappers; HTML, Go and framework examples |
| `scripts/`, `deployments/`, `docs/` | generators (including `gen-demo-assets`), checkers, load test; deploy examples; docs source |

## Coding standards

- **Go**: run `gofmt` and `go vet`; standard library first, justify new
  dependencies. Use shared JSON errors, propagate contexts, bound parameters,
  atomic conditional updates and `crypto/rand` for security-sensitive code.
  All first-party crypto goes through `internal/pq` (SHA3-512/HMAC-SHA3-512/
  SHAKE256/Argon2id/ML-DSA/ML-KEM); never add legacy hashes, legacy password
  KDFs or classical ECC/RSA primitives; run `go run ./scripts/checkpq`.
- **Crypto docs:** no unsupported "quantum-proof" claims; strict default TLS is
  `pq-strict`, `compat` is explicitly non-PQ on the wire; record first-party vs
  external-toolchain boundaries in `docs/PQC.md`; breaking migration steps stay
  in `docs/MIGRATION_V3.md`; policy docs note the risk block band still wins.
- **Secure defaults**: keep startup checks, limits, origin/hostname checks, CSRF,
  CSP and attempts intact. Never log, return or store raw tokens, secret keys,
  session tokens, passwords or answers; answers live only in the server-side
  payload, never public payloads or admin responses. Security changes need tests.
- **TypeScript**: strict mode, escape untrusted data (no `innerHTML` with server
  data), no runtime deps in widget or dashboard. Bundles stay committed and
  reproducible (`npm run build` leaves `git diff` clean) and the widget under its
  35 KB gzip budget. Respect keyboard access, ARIA, reduced motion and dark mode.
- **Comments and docs**: explain *why* when the code cannot; update docs when
  behaviour, configuration, API payloads or limits change.

## Tests

Every new behaviour or bug fix needs a test at the layer where it lives:

- Go: `go test -race -count=1 ./...` (and `make test-go`, which also builds and
  vets `examples/go`). Concurrency and security changes need tests proving
  single-use tokens, single-winner verification and race safety.
- Fuzz targets (`FuzzMergeConfig`, `FuzzProviderVerify`, `FuzzImportZip`) must
  stay green and be extended when touching their parsers.
- Web: `npm test` and `npm run typecheck`; UI or flow changes need
  `make test-e2e` (or `test-e2e-widget`, `test-e2e-dashboard`, `test-e2e-stack`).
  Cover error paths too; add tests to existing suites next to related tests.

## Database migrations

Migrations are embedded SQL files in `internal/storage/migrations` named
`000N_name.sql`, applied once at startup in a transaction and tracked in
`schema_migrations`. Never edit or renumber an applied migration — add a new
additive migration instead. Backfill defaults for existing rows, add indexes for
new query patterns, and test the upgrade path.

## Assets and licensing

Bundled and contributed packs must be redistributable under the repository's
MIT license. Only submit **CC0 1.0**, public-domain or MIT-compatible permissive
images (record attribution when required). No ImageNet, COCO, Unsplash, Pexels,
scraped/stock imagery, third-party icons/emoji, or unproven licenses.

Add-on packs live in `packs/<name>/` and ship:

- `pack.json` with `format: "verity-pack/1"`, `pack` matching the folder name,
  title, license, optional description/attribution, and an `assets[]` entry per
  image with `file`, `label`, `category`, `license` and `source` (provenance URL
  or origin); unknown fields are rejected.
- 256×256 PNG, JPEG or WebP tiles (≤ 5 MiB each) in a built-in category or
  `custom`, within upload limits: ZIP ≤ 20 MiB, ≤ 200 entries, ≤ 60 MiB total.
- `CREDITS.md` with license and source/attribution for the pack.

Run `make packs` (`go run ./scripts/checkpacks`) before opening a PR; it checks
`packs/` and `packs/dist/*.zip` against upload rules. Built-in illustrations in
`web/assets/packs` are original MIT works from `scripts/gen-assets.mjs`; see
[SECURITY.md](SECURITY.md) for upload validation and the threat model.

## Documentation

Docs live in `docs/` and are published as a MkDocs Material site at
<https://vaproh.github.io/verity/docs/>. When behaviour, config defaults, API
shapes, limits or setup steps change, update the matching page (`API.md`,
`ARCHITECTURE.md`, `SECURITY.md`, `PQC.md`, `MIGRATION_V3.md`,
`POLICY_RULES.md`, `PLATFORM.md`, `INTEGRATIONS.md`, `PERFORMANCE.md`,
`DEVELOPMENT.md`) and `docs/index.md` if it affects the landing page.

- Use sibling Markdown links (`[API](API.md)`) and `assets/...` images so links
  work on GitHub and the docs site; link files outside `docs/` with GitHub URLs.
- Preview with `mkdocs serve`; `mkdocs build --strict` must pass (Pages treats
  warnings as errors). The interactive cognitive demo is `website/demo.html`
  (checked by `node website/tests/demo-check.mjs`); regenerate its samples with
  `go run ./scripts/gen-demo-assets`.

## Commits, pull requests and review

1. Fork and branch from `main` (`feat/provider-…`, `fix/widget-…`, `docs/…`).
2. Keep commits focused with a short imperative subject; conventional prefixes
   (`feat(api):`, `fix(risk):`, `docs:`, `test:`) are appreciated.
3. Keep PRs small. Describe what changed, why, how you tested it, and add
   screenshots for UI changes; call out new deps, migrations or licensing.
4. CI must be green — Go lint/vet/race, web typecheck/unit/bundle/e2e, stack e2e,
   Docker smoke and fuzz smoke; a maintainer reviews and merges when ready.
5. By contributing you agree your work is licensed under the MIT License
   (`LICENSE`) and that you have the right to submit it.

## Releases

Maintainers cut releases by pushing an annotated `vMAJOR.MINOR.PATCH` tag (for
example `v1.2.0`) to `main`, which runs `.github/workflows/release.yml`:
Go race tests and web checks, cross-compiled binaries for Linux/macOS (amd64 +
arm64) and Windows (amd64), add-on pack archives, `checksums.txt`, the
multi-arch image on `ghcr.io/vaproh/verity` (`1.2.0`, `1.2`, `latest`,
`sha-<short>`), and a GitHub Release with generated notes. Docs and the
showcase website deploy from `main` via `.github/workflows/pages.yml` (Pages
source: "GitHub Actions").

The full checklist — pre-tag gates, exact commands, post-release verification,
release notes, hotfixes, rollback and troubleshooting — is in
[RELEASING.md](RELEASING.md).

## Security

Do not open public issues for vulnerabilities. Report them privately via a
GitHub security advisory:
<https://github.com/vaproh/verity/security/advisories/new> (Repository → Security
→ Report a vulnerability), with versions, impact, reproduction and logs stripped
of secrets and real tokens. See [SECURITY.md](SECURITY.md) for the threat model.

## Code of conduct

Be respectful, constructive and patient. Harassment, discrimination, personal
attacks and publishing private information are unacceptable; maintainers may
remove contributions or ban participants. Report concerns privately via GitHub.
