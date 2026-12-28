# AGENTS.md

Guidance for AI coding agents working in this repository. Humans: see [`CONTRIBUTING.md`](CONTRIBUTING.md).

## Project

**Verity** is a self-hostable, adaptive CAPTCHA platform: a single Go binary (`cmd/verity`) with an embedded SQLite database, an embeddable Shadow DOM widget (`web/widget`), a framework-free TypeScript admin dashboard (`web/dashboard`), image asset packs, and SDKs for Go, Python and Rust. Module path: `github.com/vaproh/verity`.

## Commands

| Task | Command |
|---|---|
| Setup | `make setup` (Go modules + `npm ci`) |
| Build binary | `make build` → `bin/verity` (uses committed web bundles) |
| Rebuild frontend | `npm run build` (widget + dashboard → committed `dist/`) |
| Go tests | `go test -race -count=1 ./...` or `make test-go` |
| Frontend unit tests | `npm run test:widget`, `npm run test:dashboard` |
| Typecheck | `npm run typecheck` |
| Frontend e2e | `npm run test:e2e:widget`, `npm run test:e2e:dashboard` |
| Full-stack e2e | `npm run test:e2e:stack` (builds `bin/verity`, real server + real dashboard) |
| Lint / vet | `make lint` (`gofmt -l`, `go vet`, `tsc --noEmit`) |
| Packs | `make packs-check`, `make packs` → `packs/dist/*.zip` |
| Benchmarks / load | `make bench`, `make load` |
| Docs site | `mkdocs build --strict` (see `mkdocs.yml` / `.github/workflows/pages.yml`) |
| Crypto policy scan | `go run ./scripts/checkpq` (must print `checkpq: no legacy/disallowed crypto references in first-party files`) |
| Resolved config | `go run ./cmd/verity config show --config verity.yaml` (secrets redacted) |

CI (`.github/workflows/ci.yml`) runs all of the above; push to `v*` tags triggers `.github/workflows/release.yml` (binaries, pack archives, GHCR image, GitHub release). Maintainer release checklist and recovery steps: `docs/RELEASING.md`.

## Layout

- `cmd/verity` — binary: `serve`, `backup`, `hash-password` (Argon2id PHC), `config show`, `pki init|sign|verify` (ML-DSA), `version`; `cmd/verity-gate` — reverse-proxy HTML gate with app profiles, signed device passports and login protection.
- `internal/domain` — shared types: site config, challenge states, risk signals, analytics.
- `internal/config` — YAML (file or alphabetically merged config directory) + env config, production safety validation, TLS profile (`pq-strict` default / non-PQ `compat` opt-in).
- `internal/engine` — challenge orchestration, lifecycle, risk → action, verification, siteverify.
- `internal/providers` — `pow`, `arithmetic`, `image`, `text`, `audio` and procedural `cognitive` (`hidden_clicks`, `path_trace`, `rotate_match`; adaptive 1–2 step chains) providers.
- `internal/risk` — collectors and deterministic scoring policy.
- `internal/policy` — ordered first-match site policy rules engine (`docs/POLICY_RULES.md`), exposed through site config `policies`, admin evaluate/presets endpoints; the risk block band still wins before policy evaluation.
- `internal/pq` — the only first-party crypto surface: SHA3-512, HMAC-SHA3-512, SHAKE256, Argon2id passwords and memory-bound PoW, ML-DSA PKI, ML-KEM helpers; `internal/geoip` optional offline CSV lookup.
- `internal/assets` — image validation, uploads, ZIP/pack import (`pack.json` manifests), built-in pack seeding.
- `internal/storage` + `internal/storage/sqlite` — store interface, SQLite implementation, embedded SQL migrations.
- `internal/api` — public + admin HTTP handlers, middleware, embedded dashboard serving.
- `internal/token`, `internal/ratelimit`, `internal/gatedevice` — CSPRNG tokens/hashing/Argon2id passwords (delegating to `internal/pq`), in-memory limiter, signed verity-gate device passport helpers.
- `web/widget` — TypeScript widget (Shadow DOM, esbuild) with `dist/widget.js`, `dist/widget.css` and lazy `dist/widget-pq.wasm` committed; `/widget-pq.wasm` and `/v/<alias>/widget-pq.wasm` are served by the binary.
- `web/dashboard` — TypeScript admin SPA (no framework, strict CSP) with `dist/` committed.
- `web/assets/packs` — built-in illustration packs (generated, committed).
- `packs/` — add-on packs (`photos-cc0`, `kenney-cc0`) with `pack.json` manifests and 256×256 tiles.
- `sdk/go/verity`, `sdk/python`, `sdk/rust` — server SDKs; `integrations/` — React/Vue/Svelte wrappers; `examples/`.
- `scripts/` — asset/audio generators, `checkpacks`, `checkpq`, `sha3sum.sh`, release binaries, load tester.
- `docs/` — API, architecture, security, performance, integrations, development; also the MkDocs source for the docs site.

## Conventions

- **Go:** stdlib `net/http` + `ServeMux`, `modernc.org/sqlite` via `database/sql`, YAML config with env overrides, `embed.FS` for static assets. Keep the core free of HTTP/HTML/SQLite imports. Errors are typed (`engine.Error`, `assets.Err*`, `storage.ErrNotFound`); wrap with `%w`.
- **SQL:** migrations are embedded SQL files applied once; make them additive (never edit a released migration). `modernc.org/sqlite` `Exec` only prepares the first statement — multi-statement SQL must be split. Use parameterized queries only.
- **Frontend:** vanilla TypeScript, no runtime dependencies, strict CSP on `/admin/`, all dynamic text rendered with `textContent`/DOM APIs (never `innerHTML` with server data), Shadow DOM for the widget. After editing `web/*/src`, run `npm run build` and commit `dist/` (CI fails on diff). Accessibility is part of done: keyboard flows, focus management, ARIA, reduced motion, axe scans in e2e.
- **Docs:** every feature lands with tests and docs (`README.md`, `docs/*.md`; keep cross-links working on GitHub and MkDocs). The docs site is built from `docs/` via `mkdocs.yml`. Crypto docs must stay honest: no "quantum-proof" claims, label `tls.profile: compat` as non-PQ, keep first-party vs external-toolchain boundaries in `docs/PQC.md`, and keep `go run ./scripts/checkpq` clean (banned: legacy hashes, legacy password KDFs, classical elliptic-curve/public-key primitives, passkey/hardware-security-key web standards; migration-only history belongs in `docs/PQC.md`/`docs/MIGRATION_V3.md`).
- **Packs/assets:** bundled or add-on images need permissive licensing only (CC0/public domain preferred; CC BY with attribution; no ImageNet, COCO, Unsplash, Pexels, or share-alike unless isolated with clear licensing). Keep provenance (`source`) per asset; `make packs-check` validates manifests, categories, 256×256 tiles and ZIP limits.

## Security guardrails (do not regress)

- Never trust client-provided verification, risk scores, browser telemetry or forwarded headers. Browser reports can only add friction, never lower server-observed risk; forwarded headers are honoured only from `trusted_proxies`.
- Never expose challenge answers in public payloads (including cognitive target coordinates/counts/rotation angles); answers, tokens hashes and secrets stay server-side.
- Device passports (`gate.device_secret`, `vd_` tokens) are admin-issued capabilities for native apps: verify HMAC, host, mode and expiry; never log `/d/<token>/`; keep device management cookie/`full`-scope only; revocation must take effect in gate immediately/within its check cache; never let a passport replace the app's own authentication.
- Verification tokens: 384-bit random, stored only as SHA3-512 hashes, single-use atomic redemption, bound to site/session/action/hostname; secret site keys 512-bit, sessions 36 bytes. Admin passwords are Argon2id PHC only (`docs/PQC.md`); no legacy hash/KDF or classical ECC/RSA primitives in first-party code. Session/CSRF: admin mutations require same-origin + CSRF header.
- Proof of work/tickets: `argon2id-memory-bound-v1` (difficulty = memory-cost exponent 4..12, default 8, 2 passes; bounded server verifier semaphore max 4; `widget-pq.wasm` lazy-loaded; no fallback if WebAssembly is unavailable — show the localized error). Ticket/proof bindings: `verity-ticket-v3:<ticket>` / `ticket:<ticket>` and `verity-pow-v3:<challenge>:<session>:<expires_at>` / `<challenge>:<session>`; answers/`ticket_nonce` are decimal first 8 bytes of the Argon2id output.
- TLS: default `tls.profile: pq-strict` (ML-KEM-1024, ML-DSA-87 CA/ML-DSA-65 leaf from `verity pki init`, `TLS_AES_256_GCM_SHA384` via `deployments/pq-tls`); mainstream browsers/CDNs/GitHub Pages need explicit non-PQ `compat`. Never describe `compat` as post-quantum.
- Policy rules: site config `policies` is validated before save; preview endpoints are read-only; risk block band still wins before policy evaluation; a policy `allow`/`limited` rule may only issue a token when risk is passive/monitor, the assurance floor permits it, the fingerprint is not suspicious and (in hardened production) the client identity is already verified/trusted — it must never bypass a challenge/strong band or the first-visit ticket + strong challenge. Never let client-supplied risk or an unvalidated draft bypass live gating.
- Public API uses no cookies and never grants credentialed CORS. Require `X-Verity-Token`/body session. Uploads: sniffed content + full decode, no SVG/executables, ZIP traversal/bomb/symlink protection; `pack.json` is validated before any import.
- Production mode refuses weak/placeholder admin passwords, legacy admin password hashes, non-HTTPS `base_url`, userinfo in URLs, and out-of-range limits (including PoW difficulty 4..12). Keep secrets out of logs and audit data; IPs are keyed hashes (IPv6 bucketed to /64).
- Do not add telemetry, third-party runtime requests, or external fonts/scripts to production pages.

## Testing expectations

New behaviour needs a test at the right level: pure logic in unit tests, HTTP behaviour in `internal/api` tests, SQLite concurrency in `internal/storage/sqlite`, browser flows in Playwright (`web/widget`, `web/dashboard`, `web/e2e`). Security-sensitive fixes need a regression test. Run the relevant race tests and `npm run test:e2e:stack` for cross-cutting changes.
