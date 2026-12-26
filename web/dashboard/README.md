# Verity admin console (`web/dashboard`)

The administration dashboard for Verity: a framework-free TypeScript single-page app
(`#/overview`, `#/analytics`, `#/sites`, `#/keys`, `#/challenges`, `#/appearance`,
`#/intelligence`, `#/assets`, `#/security`, `#/login`) built with esbuild and served by
the Go binary at `/admin/`.

No runtime dependencies. No inline scripts, no `eval`, no external fonts, scripts or
images — everything ships in `dist/` so it works under a strict CSP
(`script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; connect-src 'self'`).
All API data is rendered with `textContent` / DOM APIs; `innerHTML` is used only for
static, trusted SVG icon markup and the brand mark.

## Commands (from the repository root)

```bash
npm run build:dashboard        # node web/dashboard/build.mjs → web/dashboard/dist
npx tsc -p web/dashboard/tsconfig.json --noEmit
npm run test:dashboard         # node --test "web/dashboard/test/*.test.mjs" (unit tests)
npm run test:e2e:dashboard     # playwright test -c web/dashboard/playwright.config.ts
node web/dashboard/mock/server.mjs   # mock API + dashboard + widget on :4173
```

Open `http://localhost:4173/admin/` and sign in with **`admin` / `verity-admin-123`**.

Playwright uses `VERITY_CHROMIUM_PATH` if set, otherwise the cached Chromium at
`~/.cache/ms-playwright/chromium-1259/chrome-linux64/chrome`, launched with `--no-sandbox`.
`test:e2e:dashboard` starts the mock server automatically (or reuses one already on
port 4173).

## Layout

```
web/dashboard/
├── build.mjs                  esbuild bundle (app.js + app.css minified, es2020), copies index.html + fonts
├── tsconfig.json              strict TS for src/
├── playwright.config.ts       e2e config (Chromium, mock webServer)
├── mock/server.mjs            dependency-free mock of the admin API + static server + widget stub
├── src/
│   ├── index.html             single page shell (no inline script/style)
│   ├── main.ts                boot, auth gate, hash router, sidebar/top bar shell, mobile drawer
│   ├── api.ts                 typed fetch client (/api/v1/admin), CSRF header, 401/429 handling
│   ├── store.ts               admin + sites + selected site (localStorage: selection only)
│   ├── theme.ts               System/Light/Dark mode + accent scheme state, storage, controls
│   ├── data.ts                shared types, defaults, tolerant response normalizers
│   ├── format.ts              pure formatters, parsers and validators
│   ├── charts.ts              pure chart geometry + SVG time-series renderer/tooltip
│   ├── snippets.ts            pure integration snippet generators + preview option builder
│   ├── routes.ts              pure route table + hash parsing
│   ├── icons.ts               hand-drawn 1.6px stroke SVG icons + V-check brand mark
│   ├── ui.ts                  h(), modal/confirm/secret dialogs, toasts, copy, tabs, toggles, fields…
│   ├── styles.css             design tokens + components + pages + responsive + reduced motion
│   ├── fonts/                 Inter Variable + JetBrains Mono (woff2) with their OFL license texts
│   └── pages/                 login, overview, analytics, sites, keys, challenges, appearance,
│                              intelligence, assets, security, plus shared helpers and createSite dialog
├── test/
│   ├── unit.test.mjs          formatters, validators, chart geometry, snippets, routes, normalizers
│   └── e2e/*.spec.ts          Playwright: auth, overview, sites, keys, configure, assets, analytics,
│                              security, theme modes/schemes, axe accessibility scans (light + dark)
└── dist/                      committed build output (app.js, app.css, index.html, fonts/)
```

### Build output

`npm run build:dashboard` wipes and rebuilds `dist/`: `index.html` (copied), `app.js`
(ES module, minified), `app.css` (minified; fonts emitted to `dist/fonts/` with their
OFL license texts). `index.html` references `./app.css` and `./app.js` relatively so it
works under `/admin/` without a `<base>` tag. The build prints per-file sizes and warns
above the 900 KB budget (currently ≈ 800 KB, dominated by the Inter variable font).

## Design — "Verity verification console"

A calm, editorial security instrument rather than a template dashboard:

- **Palette:** warm paper canvas `#f6f5f1`, card `#fcfbf8`, ink `#141416`, hairline rules
  `#e3e1da`; one confident accent (ultramarine `#4f46e5` by default, widget-compatible),
  vermilion `#c53d24` for destructive/blocked, emerald `#15803d` for success, amber
  `#b45309` for warnings, teal `#0f766e` for the monitor band. Every colour is a CSS
  custom property (`--paper`, `--ink-3`, `--accent-fill`, `--chart-*`, `--band-*`, `--code-*`,
  `--shadow-*`), with dark mode overrides for the same semantic tokens.
- **Themes & color schemes:** System / Light / Dark plus four accent schemes —
  Ultramarine (`indigo`, default), Emerald (`emerald`), Rose (`rose`), Slate (`slate`).
  Controls live in the sidebar footer and on the login screen (theme mode segmented
  control + accent swatches). `theme.ts` persists the choices in `localStorage` under
  `verity.theme` (`system|light|dark`, default `system`) and `verity.accent`
  (`indigo|emerald|rose|slate`, default `indigo`) and sets `data-theme` (resolved
  `light|dark`), `data-theme-mode` and `data-accent` on `<html>` as soon as `main.ts`
  loads (`initTheme()`), before boot. `system` follows `prefers-color-scheme` live via
  `matchMedia`; CSS also has a pre-init `@media (prefers-color-scheme: dark)` fallback for
  `html:not([data-theme])` so there is no light flash before the module runs, and sets
  `color-scheme` alongside the meta tag. Risk-band and severity/success/warning colours stay
  semantically stable across schemes (bands use `--band-*` tokens, chart series use
  `--chart-*` tokens); accents drive `--accent`, `--accent-fill`, `--accent-ink`,
  `--accent-wash`, `--accent-line`, `--accent-border`, `--accent-ring`, `--accent-bright`
  and `--accent-glow`.
  **Adding a scheme:** add the id and label to `ACCENT_SCHEMES` in
  `web/dashboard/src/theme.ts`, add a light block `html[data-accent="<id>"] { … }` and a
  dark block `html[data-theme="dark"][data-accent="<id>"] { … }` defining the accent tokens
  in `web/dashboard/src/styles.css`, add a
  `.theme-swatch[data-accent-option="<id>"] .theme-swatch__dot` swatch colour, and extend the
  scheme assertions in `test/e2e/theme.spec.ts`.
- **Type:** Inter variable for UI; JetBrains Mono for overline labels (11px, uppercase,
  letter-spaced), identifiers, code and tabular numerals. Bundled locally, with solid
  system fallbacks in the stack and `font-display: swap`.
- **Signature motifs:** the rounded indigo tile with a white "V-check" mark; a segmented
  0–100 risk-band meter (green → teal → indigo → amber → vermilion) on login and in
  Browser intelligence; mono overlines with hairline rules that structure every section.
- **Layout:** 236px fixed sidebar with grouped nav (Monitor / Configure / System),
  environment chip and admin block; sticky top bar with breadcrumb, global site selector
  and the page's primary contextual action. Below 900px the sidebar becomes an off-canvas
  drawer (focus trap, Esc, overlay click, focus return, inert background) and the top bar
  wraps the site selector onto its own row.
- **States:** every button, input, toggle, tab and row has hover, active, focus-visible
  (2px accent ring), disabled and loading states; skeletons/spinners while loading;
  helpful empty states; error states with retry; toasts in a polite live region; modals
  with focus trap, Esc/overlay close and focus return. `prefers-reduced-motion` disables
  animations and transitions.
- **Fonts:** `InterVariable.woff2` (SIL OFL, 343 KB), `JetBrainsMono-Regular/SemiBold.woff2`
  (SIL OFL, ~90 KB each). License texts ship in `dist/fonts/OFL-*.txt`.

## Pages

| Route | What it does |
|---|---|
| `#/overview` | Onboarding with 3 steps when there are no sites; otherwise 24h metric strip (5 tiles), 24h activity chart with toggleable legend and hover/keyboard tooltip, challenge mix bars, recent risk decisions (limit 6), quick-start embed snippet with copy, recent audit activity. |
| `#/analytics` | Range segmented (24h/7d/30d) + refresh; 8 stat cards; SVG time-series with legend toggles, hover/keyboard tooltip, `role="img"` summary and an expandable data-table alternative; challenge-type table; risk-band distribution; latency/completion tiles; top actions; empty state for zero traffic. |
| `#/sites` | Sites table (name, id, active public key with copy, 24h requests/verified, created, actions). Create dialog shows the secret key once with embed snippet. Detail drawer with stats, key, config shortcuts and delete. Delete requires typing the exact site name. |
| `#/keys` | Active public key with copy, key history, rotate flow (confirm → secret shown once), six copyable snippet tabs: HTML, React, Vue, Svelte, Verify (Go), Verify (cURL). |
| `#/challenges` | Adaptive policy (passive approval, **always require a challenge** per site — off, any interactive, image, text, arithmetic, audio or proof of work — audio alternative, interactive/strong order chips), provider settings (including image **asset pack** chips from the site's available packs; empty = all packs) (PoW 10–24, arithmetic ops + difficulty, image mode/categories/grid/attempts, text length/font/background/attempts, audio language/length/attempts), origins + hostnames with line validation. Save bar with dirty state; PATCH sends only `{challenge, origins, hostnames}`. |
| `#/appearance` | Theme, size, **verification flow** (`checkbox` = I'm not a bot + popup, or `inline` = auto-start), locale, branding, 7-color palette (swatches + validated hex, presets Indigo/Emerald/Rose/Mono), radius 0–24, font, logo, background. Live preview renders the real `/widget.js` with unsaved options in preview mode (`Verity.render(mount, {theme, size, colors, radius, font, logo, background, branding, locale, apiBase, preview: true})`), which shows the verified card **without any network request** (no config fetch, challenge creation or verify), canvas switch (Paper/Ink/Checker; `auto` resolves against the canvas), friendly placeholder if the widget is missing or renders nothing. Save bar: Restore defaults, Reset to saved, Save. |
| `#/intelligence` | Live 0–100 band meter with 5 bands driven by four threshold inputs (strictly ascending validation), six collector cards with toggles and the real signal names, dispositions legend, collapsible "Advanced: signal weights" table (0–10, duplicate/empty validation), save bar, and recent decisions table (limit 25) with inline expansion showing every signal (category, disposition, value, confidence, signed points, "unavailable — contributes 0", explanation). |
| `#/assets` | Built-in library + per-site uploads. Stats (built-ins, site uploads, quota), scope segmented, category filter chips (7 + Custom), debounced search, pack select, responsive card grid with lazy images and error fallback, Load more pagination (60/page), upload dialog (single file via FormData; drag & drop; 413/415/422 friendly errors; result summary), delete uploads with confirmation. Built-ins are read-only. |
| `#/security` | Change password form (policy hint + mirrored inline validation + server errors), **Sign-in protection** card (opt-in "Require a Verity challenge on admin sign-in" toggle with toast/error state), 16 posture tiles (including the sign-in challenge state), rate limit table, hardening checklist, audit log with All/Warn/Error filters, expandable pretty-printed JSON `data` in `<pre>` and refresh. |
| `#/login` | Boots by fetching `GET /api/v1/admin/login/config` (retryable error screen if unreachable). Dark brand panel (dot grid, headline, three feature lines, risk-meter specimen) + sign-in form. When the challenge is required, a labelled "Verity verification" block sits above the password field, loads `/widget.js` once (idempotent, retry on failure), renders `Verity.render(..., {sitekey, action: "admin_login", theme: light/dark})`, disables Sign in until a token arrives ("Complete the verification to continue"), re-renders on dashboard theme changes, and resets the widget after `invalid_credentials` / `challenge_required` / `invalid_challenge` so every attempt uses a fresh token. Remembers the intended route, shows inline errors and 429 messages, and stores the CSRF token only in memory. |

## Auth & API behaviour

- Boot calls `GET /api/v1/admin/me`; `200` enters the app, `401` shows login, other
  failures show a retryable error screen. After login the app re-reads `/me` (for
  environment/version) and loads sites.
- The login screen always fetches `GET /api/v1/admin/login/config` first; a network
  failure shows a retryable error instead of the form. When `challenge_required` is
  true the page loads `/widget.js` same-origin, renders the widget with `action:
  "admin_login"` and the resolved dashboard light/dark theme, and sends `verity_token`
  with the credentials. A `401` resets the widget and clears the token (the server
  consumed it); `403 challenge_required` / `invalid_challenge` show the message and reset.
  Sessions also end after 30 minutes idle (server-enforced) in addition to the 12 hour
  absolute lifetime; any 401 still returns to login with the intended route.
- Every request uses `credentials: "same-origin"`; every mutating request sends
  `X-CSRF-Token` from memory. CSRF tokens are never written to `localStorage` or
  `sessionStorage`.
- Any `401` from an authenticated call clears state and shows login with
  "Your session ended…"; after re-authentication you return to the route you were on.
  `429` responses show the server message prefixed with "Too many requests:".
- The selected site id is persisted under `verity.selectedSite`; the global site selector
  drives Analytics, API keys, Challenges, Appearance, Browser intelligence and Assets.
  Creating the first site selects it automatically.
- Hash router: `#/overview`, `#/analytics`, `#/sites`, `#/keys`, `#/challenges`,
  `#/appearance`, `#/intelligence`, `#/assets`, `#/security`, `#/login`; unknown hashes
  resolve to overview (with `history.replaceState`).

## Mock server (`mock/server.mjs`)

Plain Node `http`, no dependencies, in-memory state, resets on restart:

- Admin auth: cookie `verity_admin=<token>; HttpOnly; SameSite=Strict; Path=/`, login
  `admin` / `verity-admin-123`, CSRF enforced on every mutating admin route (403
  `csrf_invalid` otherwise).
- Seeds 2 sites (Nimbus Store, Harbor Docs) with keys, config history and stats;
  154 built-in assets (7 categories × 22, served as generated SVG illustrations);
  16 risk decisions for Nimbus and 6 for Harbor; 14+ audit entries.
- Analytics fixtures are deterministic per site/range/time bucket (24 hourly or 7/30
  daily buckets) with internally consistent totals; Harbor Docs has an audio type with
  `null` completion percentiles to exercise "—"; new sites return zero analytics.
- Real endpoints: `GET /login/config` (returns `{challenge_required, sitekey}`, never
  revealing anything else), `POST /login` (when the challenge is enabled requires a
  `verity_token` starting `vfy_`; missing → `403 challenge_required`, other → `403
  invalid_challenge`), `/logout`, `/me`, `/password` (validates current password and
  mirrors the server password policy: 12–200 chars, two character classes, no username,
  not common), `/sites` CRUD, `/sites/{id}` GET/PATCH (JSON merge patch, null reverts
  to default, unknown keys rejected, server-side validation), `/sites/{id}/keys`,
  `/sites/{id}/keys/rotate`, `/analytics`, `/risk/decisions`, `/assets` GET/POST/DELETE,
  `/security` (posture includes `login_challenge_enabled`), and
  `POST /security/login-challenge` (`{enabled}`; creates a hidden internal site/key on
  first enable, audits the change, returns `{login_challenge_enabled, sitekey}`). The
  mock keeps the internal site separate from `state.sites`, so it never appears in the
  admin sites list or analytics; its public key serves `/api/v1/sites/{key}/config` and
  `/api/v1/challenges` returns a mock `vfy_mock_...` token so the real widget completes
  the challenge
- Uploads: multipart parsing without libraries; content sniffing for PNG/JPEG/WebP;
  >20 MB → 413, unsupported content → 415, >5 MiB image → 413, missing site → 422,
  quota 500 → 422; duplicates → `{imported: 0, skipped: 1}`; ZIP → 200 with an explanatory
  error (not imported). PNG/JPEG/WebP dimensions are read from headers; uploads are
  stored in memory and served at `/api/v1/assets/{id}/image`.
- Serves `dist/*` at `/admin/` (SPA fallback for extension-less paths), `/widget.js` from
  `web/widget/dist/widget.js` when built, otherwise a small preview stub that implements
  `window.Verity.render/reset/destroy/getResponse` with a styled placeholder card.
- Also implements the public widget endpoints (`GET /api/v1/sites/{public_key}/config`,
  `GET /api/v1/assets/{id}/image`, `POST /api/v1/challenges` returning a verified
  `vfy_mock_…` token, `POST /api/v1/siteverify`). The appearance preview itself does not
  call them: it renders the widget with `preview: true`.
- Test helper: `POST /__mock/reset` (optional `?empty=1`) wipes mutable state and reseeds;
  used by every e2e test for isolation.

## Tests

- **Unit** (`test/unit.test.mjs`): bundles the pure modules with esbuild and imports them
  in Node. 20 tests covering number/percent/ms/byte/TTL/date/relative formatting, hex
  colors, origins/hostnames parsing, threshold validation, identifier helpers, nice axis
  scales, time-series geometry invariants (bar bounds, stacks ≤ requests, hidden series,
  zero data), band segments, band/rank percentages, snippet generation, preview option
  resolution (`auto` vs canvas), route parsing, config defaults, admin password policy
  validation and all response normalizers (flat and wrapped shapes, missing fields,
  login config, `login_challenge_enabled`).
- **E2E** (`test/e2e/*.spec.ts`): auth (wrong/correct password, intended route, logout,
  expired session, boot 401, mobile drawer), overview, sites, keys, challenges,
  appearance, intelligence, assets, analytics, security (posture with sign-in challenge
  tile, password policy inline errors, audit filters, sign-in protection toggle →
  sign-out → challenge login flow with wrong-password reset, widget light/dark re-render
  and persisted toggle), theme modes/schemes (`theme.spec.ts`: dark mode persistence
  across reload, live System `prefers-color-scheme`, accent token/persistence in light
  and dark) and axe scans in light and dark modes (plain login, login with the Verity
  challenge in both themes, every page, dialogs, expanded decision, open mobile drawer,
  including a non-default scheme). Each test resets the mock first.

## Mock server vs. real backend

The dashboard targets the contract in `docs/API.md`. Where the docs leave response
envelopes open, `src/data.ts` normalizes tolerantly (see "Assumptions" below). The mock
server returns the shapes the dashboard prefers; the normalizers accept the common
alternatives (raw arrays, `{sites: […]}` / `{keys: […]}` / `{decisions: […]}` /
`{assets: […]}` wrappers, nested `{site: {…}, key: {…}}` on create).

## Assumptions & contract ambiguities

1. **Admin response envelopes.** These now mirror the real backend (see `docs/API.md` → "Admin response shapes") and are covered end to end by `web/e2e/tests/zz-dashboard.spec.ts`:
   `GET /sites → {sites:[…]}`,
   `POST /sites → {site, config, keys:{key_id, public_key, secret_key}}`,
   `GET /sites/{id} → {site, config, keys:[…], stats}`,
   `GET /sites/{id}/keys → {keys:[…]}`, `POST …/keys/rotate → 201 {keys:{…}, revoked}`,
   `GET /risk/decisions → {decisions:[…]}`, `GET /assets → {assets, total, limit, offset, quota:{used, limit}}`,
   `POST /assets → {imported, skipped, errors, assets}`, `GET /security → {posture, audit}`.
   `normalizeKeyPair` accepts both the real `{keys:{…}}` envelope and the older flat shapes.
2. **Sites list stats.** The list endpoint is not documented to include 24h counters. If
   flat `requests_24h`/`verified_24h` or `stats_24h` are absent, the Sites page fetches
   `GET /sites/{id}` per row to fill stats.
3. **Upload response.** Assumed to report `{imported, skipped, errors}` (counts + string
   errors); a single `{asset: …}` response is treated as one import. ZIP imports are not
   available in the mock.
4. **Asset list quota.** Uses `quota: {used, limit}` when present; otherwise derives
   `used` from the site-scope total and assumes the documented default limit of 500.
   `category=custom` filtering is done client-side for that chip, as the backend list may
   only know built-in categories.
5. **Password errors.** A wrong current password returns `401 invalid_credentials`
   (matching the real backend). `changePassword` opts out of the global 401 → login
   redirect (`authRedirect: false`), so the form shows an inline error and the admin stays
   signed in. Other admin calls still treat 401 as an expired session. New-password rule
   violations return `422 validation_failed`.
6. **Change-password session.** Assumed the existing session and CSRF token stay valid
   after a successful password change.
7. **Strong verification order.** The server allows an empty `strong_order`; the UI
   requires at least one strong challenge (per the dashboard brief) to avoid a band with
   no fallback. Interactive order likewise requires at least one.
8. **`text.font` values** follow `internal/domain/config.go` (`sans`, `mono`, `bold`,
   `mono-bold` — labelled "Mono bold").
9. **Risk signal "effective points".** Decision signals from the API carry `points` and
   `confidence`; applied weight-overrides are not part of the persisted decision. The
   expanded table shows the signal's signed `points` (with confidence in its own column)
   rather than recomputing a weighted value that might differ from what was applied.
10. **Integrations snippets.** React/Vue/Svelte snippets import the local wrapper files
    from `integrations/` (`./VerityCaptcha`, `./VerityCaptcha.vue`, `./VerityCaptcha.svelte`
    — copy the matching folder next to your component), use `apiBase` (`api-base` in Vue)
    and the real `onVerify` / `onExpired` callbacks (`@verify` / `@expired` in Vue). The
    short overview embed line has no `defer`, so the inline `Verity.render(...)` call runs
    after `widget.js`; the full HTML snippet keeps `defer` and wraps the call in
    `DOMContentLoaded`. The Go snippet mirrors `verity.Middleware(cfg, handler)`.
11. **`/admin/me` environment/version.** Shown in the sidebar chip and footer when
    provided; hidden/neutral when absent.
12. **Widget preview detection.** The real widget is rendered with `preview: true`
    (verified state, no network requests). It attaches an open Shadow DOM to the host
    element, so success is detected by child nodes *or* a non-empty `shadowRoot`; if
    neither appears within ~350 ms a friendly "Preview unavailable" placeholder is shown
    instead of an empty canvas.
13. **Landing route for `#/login`.** Authenticated visits redirect to `#/overview`;
    unauthenticated visits to any other route remember the intended hash.

## Known limitations

- Unsaved changes on Challenges / Appearance / Browser intelligence are not guarded when
  navigating away (the Discard button resets explicitly; reloading the page drops edits).
- The site detail "delete" and asset "delete" rely on the server cascading behaviour; the
  UI refreshes from the API afterwards.
- Built-in thumbnails fall back to a neutral placeholder if `/api/v1/assets/{id}/image`
  fails; the mock serves generated SVG illustrations for built-ins.
- Analytics chart tooltips are pointer/keyboard driven; touch users get the expandable
  data table as the complete alternative.
- Console theme and accent are stored per browser profile (`localStorage`), not synced
  across devices; the widget's own dark theme is previewed via the canvas switch.
- Very large asset libraries paginate 60 at a time; client-side "Custom"/pack filters only
  apply to pages already loaded.

## Access page

The **Access** page (`#/access`) configures action policies (assurance, TTL, client IP binding, mint quotas), the crawler/agent policy with a balanced preset, service agent traffic over the last 24 hours, a service check simulator that previews classification (User-Agent + IP) and the resulting policy action without sending traffic, traffic mode (automatic or manual normal/guarded/under_attack/block_new), and integrity markers (`/c/<token>` canaries with hit counts).
