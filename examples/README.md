# Verity examples

Small, runnable integrations for the Verity widget and server-side verification.
Every example talks to a Verity server; start one first (see `docs/DEVELOPMENT.md`):
in development mode it listens on `http://localhost:8080`, where you can sign in
to `/admin/`, create a site, and copy the public (`pub_...`) and secret (`vsk_...`)
keys.

| Example | Stack | What it shows | How to run |
|---|---|---|---|
| [`go/`](go/) | Go `net/http` + `sdk/go/verity` | `verity.Middleware` protecting `POST /submit`, demo page injected with site key/base URL | `cd examples/go && go run .` (env: `VERITY_BASE_URL`, `VERITY_SITEKEY`, `VERITY_SECRET_KEY`, optional `PORT`) |
| [`html/`](html/) | Static HTML, no build | Script-tag embed, token callback, disabled submit until verified | Edit constants in `index.html`, then open it or `python3 -m http.server` |
| [`react/`](react/) | Vite + React + TS | `integrations/react/VerityCaptcha.tsx` with ref `reset`, simulated submit | `cd examples/react && npm install && npm run dev` |
| [`vue/`](vue/) | Vite + Vue 3 + TS | `integrations/vue/VerityCaptcha.vue` with events and exposed methods | `cd examples/vue && npm install && npm run dev` |
| [`svelte/`](svelte/) | Vite + Svelte (legacy syntax) + TS | `integrations/svelte/VerityCaptcha.svelte` with callback props and exported methods | `cd examples/svelte && npm install && npm run dev` |
| [`step-up/`](step-up/) | Go `net/http` | Post-quantum second factor: one-time code (HMAC-SHA3-512) + ML-DSA-65 step-up token + Verity assurance floor (ECC-based passkey flows excluded) | `go run ./examples/step-up` |

## Environment for the Vite examples

The React, Vue and Svelte examples read two Vite variables at build/dev time:

```bash
VITE_VERITY_BASE_URL=http://localhost:8080   # Verity server origin (no trailing slash)
VITE_VERITY_SITEKEY=pub_your_sitekey         # public site key from the dashboard
```

Put them in a `.env.local` next to the example's `package.json`, or export them
before `npm run dev`. Defaults are `http://localhost:8080` and the placeholder
`pub_your_sitekey`; each app shows a note with the base URL it is using.

The Vite examples import their wrapper component straight from `../../integrations/<framework>/`
(the build config allows `../..` and resolves the wrapper's bare imports against the
example's own `node_modules`). In your own app, copy the wrapper file(s) into your
source tree instead.

## What each example does

- Shows a "Create account" heading, an email field, the widget, and a submit
  button that stays disabled until the widget reports a token.
- Shows a token indicator (prefix + length) and keeps the token in memory only.
- On submit, the Go example redeems the token for real via the middleware; the
  HTML and frontend examples simulate the backend and show a confirmation
  after a short delay. Wire a real backend with `docs/INTEGRATIONS.md`.
- Has a **Reset** button that clears the token and calls the widget's `reset()`.

## Build checks

```bash
cd examples/go && go build ./... && go vet ./...
cd examples/react && npm install && npm run build
cd examples/vue && npm install && npm run build
cd examples/svelte && npm install && npm run build
```

`node_modules/` and `dist/` are git-ignored; `package.json` and
`package-lock.json` are committed.
