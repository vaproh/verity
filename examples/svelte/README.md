# Svelte example

Minimal Vite + Svelte 5 + TypeScript app that renders the "Create account" form
with the wrapper from [`../../integrations/svelte/`](../../integrations/svelte/).
The wrapper uses classic Svelte syntax; Svelte 5 compiles it in legacy mode (the
compiler prints deprecation warnings, which is expected).

## Run

```bash
npm install
VITE_VERITY_BASE_URL=http://localhost:8080 VITE_VERITY_SITEKEY=pub_... npm run dev
```

Or create a `.env.local`:

```bash
VITE_VERITY_BASE_URL=http://localhost:8080
VITE_VERITY_SITEKEY=pub_your_sitekey
```

Defaults are `http://localhost:8080` and `pub_your_sitekey`; the app shows the
base URL it is using. Submit is simulated in the browser: it waits 600 ms, shows
a confirmation, clears the token and calls `captcha.reset()`.

## Build

```bash
npm run build   # vite build -> dist/
npm run preview
```
