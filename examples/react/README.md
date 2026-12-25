# React example

Minimal Vite + React + TypeScript app that renders the "Create account" form
with the wrapper from [`../../integrations/react/`](../../integrations/react/).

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
a confirmation, clears the token and calls `captchaRef.current.reset()`.

## Build

```bash
npm run build   # vite build -> dist/
npm run preview
```
