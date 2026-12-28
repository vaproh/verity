# Verity Integration Guide

This guide covers the steps between having a Verity site key and having a
backend that accepts only verified requests:

- [How verification works](#how-verification-works)
- [Agent-hardened defaults (production)](#agent-hardened-defaults-production)
- [Plain HTML (script tag)](#plain-html-script-tag)
- [React wrapper](#react-wrapper)
- [Vue wrapper](#vue-wrapper)
- [Svelte wrapper](#svelte-wrapper)
- [Go SDK and middleware](#go-sdk-and-middleware)
- [REST siteverify for any language](#rest-siteverify-for-any-language)
- [Action and hostname checks](#action-and-hostname-checks)
- [Replay and expiry semantics](#replay-and-expiry-semantics)
- [Integrity-marker HTML injection (Go, Python, Rust)](#integrity-marker-html-injection-go-python-rust)
- [Native apps, TV and mobile clients](#native-apps-tv-and-mobile-clients)
- [Testing locally](#testing-locally)
- [Troubleshooting](#troubleshooting)

The HTTP contract (challenge endpoints, widget options, error shape, token
formats) lives in [API.md](API.md); this document does not repeat it.

## How verification works

> **Verification flow:** by default the widget shows an "I'm not a bot" checkbox; no challenge request is made until the visitor clicks it, and every challenge then opens in a popup (passive approval completes directly). Set `widget.verification_mode: "inline"` in the site config, or pass `verificationMode: "inline"` to `Verity.render()`, to auto-start and render challenges inside the widget instead. Framework wrappers forward the option unchanged.
>
> **Site-level override:** a site can set `challenge.force_challenge` so every non-blocked visitor must complete a challenge (for example always an image challenge) even when the risk score would allow passive approval. The widget needs no change — it simply receives `status: "challenge"` instead of a passive token and renders the challenge.

1. Your page renders the widget (`widget.js` + `Verity.render(...)`) with a
   public site key (`pub_...`) and an `action` such as `"signup"`.
2. The browser completes the flow and your `callback(token)` receives a
   short-lived token (`vfy_...`). In production the widget first handles any
   ticket PoW automatically; a new client identity then clears one strong
   visual challenge, while a verified returning human normally gets a silent
   PoW within the cheap-token quota. Tokens live 120 seconds by default and are
   issued for one action.
3. Your form sends the token to **your** backend.
4. Your backend calls `POST {verity-origin}/api/v1/siteverify` with your secret
   key (`vsk_...`), the token and optionally the client IP.
5. Only if siteverify returns `success: true`, the expected `action` and the
   expected `hostname` does your backend perform the protected action.

Never put a secret key (`vsk_...`) in browser code. Never treat a token as
verified until your backend has redeemed it.

## Agent-hardened defaults (production)

`env: production` enables a per-site hardened profile on every site, including
existing sites after upgrade. For most integrations the widget handles the
whole browser side; you only need to verify the token on your backend.

**Handled automatically by the widget (v3):**

- **Tickets and client identity.** When the server answers `ticket_required`,
  the widget lazily loads `widget-pq.wasm` (served beside `widget.js` at
  `/widget-pq.wasm` or `/v/<alias>/widget-pq.wasm`) and solves the single-use
  `argon2id-memory-bound-v1` ticket PoW (difficulty = memory-cost exponent
  4–12, default 8 = 16 MiB, 2 passes) with `verity-ticket-v3:<ticket>` /
  binding `ticket:<ticket>`; `ticket_nonce` is the decimal first 8 bytes of
  the Argon2id output. It retries with `ticket` / `ticket_nonce` and stores the
  signed client id (`vcid_...`, returned as `client_id`) in `localStorage`
  under a per-install storage tag, sending it on later requests and `verify`.
  Use the v3 widget bundle and its `widget-pq.wasm`; if WebAssembly is
  unavailable the widget shows a localized error and never falls back to a
  legacy primitive.
- **Browser evidence.** The widget sends the `browser` report and
  `fingerprint` vector that the hardened gate expects. A bare HTTP call to
  `/api/v1/challenges` without that shape returns `403 browser_required` —
  this is a schema/friction check, not a proof of humanity.
- **First-visit tier and quota.** A new signed client pays a ticket PoW and
  then clears a strong challenge (`assurance: 3`; the default `strong_order`
  leads with procedural cognitive puzzles and falls back to image/text, or an
  unlabeled odd-one-out when only mixed image is configured). The server tracks
  client state per site (unknown → `new` → `verified`); only a challenge bound
  to that client id promotes it. Verified returning humans follow the site's
  `action_policy` (default `min_assurance: pow`, silent PoW) within a
  cheap-token quota of 3/min and 10/hour per client; beyond it they must clear
  another strong challenge. Two-step cognitive chains are issued under
  strong/suspicious conditions and can be switched off per site.
- **Challenge presentation.** The default `verification_mode: "checkbox"`
  shows an "I'm not a bot" checkbox and opens every real challenge in a popup
  (passive approval completes inline). Set `widget.verification_mode:
  "inline"` or pass the `verificationMode` render option or wrapper prop for the
  auto-start inline panel. Cognitive puzzles render inside the same popup:
  click markers with removable pins, ordered click pins, a numeric count input,
  option tiles, a 0–359° rotation slider, a slide-to-fit slider and the animated
  sequence grid with locked timing, numbered pins, Clear and Replay. Two-step
  chains show a Next button and submit `{"steps":[...]}`.
- **Per-install alias and CSP.** The public API is also served under
  `/v/<alias>/...`. Load `https://<verity>/v/<alias>/widget.js` (or omit
  `apiBase` when the script came from there) and the widget derives the alias
  API base itself. Your CSP only needs to allow the same Verity origin in
  `script-src` and `connect-src` (plus `blob:` workers and `'wasm-unsafe-eval'`)
  for PoW/tickets; the wasm module is fetched from the same script origin.

**What your backend should do:**

- **Enforce an assurance floor for sensitive routes.** Production first-visit
  or strong challenges issue `assurance: 3`; interactive challenges issue `2`;
  proof-of-work and agent-policy tokens issue `1`; passive is `0` (production
  defaults turn passive approval off). Set `require_assurance` per route:
  ```go
  // Go: strong (3) for password reset / payment, interactive (2) for writes.
  mux.Handle("/checkout", verity.Middleware(cfg, checkoutHandler, verity.WithRequireAssurance(3)))
  ```
  ```python
  # Python
  app = VerityWSGIMiddleware(app, secret, server_url=url, action="checkout", require_assurance=2)
  ```
  ```rust
  // Rust (axum feature; actix-web is equivalent)
  .layer(VerityLayer::new(client).require_assurance(2))
  ```
  Match this with the site's `action_policy` (`min_assurance: "interactive"` or
  `"strong"` for that action) so the challenge the browser receives can meet
  the route's floor. Raising the floor in one place only will reject legitimate
  users; see [API.md](API.md#agent-hardened-protocol) and the dashboard **Access** page.
- **Reject `limited` tokens unless the action is safe for verified crawlers.**
  `siteverify` returns `access: "full"` or `"limited"` for agent-policy tokens
  and omits it for human tokens. SDK middlewares reject `"limited"` by default
  (`403 limited_access`) and every unknown `access` value; opt in only on
  read-only or low-risk routes with `WithAllowLimited(true)` /
  `allow_limited=True` / `.allow_limited(true)`. Keep `block` decisions as
  rejections; `challenge` decisions never issue a policy token.
- **Pass the client IP for IP-bound actions.** If an action policy uses
  `bind_remoteip: "exact"` or `"subnet"`, `siteverify` requires the same
  `remoteip` that created the token; missing it returns `missing-input-remoteip`
  and mismatch returns `ip-mismatch`. Pass the end-user IP through your proxy
  (see [Reverse proxy note](#reverse-proxy-note)) or through the SDK's
  `RemoteIP`/`remote_ip`/`remote_addr` callback.
- **Do not mint tokens from a script.** The challenge endpoints are a browser
  protocol: tickets, `browser`/`fingerprint` fields, single-use challenges and
  budgets exist to make scripted token minting expensive. Server-to-server
  checks use `siteverify` (and the SDKs) only.

Agent policy, traffic modes, canaries and the cost ceiling are described
in [SECURITY.md](SECURITY.md), [API.md](API.md#agent-hardened-protocol) and
[ATTACK_LAB.md](ATTACK_LAB.md). Site policy rules (`policies`, ordered
allow/challenge/block/flag/harder/limited/maze/weigh actions) are documented in
[POLICY_RULES.md](POLICY_RULES.md); the risk block band still wins before
policy evaluation. A real browser driven by a vision-capable agent can still
solve one visual challenge in roughly 70–120 s; use backend assurance floors,
account auth and a post-quantum step-up (one-time code + ML-DSA-65 token, see
`examples/step-up`) for high-value actions. ECC-based hardware/passkey flows
are excluded in v3. v3 cryptographic cutover steps are in
[MIGRATION_V3.md](MIGRATION_V3.md).

## Plain HTML (script tag)

```html
<script src="https://captcha.example.com/widget.js"></script>
<div id="captcha"></div>
<input type="hidden" name="verity_token" id="verity_token" />

<script>
  const widget = Verity.render("#captcha", {
    sitekey: "pub_your_sitekey",
    action: "signup",
    apiBase: "https://captcha.example.com",
    callback(token) {
      document.querySelector("#verity_token").value = token;
      document.querySelector("#submit").disabled = false;
    },
    expired() {
      document.querySelector("#verity_token").value = "";
      document.querySelector("#submit").disabled = true;
    },
    error(err) {
      console.error("Verity:", err.code, err.message);
    }
  });
</script>
```

- `Verity.render(target, options)` accepts a CSS selector or an `HTMLElement`.
- Instance methods: `widget.reset()` (clear token and restart),
  `widget.execute()` (start verification programmatically),
  `widget.getResponse()` (current token or `""`), `widget.destroy()`.
- Global helpers: `Verity.reset(target)`, `Verity.destroy(target)`,
  `Verity.getResponse(target)`.
- All render options (`sitekey`, `action`, `theme`, `size`, `colors`, `accent`,
  `trigger`, `density`, `shape`, `position`, `success_animation`, `radius`,
  `font`, `logo`, `background`, `branding`, `locale`, `apiBase`,
  `preferredType`, `verificationMode`, `reducedMotion`, `callback`, `expired`,
  `error`) are listed in [API.md](API.md#widget-javascript-api).
- `verificationMode: "checkbox" | "inline"` overrides the site's
  `widget.verification_mode` for this embed. Leave `apiBase` unset when
  loading `/v/<alias>/widget.js`; the widget derives the alias API base from
  the script URL. For a white-label deployment set `branding: false` and a
  `logo` of your own. Tickets, client identity and image tile URLs are handled
  by the widget automatically.

A complete static example is in [`examples/html/`](https://github.com/vaproh/verity/tree/main/examples/html).

## React wrapper

Source files: [`integrations/react/`](https://github.com/vaproh/verity/tree/main/integrations/react) —
`VerityCaptcha.tsx` (component + `loadVerity` helper) and `types.ts`. Copy both
into your project; the only runtime dependency is `react` (18 or 19). The
component uses `forwardRef` + `useImperativeHandle`, touches `window`/`document`
only in `useEffect` (SSR-safe), and shares one promise-cached script loader per
script URL.

```tsx
import { useRef, useState } from "react";
import { VerityCaptcha, type VerityCaptchaHandle } from "./VerityCaptcha";

export default function SignupForm() {
  const captcha = useRef<VerityCaptchaHandle>(null);
  const [token, setToken] = useState("");

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    const res = await fetch("/api/signup", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Verity-Token": token },
      body: JSON.stringify({ email: "user@example.com" }),
    });
    if (res.ok) {
      captcha.current?.reset();
      setToken("");
    }
  }

  return (
    <form onSubmit={submit}>
      <VerityCaptcha
        ref={captcha}
        sitekey="pub_your_sitekey"
        action="signup"
        apiBase="https://captcha.example.com"
        onVerify={setToken}
        onExpired={() => setToken("")}
        onError={(err) => console.error(err.code, err.message)}
      />
      <button type="submit" disabled={!token}>Create account</button>
    </form>
  );
}
```

### Props

| Prop | Type | Default | Notes |
|---|---|---|---|
| `sitekey` | `string` (required) | — | Public site key |
| `action` | `string` | widget default | Passed to the challenge; verify the same value server-side |
| `theme` | `string` | `"auto"` | `auto \| light \| dark` |
| `size` | `string` | `"normal"` | `compact \| normal \| expanded` |
| `colors` | `Record<string, string>` | — | `primary`, `background`, `text`, `border`, `muted`, `success`, `error` |
| `radius` | `number \| string` | — | Corner radius |
| `font` | `string` | — | Font family override |
| `logo` | `string` | — | Logo image URL |
| `background` | `string` | — | Background image URL or CSS value |
| `branding` | `boolean` | `true` | Show Verity branding |
| `locale` | `string` | `"auto"` | `auto \| en \| hi \| es \| fr \| de \| pt` |
| `apiBase` | `string` | widget default | Verity server origin |
| `preferredType` | `string` | — | e.g. `"audio"` |
| `verificationMode` | `"checkbox" \| "inline"` | site config (`"checkbox"`) | Override the site's `widget.verification_mode` for this embed |
| `reducedMotion` | `boolean` | — | Reduce animations |
| `scriptSrc` | `string` | `` `${(apiBase \|\| "https://captcha.example.com").replace(/\/+$/, "")}/widget.js` `` | Widget script URL |
| `className` | `string` | — | Class on the container `<div>` |
| `style` | `React.CSSProperties` | — | Inline style on the container `<div>` |
| `onVerify` | `(token: string) => void` | — | Fresh token issued |
| `onExpired` | `() => void` | — | Current token expired in the browser |
| `onError` | `(err: { code: string; message: string }) => void` | — | Widget errors; `code: "script_load_failed"` if `widget.js` cannot load |
| `onReady` | `(instance: VerityWidgetInstance) => void` | — | Called with the widget instance after render |

### Ref methods

| Method | Description |
|---|---|
| `reset()` | Clear the current token and restart the widget |
| `execute()` | Start verification programmatically |
| `getResponse()` | Current token, or `""` |

Changing `sitekey`, `action`, or any visual option destroys and re-renders the
widget. Callbacks are stored in refs, so changing them does not re-render.
`loadVerity(scriptSrc)` is exported from `VerityCaptcha.tsx` and returns
`Promise<VerityGlobal>`; the loader reuses an existing `<script>` tag for the
same URL and deletes its cache entry on failure so a later mount can retry.

## Vue wrapper

Source files: [`integrations/vue/`](https://github.com/vaproh/verity/tree/main/integrations/vue) —
`VerityCaptcha.vue` (`<script setup lang="ts">`) and `verity.ts` (types +
`loadVerity`). The only runtime dependency is `vue` (3.x).

```vue
<script setup lang="ts">
import { ref } from "vue";
import VerityCaptcha from "./VerityCaptcha.vue";

const captcha = ref<InstanceType<typeof VerityCaptcha> | null>(null);
const token = ref("");

async function submit() {
  const res = await fetch("/api/signup", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Verity-Token": token.value },
    body: JSON.stringify({ email: "user@example.com" }),
  });
  if (res.ok) {
    captcha.value?.reset();
    token.value = "";
  }
}
</script>

<template>
  <form @submit.prevent="submit">
    <VerityCaptcha
      ref="captcha"
      sitekey="pub_your_sitekey"
      action="signup"
      api-base="https://captcha.example.com"
      @verify="(t) => (token = t)"
      @expired="token = ''"
      @error="(err) => console.error(err.code, err.message)"
    />
    <button type="submit" :disabled="!token">Create account</button>
  </form>
</template>
```

### Props

Same names as the React props (without `style`, which falls through to the root
`<div>` along with any other non-prop attribute):

`sitekey` (required), `action`, `theme`, `size`, `colors`, `radius`, `font`,
`logo`, `background`, `branding`, `locale`, `apiBase`, `preferredType`,
`verificationMode`, `reducedMotion`, `scriptSrc`, `className`. In templates use
kebab-case (`api-base`, `script-src`, `preferred-type`, `verification-mode`,
`reduced-motion`).

### Events

| Event | Payload | Notes |
|---|---|---|
| `verify` | `token: string` | Fresh token issued |
| `expired` | — | Current token expired in the browser |
| `error` | `{ code: string; message: string }` | Widget errors; `code: "script_load_failed"` if `widget.js` cannot load |

### Exposed methods

Accessible via a template ref: `reset()`, `execute()`, `getResponse()`.
Changing `sitekey`, `action`, or visual props destroys and re-renders the
widget; the widget is created in `onMounted` and destroyed in
`onBeforeUnmount`, so the component is SSR-safe.

## Svelte wrapper

Source files: [`integrations/svelte/`](https://github.com/vaproh/verity/tree/main/integrations/svelte) —
`VerityCaptcha.svelte` (classic syntax: `export let`, `$:`, `onMount`/`onDestroy`)
and `verity.ts` (types + `loadVerity`). It works in Svelte 4 and in Svelte 5's
legacy mode (Svelte 5 prints a legacy-mode deprecation warning at compile time,
which is expected). No runtime dependency besides `svelte`.

```svelte
<script lang="ts">
  import VerityCaptcha from "./VerityCaptcha.svelte";

  let captcha: VerityCaptcha;
  let token = "";

  async function submit() {
    const res = await fetch("/api/signup", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Verity-Token": token },
      body: JSON.stringify({ email: "user@example.com" }),
    });
    if (res.ok) {
      captcha.reset();
      token = "";
    }
  }
</script>

<form on:submit|preventDefault={submit}>
  <VerityCaptcha
    bind:this={captcha}
    sitekey="pub_your_sitekey"
    action="signup"
    apiBase="https://captcha.example.com"
    onVerify={(t) => (token = t)}
    onExpired={() => (token = "")}
    onError={(err) => console.error(err.code, err.message)}
  />
  <button type="submit" disabled={!token}>Create account</button>
</form>
```

### Props

`sitekey` (required), `action`, `theme`, `size`, `colors`, `radius`, `font`,
`logo`, `background`, `branding`, `locale`, `apiBase`, `preferredType`,
`verificationMode` (`"checkbox"` or `"inline"`), `reducedMotion`, `scriptSrc`,
`class` (container class), plus callbacks:

- `onVerify(token: string)`
- `onExpired()`
- `onError(err: { code: string; message: string })` — also called with
  `code: "script_load_failed"` when `widget.js` cannot load.

### Methods

Exported and reachable with `bind:this`: `reset()`, `execute()`,
`getResponse()`. A reactive statement re-renders the widget when `sitekey`,
`action`, visual props, or the resolved script URL change after mount;
callbacks are read when events fire, so changing them does not re-render.
`onMount`/`onDestroy` contain all DOM access, so importing during SSR is safe.

## Go SDK and middleware

Package: `github.com/vaproh/verity/sdk/go/verity` (in this repository under
`sdk/go/verity`, standard library only). The root module includes it, so inside
this repo `go test ./sdk/...` works directly. From another module:

```
require github.com/vaproh/verity v0.0.0
replace github.com/vaproh/verity => /path/to/verity
```

### Config

```go
type Config struct {
    SecretKey   string        // required: vsk_...
    Action      string        // expected action for Middleware; empty = any action
    ServerURL   string        // required: base URL of the Verity server (http/https, trailing slash trimmed)
    Timeout     time.Duration // default 5s; applies when the request context has no earlier deadline
    HTTPClient  *http.Client  // optional; defaults to &http.Client{}
    TokenSource func(*http.Request) string // optional custom token extraction; tried first
    TokenField  string        // form/query field name; default "verity_token"
    RemoteIP    func(*http.Request) string // optional; default parses host from r.RemoteAddr
    OnError     func(http.ResponseWriter, *http.Request, *Error) bool // optional custom error response; return true if handled
}
```

`NewClient(cfg)` validates that `SecretKey` is non-empty and `ServerURL` is an
absolute `http(s)` URL with a host, trims trailing slashes from `ServerURL`, and
defaults `Timeout` to 5 seconds. On invalid configuration it returns
`*Error{Code: "invalid_config"}`.

### Client

```go
c, err := verity.NewClient(verity.Config{
    SecretKey: os.Getenv("VERITY_SECRET_KEY"),
    ServerURL: "https://captcha.example.com",
    Timeout:   5 * time.Second,
})
resp, err := c.SiteVerify(ctx, token, remoteIP)
// or send an explicit action override:
resp, err = c.SiteVerifyAction(ctx, token, remoteIP, "signup")
```

`SiteVerify(ctx, token, remoteIP)` sends

```http
POST {ServerURL}/api/v1/siteverify
Content-Type: application/json
Accept: application/json

{"secret":"vsk_...","response":"vfy_...","remoteip":"203.0.113.10","action":"signup"}
```

`remoteip` and `action` are omitted when empty; `SiteVerify` sends
`Config.Action` when set. It returns a `*SiteVerifyResponse`:

```go
type AgentInfo struct {
    Class    string `json:"class"`
    Crawler  string `json:"crawler"`
    Verified bool   `json:"verified"`
}

type SiteVerifyResponse struct {
    Success       bool       `json:"success"`
    SiteKey       string     `json:"sitekey"`
    Action        string     `json:"action"`
    Hostname      string     `json:"hostname"`
    ChallengeTS   time.Time  `json:"challenge_ts"`
    ChallengeType string     `json:"challenge_type"`
    ErrorCodes    []string   `json:"error-codes"`
    Assurance     int        `json:"assurance"`
    Access        string     `json:"access,omitempty"`
    Agent         *AgentInfo `json:"agent,omitempty"`
}
```

Behaviour:

- `success: true` → `(resp, nil)`.
- `success: false` → `(resp, *Error)` — the parsed response is still returned
  alongside the typed error, with `ErrorCodes` copied to `Error.ErrorCodes`.
- HTTP 429 → `*Error{Code: "rate_limited"}`.
- HTTP 5xx or any transport failure, including context timeout/cancellation →
  `*Error{Code: "server_unreachable"}`.
- Other non-2xx with `{"error":{"code","message"}}` → `*Error` with the server's
  `code`/`message`; without a parseable error body → `invalid_server_response`.
- HTTP 2xx with malformed JSON → `*Error{Code: "invalid_server_response"}`.

### Error type and codes

```go
type Error struct {
    Code       string
    Message    string
    StatusCode int      // HTTP status from Verity, 200 for success:false, 0 for transport errors
    ErrorCodes []string // raw siteverify error-codes
}
```

`*Error` implements `Error() string` and `Unwrap() error`; use `errors.Is` with
the exported sentinels and `errors.As` to inspect `Code`/`Message`.

| SDK / middleware code | Sentinel (`errors.Is`) | Cause | Middleware HTTP status |
|---|---|---|---|
| `missing_token` | `ErrMissingToken` | No token on the request, or siteverify `missing-input-response` | 403 |
| `invalid_token` | `ErrInvalidToken` | siteverify `invalid-input-response` | 403 |
| `token_expired_or_used` | `ErrTokenExpiredOrUsed` | siteverify `timeout-or-duplicate` (expired, already redeemed, or unknown) | 403 |
| `action_mismatch` | `ErrActionMismatch` | siteverify `action-mismatch`, or `Config.Action` differs from `resp.Action` | 403 |
| `ip_mismatch` | `ErrIPMismatch` | siteverify `ip-mismatch` | 403 |
| `missing_remoteip` | `ErrMissingRemoteIP` | siteverify `missing-input-remoteip` | 403 |
| `insufficient_assurance` | `ErrInsufficientAssurance` | `WithRequireAssurance(level)` and `resp.Assurance < level` | 403 |
| `limited_access` | `ErrLimitedAccess` | `resp.Access == "limited"` without `WithAllowLimited(true)` | 403 |
| `invalid_secret` | `ErrInvalidSecret` | siteverify `missing-input-secret` / `invalid-input-secret` | 502 |
| `verification_failed` | `ErrVerificationFailed` | `success:false` with any other or missing `error-codes` | 403 |
| `rate_limited` | `ErrRateLimited` | HTTP 429 from siteverify | 429 |
| `server_unreachable` | `ErrServerUnreachable` | Transport error, context timeout/cancel, HTTP 5xx | 502 |
| `invalid_server_response` | — | Malformed 2xx JSON, or unexpected non-JSON non-429/5xx HTTP response | 502 |
| `invalid_config` | — | `NewClient` validation failed (missing secret/server URL, non-absolute URL) | 500 |
| other server code | — | Non-2xx JSON error envelope with another `code` (e.g. `invalid_request`) | 502 |

`invalid_server_response` and `invalid_config` have no sentinel; check
`err.(*verity.Error).Code`. The `Code*` constants (`verity.CodeMissingToken`, …)
are exported for comparisons.

### Token sources

`TokenFromRequest(r, cfg)` extracts the token in this order:

1. `cfg.TokenSource(r)` if set (an empty result falls through).
2. `X-Verity-Token` header.
3. `Authorization: Bearer <token>` (scheme matched case-insensitively; any
   bearer value is accepted, trimmed).
4. Form or query field `cfg.TokenField` (default `verity_token`), via
   `r.FormValue` — this covers query strings, `application/x-www-form-urlencoded`
   bodies and `multipart/form-data`.

Whitespace is trimmed and `""` is returned when nothing is found. Request bodies
are **not** parsed when the request `Content-Type` is JSON (`application/json`
or `*+json`), so a downstream handler can still read the JSON body; put the
token in a header for JSON APIs. Form/query parsing is skipped when
`r.ContentLength > 1 MiB` (1<<20 bytes). The raw token is never logged.

### Middleware

```go
cfg := verity.Config{
    SecretKey: "vsk_...",
    Action:    "signup",
    ServerURL: "https://captcha.example.com",
}
mux.Handle("/signup", verity.Middleware(cfg, http.HandlerFunc(signupHandler)))

// Sensitive routes can demand a higher assurance level (0 passive, 1 pow/policy,
// 2 interactive, 3 strong). Limited agent tokens are still rejected by default.
mux.Handle("/checkout", verity.Middleware(cfg, http.HandlerFunc(checkoutHandler),
    verity.WithRequireAssurance(3)))
```

`Middleware(cfg, next)`:

1. Builds the client at wrap time. If `cfg` is invalid, it returns a handler
   that always responds `500` with `{"error":{"code":"invalid_config","message":"..."}}`
   and never calls `next`. (`ServerURL` is required; there is no implicit default.)
2. Extracts the token with `TokenFromRequest`. If empty, fails with `403`
   `{"error":{"code":"missing_token","message":"missing verification token"}}`
   without calling Verity or `next`.
3. Calls `SiteVerifyAction(r.Context(), token, RemoteIP(r, cfg), cfg.Action)`;
   the configured action is sent to siteverify when non-empty.
4. On error, writes the JSON error with the status from the table above.
5. On success, if `cfg.Action != ""` and `resp.Action != cfg.Action`, fails with
   `403` `action_mismatch`. With an empty `Action`, any action is accepted.
6. Rejects `access == "limited"` with `403 limited_access` unless
   `WithAllowLimited(true)` is passed; rejects `resp.Assurance` below
   `WithRequireAssurance(level)` with `403 insufficient_assurance`.
7. Only if all checks pass, calls `next.ServeHTTP(w, r)` with the request
   untouched (body included for JSON requests). The verified result is
   available in the handler via `verity.ResultFromContext(r.Context())`.

`Middleware(cfg, next, opts...)` accepts `verity.WithRequireAssurance(level)`
and `verity.WithAllowLimited(bool)`. Limited agent tokens are rejected by
default; normal human tokens omit `access` and are unaffected.

Error responses are JSON `{"error":{"code":"...","message":"..."}}` with
`Content-Type: application/json` and `Cache-Control: no-store`, and never
include the token. If `cfg.OnError` is set it runs first with the `*Error`; if
it returns `true` (meaning it wrote the response) the default response is
skipped. `verity.WriteJSONError(w, status, code, message)` writes the default
shape if you want to reuse it. Successful responses and headers from `next`
are passed through unchanged.

Custom error handling:

```go
cfg.OnError = func(w http.ResponseWriter, r *http.Request, e *verity.Error) bool {
    status := http.StatusForbidden
    switch e.Code {
    case verity.CodeRateLimited:
        status = http.StatusTooManyRequests
    case verity.CodeMissingToken, verity.CodeInvalidToken, verity.CodeTokenExpiredOrUsed,
        verity.CodeActionMismatch, verity.CodeVerificationFailed:
        status = http.StatusForbidden
    default:
        status = http.StatusBadGateway
    }
    if status == http.StatusTooManyRequests {
        w.Header().Set("Retry-After", "30")
    }
    verity.WriteJSONError(w, status, e.Code, e.Message) // or write your own body
    return true
}
```

Returning `false` (or leaving `OnError` nil) makes the middleware write the
default JSON error.

Custom token source and client IP:

```go
cfg := verity.Config{
    SecretKey:   os.Getenv("VERITY_SECRET_KEY"),
    ServerURL:   os.Getenv("VERITY_BASE_URL"),
    Action:      "signup",
    TokenSource: func(r *http.Request) string { return r.Header.Get("X-Captcha") },
    RemoteIP: func(r *http.Request) string {
        // Only trust this header if your reverse proxy overwrites it.
        return r.Header.Get("X-Real-IP")
    },
}
```

`RemoteIP(r, cfg)` returns `cfg.RemoteIP(r)` when set; otherwise it returns the
host part of `r.RemoteAddr` (IPv6 brackets stripped). `X-Forwarded-For` is
**not** trusted by default.

### Reverse proxy note

Behind a reverse proxy or load balancer, `r.RemoteAddr` is the proxy's address,
not the end user's, so `remoteip` sent to siteverify is the proxy IP unless you
supply `Config.RemoteIP`. Read the client IP only from a header your own proxy
sets or overwrites (for example `X-Real-IP`, or the right-most untrusted hop of
`X-Forwarded-For` when your proxy appends). Never trust a header that clients
can set directly. `remoteip` is advisory information passed to siteverify; token
redemption security does not depend on it, so a wrong value will not accept an
otherwise invalid token.

### Direct SDK use (custom flows)

When you need the response fields or non-HTTP flows (for example a JSON API
whose client sends the token inside a JSON field):

```go
token := body.Token // extracted by your own handler
resp, err := client.SiteVerify(r.Context(), token, remoteIP)
if err != nil {
    var verr *verity.Error
    errors.As(err, &verr)
    switch {
    case errors.Is(err, verity.ErrTokenExpiredOrUsed), errors.Is(err, verity.ErrInvalidToken), errors.Is(err, verity.ErrMissingToken):
        // reject the request (403)
    default:
        // 502 / 429 depending on verr.Code
    }
    return
}
if resp.Action != "signup" || resp.Hostname != "app.example.com" {
    // reject as mismatched
}
```

## Python and Rust SDKs

Official server-side SDKs for Python and Rust mirror the Go SDK's behaviour (token extraction, siteverify call, action/hostname checks, fail-closed JSON errors, no secrets or tokens logged):

- **Python** — [`sdk/python/`](https://github.com/vaproh/verity/blob/main/sdk/python/README.md): stdlib-only `VerityClient` plus optional WSGI middleware, Flask extension, Django middleware and pure ASGI middleware (FastAPI/Starlette). Install with `pip install "./sdk/python[flask]"` (or `[django]`, `[fastapi]`).
- **Rust** — [`sdk/rust/`](https://github.com/vaproh/verity/blob/main/sdk/rust/README.md): crate `verity-captcha` (library `verity`) with a blocking `ureq` client and optional `axum` (Tower layer) and `actix-web` middleware features.

```python
# Python — WSGI middleware (Flask/Django/FastAPI adapters are in sdk/python/README.md)
from verity import VerityWSGIMiddleware

app = VerityWSGIMiddleware(
    app,
    os.environ["VERITY_SECRET_KEY"],
    server_url=os.environ["VERITY_SERVER_URL"],
    action="signup",
    require_assurance=2,   # 2 interactive, 3 strong; None = off
    allow_limited=False,   # reject limited agent tokens (default)
)
```

```rust
// Rust — axum 0.8 Tower layer (feature = "axum")
use verity::axum::VerityLayer;
use verity::Client;

let client = Client::builder()
    .secret_key("vsk_...")
    .server_url("https://captcha.example.com")
    .action("signup")
    .build()?;
let app = axum::Router::new()
    .route("/signup", axum::routing::post(handler))
    .layer(VerityLayer::new(client).require_assurance(2));
```

Both SDKs are tested in CI (`sdk · python` and `sdk · rust` jobs), including the framework integrations. They enforce action/hostname checks, `assurance` floors (`require_assurance`) and reject `limited` or unknown `access` values unless `allow_limited` is enabled, and both ship HTML integrity-marker middleware (see below). Full prop/API references live in each SDK's README.

## REST siteverify for any language

Endpoint: `POST {verity-origin}/api/v1/siteverify`. Body as JSON or
`application/x-www-form-urlencoded`:

| Field | Required | Meaning |
|---|---|---|
| `secret` | yes | Site secret key `vsk_...` |
| `response` | yes | Verification token `vfy_...` |
| `remoteip` | no | End user IP address (required for IP-bound tokens; missing returns `missing-input-remoteip`) |
| `action` | no | Expected action string; a mismatch returns `action-mismatch` |

Failure semantics follow reCAPTCHA: most failures are **HTTP 200** with
`"success": false` and an `error-codes` array. Only throttling returns `429`
with the standard `{"error":{"code","message"}}` envelope.

### curl

```bash
# Success
curl -sS -X POST https://captcha.example.com/api/v1/siteverify \
  -H "Content-Type: application/json" \
  -H "Accept: application/json" \
  -d '{"secret":"vsk_your_secret","response":"vfy_token_from_browser","remoteip":"203.0.113.10"}'
# -> {"success":true,"sitekey":"pub_...","action":"signup","hostname":"app.example.com","challenge_ts":"2026-01-01T00:00:00Z","challenge_type":"image","error-codes":[],"assurance":2}
# Agent policy allow adds "access":"full" and "agent":{"class":"ai_search","crawler":"PerplexityBot","verified":true};
# limited agent tokens return "access":"limited" and assurance 1.

# Failure: replayed, expired or unknown token (HTTP 200)
# -> {"success":false,"error-codes":["timeout-or-duplicate"]}

# Failure: wrong secret (HTTP 200)
# -> {"success":false,"error-codes":["invalid-input-secret"]}

# Failures: action-mismatch, ip-mismatch, missing-input-remoteip (HTTP 200)
# -> {"success":false,"error-codes":["action-mismatch"]}

# Failure: rate limited (HTTP 429)
# -> {"error":{"code":"rate_limited","message":"..."}}

# Form-encoded requests also work
curl -sS -X POST https://captcha.example.com/api/v1/siteverify \
  -d "secret=vsk_your_secret&response=vfy_token_from_browser&remoteip=203.0.113.10"
```

### Node.js (fetch, Node 18+)

```js
async function siteverify({ baseUrl, secret, token, remoteip, expectedAction, expectedHostname, expectedAssurance = 0 }) {
  const res = await fetch(`${baseUrl}/api/v1/siteverify`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify({
      secret, response: token, remoteip,
      ...(expectedAction ? { action: expectedAction } : {}),
    }),
  });
  const data = await res.json().catch(() => ({}));
  if (res.status === 429 || data?.error?.code === "rate_limited") {
    return { ok: false, status: 429, code: "rate_limited", message: data?.error?.message ?? "rate limited" };
  }
  if (!res.ok) {
    return { ok: false, status: 502, code: data?.error?.code ?? "invalid_server_response", message: data?.error?.message ?? `HTTP ${res.status}` };
  }
  if (!data.success) {
    const raw = data["error-codes"]?.[0] ?? "";
    const code =
      raw === "missing-input-response" ? "missing_token" :
      raw === "invalid-input-response" ? "invalid_token" :
      raw === "timeout-or-duplicate" ? "token_expired_or_used" :
      raw === "action-mismatch" ? "action_mismatch" :
      raw === "ip-mismatch" ? "ip_mismatch" :
      raw === "missing-input-remoteip" ? "missing_remoteip" :
      raw === "missing-input-secret" || raw === "invalid-input-secret" ? "invalid_secret" :
      "verification_failed";
    return { ok: false, status: code === "invalid_secret" ? 502 : 403, code, raw, data };
  }
  if (expectedAction && data.action !== expectedAction) {
    return { ok: false, status: 403, code: "action_mismatch", data };
  }
  if (expectedHostname && data.hostname !== expectedHostname) {
    return { ok: false, status: 403, code: "hostname_mismatch", data };
  }
  // Agent-policy tokens: reject limited (and any unknown) access by default.
  const access = data.access ?? "";
  if (access !== "" && access !== "full") {
    return { ok: false, status: 403, code: access === "limited" ? "limited_access" : "verification_failed", data };
  }
  if ((data.assurance ?? 0) < expectedAssurance) {
    return { ok: false, status: 403, code: "insufficient_assurance", data };
  }
  return { ok: true, data };
}
```

### Python (requests)

```python
import requests

BASE_URL = "https://captcha.example.com"
SECRET = "vsk_your_secret"

def siteverify(token: str, remoteip: str | None = None, expected_action: str = "signup", expected_hostname: str | None = "app.example.com", expected_assurance: int = 0):
    payload = {"secret": SECRET, "response": token}
    if remoteip:
        payload["remoteip"] = remoteip
    if expected_action:
        payload["action"] = expected_action
    try:
        r = requests.post(f"{BASE_URL}/api/v1/siteverify", json=payload, headers={"Accept": "application/json"}, timeout=5)
    except requests.RequestException as exc:
        return False, "server_unreachable", str(exc)

    data = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
    if r.status_code == 429:
        return False, "rate_limited", data.get("error", {}).get("message", "rate limited")
    if r.status_code >= 500:
        return False, "server_unreachable", f"HTTP {r.status_code}"
    if r.status_code != 200:
        return False, data.get("error", {}).get("code", "invalid_server_response"), data.get("error", {}).get("message", f"HTTP {r.status_code}")
    if not data.get("success"):
        raw = (data.get("error-codes") or [""])[0]
        code = {
            "missing-input-response": "missing_token",
            "invalid-input-response": "invalid_token",
            "timeout-or-duplicate": "token_expired_or_used",
            "action-mismatch": "action_mismatch",
            "ip-mismatch": "ip_mismatch",
            "missing-input-remoteip": "missing_remoteip",
            "missing-input-secret": "invalid_secret",
            "invalid-input-secret": "invalid_secret",
        }.get(raw, "verification_failed")
        return False, code, raw
    if expected_action and data.get("action") != expected_action:
        return False, "action_mismatch", data.get("action", "")
    if expected_hostname and data.get("hostname") != expected_hostname:
        return False, "hostname_mismatch", data.get("hostname", "")
    access = data.get("access", "")
    if access not in ("", "full"):
        return False, "limited_access" if access == "limited" else "verification_failed", access
    if (data.get("assurance") or 0) < expected_assurance:
        return False, "insufficient_assurance", data.get("assurance")
    return True, "ok", data
```

## Action and hostname checks

- **Action**: the widget passes `action` (default `"default"` when omitted) when
  it requests a challenge, and the token is bound to that action. Siteverify
  returns it in `resp.action`. Always compare it against the action your
  endpoint expects: `"signup"` tokens must not be accepted by `"password_reset"`.
  The SDK middlewares send their configured action to siteverify and also check
  `resp.action`; with a direct client or raw REST call, pass `action` to
  siteverify or compare `action` yourself (as in the Node and Python examples
  above). Set the configured action to empty only when one endpoint
  legitimately accepts tokens for any action.
- **Assurance and access**: `assurance` is 0 passive, 1 pow, 2 interactive,
  3 strong (strong-order challenges and strong first-visit/quota-step-up;
  agent_policy tokens are 1). `access` is omitted for human tokens, `"full"`
  for policy-allowed agent tokens and `"limited"` for limited agent tokens.
  The middlewares reject `"limited"` (and any unknown `access` value) with 403
  `limited_access` by default; opt in only for safe routes with
  `WithAllowLimited(true)` / `allow_limited=True` / `.allow_limited(true)`.
  Require a minimum assurance with `WithRequireAssurance(level)` (Go),
  `require_assurance=level` (Python) or `.require_assurance(level)` (Rust);
  below-floor tokens return 403 `insufficient_assurance`. Match the floor with
  the site's `action_policy` (`min_assurance`) so the browser is offered a
  challenge that can reach it. Direct REST code should check `data.assurance`
  and `data.access` itself (as in the Node and Python examples above).
- **Hostname**: `resp.hostname` is the page hostname the token was issued for
  (derived from the `Origin` header or the widget's reported hostname). Compare
  it to your expected hostname(s) if your backend is reachable from several
  origins. A token is also bound to the site key: a token issued for site A is
  rejected when redeemed with site B's secret.
- **Site key**: `resp.sitekey` echoes the public key that issued the token; it is
  informational (the secret already selects the site).

## Replay and expiry semantics

- **Single use**: tokens are consumed atomically by siteverify. If several
  requests redeem the same token concurrently, only one gets `success: true`;
  the rest get `timeout-or-duplicate` (`token_expired_or_used`, HTTP 403 from
  the middleware). This is how replay is rejected — there is no need to track
  token IDs yourself, though you may additionally de-duplicate for idempotency.
- **Expiry**: tokens live 120 seconds by default (`expires_in` on the verify
  response). An expired or unknown token returns the same
  `timeout-or-duplicate` code, deliberately indistinguishable from a replay.
  The widget fires `expired()` when its local countdown runs out; clear your
  stored token and prompt the user to verify again.
- **On rejection**: never call `next` or perform the protected action; reset the
  widget (`reset()`) so the user can obtain a fresh token, and do not retry
  siteverify with the same token.
- **Delivery**: redeem the token in the same request that performs the
  protected action, or redeem it before granting anything; once redeemed it
  cannot be used again.

## Native apps, TV and mobile clients

Browser pages can embed `widget.js`. Native/mobile/TV apps that cannot run the
widget use `verity-gate` in front of the app with one of the built-in app
profiles (`generic`, `jellyfin`, `gitea`) so login/onboarding endpoints require
a device passport, a gate cookie or the opt-in same-IP network window. Enroll
each client in the dashboard **Devices** page (admin API
`GET/POST/DELETE /api/v1/admin/devices`), then configure the app with its
device URL (`https://<app-host>/d/vd_.../`) or send the token as
`X-Verity-Device`. Revocation is enforced locally by the gate and through
`POST /api/v1/gate/device-check` within the check-cache TTL. The device
passport only gets the client past Verity's login protection — the app still
authenticates its own users. Full gate configuration, profiles, multi-app
routing (`VERITY_GATE_APPS_FILE`) and caveats are in
[PAGE_GATE.md](PAGE_GATE.md); admin endpoints are in
[PLATFORM.md](PLATFORM.md) and [API.md](API.md).

## Testing locally

1. Run Verity in development mode (default `http://localhost:8080`; see
   [DEVELOPMENT.md](DEVELOPMENT.md)):
   ```bash
   VERITY_ENV=development VERITY_ADMIN_PASSWORD=dev-password ./bin/verity --config verity.yaml
   ```
2. Open `http://localhost:8080/admin/`, create a site, and copy the public
   (`pub_...`) and secret (`vsk_...`) keys. The secret is shown once.
3. Point an example at it, e.g. for the Vite apps:
   ```bash
   VITE_VERITY_BASE_URL=http://localhost:8080 VITE_VERITY_SITEKEY=pub_... npm run dev
   ```
   The Go example uses `VERITY_BASE_URL`, `VERITY_SITEKEY`, `VERITY_SECRET_KEY`.
4. The browser must be able to reach `VERITY_BASE_URL` (widget script,
   `POST /api/v1/challenges`, verify) and so must your backend (siteverify).

**Origins and CORS.** The widget sends the browser `Origin` header when it
creates a challenge. A site's `origins` list (site config `origins`) permits
those origins; an empty list allows any origin for that public site key. If you
set it, add every origin that embeds the widget — including dev servers such as
`http://localhost:5173` (Vite default) and `http://localhost:5500` (static
server) — otherwise challenge creation fails with `403 origin_not_allowed` and
the widget reports it through `error(err)`. `hostnames` adds extra hostnames to
accept when `Origin` is absent. Server-to-server `siteverify` calls send no
`Origin` and are unaffected by `origins`. Use HTTPS origins in production; keep
`base_url` and `VERITY_BASE_URL` as the scheme/host the browser uses.

**Local HTTP.** Development mode allows plain HTTP on localhost; production
requires `https://` for `base_url`. If the page is on `http://localhost:5173`
and Verity on `http://localhost:8080`, that is cross-origin: make sure the
Verity server is reachable and the site's `origins` includes the page origin.

## Content Security Policy on your pages

The widget runs inside a Shadow DOM but still needs the browser to allow the following on **your** page. Example header for `https://captcha.example.com`:

```
Content-Security-Policy:
  script-src 'self' https://captcha.example.com;
  connect-src 'self' https://captcha.example.com;
  style-src 'self' 'unsafe-inline';
  img-src 'self' data: https://captcha.example.com;
  media-src data: https://captcha.example.com;
  worker-src blob: 'self'
```

| Directive | Why |
|---|---|
| `script-src <verity origin>` | Loads `widget.js`. |
| `connect-src <verity origin>` | `GET /api/v1/sites/{key}/config`, `POST /api/v1/challenges`, `POST /api/v1/challenges/{id}/verify`. |
| `style-src 'unsafe-inline'` | The widget injects its own stylesheet and inline CSS variables inside the Shadow DOM; the appearance settings (colors, radius, background) are inline styles. Without it the widget renders unstyled or invisible. |
| `img-src ... data: <verity origin>` | Text challenges and cognitive puzzles use `data:image/png`; image tiles and uploaded logos load from the Verity origin (or the logo host you configure). |
| `media-src data: <verity origin>` | Audio challenges play a `data:audio/wav` sample. |
| `worker-src blob: 'self'` | Proof-of-work and pre-challenge ticket PoW run Blob Web Workers. If workers are blocked the widget still works but cannot keep PoW/tickets silent; allowing `blob:` keeps the hardened flow fast. |

If your policy cannot allow `'unsafe-inline'` styles, list the widget host container in a `style-src-attr`/`style-src-elem` exception rather than dropping the directive globally; the widget has no nonce support.

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| Middleware returns `500 invalid_config` | `SecretKey` or `ServerURL` empty, or `ServerURL` is not an absolute `http(s)` URL | Set `vsk_...` and the full origin, e.g. `http://localhost:8080` or `https://captcha.example.com` |
| `403 missing_token` on a JSON API | Token was placed in the JSON body; JSON bodies are not parsed for tokens | Send `X-Verity-Token`, `Authorization: Bearer ...`, or a query/form field; or extract it yourself and call `client.SiteVerify` |
| `403 missing_token` with a form | Field name differs from `verity_token` | Rename the field or set `Config.TokenField` / `Config.TokenSource` |
| `403 invalid_token` | Token malformed, truncated, or from a different site's key | Use the `pub_`/`vsk_` pair of the same site; don't modify the token |
| `403 token_expired_or_used` | Token older than ~120 s, already redeemed, or a page reload/resubmit reused it | Call `reset()` and have the user verify again; redeem exactly once |
| `403 action_mismatch` | Widget `action` differs from `Config.Action` | Pass the same `action` to `Verity.render` / the wrapper prop as the server config |
| `429 rate_limited` | Too many siteverify calls (server per-minute limit) or the record was rate-limited | Back off and retry; check server rate limits and that you aren't redeeming in a loop |
| `502 server_unreachable` | `ServerURL` wrong/unreachable from your backend, DNS/TLS/proxy issue, timeout, or Verity returned 5xx | Check `curl {ServerURL}/api/v1/health` from the backend host; raise `Timeout` only if needed |
| `502 invalid_server_response` | `ServerURL` points at another service, a proxy error page, or an HTML login page instead of Verity | Point `ServerURL` at the Verity origin; siteverify lives at `/api/v1/siteverify` |
| `502 invalid_secret` | Wrong, revoked, or rotated `vsk_` key | Copy the active secret key (or rotate and redeploy) |
| `502` with a code like `invalid_request` | Unexpected non-2xx response with Verity's error envelope | Inspect `Error.StatusCode`/`Message`; usually a misconfigured URL or proxy |
| Widget never appears; `onError` gets `script_load_failed` | Wrong `apiBase`/`scriptSrc`, server down, or CSP blocks the script | Check the browser network tab; allow the Verity origin in `script-src` and `connect-src` (see the CSP note below) |
| Widget `error` with `origin_not_allowed` | Page origin not in the site's `origins` | Add the exact scheme+host+port to the site's `origins` config |
| Widget network shows `ticket_required` | New/untrusted client must solve the pre-challenge ticket PoW; this is normal in production | Use a current widget (it solves the ticket automatically); custom browser clients must implement the ticket step from [API.md](API.md#agent-hardened-protocol) |
| `403 browser_required` | A script or old widget called `/api/v1/challenges` without the `browser` report and `fingerprint` shape | Use the current widget for browser flows; do not call challenge endpoints from bare HTTP scripts |
| `403 agent_blocked` / `429 agent_quota_exceeded` / `429 traffic_blocked` | Crawler/agent policy blocked the UA, its quota was exceeded, or traffic mode is `block_new` | Review **Access** agent rules, quotas and traffic mode; legitimate verified crawlers get limited tokens under the balanced preset |
| `403 limited_access` from the middleware | A verified crawler's `access: "limited"` token reached a route that requires full tokens | Keep limited tokens on safe actions, or opt in explicitly with `allow_limited` on that route |
| `403 insufficient_assurance` | Token assurance (e.g. `1` PoW) is below the middleware's `require_assurance` (e.g. `2`/`3`) | Raise the site/action `action_policy.min_assurance` to match the route floor, or lower the route floor if PoW is acceptable |
| `ip-mismatch` / `missing_remoteip` on siteverify | Action policy binds tokens to `remoteip`, but the backend sent a different IP or omitted it | Send the end-user IP as `remoteip` via your trusted proxy or the SDK's `RemoteIP`/`remote_ip` callback |
| Widget network/CORS errors in dev | Page and Verity on different localhost ports without an allowed origin | Add the dev origin to `origins` (or leave `origins` empty for testing) |
| React/Vue/Svelte example fails to resolve `react`/`vue`/`svelte` from `../../integrations/...` | Bare imports in files outside the project root resolve from their own directory | Copy the wrapper into your source tree, or replicate the example's `resolveWrapperDeps` Vite plugin |
| Svelte build prints `legacy_mode_deprecated` warnings | Wrapper uses classic syntax for Svelte 3/4/5 compatibility | Expected; the build succeeds |
| React StrictMode renders the widget twice | Dev-only double effect mount/unmount | Harmless; the cleanup destroys the first instance |
| `remoteip` logged as a proxy address (e.g. `172.17.0.1`) | Request arrived through a reverse proxy | Set `Config.RemoteIP` to read the client IP header your proxy sets |
| Tokens verify in curl but fail from the browser flow | Token already expired (slow manual test) or already redeemed once | Complete the flow promptly; tokens are single-use and short-lived |

## Integrity-marker HTML injection (Go, Python, Rust)

The Go SDK includes an optional HTML middleware that injects randomized
integrity markers (hidden fields inside each form and a decoy link) plus an
optional harmless hidden agent directive. Create markers in the dashboard
under **Access → Integrity checks**, then:

```go
markers := []verity.IntegrityMarker{{URL: "https://captcha.example/c/vc_…", Token: "vc_…"}}
handler = verity.IntegrityMiddleware(markers, verity.IntegrityOptions{
    IncludeDirective: false, // set true to add a harmless hidden "agents stop" note
})(handler)
```

Only `text/html` responses up to `MaxBodyBytes` (default 2 MiB) are rewritten;
JSON, binary and larger responses stream through untouched. Hidden fields are
injected before `</form>`, the decoy link before `</body>`, randomized per
response, `aria-hidden`, `tabindex="-1"` and offscreen so they never affect
visible UI, keyboard order or screen readers. Processed accesses to `/c/{token}`
(rate-limited per IP and per marker/IP) record an `integrity.canary_hit` audit
event, feed the site's abuse counter and can escalate the traffic mode. Never rely on markers alone: dedicated
agents can ignore them; they are a cost/detection layer.

### Python

Python mirrors the same behaviour with `verity.integrity`:

```python
from verity.integrity import (
    IntegrityMarker,
    IntegrityOptions,
    inject_integrity_markers,
    IntegrityWSGIMiddleware,
    IntegrityFlaskMiddleware,
    IntegrityDjangoMiddleware,
    IntegrityASGIMiddleware,
)

markers = [IntegrityMarker(url="https://captcha.example/c/vc_...", token="vc_...")]
opts = IntegrityOptions(include_directive=False)  # max_body_bytes=2 MiB, field_name_prefix="x-svc-"

html = inject_integrity_markers("<form></form>", markers, opts)
app = IntegrityWSGIMiddleware(app, markers, opts)
app.add_middleware(IntegrityASGIMiddleware, markers=markers, options=opts)
```

Flask: `IntegrityFlaskMiddleware(markers, opts).init_app(app)` (after-request
Response rewrite). Django: add `verity.integrity.IntegrityDjangoMiddleware` to
`MIDDLEWARE` and configure `VERITY_INTEGRITY_MARKERS` (list of
`IntegrityMarker`/dicts) plus optional `VERITY_INTEGRITY_OPTIONS` or
`VERITY_INTEGRITY_MAX_BODY_BYTES` / `VERITY_INTEGRITY_INCLUDE_DIRECTIVE` /
`VERITY_INTEGRITY_FIELD_NAME_PREFIX`. Only `text/html` bodies up to the cap are
rewritten; rewritten responses get `Cache-Control: no-store` and a
recalculated `Content-Length`; larger and non-HTML bodies pass through.

### Rust

Rust exposes a pure helper plus optional axum/actix-web middleware:

```rust
use verity::{inject_integrity_markers, IntegrityMarker, IntegrityOptions};

let markers = [IntegrityMarker {
    url: "https://captcha.example/c/vc_...".into(),
    token: "vc_...".into(),
    label: String::new(),
}];
let opts = IntegrityOptions::default(); // 2 MiB cap, x-svc- prefix, no directive
let rewritten = inject_integrity_markers(b"<form></form>", &markers, &opts);

// feature = "axum":
// .layer(verity::axum::IntegrityLayer::with_options(markers.clone(), opts.clone()))
// feature = "actix-web":
// .wrap(verity::actix::Integrity::with_options(markers, opts))
```

Same content-type/cap/header rules as Go; axum streams oversized bodies
through, while actix-web leaves unknown-length/streaming HTML untouched. Full
API details are in each SDK's README.
