# Verity Widget

Framework-independent embeddable verification widget. TypeScript source compiles to a single minified IIFE (`dist/widget.js`) plus a sibling WebAssembly module (`dist/widget-pq.wasm`, Argon2id PoW) with no runtime dependencies. All markup and CSS live in a Shadow DOM; the only global created is `window.Verity`. Serve `widget-pq.wasm` from the same directory as `widget.js` (root `/widget-pq.wasm` for `/widget.js`, or `/v/<alias>/widget-pq.wasm` for `/v/<alias>/widget.js`); it is loaded lazily on the first ticket/PoW solve.

## Embed

```html
<script src="https://captcha.example.com/widget.js"></script>
<div id="captcha"></div>
<script>
  const widget = Verity.render("#captcha", {
    sitekey: "pub_example",
    action: "signup",
    theme: "auto",
    callback(token) {
      document.querySelector("#token").value = token;
    },
    expired() {
      // challenge or verification token expired
    },
    error(err) {
      // { code, message }
    },
  });

  // widget.reset();     // clears the token and starts a new challenge
  // widget.execute();   // starts a challenge only if none is active and no token exists
  // widget.getResponse(); // current token or null
  // widget.destroy();   // removes the widget and all listeners/timers/workers
</script>
```

Global helpers mirror the instance methods and accept a selector or an `Element`:

```js
Verity.version;                 // "1.0.0"
Verity.render(target, options); // returns { el, reset(), execute(), getResponse(), destroy() }
Verity.reset(target);           // Promise<void>
Verity.destroy(target);
Verity.getResponse(target);     // string | null
```

> The global helper set is `render`, `reset`, `destroy`, `getResponse` (per `docs/API.md`); use the returned instance for `execute()` and `el`.

Calling `render()` on an element that already has a widget destroys the old instance first. Loading `widget.js` twice is a no-op: an existing `window.Verity` is kept.

`apiBase` defaults to the base of the script that loaded the widget (`document.currentScript.src`, or a `script[src*="widget.js"]` fallback captured at load time): a script at `/v/<alias>/widget.js` resolves to `<origin>/v/<alias>`, while root `/widget.js` resolves to the origin. Without a script URL it falls back to `window.location.origin`. Endpoint paths are `{apiBase}/api/v1/...`; a trailing slash or `/api/v1` suffix in `apiBase` is normalized away. The widget namespaces its stored client id as `<storage_tag>.client.<sitekey>` when the site config provides `storage_tag`, otherwise `verity.client.<sitekey>`.

## Options

Options override values from `GET /api/v1/sites/{sitekey}/config` (cached in module memory per `apiBase + sitekey`; if the config request fails the widget falls back to built-in defaults). The config is fetched on mount to resolve `widget.verification_mode`; in checkbox mode no challenge is requested until the visitor clicks **I'm not a bot** (or the host calls `execute()`).

| Option | Type | Default | Notes |
|---|---|---|---|
| `sitekey` | `string` | required | Public site key. |
| `action` | `string` | `"default"` | Sent with challenge creation; `[A-Za-z0-9_.:-]{1,64}`. |
| `theme` | `"auto" \| "light" \| "dark"` | `"auto"` | `auto` follows `prefers-color-scheme` live. |
| `size` | `"compact" \| "normal" \| "expanded"` | `"normal"` | compact = slim ~48–60px bar; normal = 360px card; expanded = 420px card + helper line. |
| `verificationMode` | `"checkbox" \| "inline"` | site config, then `"checkbox"` | `checkbox`: idle card shows an **I'm not a bot** checkbox; no challenge request is sent until it is clicked, then every challenge (image, text, arithmetic, audio, proof of work) opens in a modal popup. `inline`: auto-start and render the challenge inside the widget (legacy flow). Overrides `widget.verification_mode` from site config. |
| `colors` | `{ primary?, background?, text?, border?, muted?, success?, error? }` | — | Hex colors only (`#rgb` / `#rrggbb`). Applied inline on the host element. |
| `accent` | `string` | — | Hex color convenience alias for `colors.primary` when `primary` is not set. On server config it replaces the default primary (`#6366f1`); explicit `colors.primary` still wins. |
| `shape` | `"rounded" \| "square" \| "pill"` | `"rounded"` | Corner preset (`12px`, `0px`, `999px`). A non-rounded shape overrides the server radius unless an explicit `radius`/`--v-radius` is set. Site config field: `widget.shape`. |
| `density` | `"compact" \| "comfortable" \| "spacious"` | `"comfortable"` | Vertical spacing/padding of header, body, footer and controls. Site config field: `widget.density`. |
| `position` | `"bottom-right" \| "bottom-left" \| "top-right" \| "top-left"` | `"bottom-right"` | Corner used by the floating trigger button and panel. Site config field: `widget.position`. |
| `trigger` | `"inline" \| "floating"` | `"inline"` | `inline`: card renders in place. `floating`: a fixed corner button (`.v-fab`) opens the widget card/popup in a panel anchored to the chosen corner; the panel's close control collapses it back to the button. Works with both `checkbox` and `inline` verification modes. Site config field: `widget.trigger`. |
| `radius` | `number \| string` | `12` | Number → px; or CSS length (`px`, `rem`, `em`, `%`, `0`). |
| `font` | `string` | system UI stack | CSS `font-family` value. |
| `logo` | `string` | — | `http(s)://…` or single-leading-slash absolute path (`/logo.svg`). `javascript:`, `data:`, `//host/...` are rejected and the default brand mark is shown. On image load error the logo is hidden. Replaces mark + wordmark. |
| `background` | `string` | — | CSS `background` value for the card. `url()`, `expression()`, `javascript:`, `;`, `{}`, `<>` are rejected. |
| `branding` | `boolean` | `true` | Shows the "Protected by Verity" footer link (to `https://github.com/vaproh/verity`, opens in a new tab) when true. |
| `locale` | `"auto" \| "en" \| "hi" \| "es" \| "fr" \| "de" \| "pt"` | `"auto"` | `auto` uses the `navigator.language` prefix when supported, otherwise `en`. Sets `lang` on the shadow container. |
| `apiBase` | `string` | script origin | Root of the Verity server; `/api/v1` suffix is accepted. |
| `preferredType` | `string` | — | Sent as `preferred_type` (e.g. `"audio"`). Reused on Refresh and `reset()`. |
| `reducedMotion` | `boolean` | `false` | Disables animations/transforms in addition to `prefers-reduced-motion`. |
| `preview` | `boolean` | `false` | Renders the verified card without any network request (used by the dashboard's live appearance preview). `callback`, `expired` and `getResponse()` stay empty. |
| `callback` | `(token: string) => void` | — | Fired once per token when verification succeeds (passive, interactive or PoW). |
| `expired` | `() => void` | — | Fired once when a challenge expires (`challenge_expired` or local countdown) and when a verification token's `expires_at` passes. |
| `error` | `(err: { code, message }) => void` | — | Fired on 429/rate-limit, network failures, invalid responses, missing WebAssembly and internal errors. `message` is localized; `code` is the server code or `network_error` / `wasm_unavailable` / `pow_failed` / `ticket_failed` / `invalid_challenge` / `internal_error`. |

Callback exceptions are caught and logged with `console.debug`; they never break the widget.

## Animations and reduced motion

The widget animates state transitions, success (`success_animation`, default true), hover/press micro-interactions and floating-panel entrance. `prefers-reduced-motion: reduce` or the `reducedMotion` render option disables transforms/animations and keeps all content visible.

## Styling and theming precedence

Lowest to highest:

1. **Built-in theme defaults** (light and dark palettes) in the shadow stylesheet.
2. **Server site config** (`widget.colors`, `widget.accent`, `widget.font`, `widget.radius`, `widget.logo`, `widget.background`, `widget.branding`, `widget.theme`, `widget.size`, `widget.shape`, `widget.density`, `widget.position`, `widget.trigger`, `widget.verification_mode`, `widget.locale`), emitted as a `:host { --v-… }` rule inside the shadow `<style>` (palette/radius values) plus root `data-*` attributes for shape/density/position/trigger.
3. **Page CSS custom properties** on the host/target container, e.g. `.verity-widget { --v-primary: #0ea5e9; }` or `#captcha { --v-radius: 8px; }`. Because the server colors are a `:host` rule, normal page CSS on the host wins over them.
4. **Explicit `render()` options** (`colors`, `radius`, `font`, `background`), applied as inline styles on the host element.

### Supported CSS custom properties

| Property | Purpose |
|---|---|
| `--v-primary` | Accent: buttons, focus outline, selection border/badge, spinner. |
| `--v-background` | Card background color (base for surfaces). |
| `--v-text` | Primary text color. |
| `--v-border` | Card, input, tile and secondary button borders. |
| `--v-muted` | Footer, timers, helper text. |
| `--v-success` | Success checkmark/icon. |
| `--v-error` | Error indicator border/icon. |
| `--v-radius` | Corner radius (`12px` default). |
| `--v-font` | Font family stack. |
| `--v-font-mono` | Monospace stack used by the countdown (defaults to the system mono stack). |
| `--v-on-primary` | Text color on primary buttons; auto-computed (white/black) when server or explicit `primary` is set. |
| `--v-on-mark` | Check color inside the brand mark; auto-computed for at least 3:1 on the primary color. |
| `--v-card-background` | Full CSS `background` for the card (set by `background` config/option). |

Dark mode and server colors: `primary`, `success` and `error` always apply to both themes. Server `background`/`text`/`border`/`muted` are a light palette; they are applied in light theme, and in dark theme they are ignored unless the site customized at least one of them away from the API defaults (then the full server palette is honored so text and background stay consistent). Built-in dark surfaces are deep slate (`#0f172a`), soft slate borders and an indigo accent. Explicit `colors` options are always applied literally, so if you set a light `background` explicitly in dark mode, also set a dark `text` color.

Button label color is computed from the effective primary color for at least 4.5:1 contrast (`#000` on `#6366f1`, `#fff` on `#4f46e5`).

### Optional standalone stylesheet

`dist/widget.css` contains optional `.verity-host` / `.verity-size-*` host defaults generated from the same theme defaults. It is **not required** by `widget.js`. Including it sets variables on the host element, which overrides server-side site colors; omit it to let site configuration apply.

## Flow and callbacks

**Checkbox mode (default, `verificationMode: "checkbox"`):**

1. `loading`: fetch site config (no challenge request) and resolve the mode.
2. `idle`: the card shows **Verify you are human** with an **I'm not a bot** checkbox (`role="checkbox"`, `aria-checked="false"`). Nothing is requested from `/challenges` yet.
3. Clicking the checkbox (or calling `execute()`) enters `loading` and creates the challenge. The card shows a spinner in the checkbox; **passive approval completes inline** with no popup.
4. Any real challenge (`image`, `text`, `arithmetic`, `audio`, `pow`) opens a **modal popup** inside the widget's shadow root: fixed overlay + centered dialog (`role="dialog"`, `aria-modal="true"`, labelled title, prompt linked via `aria-describedby`), while the card behind shows "Checking your browser". Focus moves to the input/first tile (or the popup controls for PoW).
5. The popup's Close button or **Escape** (while not verifying) aborts and returns to the unchecked `idle` checkbox. Success closes the popup and shows the verified card; expiry, exhausted attempts and errors close it and show the existing card states.
6. `reset()` clears the token and returns to the unchecked checkbox (it does not auto-request). `execute()` starts the flow like a click; it is a no-op while a token, challenge or request is active.

**Inline mode (`verificationMode: "inline"` or site config `widget.verification_mode: "inline"`):** the legacy flow — the challenge request starts automatically on mount, challenges render inside the widget body, `reset()` starts a fresh challenge automatically, and no popup is used.

States: `loading` → `idle` → `loading` → passive `success` or a `challenge` (popup in checkbox mode) → `verifying` → `success` | `failed` (inline error, retry) | `expired` | `exhausted` | `error`.

- **Create**: `POST {apiBase}/api/v1/challenges` with JSON `{sitekey, action, hostname, preferred_type?, session?, browser: {js, webcrypto, worker, init_ms}}`, `credentials: "omit"`, `Accept: application/json`. The returned `session` is persisted and reused on subsequent challenges in the same instance.
- **Verification ticket (v3)**: if create responds `403 {error:{code:"ticket_required"}, ticket:{ticket, algorithm:"argon2id-memory-bound-v1", difficulty, expires_at, salt, m_kib, time, threads}, client_id}`, the widget stores `client_id`, lazily loads `widget-pq.wasm`, and computes Argon2id v19 with password bytes `"verity-ticket-v3:" + ticket.ticket`, salt = base64url-decoded `ticket.salt`, `t = ticket.time`, `m = ticket.m_kib`, parallelism = `ticket.threads`, output 32 bytes. `ticket_nonce` is the decimal unsigned big-endian uint64 of the first 8 output bytes, sent with the opaque `ticket` on the retried create request. It retries at most once per load.
- **Passive approval** (`{status:"verified", token, expires_at}`): success UI immediately, token stored, `callback(token)` called once.
- **Verify**: `POST {apiBase}/api/v1/challenges/{id}/verify` with `Content-Type: application/json`, `X-Verity-Session: session`, body `{answer, session}`, `credentials: "omit"`.
  - `200 verified` → success, token stored, `callback(token)`.
  - `200 failed {attempts_left}` → inline `role="alert"` "Incorrect, try again", attempts indicator, focus returns to input/first tile. At `attempts_left == 0` → exhausted state ("Too many attempts", Try again); `expired()` is **not** called.
  - `410 challenge_expired` → expired state + `expired()` once. `410 challenge_exhausted` → exhausted state, no `expired()`.
  - `409 already_verified` → new challenge. `409 verification_in_progress` → retries the verify call up to 4 times, 500 ms apart.
  - `403 session_mismatch` → new challenge with the session cleared.
  - `429 rate_limited` / `risk_blocked` → error state with Retry disabled for `Retry-After` seconds (capped at 60s) when the header is present; `error({code, message})`.
  - Network failure → error state; Retry re-renders the same challenge and re-submits the last answer if it is still valid. `error({code: "network_error", message})`.
- **Reset**: clears the token, bumps the request generation, aborts in-flight requests, terminates the PoW worker, clears timers and starts a new challenge. Resolves once the new challenge/result/error is rendered. No callbacks are called by `reset()` itself.
- **Execute**: starts a new challenge only when there is no active challenge, no token and no in-flight request; otherwise it is a no-op and resolves.
- **Token expiry**: after success, when the verified `expires_at` passes, `expired()` fires once. The token is **kept** (`getResponse()` still returns it) and the widget stays in the success state until the host calls `reset()` or `destroy()`.
- **Destroy**: aborts requests, terminates the worker, revokes the Blob URL, clears timers/listeners, cleans the shadow root and removes only the host classes/inline styles it added (restoring prior inline custom property values).
- Each widget also defines a non-enumerable `__verity` property on its host element and is tracked in a `WeakMap` for the global helpers.

## Supported challenge types

| Type | UI / answer |
|---|---|
| `pow` | Memory-bound Argon2id v19 via `widget-pq.wasm`; payload `{algorithm:"argon2id-memory-bound-v1", challenge, difficulty, expires_at, session, salt, m_kib, time, threads}`. Password bytes are UTF-8 of `"verity-pow-v3:" + challenge + ":" + session + ":" + expires_at`; salt is base64url-decoded; output 32 bytes; answer = decimal unsigned big-endian uint64 of first 8 output bytes (string). Runs silently in a Blob Web Worker that fetches and instantiates the wasm module; if `Worker`/Blob URLs are unavailable or the worker fails, it solves on the main thread with a cached compiled module (instantiating per solve; growing memory to at least `m_kib*1024 + 2 MiB`). The progress bar is an indeterminate shimmer. Auto-submits `{answer: "<decimal>"}`; in checkbox mode it runs in the modal popup ("Checking your browser"), inline inside the widget body. If `WebAssembly` is unavailable/unloadable, shows a localized error (`wasm_unavailable`, `errWasm`) with no legacy-hash or arithmetic fallback. |
| `arithmetic` | Localized "What is {expression}?" with `*` → `×`, ` - ` → `−`; numeric input, Enter or Verify submits trimmed string. |
| `image` | Modes `select_category` (multi-select, ≥1), `odd_one_out` (single-select, exactly 1), `pairs` (max 2, exactly 2). Tiles are buttons with `aria-pressed`, visible check badge, border and scale; images use `alt=""` and `aria-label="Option N"`. Root-relative image URLs are prefixed with `apiBase`. |
| `text` | Shows payload image (`data:image/...`, alt "Text challenge image"), text input `maxlength=12`, case-insensitive server check. |
| `audio` | Hidden `<audio>` using `data:audio/...`; custom Play audio button (user gesture calls `play()`), "Playing…" state, "Replay" after first play/ended, and an error hint plus secondary Play audio button if `play()` rejects. Numeric digit input. |
| `cognitive` | 1–3 chained procedural steps rendered in the same popup: `hidden_clicks` (normalized points, max 12), `path_trace` (one point), `rotate_match` (angle slider), `click_order` (ordered points, max 10), `dot_count` (integer input), `block_fit` (single choice), `slider_fit` (piece x slider) and `sequence_recall` (animated GIF tile grid). `sequence_recall` steps carry `image` (GIF data URI), `width`/`height`, `grid_rows`/`grid_cols`, `sequence_length` and `duration_ms`; the transparent tile overlay stays locked with the localized "Watch the tiles…" status until playback ends, then ordered taps append cell indices with numbered badges. Replay restarts the GIF locally and clears pins, Clear resets while not verifying, failed attempts preserve the picks, and the answer is `{"sequence":[cellIndex,…]}` (row-major, exactly `sequence_length` distinct cells) inside `{"steps":[…]}`. The true order is never placed in public payloads or DOM attributes. |

Every interactive challenge also has Refresh and, when `challenges.audio_available && challenges.audio_alternative` and the type is not `audio`, an Audio challenge button that requests a new challenge with `preferred_type: "audio"`. A countdown (`mm:ss`) appears in the footer when expiry is within 10 minutes; the footer shows attempts left once any attempt has been used.

## Customization and motion

- **Visual options**: `colors`, `accent`, `radius`, `shape` (`rounded`/`square`/`pill`), `density` (`compact`/`comfortable`/`spacious`), `theme` (`auto`/`light`/`dark`), `size`, `font`, `background`, `logo`, `branding` and CSS custom properties still apply in the existing precedence order. Shape/density are emitted as `data-shape`/`data-density` on `.v-root`; radius remains overridable through `--v-radius`.
- **Floating trigger**: `trigger: "floating"` (render option or `widget.trigger`) renders a fixed corner `.v-fab` button (`data-position` picks the corner; `aria-expanded` reflects state). Clicking it opens `.v-float-panel` with the standard checkbox/card (and modal popup for checkbox challenges); the panel's close button collapses back to the button. Inline verification mode opens automatically in the panel.
- **Micro-interactions**: hover lift/press scale on buttons, tiles (image zoom), checkbox, close/FAB controls and inputs; modal overlay/dialog and floating panel open animations; verifying button shimmer, indeterminate progress bar shimmer and spinner; success checkmark pop/draw animation; inline/state error shake. All motion honours `prefers-reduced-motion` and `reducedMotion: true`.
- **Backward compatibility**: defaults are `verificationMode: "checkbox"` (server config may say `inline`), `trigger: "inline"`, `shape: "rounded"`, `density: "comfortable"`, `position: "bottom-right"`, matching previous behavior and DOM.

## Accessibility

- Semantic shadow DOM: root `role="group"` with accessible name ("Verity verification" localized), challenge group labelled by its prompt (`aria-labelledby`), polite `role="status"` live region for state announcements, inline and state errors with `role="alert"`.
- Focus moves to the checkbox on close/Escape from a popup, to the input/first tile when a challenge appears (`preventScroll`), returns after a wrong answer, stays on the widget root after interactive success (passive success never steals focus), and moves to Try again/Retry when appropriate.
- Checkbox mode: the idle toggle is a `role="checkbox"` button with `aria-checked`; the challenge dialog is `role="dialog"` with `aria-modal="true"`, `aria-labelledby` and `aria-describedby="v-prompt"`; its Close button is labelled "Close verification" (localized), disabled while verifying, and Escape closes when idle.
- Visible `:focus-visible` outline (`2px solid var(--v-primary)`, 2px offset) on all interactive elements, including the footer branding link (which underlines on hover/focus); buttons/tiles meet 40–44px minimum targets; all providers are keyboard solvable (Tab/Shift+Tab, Enter on inputs, Space/Enter on buttons).
- Axe (wcag2a/2aa/21a/21aa) reports zero violations across light/dark, all challenge types, errors, compact/expanded and Hindi in the Playwright suite.
- `prefers-reduced-motion: reduce` and `reducedMotion: true` disable animations, transforms, shimmer/shake/pop motion and spinner motion (checkmark is shown in its final state); floating panel close animations are skipped too.

## Framework notes

- **Plain HTML**: see embed snippet above.
- **React / Vue / Svelte / etc.**: load `widget.js` once (script tag or dynamic import of the file URL), render a container element, call `Verity.render(ref.current, options)` after mount, and call `widget.destroy()` on unmount. Do not pass callback closures through serialization; keep options in a ref or create the widget inside the mount lifecycle. The widget owns its DOM inside the container's shadow root; avoid re-rendering the container's children.
- **CSP**: no inline event handlers or `eval` in the widget; PoW creates a `blob:` worker URL and compiles `widget-pq.wasm`, so allow `worker-src blob:` (or `child-src blob:`) and WebAssembly (`script-src 'wasm-unsafe-eval'` where required by the browser). If workers are blocked the widget falls back to main-thread wasm; if WebAssembly itself is unavailable it shows a localized error.
- **Cross-origin API**: the widget sends `credentials: "omit"` on every request (public API uses no cookies); configure CORS on the Verity server for your site origin.

## Build and tests

From the repository root:

```bash
npm run build:widget   # node web/widget/build.mjs -> dist/widget.js + dist/widget.css + dist/widget-pq.wasm (fails if widget.js gzip > 35 KB)
npm run typecheck      # tsc -p web/widget/tsconfig.json --noEmit (plus dashboard when present)
npm run test:widget    # node --test web/widget/test/ (jsdom unit/flow tests, real WASM; 88 tests)
npm run test:e2e:widget # playwright test -c web/widget/playwright.config.ts (real Chromium + mock API, 62 tests)
```

Playwright uses `VERITY_CHROMIUM_PATH` or the local `~/.cache/ms-playwright/chromium-1259/chrome-linux64/chrome` when present, with `--no-sandbox`. The mock server (`test/mock-server.mjs`) serves the harness, widget assets (`widget.js`, `widget.css`, `widget-pq.wasm`) and a docs-conformant subset of the API (server-side Argon2id verification with Node crypto for both `pow` and `ticket_required` via `test/pq-node.mjs`). Unit tests use the real `dist/widget-pq.wasm` (fetched through the jsdom fetch mock) and Node `crypto.argon2Sync` for expected answers.

## Size

- `dist/widget.js`: 126.46 KiB raw (129,490 bytes), 33.06 KiB gzip level 9 (33,850 bytes) (budget: 35 KiB; includes embedded CSS, Argon2id wasm loader/worker source, modal popup, floating trigger, success animation/micro-interactions and six locales).
- `dist/widget.css`: 648 B raw, 362 B gzip.
- `dist/widget-pq.wasm`: 12.32 KB raw (12,612 bytes), 4.61 KB gzip (Argon2id v19, output 32 bytes; served separately at `/widget-pq.wasm` and `/v/<alias>/widget-pq.wasm`, not embedded in widget.js).

## Known limitations

- No framework wrapper is shipped here; integrations mount/destroy the widget imperatively.
- Inline `data:` audio/visual playback depends on browser codec support; audio needs a user gesture.
- Color options accept hex only; `radius` accepts plain lengths; custom `background` rejects `url()`.
- Proof of work and ticket solving require WebAssembly (served as sibling `widget-pq.wasm`); browsers/builds without WebAssembly show a localized error instead of solving, with no fallback to a legacy primitive.
- The floating panel has no outside-click dismiss; use its close control or Escape inside the challenge popup. Focus trapping remains scoped to the modal challenge popup.
- Explicit per-color overrides are applied literally in both themes; pair a custom background with a readable text color for dark mode.
- The token is not auto-cleared after its `expires_at`; call `reset()` from the `expired` callback if needed.
