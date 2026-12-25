# VerityCaptcha for Svelte

Source-distributed Svelte wrapper for the Verity widget (`widget.js`). Uses classic Svelte syntax (`export let`, `$:`, `onMount`/`onDestroy`) and works in Svelte 4 and Svelte 5 legacy mode. No runtime dependency besides `svelte`. Copy `VerityCaptcha.svelte` and `verity.ts` into your project.

## Usage

```svelte
<script lang="ts">
  import VerityCaptcha from "./VerityCaptcha.svelte";

  let captcha: VerityCaptcha;
  let token = "";

  async function submit() {
    await fetch("/api/signup", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token }),
    });
    captcha.reset();
    token = "";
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

If you omit `scriptSrc`, the component loads `${apiBase}/widget.js` (default `https://captcha.example.com/widget.js`). `loadVerity(scriptSrc)` is exported from `verity.ts` for preloading.

## Props

| Prop | Type | Default | Description |
|---|---|---|---|
| `sitekey` | `string` (required) | — | Public site key (`pub_...`) |
| `action` | `string` | widget default | Action passed to the challenge; verify the same value server-side |
| `theme` | `string` | `"auto"` | `auto \| light \| dark` |
| `size` | `string` | `"normal"` | `compact \| normal \| expanded` |
| `colors` | `Record<string, string>` | — | CSS color overrides |
| `radius` | `number \| string` | — | Corner radius |
| `font` | `string` | — | Font family override |
| `logo` | `string` | — | Logo image URL |
| `background` | `string` | — | Background image URL or CSS value |
| `branding` | `boolean` | `true` | Show the Verity branding |
| `locale` | `string` | `"auto"` | `auto \| en \| hi \| es \| fr \| de \| pt` |
| `apiBase` | `string` | widget default | Verity server base URL |
| `preferredType` | `string` | — | Preferred challenge type hint (e.g. `"audio"`) |
| `reducedMotion` | `boolean` | — | Reduce animations |
| `scriptSrc` | `string` | `${apiBase \|\| "https://captcha.example.com"}/widget.js` | Widget script URL |
| `class` | `string` | — | Class for the container `<div>` |
| `onVerify` | `(token: string) => void` | — | Called with a fresh verification token |
| `onExpired` | `() => void` | — | Called when the current token expires |
| `onError` | `(err: { code: string; message: string }) => void` | — | Called on widget errors and script load failures (`code: "script_load_failed"`) |

Changing `sitekey`, `action`, or visual props after mount re-renders the widget. Callback props are read when the event fires, so changing them does not re-render.

## Methods

```ts
captcha.reset();        // clear token and restart
captcha.execute();      // start verification programmatically
captcha.getResponse();  // current token or ""
```

## SSR

The component only accesses `window`/`document` in `onMount` and in the methods, so it is safe to import during server rendering (SvelteKit).

## Verify on your server

Send the token to your backend and call `POST /api/v1/siteverify` with your secret key. See `docs/INTEGRATIONS.md` and the Go SDK in `sdk/go/verity`.
