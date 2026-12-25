# VerityCaptcha for Vue 3

Source-distributed Vue 3 wrapper for the Verity widget (`widget.js`). No runtime dependencies besides `vue`. Copy `VerityCaptcha.vue` and `verity.ts` into your project.

## Usage

```vue
<script setup lang="ts">
import { ref } from "vue";
import VerityCaptcha from "./VerityCaptcha.vue";

const captcha = ref<InstanceType<typeof VerityCaptcha> | null>(null);
const token = ref("");

async function submit() {
  await fetch("/api/signup", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ token: token.value }),
  });
  captcha.value?.reset();
  token.value = "";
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

If you omit `scriptSrc`, the component loads `${apiBase}/widget.js` (default `https://captcha.example.com/widget.js`). `loadVerity(scriptSrc)` is exported from `verity.ts` for preloading. `style` and other attributes fall through to the root `<div>`.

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
| `className` | `string` | — | Class for the container `<div>` |

## Events

| Event | Payload | Description |
|---|---|---|
| `verify` | `token: string` | A fresh verification token was issued |
| `expired` | — | The current token expired |
| `error` | `{ code: string; message: string }` | Widget error, or `code: "script_load_failed"` when `widget.js` cannot load |

## Exposed methods

```ts
captcha.value?.reset();        // clear token and restart
captcha.value?.execute();      // start verification programmatically
captcha.value?.getResponse();  // current token or ""
```

Changing `sitekey`, `action`, or visual props destroys and re-renders the widget. The component only touches the DOM on mount, so it is SSR-safe; in Nuxt use `<ClientOnly>` or a client-only wrapper if the widget should not wait for hydration protocols.

## Verify on your server

Send the token to your backend and call `POST /api/v1/siteverify` with your secret key. See `docs/INTEGRATIONS.md` and the Go SDK in `sdk/go/verity`.
