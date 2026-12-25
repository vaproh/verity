# VerityCaptcha for React

Source-distributed React wrapper for the Verity widget (`widget.js`). Works with React 18 and 19, TypeScript or JavaScript, and has no runtime dependencies besides React. Copy `VerityCaptcha.tsx` and `types.ts` into your project.

## Usage

```tsx
import { useRef, useState } from "react";
import { VerityCaptcha, type VerityCaptchaHandle } from "./VerityCaptcha";

export default function SignupForm() {
  const captcha = useRef<VerityCaptchaHandle>(null);
  const [token, setToken] = useState("");

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    await fetch("/api/signup", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token }),
    });
    captcha.current?.reset();
    setToken("");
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

If you omit `scriptSrc`, the component loads `${apiBase}/widget.js` (default `https://captcha.example.com/widget.js`). `loadVerity(scriptSrc)` is also exported if you want to preload the script yourself.

## Props

| Prop | Type | Default | Description |
|---|---|---|---|
| `sitekey` | `string` (required) | — | Public site key (`pub_...`) |
| `action` | `string` | widget default | Action passed to the challenge; verify the same value server-side |
| `theme` | `"auto" \| "light" \| "dark"` | `"auto"` | Color theme |
| `size` | `"compact" \| "normal" \| "expanded"` | `"normal"` | Widget size |
| `colors` | `Record<string, string>` | — | CSS color overrides (`primary`, `background`, `text`, `border`, `muted`, `success`, `error`) |
| `radius` | `number \| string` | — | Corner radius in px |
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
| `style` | `React.CSSProperties` | — | Inline style for the container `<div>` |
| `onVerify` | `(token: string) => void` | — | Called with a fresh verification token |
| `onExpired` | `() => void` | — | Called when the current token expires |
| `onError` | `(err: { code: string; message: string }) => void` | — | Called on widget errors and script load failures (`code: "script_load_failed"`) |
| `onReady` | `(instance) => void` | — | Called with the widget instance after render |

Changing `sitekey`, `action`, or any visual option destroys and re-renders the widget. Changing callbacks does not re-render (they are read through refs).

## Ref methods

```ts
interface VerityCaptchaHandle {
  reset(): void;       // clear the current token and restart
  execute(): void;     // start verification programmatically
  getResponse(): string; // current token, or "" if none
}
```

## SSR

The component only touches `window`/`document` inside `useEffect`, so it is safe to render on the server (Next.js, Remix, etc.). The widget renders after hydration.

## Verify on your server

Send the token to your backend and call `POST /api/v1/siteverify` with your secret key. See `docs/INTEGRATIONS.md` and the Go SDK in `sdk/go/verity`.
