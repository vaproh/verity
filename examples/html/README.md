# HTML example

A static page that embeds the Verity widget with no build step. It shows a
"Create account" form whose submit button stays disabled until the widget
issues a token.

## Run

Edit the constants at the top of `index.html`:

```js
const VERITY_URL = "https://captcha.example.com"; // your Verity origin, no trailing slash
const SITEKEY = "pub_your_sitekey";               // public site key from the dashboard
const ACTION = "signup";                          // must match what your server verifies
```

Then open `index.html` in a browser, or serve it:

```bash
python3 -m http.server 5500
# http://localhost:5500
```

The page injects `<script src="{VERITY_URL}/widget.js">` at runtime, so only
the constants need editing.

## What it does

- Renders the widget with `Verity.render("#captcha", { sitekey, action, callback, expired, error })`.
- Stores the token from `callback(token)` in the page and enables the submit button.
- On submit, this static demo has no backend, so it only shows the token prefix.
  In a real app, send the token to your server (header `X-Verity-Token`,
  `Authorization: Bearer <token>`, or form field `verity_token`) and redeem it
  with `POST {VERITY_URL}/api/v1/siteverify` using your secret key.

See `docs/INTEGRATIONS.md` for the server-side verification examples.
