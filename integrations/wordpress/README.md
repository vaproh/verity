# WordPress plugin

Copy `verity-captcha.php` into `wp-content/plugins/verity-captcha/` and enable
it. Add `VERITY_BASE_URL`, `VERITY_SITE_KEY` and `VERITY_SECRET_KEY` to
`wp-config.php`. The plugin renders the v3 widget and verifies tokens
server-side before authentication, rejecting `limited` tokens and requiring
assurance >= 2 for `wp-login.php`. The browser loads `widget.js` and
`widget-pq.wasm` from your Verity origin; allow them in your WordPress CSP.
