# Go example: net/http middleware

A small `net/http` server that serves a demo page with the Verity widget and
protects `POST /submit` with `verity.Middleware`. The browser sends the token in
the `X-Verity-Token` header and the middleware redeems it at
`POST /api/v1/siteverify` before the handler runs.

## Run

1. Start a Verity server (development mode defaults to `http://localhost:8080`) and
   create a site in the admin dashboard. Copy its public site key (`pub_...`) and
   secret key (`vsk_...`).
2. Run the example from this directory:

```bash
export VERITY_BASE_URL=http://localhost:8080   # Verity server origin
export VERITY_SITEKEY=pub_...                  # public site key
export VERITY_SECRET_KEY=vsk_...               # secret key (server-side only)
go run .                                       # http://localhost:8090
```

`:8090` is the default; set `PORT` to change it.

Click **Create account**, solve the challenge, then submit. A successful
request returns `{"verified":true,"email":"you@example.com"}`. Submitting again
with the same token (or a wrong action) returns `403` with a JSON error such as
`{"error":{"code":"token_expired_or_used","message":"..."}}`.

## Notes

- `GO` module: this directory is a standalone module that `replace`s
  `github.com/vaproh/verity => ../..`, so it builds against the local SDK.
- `VERITY_BASE_URL` must be reachable from both the browser (widget script,
  challenges) and this server (siteverify). Use the same scheme/host the browser uses.
- Missing or invalid configuration is reported as `500` with
  `{"error":{"code":"invalid_config",...}}` on `/submit`.
- Never expose `VERITY_SECRET_KEY` to the browser.

Build and vet:

```bash
go build ./... && go vet ./...
```
