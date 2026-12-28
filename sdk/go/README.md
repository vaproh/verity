# Verity Go SDK

Server-side token verification and Verity v3.1 admin device passport helpers
for the Go standard library. Package:
`github.com/vaproh/verity/sdk/go/verity` (in this repository under
`sdk/go/verity`; the root Go module includes it, so `go test ./sdk/go/...`
works from the repository root without a separate version file).

- `Client` and `Middleware` verify `POST {server_url}/api/v1/siteverify` with
  a site secret key (`vsk_...`). See `docs/INTEGRATIONS.md` for the full
  middleware and error-code reference.
- `AdminClient` manages Verity v3.1 gate device passports through the admin
  API using a full-scope admin API key (`vak_...`).
- Secrets, admin keys and device credentials are never logged or redacted
  into error messages.

## Siteverify usage

```go
c, err := verity.NewClient(verity.Config{
	SecretKey: os.Getenv("VERITY_SECRET_KEY"), // vsk_...
	ServerURL: os.Getenv("VERITY_SERVER_URL"), // https://captcha.example.com
})
if err != nil {
	return err
}
resp, err := c.SiteVerify(ctx, tokenFromBrowser, "203.0.113.10")
```

`resp` carries `Assurance`, `Access` and `Agent` for v3 verdict enforcement;
`ErrInsufficientAssurance` / `ErrLimitedAccess` map through `errors.Is`.

## Admin device passports (v3.1)

The admin API requires an admin API key with scope `full`; read/site-scoped
keys receive `403 scope_forbidden`. Requests are authenticated with
`Authorization: Bearer <vak_...>` against
`{server_url}/api/v1/admin/devices`.

```go
admin, err := verity.NewAdminClient(verity.AdminConfig{
	APIKey:    os.Getenv("VERITY_ADMIN_API_KEY"), // full-scope vak_...
	ServerURL: os.Getenv("VERITY_SERVER_URL"),
})
if err != nil {
	return err
}

devices, err := admin.ListDevices(ctx)                    // GET /api/v1/admin/devices
dev, err := admin.CreateDevice(ctx, verity.CreateDeviceRequest{
	Label:       "Living room TV",
	Host:        "media.example.com", // hostname only, no scheme/port/path
	Mode:        "url",               // "url" or "header"
	ExpiresDays: 90,                  // 1..3650
})
revoked, err := admin.RevokeDevice(ctx, dev.ID)           // DELETE /api/v1/admin/devices/{id}
```

Signatures:

- `NewAdminClient(AdminConfig) (*AdminClient, error)` — `APIKey`,
  `ServerURL`, optional `Timeout` (default 5s) and `HTTPClient`.
- `(*AdminClient) ListDevices(ctx) ([]Device, error)` — list returns
  `{"devices": [...]}`.
- `(*AdminClient) CreateDevice(ctx, CreateDeviceRequest) (*Device, error)` —
  create returns `201 {"device": {...}}`; requires server `gate.device_secret`
  (else `503 devices_unavailable`).
- `(*AdminClient) RevokeDevice(ctx, id) (*Device, error)` — revoke returns
  `{"device": {...}}` with an empty credential.

`Device` fields mirror the server JSON: `ID`, `Label`, `Host`, `Mode`,
`Credential`, `CreatedAt`, `ExpiresAt`, `RevokedAt`, `LastSeenAt`, plus derived
`URL` and `Token` fields. `Credential` is
`https://<host>/d/<vd_...>/` in `url` mode and the raw `vd_...` token in
`header` mode; it is blank for revoked or expired devices. Device passport
tokens/URLs are admin-issued **capabilities** that bypass the gate's login
protection (the app must still authenticate users normally) — store them as
secrets and never log them or put them in URLs where they can leak (prefer
`header` mode). Revocation takes effect on the gate immediately or within its
device-check cache TTL.

Errors use the same `*verity.Error` type as `Client`; API error envelopes keep
the server codes (`unauthorized`, `scope_forbidden`, `not_found`,
`validation_failed`), HTTP 429 maps to `rate_limited`, and HTTP 5xx/transport
failures map to `server_unreachable`. Timeouts use the context deadline or the
client timeout, whichever is shorter.

## Verity v3.1 protocol notes

Server-side `siteverify` is unchanged and its `assurance`/`access`/`agent`
semantics are unchanged. Verity v3.1 adds procedural cognitive puzzles
(seven families: `hidden_clicks`, `path_trace`, `rotate_match`,
`click_order`, `dot_count`, `block_fit`, `slider_fit`) and signed app device
passports; verifiers do not need the cognitive family names and need no
siteverify changes. The admin device helpers above are the SDK addition for
v3.1.

## Tests

```bash
go test ./sdk/go/...
```
