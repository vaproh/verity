# Verity Security

## Reporting a vulnerability

Open a private security advisory on GitHub (`Security → Report a vulnerability`). Do not open a public issue for vulnerabilities.

## Threats considered

| Threat | Mitigation |
|---|---|
| Challenge answer extraction | Answers live only in the server-side challenge row (`payload`); public payloads contain only what the challenge needs. No endpoint returns secret payloads. |
| Token replay | Tokens are single-use and consumed with an atomic conditional `UPDATE`. Only one concurrent redemption can succeed. |
| Token theft / cross-site use | 256-bit random opaque tokens, stored hashed, short-lived (120 s default), bound to site, session, action and hostname. Siteverify requires the matching site secret. |
| Challenge replay / concurrent verify | State machine guarded by conditional updates; a challenge issues at most one token (`UNIQUE(challenge_id)`). |
| Brute force on answers | Attempt limits enforced server-side, short expiry, rate limits, behavior signals. |
| Client-forged approval | Risk is computed from server-observed data (user agent, headers, session, behavior, optional network feeds). The browser telemetry object is an unverified claim that can only add friction when missing or implausible; it never overrides server-observed risk and cannot move a request whose server-observed score is 20 or more into the passive band. |
| Secret leakage | Secret keys are stored as SHA-256 hashes and only returned once (creation/rotation). Admin endpoints never return hashes, secrets or challenge answers. |
| Admin CSRF | SameSite=Strict cookie plus per-session CSRF token required on every mutating request. |
| Admin brute force | Login rate limit per IP, constant-time compare of password verifier, generic error messages. |
| XSS in dashboard/widget | Shadow DOM for the widget; dashboard escapes all data (no `innerHTML` with server data); strict CSP on dashboard responses; only raster images accepted as uploads. |
| Malicious uploads | Content-based MIME detection, full decode, no SVG/executables, size and dimension limits, ZIP bombs bounded by entry count and decompressed byte caps, traversal/symlink/encryption rejection. |
| Spoofed client IP | `X-Forwarded-For` is only honoured when the direct peer is inside `trusted_proxies`; right-most untrusted address is used. |
| SQL injection | Prepared statements with bound parameters everywhere. |
| DoS | Per-IP verify limiting happens before any lookup or abuse-event write; rate-limited and abuse events are throttled; body limits, rate limits, bounded worker/connection limits, HTTP timeouts, PoW difficulty cap, request deadlines; verification attempts are finished on a detached context so a disconnect cannot wedge a challenge. |
| Path traversal | Asset storage keys are server-generated from random IDs and SHA-256 hashes; upload filenames are never used as paths. |

## Production safety

When `env: production` (the default), Verity refuses to start if:

- the admin password is missing, shorter than 10 characters, or an obvious placeholder (anything matching `change-me`, `change-this`, `use-a-long-random`, `replace-me`, `your-password`, `example-password`, `password123` and similar, ignoring case and punctuation);
- `base_url` is not `https://` or contains credentials;
- `trusted_proxies` contains an invalid CIDR;
- limits, timeouts, ZIP caps or retention intervals are outside their allowed ranges (so a zero value cannot silently disable protection).

Development mode (`env: development`) prints a warning and allows plain HTTP on localhost. Never expose a development instance to the internet.

## Tokens and cryptography

| Value | Construction | Stored as |
|---|---|---|
| Verification token | `vfy_` + 32 bytes CSPRNG (base64url) | SHA-256 hex |
| Public site key | `pub_` + 16 bytes CSPRNG | plaintext (not secret) |
| Secret site key | `vsk_` + 32 bytes CSPRNG | SHA-256 hex |
| Session token | `ses_` + 24 bytes CSPRNG | SHA-256 hex |
| Challenge ID | `chl_` + 16 bytes CSPRNG | plaintext |
| Asset ID | `ast_` + 16 bytes CSPRNG (uploads) | plaintext |
| Admin password | PBKDF2-HMAC-SHA256, 600 000 iterations, 16-byte salt | salt + hash in config or `meta` table |
| Admin cookie | HMAC-SHA256 signed opaque session ID | in-memory session record |
| IP address | HMAC-SHA256 with per-installation secret | hex hash only |

All randomness comes from `crypto/rand`. Verification tokens live 120 seconds by default and are never written to logs. Raw tokens are not stored anywhere.

## Risk and privacy

- Public API endpoints set no cookies. The widget carries its opaque session token in request bodies / `X-Verity-Session`; only the dashboard uses a first-party `verity_admin` cookie. Cross-origin responses never allow credentials.
- No canvas, audio, font or hardware fingerprinting. The browser report is limited to booleans (`js`, `webcrypto`, `worker`) and an initialization time.
- Raw IPs and raw user agents are not stored in the database. IPv6 addresses are grouped by /64 for hashing and rate limiting, because one client typically controls an entire /64.
- Session records store a hash of the IP, a hash of the User-Agent and counters.
- `audit_logs` keep decisions, scores, reasons and signal summaries for administrator visibility and are pruned by the retention job (default 30 days). They never contain cookies, session tokens or full headers. Non-critical audit rows are written from an in-memory queue in small batches (20 ms); admin actions and abuse events are synchronous. A hard crash can lose the last few milliseconds of queued audit rows — never tokens, rate limits or consumption state.
- Deleting a site removes its uploaded asset files from disk as well as all database rows, and the maintenance job prunes abandoned `VERIFYING` challenges.

## Secure deployment checklist

1. Run behind HTTPS (Caddy, nginx or a load balancer) or configure TLS in `verity.yaml`.
2. Set `base_url` to the public HTTPS origin.
3. Set a strong admin password via a secret manager (`VERITY_ADMIN_PASSWORD` / `VERITY_ADMIN_PASSWORD_HASH`).
4. List the reverse proxy address in `trusted_proxies` — never trust `X-Forwarded-For` from the whole internet.
5. Restrict each site with `origins`.
6. Keep `/data` on a persistent volume with restrictive permissions (sessions/keys live in SQLite; uploads live in `/data/assets`).
7. Back up `/data/verity.db` (using `sqlite3 .backup` or the built-in `verity backup` command) and `/data/assets`.
8. Monitor `rate_limited`, `risk_blocked` and `token_reuse` events in the dashboard audit log.
9. Rotate site keys from the dashboard if a secret key leaks. Old keys are revoked immediately.
10. Send `trusted_proxies` only the reverse proxy addresses; otherwise clients can spoof their IP for rate limiting and risk analysis.
11. Keep the admin password in `VERITY_ADMIN_PASSWORD` or `VERITY_ADMIN_PASSWORD_HASH`, or change it from the dashboard (stored as a PBKDF2 hash in the database).

## Out of scope for V1

- Multi-admin accounts, SSO, RBAC.
- Multi-region / replicated SQLite.
- Third-party reputation lookups that phone home by default.
- Malware scanning of uploaded images beyond content validation and full decode.
- Protection against an attacker who controls the victim's browser or network.
