# Migrating v2 to v3 (cryptographic cutover)

v3 is a deliberate breaking cryptographic epoch. The v2 primitives (SHA-256
hashes, HMAC-SHA256, PBKDF2-HMAC-SHA256 admin passwords, SHA-256 proof of work,
v2 install-seed derivation and v2 gate cookies) are **not** accepted by the v3
runtime. There is no dual-stack compatibility path in the binary: first-party
code contains none of those primitives.

What the automatic migration does on first v3 start against a v2 database:

1. Rotates `server_secret` to a new 64-byte v3 master and sets
   `crypto_version=3`.
2. Deletes all sessions, verification tokens, challenge tickets, client trust
   states, rate-limit rows, the hidden admin sign-in site and its meta keys.
3. Revokes every active site key. Old `vsk_` secrets are invalid and can never
   be recovered because only hashes were stored.
4. Renames the assets hash column to `digest` and reconciles built-in/uploaded
   asset digests to SHA3-512 at startup.
5. Re-enables the crypto migration guard (`admin_login_challenge=0`); sign-in
   protection stays off until you opt in again.

What the operator must do:

1. **Back up first:** `verity backup --config ... /path/verity-v2-backup.db` and
   copy the assets directory. Keep the v2 binary/image available for rollback.
2. **Replace the admin password hash.** `VERITY_ADMIN_PASSWORD_HASH` must be an
   Argon2id PHC string. Generate one:
   ```sh
   echo 'your-long-new-password' | verity hash-password --username admin
   ```
   Or supply plaintext `VERITY_ADMIN_PASSWORD`; it is hashed with Argon2id at
   startup. A v2 config hash refuses to start.
3. **Rotate every site key** in the dashboard (Sites → Keys → Rotate) and
   update each backend `vsk_` secret. v3 keys are 512-bit; public keys and IDs
   change format length only internally.
4. **Update widget embeds** if you self-host `widget.js`: copy the new v3
   bundle and `widget-pq.wasm` (the built-in `/widget.js` route serves both).
   CSP needs `worker-src 'self' blob:` and `script-src` allowing
   `'wasm-unsafe-eval'` for the PoW module on pages with CSP.
5. **Re-enable Security → Sign-in protection** if used before.
6. **TLS profile:** choose explicitly. The strict default (`pq-strict`) requires
   ML-KEM-1024 and ML-DSA certificates (see `deployments/pq-tls`). Mainstream
   browsers/GitHub Pages/Cloudflare require the explicit non-PQ `compat` profile
   (`tls.profile: compat` or `tls.mode: behind_proxy` with Caddy/CDN).
7. **Update SDKs** to the v3 releases in `sdk/`, and update integrations to
   send `ticket_nonce` as decimal proof and handle `argon2id-memory-bound-v1`.
8. Update bookmarks/integration snippets: route alias and storage tag were
   derived from the old seed and changed.
9. Reset any site PoW/ticket difficulty to the new Argon2id memory-cost
   exponent range 4..12 (default 8). Legacy values above 12 are clamped when
   issuing challenges but a PATCH/validation of the old config will ask you to
   lower the slider first.

Checks after upgrade:

- `verity config show` resolves without validation errors.
- Dashboard lists sites/assets; image challenges load (digests reconciled).
- Login creates a v3 admin session; rotate a site key; widget flow completes
  ticket PoW → challenge → `vfy_` token → `siteverify`.
- `scripts/attack-lab` passes the production direct-probe checks.

Rollback: stop v3, restore the pre-upgrade database backup and assets, restore
the v2 binary/config (with the v2 password hash and keys), and point backends
at the old secrets. Assets uploaded under v3 use the same files on disk; the
backup contains the v2 metadata.

Known migration shortcut: Go module hashes, Git/OCI digests and ghcr/GitHub
Pages infrastructure still use their external toolchains and are not changed by
this migration (see `docs/PQC.md`). Go's linked standard library still contains
classical TLS code paths even in the strict profile; the external OpenSSL
terminator enforces the pure PQ wire profile.

## v3.1 additions (no crypto cutover)

The v3.1 line is additive on top of the v3 database — there is no new cipher,
key format or password/hash migration, and the automatic v2→v3 steps above run
unchanged. On first start of a v3.1 binary:

1. **Migration `0009_gate_devices.sql`** adds the `gate_devices` table for
   signed verity-gate device passports. Existing sites, keys, tokens and
   configs are preserved.
2. **Cognitive puzzles** (`internal/providers/cognitive`) are registered as a
   challenge provider with seven families (`hidden_clicks`, `path_trace`,
   `rotate_match`, `click_order`, `dot_count`, `block_fit`, `slider_fit`) and
   adaptive 1–2 step chains. New sites default `strong_order` to
   `["cognitive","image","text"]`; sites created on an older binary keep their
   stored order, so open **Challenges** and add `cognitive` if you want it
   used. Public payloads stay `{"steps":[...]}`; the widget bundle gains the
   matching click/order/count/choose/rotate/slider renderers, so self-hosted
   `widget.js` copies must be replaced as in step 4 above.
3. **Devices / gate**: configure the same 32–512-character secret on Verity
   (`gate.device_secret` / `VERITY_GATE_DEVICE_SECRET`) and `verity-gate`
   (`VERITY_GATE_DEVICE_SECRET`) to enable device passports. If unset, device
   enrollment returns 503 and the gate continues with wall-cookie protection
   only. Multi-app routing (`VERITY_GATE_APPS_FILE`), app profiles
   (`generic`, `jellyfin`, `gitea`), login protection and the opt-in same-IP
   network window (`VERITY_GATE_NETWORK_WINDOW_SECONDS`) are configured in
   the gate; see [PAGE_GATE.md](PAGE_GATE.md).
4. **Widget flow**: the default `widget.verification_mode: "checkbox"` shows an
   "I'm not a bot" checkbox and opens challenges in a popup; site configs that
   want the auto-start inline panel can set `verification_mode: "inline"` (or
   pass `verificationMode: "inline"` to `Verity.render`). The checkbox bar
   follows host theme colors in dark mode.
5. **Audio alternative**: `preferred_type: "audio"` is honoured on forced
   cognitive/strong paths when `audio_alternative` is enabled, and audio
   remains the accessibility fallback for visual puzzles.

Rollback for v3.1 to v3.0 is a binary downgrade; the additive `gate_devices`
table can remain (older binaries ignore it). Revoke any issued device
passports before downgrading if you relied on them.
