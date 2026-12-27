# Migrating Verity v2 to v3 (cryptographic cutover)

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
