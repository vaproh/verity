# Post-quantum cryptography (v3)

Verity v3 is a **post-quantum-first** verification gateway and **agent-economics
gateway**. All first-party cryptography goes through `internal/pq` and uses the
NIST post-quantum standard primitives available in Go 1.27 (`crypto/sha3`,
`crypto/mlkem`, `crypto/mldsa`) plus Argon2id (`golang.org/x/crypto/argon2`).

## Primitives

| Purpose | v3 primitive | Notes |
|---|---|---|
| Hashing tokens, keys, sessions, assets, ETags | **SHA3-512** (`crypto/sha3`) | 512-bit output; stored as lowercase hex; `sha3-512:<hex>` digests in docs/manifests |
| MAC / keyed hashes | **HMAC-SHA3-512** | IP/fingerprint/client/ticket/asset-alias keys, admin and gate cookies; tags ≥ 256 bits |
| Key derivation | **HMAC-SHA3-512** with `verity/v3/<label>` labels | `internal/installseed`; 64-byte install secret |
| Domain/salt expansion | **SHAKE256** | PoW salts, 32/64-byte streams |
| Password hashing | **Argon2id** PHC (`$argon2id$v=19$m=65536,t=3,p=2$salt$hash`) | Replaces the legacy password KDF; config validator accepts Argon2id only |
| Proof of work / tickets | **Argon2id memory-bound proof** (`argon2id-memory-bound-v1`) | Difficulty is a memory-cost exponent (4 = 1 MiB … 12 = 256 MiB, 2 passes). Lazy WASM module `widget-pq.wasm`; Go verifier has a bounded semaphore |
| Randomness | OS CSPRNG | 384-bit verification tokens, 512-bit secret keys, 20-byte public keys, 36-byte sessions, 16-byte IDs |
| TLS certificates / edge tokens | **ML-DSA-65/87** (FIPS 204) | `verity pki init` creates an ML-DSA-87 CA and ML-DSA-65 leaf; edge tokens are ML-DSA-65 signed |
| TLS key exchange | **ML-KEM-1024** (FIPS 203) | Strict profile; hybrid/linked classical code is not used by first-party crypto |
| Release checksums | SHA3-512 + optional ML-DSA detached signature | `scripts/sha3sum.sh`, `verity pki sign/verify` |

**Why SHA-3/SHAKE are acceptable:** they are the NIST post-quantum-standard hash
family. Grover's algorithm gives a quadratic speedup against hashing, so
SHA3-512 still targets ≥256-bit preimage security (far above 128 bits of
post-quantum margin); SHAKE256 output is expanded to 64 bytes where key
material is derived. This document does **not** claim SHA-3 is "unbreakable"
or that a strict deployment has zero classical linked code.

## Transport profiles

- **Strict default (`tls.profile: pq-strict`)**: pure **ML-KEM-1024**, ML-DSA
  certificates and **TLS_AES_256_GCM_SHA384** only. Use the OpenSSL 4.1
  terminator in [`deployments/pq-tls/`](https://github.com/vaproh/verity/blob/main/deployments/pq-tls/README.md) for the
  full cipher-pinned profile. Go's `tls.mode: direct` pins ML-KEM-1024 and
  ML-DSA certificates; Go cannot restrict TLS 1.3 to AES-256-GCM-SHA384 only.
  Clients must trust the ML-DSA CA. Mainstream browsers do not support this
  profile today.
- **Compatibility profile (explicit opt-in, `tls.profile: compat`, or
  `tls.mode: behind_proxy` with Caddy/CDN/GitHub Pages)**: TLS 1.3 as offered
  by that edge, including classical and hybrid algorithms. It is **not**
  quantum-safe on the wire and must be enabled deliberately. Verity's
  application-layer tokens, hashes, MACs, passwords and PoW remain PQ in both
  profiles.

`scripts/pq-tls-probe.sh` verifies group, cipher and certificate algorithm on a
strict endpoint.

## Key hierarchy and rotation

`server_secret` (64 random bytes, SQLite `meta`, `crypto_version=3`) is the
installation master. `internal/installseed` derives deterministic subkeys with
HMAC-SHA3-512 labels `verity/v3/<label>`: `ip-hash/v1`, `fingerprint/v1`,
`client-id/v1`, `ticket/v1`, `remoteip-bind/v1`, `asset-alias/v1`,
`route-alias/v1`, `storage/v1`, `canary/v1`, `edge/v1`, `account/v1`.
Tokens, answers and canary IDs remain CSPRNG-random. Changing a construction
means adding a new label version.

## First-party vs external boundaries

`scripts/checkpq` scans first-party code, config, generated widget/dashboard
bundles, manifests and docs for banned references (`SHA-256`, `SHA-1`, `MD5`,
`PBKDF2`, ECDSA/RSA/Ed25519/X25519/ECDH, ES256, P-256, WebAuthn).
Migration documents `docs/PQC.md`, `docs/MIGRATION_V3.md` and
`THIRD_PARTY_NOTICES.md` are the only allowlisted mentions.

External toolchains and platforms are outside Verity's control and are
documented, not hidden:

- Go module zip hashes in `go.sum` (toolchain integrity), Git object hashes
  (SHA-1/SHA-256), OCI image digests, GitHub Actions/GHCR/Pages infrastructure
  and dependency binaries (SQLite, fonts, packs).
- Go's standard library links HTTP/TLS/JSON/x509 code paths, including
  classical algorithms, even when Verity never calls them. Removing those dead
  linked paths requires replacing the HTTP and TLS stacks with a custom PQ-only
  implementation; first-party usage is banned and audited instead.
- Compatibility profile edges (Caddy, CDNs, GitHub Pages, mainstream browsers)
  do not offer pure ML-DSA/ML-KEM-only WebPKI. Strict self-hosted **primary**
  deployment uses the pure profile; any compatibility mirror must be labelled
  non-PQ.
- WebAuthn/passkeys, OAuth/OIDC/PKCE and Ed25519 "Web Bot Auth" are ECC-based
  and are not implemented in v3. Step-up uses server-validated one-time
  codes/sessions; signed crawler manifests and edge tokens use ML-DSA-65.

## PoW economics and fallback

Proof difficulty is the Argon2id memory-cost exponent (validation range 4..12;
default 8 = 16 MiB, 2 passes, 1 lane). Strong and adaptive tiers step the
exponent up (at most 12 = 256 MiB). The WASM helper is lazy-loaded from the
same script origin; if WebAssembly is unavailable the widget shows a localized
error and never falls back to a banned primitive. Server verification uses
`internal/pq`'s bounded semaphore (max 4 concurrent proofs) plus existing rate
limits and budgets; memory-heavy challenges are rate-limited.

## Verification

- Known-answer tests for SHA-3, Argon2id, ML-KEM/ML-DSA TLS handshake and
  Go↔WASM Argon2id parity (`internal/pq`, widget tests).
- `go run ./scripts/checkpq` in CI.
- Migration rehearsal `docs/MIGRATION_V3.md`.
