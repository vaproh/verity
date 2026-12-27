# Pure post-quantum TLS terminator (strict profile)

Verity's strict default transport profile uses **ML-KEM-1024** for key exchange,
**ML-DSA-87/65** certificates and **TLS_AES_256_GCM_SHA384** only. Mainstream
browsers and CDNs do not trust custom ML-DSA roots or negotiate pure
ML-KEM-1024 yet. They use the explicit **compatibility** profile, which is
TLS 1.3 with whatever classical/hybrid primitives the edge offers and is **not**
a pure post-quantum profile.

1. Generate an ML-DSA-87 root CA and ML-DSA-65 leaf certificate with the
   `verity pki init` command:

   ```sh
   verity pki init --dir /etc/verity/pki --host captcha.example.com --days 365
   ```

   Install `ca.crt` on every client that must reach the strict endpoint.
2. Terminate TLS with `openssl-s_server.sh` (works with OpenSSL 4.1) or the
   equivalent Nginx config in `nginx.conf`. Only `MLKEM1024`,
   `TLS_AES_256_GCM_SHA384` and ML-DSA authentication are offered.
3. Put the Verity binary behind it (`VERITY_TLS_MODE=behind_proxy`,
   `VERITY_BASE_URL=https://captcha.example.com`,
   `VERITY_TRUSTED_PROXIES=127.0.0.1/32`).

`deployments/Caddyfile` and `deployments/docker-compose.caddy.yml` are the
**compatibility** path (explicit opt-in for mainstream browsers); do not label
them quantum-safe. Strict Go `tls.mode: direct` pins ML-KEM-1024 and ML-DSA
certificates, but Go's TLS 1.3 stack cannot pin the cipher to AES-256-GCM only
and serves the standard TLS stack, so use an OpenSSL terminator for the full
strict profile.

`scripts/pq-tls-probe.sh` dials a strict endpoint and reports the negotiated
group, cipher and certificate signature algorithm.
