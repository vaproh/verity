#!/usr/bin/env bash
# Strict pure-PQ TLS terminator with OpenSSL 4.1 (ML-KEM-1024, ML-DSA certs, AES-256-GCM-SHA384 only).
set -euo pipefail
DIR="${1:-/etc/verity/pki}"
LISTEN="${2:-443}"
exec openssl s_server \
  -accept "$LISTEN" \
  -tls1_3 \
  -groups MLKEM1024 \
  -ciphersuites TLS_AES_256_GCM_SHA384 \
  -cert "$DIR/server.crt" \
  -key "$DIR/server.key" \
  -chainCAfile "$DIR/ca.crt" \
  -www
