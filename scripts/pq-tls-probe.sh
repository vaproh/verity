#!/usr/bin/env bash
# Probe a strict pure-PQ TLS endpoint: verifies MLKEM1024, AES-256-GCM-SHA384 and ML-DSA cert.
set -euo pipefail
HOST="${1:-captcha.example.com}"
PORT="${2:-443}"
CA="${3:-/etc/verity/pki/ca.crt}"
OUT="$(echo | openssl s_client -connect "$HOST:$PORT" -servername "$HOST" -tls1_3 -groups MLKEM1024 -ciphersuites TLS_AES_256_GCM_SHA384 -CAfile "$CA" 2>/dev/null)"
echo "$OUT" | grep -q "Server Temp Key: MLKEM1024" || { echo "probe: group is not MLKEM1024" >&2; exit 1; }
echo "$OUT" | grep -q "Cipher is TLS_AES_256_GCM_SHA384" || { echo "probe: cipher is not TLS_AES_256_GCM_SHA384" >&2; exit 1; }
CERT="$(echo "$OUT" | sed -n '/-----BEGIN CERTIFICATE-----/,/-----END CERTIFICATE-----/p')"
echo "$CERT" | openssl x509 -noout -text 2>/dev/null | grep -Eq "Signature Algorithm: *(mldsa|ML-DSA)" || { echo "probe: certificate is not ML-DSA signed" >&2; exit 1; }
echo "probe: strict pure-PQ TLS profile verified"
