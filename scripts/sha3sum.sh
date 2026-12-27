#!/usr/bin/env bash
# SHA3-512 checksums in sha256sum-compatible output format.
# Usage: scripts/sha3sum.sh FILE...
set -euo pipefail
for f in "$@"; do
  printf '%s  %s\n' "$(openssl dgst -sha3-512 -r "$f" | awk '{print $1}')" "$f"
done
