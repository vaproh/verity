#!/usr/bin/env bash
# Rebuild web/widget/dist/widget-pq.wasm from vendored Argon2 reference C (CC0/Apache-2.0).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${1:-$ROOT/web/widget/dist/widget-pq.wasm}"
mkdir -p "$(dirname "$OUT")"
clang --target=wasm32 -O3 -nostdlib -DARGON2_NO_THREADS -ffunction-sections -fdata-sections \
  -I "$ROOT/third_party/argon2/shim" -I "$ROOT/third_party/argon2/include" \
  -I "$ROOT/third_party/argon2/src" -I "$ROOT/third_party/argon2/src/blake2" \
  -Wl,--no-entry -Wl,--gc-sections -Wl,--export=pq_argon2id -Wl,--export=pq_reset \
  -Wl,--export=pq_alloc -Wl,--initial-memory=1048576 -Wl,--max-memory=536870912 \
  -o "$OUT" "$ROOT/third_party/argon2/wrapper/pg.c" \
  "$ROOT/third_party/argon2/src/argon2.c" "$ROOT/third_party/argon2/src/core.c" \
  "$ROOT/third_party/argon2/src/ref.c" "$ROOT/third_party/argon2/src/blake2/blake2b.c"
wc -c "$OUT"
