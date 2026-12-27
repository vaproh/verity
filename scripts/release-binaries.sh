#!/usr/bin/env bash
# Cross-compile Verity for the release targets and write archives + checksums
# into dist/. Requires Go (no CGO, pure-Go SQLite).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VERSION="${1:-${GITHUB_REF_NAME:-dev}}"
OUT="${2:-dist}"
mkdir -p "$OUT"
rm -f "$OUT"/verity_"${VERSION}"_*.tar.gz "$OUT"/verity_"${VERSION}"_*.zip "$OUT"/checksums.txt

targets=("linux/amd64" "linux/arm64" "darwin/amd64" "darwin/arm64" "windows/amd64")
for target in "${targets[@]}"; do
  goos="${target%/*}"
  goarch="${target#*/}"
  name="verity_${VERSION}_${goos}_${goarch}"
  stage="$OUT/$name"
  rm -rf "$stage"
  mkdir -p "$stage"
  bin="verity"
  [ "$goos" = "windows" ] && bin="verity.exe"
  echo "building $name"
  CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" go build -trimpath \
    -ldflags "-s -w -X main.Version=${VERSION}" -o "$stage/$bin" ./cmd/verity
  cp README.md LICENSE verity.yaml.example "$stage/"
  if [ "$goos" = "windows" ]; then
    (cd "$OUT" && zip -qr "${name}.zip" "$name")
  else
    tar -C "$OUT" -czf "$OUT/${name}.tar.gz" "$name"
  fi
  rm -rf "$stage"
done
(cd "$OUT" && "$ROOT/scripts/sha3sum.sh" verity_"${VERSION}"_*.tar.gz verity_"${VERSION}"_*.zip > checksums.txt)
echo "artifacts:"
ls -lh "$OUT" | grep -E "verity_${VERSION}|checksums" || true
