#!/usr/bin/env bash
# Starts the real Verity binary for the full-stack Playwright suite with a
# fresh data directory. Invoked by Playwright's webServer.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DATA="${VERITY_E2E_DATA:-/tmp/verity-e2e-data}"
rm -rf "$DATA"
mkdir -p "$DATA"

export VERITY_ENV=development
export VERITY_LISTEN=127.0.0.1:8097
export VERITY_BASE_URL=http://127.0.0.1:8097
export VERITY_DATA_DIR="$DATA"
export VERITY_ADMIN_USERNAME=admin
export VERITY_ADMIN_PASSWORD=e2e-admin-password
export VERITY_TRUSTED_PROXIES=127.0.0.1/32
export VERITY_LOG_LEVEL=warn
export VERITY_GATE_DEVICE_SECRET=e2e-gate-device-secret-0123456789-abcdef

exec "$ROOT/bin/verity" serve
