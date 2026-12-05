#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
UI="$ROOT/vault-ui"
DEST="$ROOT/desktop-agent/internal/vaultui/web/dist"

if [[ "${1:-}" != "--no-build" ]]; then
    (cd "$UI" && npm ci && npm run build)
fi

if [[ ! -f "$UI/dist/index.html" ]]; then
    echo "vault-ui/dist/index.html is missing; build the frontend first" >&2
    exit 1
fi

mkdir -p "$DEST"
rsync -a --delete --exclude='*.map' "$UI/dist/" "$DEST/"

echo "Staged vault-ui into $DEST"
