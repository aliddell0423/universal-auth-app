#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo "=== Shared vault UI: install, typecheck, lint, tests, production build ==="
(cd "$ROOT/vault-ui" && npm ci && npm run typecheck && npm run lint && npm test && npm run build)
bash "$ROOT/desktop-agent/scripts/stage-vault-ui.sh" --no-build

echo "=== Verifying contract fixture sync ==="
"$ROOT/scripts/verify-contract-fixtures.sh"

echo "=== Browser extension: Chromium copy + generator tests ==="
"$ROOT/browser-extension/scripts/sync-chromium.sh" --check
node --test "$ROOT"/browser-extension/test/*.test.js

for mod in auth-broker vault-service desktop-agent; do
    echo "=== $mod: go test + go vet ==="
    (cd "$ROOT/$mod" && go test ./... && go vet ./...)
done

echo "=== Android: unit tests ==="
(cd "$ROOT/auth_client" && ./gradlew :app:testDebugUnitTest)

echo "=== Android: assemble debug and instrumentation test APK ==="
(cd "$ROOT/auth_client" && ./gradlew :app:assembleDebug :app:assembleDebugAndroidTest)

echo "=== All verification passed ==="
