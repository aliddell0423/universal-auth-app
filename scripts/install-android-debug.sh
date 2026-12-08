#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ADB="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/Android/Sdk}}/platform-tools/adb"
if [[ ! -x "$ADB" ]]; then
    ADB="$(command -v adb || true)"
fi
if [[ -z "$ADB" ]]; then
    echo "Android platform-tools (adb) is required." >&2
    exit 1
fi

mapfile -t devices < <("$ADB" devices | awk 'NR > 1 && $2 == "device" { print $1 }')
if [[ -n "${ANDROID_SERIAL:-}" ]]; then
    "$ADB" -s "$ANDROID_SERIAL" get-state >/dev/null
    serial="$ANDROID_SERIAL"
elif [[ ${#devices[@]} -eq 1 ]]; then
    serial="${devices[0]}"
else
    echo "Connect and unlock one phone with USB debugging enabled, and accept its authorization prompt." >&2
    echo "If multiple devices are connected, set ANDROID_SERIAL to choose one." >&2
    "$ADB" devices -l
    exit 1
fi

echo "Building vault UI…"
(cd "$ROOT/vault-ui" && if [[ ! -d node_modules ]]; then npm ci; fi && npm run build)
echo "Building Android debug APK…"
export GRADLE_USER_HOME="${GRADLE_USER_HOME:-$ROOT/auth_client/build/vault-gradle-home}"
(cd "$ROOT/auth_client" && ./gradlew :app:assembleDebug)
echo "Updating app on $serial without clearing its data or keys…"
if ! "$ADB" -s "$serial" install -r "$ROOT/auth_client/app/build/outputs/apk/debug/app-debug.apk"; then
    echo "Installation failed. Do not uninstall the existing app: its Keystore keys must be preserved." >&2
    exit 1
fi
"$ADB" -s "$serial" shell am start -n com.aliddell.universalauth/.vault.VaultActivity
echo "Universal Auth debug installed and opened."
