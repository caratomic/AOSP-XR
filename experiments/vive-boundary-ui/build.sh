#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT_DIR="${1:-/tmp/vive-boundary-ui-out}"
mkdir -p "$OUT_DIR"

SDK_ROOT="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-$HOME/Library/Android/sdk}}"
if [[ -z "${ANDROID_BUILD_TOOLS:-}" ]]; then
    for ver in 36.1.0 36.0.0 35.0.0 34.0.0; do
        if [[ -d "$SDK_ROOT/build-tools/$ver" ]]; then
            BUILD_TOOLS="$SDK_ROOT/build-tools/$ver"
            break
        fi
    done
else
    BUILD_TOOLS="$ANDROID_BUILD_TOOLS"
fi
ANDROID_JAR="${ANDROID_PLATFORM_JAR:-$SDK_ROOT/platforms/android-34/android.jar}"

AAPT2="$BUILD_TOOLS/aapt2"
D8="$BUILD_TOOLS/d8"
ZIPALIGN="$BUILD_TOOLS/zipalign"
APKSIGNER="$BUILD_TOOLS/apksigner"

for tool in "$AAPT2" "$D8" "$ZIPALIGN" "$APKSIGNER" "$ANDROID_JAR"; do
    if [[ ! -e "$tool" ]]; then
        echo "ERROR: Missing required Android SDK artifact: $tool" >&2
        exit 1
    fi
done

WORK="$OUT_DIR/.build"
rm -rf "$WORK"
mkdir -p "$WORK/qs" "$WORK/dondoff" "$WORK/settings/compiled" "$WORK/settings/java_gen" "$WORK/settings/classes" "$WORK/settings/dex"

# Use a persistent out-of-repo indie PKCS12 keystore so rebuilds stay signature-stable and reproducible.
KEYSTORE="${VIVE_UI_KEYSTORE:-$HOME/.android/vive-xr-ui.p12}"
KEYSTORE_PASS="${VIVE_UI_KEYSTORE_PASS:-vive-xr-ui}"
KEY_ALIAS="${VIVE_UI_KEY_ALIAS:-vive-xr-ui}"
mkdir -p "$(dirname "$KEYSTORE")"
if [[ ! -f "$KEYSTORE" ]]; then
    (
        umask 077
        keytool -genkeypair \
            -keystore "$KEYSTORE" \
            -storetype PKCS12 \
            -storepass "$KEYSTORE_PASS" \
            -keypass "$KEYSTORE_PASS" \
            -alias "$KEY_ALIAS" \
            -keyalg RSA \
            -keysize 2048 \
            -validity 10000 \
            -dname "CN=ViveXrUI, O=Independent" \
            >/dev/null 2>&1
    )
    chmod 600 "$KEYSTORE"
fi

echo "=== 1. Building ViveXrQuickSettingsOverlay.apk ==="
"$AAPT2" compile --dir "$SCRIPT_DIR/qs-overlay/res" -o "$WORK/qs/res.zip"
"$AAPT2" link \
    -I "$ANDROID_JAR" \
    --manifest "$SCRIPT_DIR/qs-overlay/AndroidManifest.xml" \
    --min-sdk-version 34 \
    --target-sdk-version 34 \
    -o "$WORK/qs/unaligned.apk" \
    "$WORK/qs/res.zip"
"$ZIPALIGN" -f 4 "$WORK/qs/unaligned.apk" "$WORK/qs/aligned.apk"
"$APKSIGNER" sign \
    --min-sdk-version 28 \
    --ks "$KEYSTORE" \
    --ks-type PKCS12 \
    --ks-key-alias "$KEY_ALIAS" \
    --ks-pass "pass:$KEYSTORE_PASS" \
    --key-pass "pass:$KEYSTORE_PASS" \
    --v1-signing-enabled true \
    --v2-signing-enabled true \
    --v3-signing-enabled true \
    --out "$OUT_DIR/ViveXrQuickSettingsOverlay.apk" \
    "$WORK/qs/aligned.apk"

echo "=== 2. Building ViveXrBoundarySettings.apk ==="
"$AAPT2" compile --dir "$SCRIPT_DIR/boundary-settings/res" -o "$WORK/settings/compiled/res.zip"
"$AAPT2" link \
    -I "$ANDROID_JAR" \
    --manifest "$SCRIPT_DIR/boundary-settings/AndroidManifest.xml" \
    --min-sdk-version 34 \
    --target-sdk-version 34 \
    --java "$WORK/settings/java_gen" \
    -o "$WORK/settings/res_linked.apk" \
    "$WORK/settings/compiled/res.zip"

javac --release 11 \
    -classpath "$ANDROID_JAR" \
    -d "$WORK/settings/classes" \
    "$WORK/settings/java_gen/com/vive/xr/boundarysettings/R.java" \
    "$SCRIPT_DIR/boundary-settings/src/com/vive/xr/boundarysettings/BoundarySettingsActivity.java"

"$D8" --min-api 34 \
    --lib "$ANDROID_JAR" \
    --output "$WORK/settings/dex" \
    $(find "$WORK/settings/classes" -name '*.class')

cp "$WORK/settings/res_linked.apk" "$WORK/settings/unaligned.apk"
TZ=UTC touch -t 200901010000 "$WORK/settings/dex/classes.dex"
(cd "$WORK/settings/dex" && zip -X -q -u "$WORK/settings/unaligned.apk" classes.dex)
"$ZIPALIGN" -f 4 "$WORK/settings/unaligned.apk" "$WORK/settings/aligned.apk"
"$APKSIGNER" sign \
    --min-sdk-version 28 \
    --ks "$KEYSTORE" \
    --ks-type PKCS12 \
    --ks-key-alias "$KEY_ALIAS" \
    --ks-pass "pass:$KEYSTORE_PASS" \
    --key-pass "pass:$KEYSTORE_PASS" \
    --v1-signing-enabled true \
    --v2-signing-enabled true \
    --v3-signing-enabled true \
    --out "$OUT_DIR/ViveXrBoundarySettings.apk" \
    "$WORK/settings/aligned.apk"

cp "$SCRIPT_DIR/boundary-settings/privapp-permissions-vive-boundary.xml" \
    "$OUT_DIR/privapp-permissions-vive-boundary.xml"

echo "=== 2b. Building AospXrDonDoffOverlay.apk ==="
"$AAPT2" compile --dir "$SCRIPT_DIR/dondoff-overlay/res" -o "$WORK/dondoff/res.zip"
"$AAPT2" link \
    -I "$ANDROID_JAR" \
    --manifest "$SCRIPT_DIR/dondoff-overlay/AndroidManifest.xml" \
    --min-sdk-version 34 \
    --target-sdk-version 34 \
    -o "$WORK/dondoff/unaligned.apk" \
    "$WORK/dondoff/res.zip"
"$ZIPALIGN" -f 4 "$WORK/dondoff/unaligned.apk" "$WORK/dondoff/aligned.apk"
"$APKSIGNER" sign \
    --min-sdk-version 28 \
    --ks "$KEYSTORE" \
    --ks-type PKCS12 \
    --ks-key-alias "$KEY_ALIAS" \
    --ks-pass "pass:$KEYSTORE_PASS" \
    --key-pass "pass:$KEYSTORE_PASS" \
    --v1-signing-enabled true \
    --v2-signing-enabled true \
    --v3-signing-enabled true \
    --out "$OUT_DIR/AospXrDonDoffOverlay.apk" \
    "$WORK/dondoff/aligned.apk"

echo "=== 3. Verifying built APKs ==="
"$APKSIGNER" verify --verbose --print-certs "$OUT_DIR/ViveXrQuickSettingsOverlay.apk" | grep -E "Verifies|Verified using|certificate SHA-256"
"$APKSIGNER" verify --verbose --print-certs "$OUT_DIR/ViveXrBoundarySettings.apk" | grep -E "Verifies|Verified using|certificate SHA-256"
"$APKSIGNER" verify --verbose --print-certs "$OUT_DIR/AospXrDonDoffOverlay.apk" | grep -E "Verifies|Verified using|certificate SHA-256"
"$AAPT2" dump resources "$OUT_DIR/ViveXrQuickSettingsOverlay.apk" | grep -A1 "quick_settings_tiles_"
"$AAPT2" dump resources "$OUT_DIR/AospXrDonDoffOverlay.apk" | grep -A1 "config_useProximityForDonDoffDetectionForXr"
"$AAPT2" dump xmltree "$OUT_DIR/ViveXrBoundarySettings.apk" --file AndroidManifest.xml | grep -E "GUARDIAN_SETTINGS|IA_SETTINGS|category.ia.homepage|WRITE_SECURE_SETTINGS"

rm -rf "$WORK"
ls -lh "$OUT_DIR/ViveXrQuickSettingsOverlay.apk" "$OUT_DIR/ViveXrBoundarySettings.apk" "$OUT_DIR/AospXrDonDoffOverlay.apk" "$OUT_DIR/privapp-permissions-vive-boundary.xml"
echo "ALL_VIVE_BOUNDARY_UI_BUILDS_PASS"
