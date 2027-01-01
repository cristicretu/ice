#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
BUILD_DIR="$ROOT_DIR/build"
APP_DEST="/Applications/Ice.app"
BUILD_CONFIG="${1:-Release}"

echo "==> Generating Ice.xcodeproj via XcodeGen..."
cd "$ROOT_DIR"
xcodegen generate

# Clear any previously bundled CLI artifacts before Xcode's own CodeSign phase
rm -rf "$BUILD_DIR/Build/Products/$BUILD_CONFIG/Ice.app/Contents/Helpers" \
       "$BUILD_DIR/Build/Products/$BUILD_CONFIG/Ice.app/Contents/MacOS/ice-cli"

echo "==> Building Ice ($BUILD_CONFIG) with Automatic Signing..."
xcodebuild \
  -project Ice.xcodeproj \
  -scheme Ice \
  -configuration "$BUILD_CONFIG" \
  -derivedDataPath "$BUILD_DIR" \
  -allowProvisioningUpdates \
  build

BUILT_APP="$BUILD_DIR/Build/Products/$BUILD_CONFIG/Ice.app"
if [[ ! -d "$BUILT_APP" ]]; then
  echo "Error: Built app not found at $BUILT_APP" >&2
  exit 1
fi

echo "==> Building and bundling ice-cli helper..."
(cd "$ROOT_DIR/IceKit" && swift build -c release --product ice-cli)
CLI_BIN="$ROOT_DIR/IceKit/.build/release/ice-cli"
CLI_DEST="$BUILT_APP/Contents/MacOS/ice-cli"
cp "$CLI_BIN" "$CLI_DEST"
chmod +x "$CLI_DEST"

# Re-sign bundled CLI and outer Ice.app with the same signing identity & entitlements
SIGN_ID="$(codesign -dvv "$BUILT_APP" 2>&1 | sed -n 's/^Authority=\(.*\)$/\1/p' | head -n 1)"
if [[ -n "$SIGN_ID" ]]; then
  echo "==> Signing bundled ice-cli and Ice.app with $SIGN_ID..."
  codesign --force --sign "$SIGN_ID" -o runtime --timestamp=none "$CLI_DEST"
  ENTITLEMENTS_FILE="$BUILD_DIR/Build/Intermediates.noindex/Ice.build/$BUILD_CONFIG/Ice.build/Ice.app.xcent"
  if [[ -f "$ENTITLEMENTS_FILE" ]]; then
    codesign --force --sign "$SIGN_ID" -o runtime --entitlements "$ENTITLEMENTS_FILE" --timestamp=none --generate-entitlement-der "$BUILT_APP"
  fi
fi

"$ROOT_DIR/scripts/check-build.sh" "$BUILT_APP" $([[ "$BUILD_CONFIG" == "Release" ]] || echo "--debug")

echo "==> Stopping existing Ice.app (if running)..."
pkill -x Ice 2>/dev/null || true
sleep 1

echo "==> Installing Ice.app to $APP_DEST..."
rm -rf "$APP_DEST"
cp -R "$BUILT_APP" "$APP_DEST"

echo "==> Verifying code signature..."
codesign --verify --deep --strict "$APP_DEST"

echo "==> Launching $APP_DEST..."
open "$APP_DEST"
echo "Done! Ice ($BUILD_CONFIG) is running from $APP_DEST (with bundled ice-cli)."
