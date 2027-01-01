#!/usr/bin/env bash
# Refuses a build of Ice that would run, but not safely, or not at all.
#
#   scripts/check-build.sh <Ice.app> [<who has to have signed it> | --debug]
set -euo pipefail

APP="$1"
SIGNER="${2:-}"
CODE=("$APP" "$APP"/Contents/Library/SystemExtensions/*.systemextension "$APP/Contents/MacOS/ice-cli")

fail() { echo "Error: $*" >&2; exit 1; }
plist() { /usr/libexec/PlistBuddy -c "Print $2" "$1/Contents/Info.plist"; }

codesign --verify --deep --strict "$APP"

for code in "${CODE[@]}"; do
  [[ -e "$code" ]] || fail "$code is missing."
  # Made for a debugger on purpose.
  [[ "$SIGNER" != "--debug" ]] || continue
  signature="$(codesign -dvv "$code" 2>&1)"
  # A debugger, or any program of the user, may attach to code signed with get-task-allow, and could speak to the
  # extension as Ice.
  if [[ "$(codesign -d --entitlements - --xml "$code" 2>/dev/null)" == *get-task-allow* ]]; then
    fail "$code is signed for debugging (get-task-allow)."
  fi
  [[ "$signature" =~ flags=[^[:space:]]*runtime ]] || fail "$code is signed without the hardened runtime."
  [[ "$signature" == *"Authority=$SIGNER"* ]] || fail "$code isn't signed by $SIGNER."
done

# Without it, the key of Ice's certificate would end up in the login keychain, where macOS asks about every new build.
if [[ "$SIGNER" != "--debug" && "$(codesign -d --entitlements - --xml "$APP" 2>/dev/null)" != *com.apple.application-identifier* ]]; then
  fail "The app has no ID in its entitlements, so it can't use the data protection keychain."
fi

# The app looks for the extension under a name that ends in its own build number. If the two differ, both run and never meet.
VERSION="$(plist "$APP" CFBundleVersion)"
for extension in "$APP"/Contents/Library/SystemExtensions/*.systemextension; do
  SERVICE="$(plist "$extension" NetworkExtension:NEMachServiceName)"
  if [[ "$(plist "$extension" CFBundleVersion)" != "$VERSION" || "$SERVICE" != *".xpc.v$VERSION" ]]; then
    fail "The app is build $VERSION, but its extension answers as $SERVICE."
  fi
done
