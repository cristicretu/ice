#!/usr/bin/env bash
# Makes the download: Ice signed for everybody's Mac (Developer ID), checked by Apple, in a disk image.
#
#   scripts/release.sh            build/release/Ice.dmg, for the version in project.yml
#   scripts/publish-download.sh   puts it online, once it was tried on a Mac
#
# It installs nothing and publishes nothing, but it uploads Ice to Apple, whose notary service looks through it. Without
# that, macOS refuses to open a download. The password for it is in the keychain, stored once for all apps of the team
# with `xcrun notarytool store-credentials`. NOTARY_PROFILE says under which name.
set -euo pipefail
cd "$(dirname "$0")/.."

NOTARY_PROFILE="${NOTARY_PROFILE:-asides-notary}"
OUT="build/release"
ARCHIVE="$OUT/Ice.xcarchive"
ARCHIVED="$ARCHIVE/Products/Applications/Ice.app"
APP="$OUT/Ice.app"
DMG="$OUT/Ice.dmg"

fail() { echo "Error: $*" >&2; exit 1; }

# What is released has to be findable again.
[[ -z "$(git status --porcelain)" ]] || fail "There are changes that aren't committed."
# What Ice shows somebody with an older one before they install this one: a line for each point.
VERSION="$(sed -n 's/^ *MARKETING_VERSION: "\(.*\)"$/\1/p' project.yml)"
NOTES="$(awk -v heading="## $VERSION" '/^## /{ours = $0 == heading; next} ours && sub(/^- /, "")' CHANGELOG.md)"
[[ -n "$NOTES" ]] || fail "CHANGELOG.md doesn't say what's new in $VERSION."
xcrun notarytool history --keychain-profile "$NOTARY_PROFILE" >/dev/null || fail "No access to Apple's notary service with the profile $NOTARY_PROFILE."

rm -rf "$OUT"
mkdir -p "$OUT"
xcodegen generate --quiet

echo "==> Building..."
(cd IceKit && swift build -c release --product ice-cli) &
CLI=$!
xcodebuild archive -project Ice.xcodeproj -scheme Ice -configuration Release -destination "generic/platform=macOS" \
  -derivedDataPath build -archivePath "$ARCHIVE" -allowProvisioningUpdates -quiet
wait "$CLI"

# ice-cli goes in before the export, which signs everything it finds. It keeps the options of the signature it finds,
# so ice-cli needs one with the hardened runtime first.
cp IceKit/.build/release/ice-cli "$ARCHIVED/Contents/MacOS/ice-cli"
codesign --force --sign "Developer ID Application" --options runtime --timestamp "$ARCHIVED/Contents/MacOS/ice-cli"

echo "==> Signing with Developer ID..."
# The export also gives the network entitlements the names that a download needs (they end in -systemextension).
xcodebuild -exportArchive -archivePath "$ARCHIVE" -exportOptionsPlist scripts/export.plist -exportPath "$OUT/export" \
  -allowProvisioningUpdates -quiet
mv "$OUT/export/Ice.app" "$APP"
rm -rf "$OUT/export"
./scripts/check-build.sh "$APP" "Developer ID Application"

# Has Apple look through a file, and waits for the answer.
notarize() {
  local answer
  echo "==> Apple looks through $(basename "$1")..."
  answer="$(xcrun notarytool submit "$1" --keychain-profile "$NOTARY_PROFILE" --wait --timeout 1h --output-format json)"
  if [[ "$(plutil -extract status raw -o - - <<<"$answer")" != "Accepted" ]]; then
    xcrun notarytool log "$(plutil -extract id raw -o - - <<<"$answer")" --keychain-profile "$NOTARY_PROFILE" >&2 || true
    fail "Apple didn't accept $1."
  fi
}

# With its ticket attached, a file opens on a Mac that is offline as well.
ditto -c -k --keepParent "$APP" "$OUT/Ice.zip"
notarize "$OUT/Ice.zip"
rm "$OUT/Ice.zip"
xcrun stapler staple -q "$APP"
spctl --assess --type execute "$APP"

mkdir "$OUT/image"
ditto "$APP" "$OUT/image/Ice.app"
ln -s /Applications "$OUT/image/Applications"
# How the window of the image looks: Ice on the left, Applications on the right. Arranged by hand in the Finder.
cp scripts/disk-image.DS_Store "$OUT/image/.DS_Store"
# LZMA, because the plain kind is half as large again, and a Worker serves files up to 25 MiB.
hdiutil create -quiet -volname Ice -srcfolder "$OUT/image" -fs APFS -format ULMO "$DMG"
rm -rf "$OUT/image"
codesign --sign "Developer ID Application" --timestamp "$DMG"
notarize "$DMG"
xcrun stapler staple -q "$DMG"
spctl --assess --type open --context context:primary-signature "$DMG"

VERSION="$(/usr/libexec/PlistBuddy -c "Print CFBundleShortVersionString" "$APP/Contents/Info.plist")"
BUILD="$(/usr/libexec/PlistBuddy -c "Print CFBundleVersion" "$APP/Contents/Info.plist")"
MIN_OS="$(/usr/libexec/PlistBuddy -c "Print LSMinimumSystemVersion" "$APP/Contents/Info.plist")"
SHA256="$(shasum -a 256 "$DMG" | awk '{print $1}')"
SIZE="$(stat -f %z "$DMG")"
PUBLISHED_AT="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

cat > "$OUT/latest.json" <<EOF
{
  "version": "$VERSION",
  "build": $BUILD,
  "minimumOS": "$MIN_OS",
  "url": "https://download.ice.mihaicristian.dev/Ice.dmg",
  "sha256": "$SHA256",
  "size": $SIZE,
  "publishedAt": "$PUBLISHED_AT",
  "notes": $(jq -Rs 'rtrimstr("\n")' <<<"$NOTES")
}
EOF

echo "Done: $DMG, $OUT/latest.json, Ice $VERSION ($BUILD), $((SIZE / 1000000)) MB"
