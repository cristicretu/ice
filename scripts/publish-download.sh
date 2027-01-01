#!/usr/bin/env bash
# Puts build/release/Ice.dmg (from scripts/release.sh) online as https://download.ice.mihaicristian.dev/Ice.dmg, under
# the same name for every version. A Cloudflare Worker that only serves static files, with a file limit of 25 MiB.
set -euo pipefail
cd "$(dirname "$0")/.."

DMG="build/release/Ice.dmg"
FEED="build/release/latest.json"
ADDRESS="https://download.ice.mihaicristian.dev/Ice.dmg"
FEED_ADDRESS="https://download.ice.mihaicristian.dev/latest.json"

# What a reader's Mac will ask before it opens the file.
spctl --assess --type open --context context:primary-signature "$DMG"
xcrun stapler validate -q "$DMG"
[[ -f "$FEED" ]] || { echo "Error: $FEED is missing. Run scripts/release.sh first." >&2; exit 1; }

rm -rf build/download
mkdir -p build/download
cp "$DMG" "$FEED" site/download/_redirects build/download/
(cd site/download && npx wrangler deploy)

# For up to a minute after a deploy, Cloudflare may still hand out the file from before. Nothing tells when that ends.
for _ in {1..12}; do
  if curl -fsS "$ADDRESS" 2>/dev/null | cmp -s - "$DMG" && curl -fsS "$FEED_ADDRESS" 2>/dev/null | cmp -s - "$FEED"; then
    echo "Online: $ADDRESS and $FEED_ADDRESS"
    exit 0
  fi
  sleep 10
done
echo "Error: $ADDRESS or $FEED_ADDRESS still isn't the file that was uploaded." >&2
exit 1
