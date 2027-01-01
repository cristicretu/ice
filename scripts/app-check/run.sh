#!/usr/bin/env bash
# Puts the app's own stores, everything but its windows, under heavy made-up traffic, and checks what comes out.
# About a minute and a half. It uses the data folder of Ice Dev and empties the record in it, so quit Ice Dev first.
# The installed Ice and its extension are never touched.
# With names after it, only those parts run: graph, setup, rules, updates, packets, connections, scan.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
HERE="$ROOT/scripts/app-check"
OUT="$ROOT/build/app-check"
APP="$OUT/Ice App Check.app/Contents"

if pgrep -x "Ice Dev" > /dev/null; then
  echo "Error: Quit Ice Dev first. This uses the same data folder." >&2
  exit 1
fi

cd "$ROOT/IceKit"
swift build -c release -Xswiftc -enable-testing --product IceKit
PRODUCTS="$(swift build -c release --show-bin-path)"
MODULEMAP="$(find .build/out -name CPcap.modulemap | head -n 1)"

rm -rf "$OUT"
mkdir -p "$APP/MacOS" "$APP/Resources"
cp "$HERE/Info.plist" "$APP/Info.plist"
cp -R "$PRODUCTS/IceKit_IceKit.bundle" "$APP/Resources/"

SOURCES=()
while IFS= read -r file; do SOURCES+=("$file"); done < <(find "$ROOT/Ice" -name '*.swift' ! -name IceApp.swift)
swiftc -O -wmo -package-name icekit -D ICE_DEV -swift-version 6 -default-isolation MainActor \
  -enable-upcoming-feature NonisolatedNonsendingByDefault -enable-upcoming-feature InferIsolatedConformances \
  -I "$PRODUCTS" -Xcc "-fmodule-map-file=$PWD/$MODULEMAP" \
  "${SOURCES[@]}" "$HERE/main.swift" "$PRODUCTS/IceKit.o" "$PRODUCTS/CPcap.o" \
  -lpcap -lsqlite3 -lcompression -o "$APP/MacOS/app-check"
codesign --force --deep --sign - "$OUT/Ice App Check.app"

"$APP/MacOS/app-check" "$@"
