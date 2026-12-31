#!/usr/bin/env bash
# Keep the signed application intact on a read-only volume for the whole benchmark.
set -euo pipefail
volume="${RUNNER_TEMP:?}/oxishark-reference"
dmg="$volume.dmg"
app="$volume/Wireshark.app"
ref="$app/Contents/MacOS/tshark"
case "${1-}" in
  cleanup)
    if mount | grep -F " on $volume (" >/dev/null; then
      hdiutil detach "$volume"
    fi
    rm -f "$dmg"
    exit 0
    ;;
  install) ;;
  *) exit 2 ;;
esac

test "$(uname -s)" = Darwin
test "$(uname -m)" = arm64
test ! -e "$volume"
test ! -e "$dmg"
# Official release checksums: https://lists.wireshark.org/archives/wireshark-dev/202611/msg00010.html
digest=1fa2b3cca5da747eedb83cb023f46b876edbf54dcc234b7d2a80863f417f036b
curl --fail --silent --show-error --location --proto '=https' --max-redirs 4 \
  --max-time 360 --max-filesize 143928564 --output "$dmg" \
  'https://www.wireshark.org/download/osx/all-versions/Wireshark%204.6.10.dmg'
test "$(stat -f %z "$dmg")" = 143928564
echo "$digest  $dmg" | shasum -a 256 -c -
hdiutil attach -readonly -nobrowse -noautoopen -mountpoint "$volume" "$dmg"
test -x "$ref"
test ! -L "$ref"
codesign --verify --deep --strict --verbose=2 "$app"
req='anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.13] exists'
codesign --verify --strict -R="$req" "$app"
codesign --verify --strict -R="$req" "$ref"
lipo "$ref" -verify_arch arm64
shasum -a 256 "$dmg" "$ref"
echo "Verified TShark architecture: arm64"
codesign -dv --verbose=2 "$app" 2>&1 | grep -E '^(TeamIdentifier|Authority|Identifier)='
echo "$app/Contents/MacOS" >> "${GITHUB_PATH:?}"
