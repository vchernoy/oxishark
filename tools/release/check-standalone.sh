#!/usr/bin/env bash
# Verify only the two expected files. Never take paths from the downloaded checksum.
set -euo pipefail
cd "$1"
for file in oxishark.html oxishark.html.sha256; do
  if [[ ! -f "$file" || -L "$file" || ! -s "$file" ]]; then
    echo "Expected a nonempty regular file: $file" >&2
    exit 1
  fi
done
sha256sum oxishark.html | cmp - oxishark.html.sha256
