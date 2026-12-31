#!/usr/bin/env bash
# Verify the executable resolved in the same PATH as the subsequent benchmark.
set -euo pipefail
if [[ "$RUNNER_OS" == macOS ]]; then
  test "$(command -v tshark)" = "$RUNNER_TEMP/oxishark-reference/Wireshark.app/Contents/MacOS/tshark"
fi
banner=$(tshark --version)
printf '%s\n' "$banner"
actual=$(awk 'NR==1 && $1=="TShark" && $2=="(Wireshark)" {sub(/[.]$/, "", $3); print $3}' <<< "$banner")
if [[ "$actual" != "${REFERENCE:?}" ]]; then
  echo "Expected TShark $REFERENCE, got ${actual:-<unrecognized banner>}" >&2
  exit 1
fi
