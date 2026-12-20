#!/usr/bin/env bash
# Fails if a tracked text file contains unresolved merge-conflict markers (a line starting with
# seven "<" or ">" followed by a space). Catches a botched merge that no compiler would notice,
# e.g. in Markdown. A lone "=======" line is not checked: it is a valid Markdown heading underline.
set -euo pipefail
cd "$(dirname "$0")/.."
lt=$(printf '<%.0s' 1 2 3 4 5 6 7)
gt=$(printf '>%.0s' 1 2 3 4 5 6 7)
if git grep -nIE "^(${lt}|${gt}) " -- . ':!*.pcap' ':!*.pcapng'; then
  echo "error: unresolved merge-conflict markers (lines above)" >&2
  exit 1
fi
echo "no conflict markers"
