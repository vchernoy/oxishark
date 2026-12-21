#!/bin/sh
# Compare oxishark with tshark on your own capture, field by field.
#
#   tools/compare.sh your.pcap [--oxishark PATH] [--summary-only] [--rows N] [--mode both|sessions-on|sessions-off]
#
# Needs: python3 (standard library only), tshark on PATH, a built oxishark (cargo build --release).
# UPLOADS NOTHING: no network calls; the capture is read locally and piped to the two programs.
# --summary-only prints aggregate numbers only (no file name, frame numbers or values): that is
# the output to paste into a bug report. See docs/testing.md.
exec python3 -I "$(dirname "$0")/compare_capture.py" "$@"
