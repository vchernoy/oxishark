#!/bin/sh
# Instruction counts (valgrind --tool=callgrind, "Collected") of one run over a capture with the 38
# fields and TCP sessions on of tools/bench/repro.py, as used for docs/benchmarks.md (gen10).
#   OXISHARK_COMPAT=4.6.10 instructions.sh CAPTURE NAME PROGRAM
# Run it from the repository root (it imports tools/compare_capture.py). The program must be the binary itself, not a wrapper script: valgrind does not follow exec.
# gen10: python3 tools/bench/gen_proto.py gen10.pcap 10 1
set -eu
capture=$1 name=$2 cmd=$3
args=$(python3 -c '
import os, sys
sys.path.insert(0, "tools")
import compare_capture as cc
opts, fields = cc.MODES["sessions-on"]
print(" ".join(cc.command("X", opts, fields)[1:]))')
# shellcheck disable=SC2086
LC_ALL=C valgrind --tool=callgrind --callgrind-out-file=/dev/null $cmd $args < "$capture" 2>&1 >/dev/null |
  sed -n "s/^==[0-9]*== Collected : /$name /p"
