#!/usr/bin/env python3
"""Profiles the standard workloads with valgrind (callgrind and dhat) and writes text reports.

Needs valgrind and a release binary with debug info:
  CARGO_PROFILE_RELEASE_DEBUG=true cargo build --release --target-dir target-prof
usage: profile.py [--binary PATH] [--frames N] [--out DIR]
Output (default bench-data/profile/): <workload>.callgrind.txt (self and inclusive top lists),
<workload>.dhat.json (open it with dhat's viewer, https://nnethercote.github.io/dh_view/dh_view.html)
and <workload>.dhat.txt (the largest allocation sites). Everything is deterministic.
"""

import argparse
import json
import os
import subprocess
import sys

import regress

ROOT = regress.ROOT


def sh(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, check=True, **kw).stdout


def dhat_sites(path, top=12):
    with open(path) as f:
        d = json.load(f)
    ft = d["ftbl"]
    out = []
    for p in sorted(d["pps"], key=lambda p: -p["tb"])[:top]:
        frames = [ft[i] for i in p["fs"] if "oxishark" in ft[i]][:3]
        out.append(
            f"{p['tb']:>12,} bytes {p['tbk']:>9,} blocks\n"
            + "\n".join(f"      {f[:150]}" for f in frames)
        )
    return "\n".join(out)  # fmt: skip


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", default=f"{ROOT}/target-prof/release/oxishark")
    ap.add_argument("--frames", type=int, default=20000)
    ap.add_argument("--out", default=f"{regress.DATA}/profile")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    for name, (_, args) in regress.WORKLOADS.items():
        path = regress.capture(name, a.frames)
        cg = f"{a.out}/{name}.callgrind.out"
        subprocess.run(
            ["valgrind", "--tool=callgrind", f"--callgrind-out-file={cg}", a.binary,
             "-r", path, *args],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True,
        )  # fmt: skip
        with open(f"{a.out}/{name}.callgrind.txt", "w") as f:
            f.write(
                "== self cost ==\n" + sh(["callgrind_annotate", cg]).split("Ir  ", 1)[-1][:6000]
            )
            f.write(
                "\n== inclusive ==\n" + sh(["callgrind_annotate", "--inclusive=yes", cg])[:9000]
            )
        dj = f"{a.out}/{name}.dhat.json"
        subprocess.run(
            ["valgrind", "--tool=dhat", f"--dhat-out-file={dj}", a.binary, "-r", path, *args],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True,
        )  # fmt: skip
        with open(f"{a.out}/{name}.dhat.txt", "w") as f:
            f.write(dhat_sites(dj))
        print(f"{name}: reports in {a.out}", file=sys.stderr)


if __name__ == "__main__":
    main()
