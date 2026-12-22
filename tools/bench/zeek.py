#!/usr/bin/env python3
"""Speed and peak memory of oxiwatch against Zeek on the same captures (issue #583).

usage: zeek.py [--captures varied,gen100,...] [--repeats N] [--oxiwatch PATH] [--image IMAGE]

Programs (each writes its logs into a fresh empty directory, tab-separated unless noted):
  oxiwatch          oxiwatch -r <capture> -d <dir>          (conn, dns, http, ssl)
  oxiwatch-json     the same with --json
  zeek              zeek -C -r <capture>                    (Zeek's default scripts: also files,
                                                             x509, weird, notice, ... logs)
  zeek-minimal      zeek -b -C -r <capture> base/protocols/{conn,dns,http,ssl}
                                                            (bare mode, the four protocol
                                                             script packages only)

Zeek runs in Docker (default image zeek/zeek:latest). Its time and peak RSS are measured inside
the container by a tiny Python helper that starts zeek and reads wait4(), so container start-up
is not counted; the whole `docker run` wall time is shown separately. oxiwatch is measured the
same way on the host. The capture is mounted read-only; Zeek writes to a tmpfs, oxiwatch to a
temporary directory. Median of N timed runs after one untimed warm-up run each.

Captures: `varied` is web/examples/varied.pcap (tiny: start-up dominates), `genN` is
tools/bench/gen_proto.py's seeded HTTP/DNS/ICMP/ARP capture of N MB (made on demand in the
git-ignored bench-data/), `bigflows` the public bigFlows.pcap sample cut to HTTP/DNS/ICMP/ARP
conversations (tools/bench/bigflows.py, downloaded and hash-checked on demand), `file:PATH` any
capture of yours.
"""

from __future__ import annotations

import argparse
import os
import platform
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
DATA = f"{ROOT}/bench-data"
sys.path.insert(0, HERE)

import bigflows  # noqa: E402

# A tiny fresh interpreter forks the tool and reports its wall time, peak RSS and exit code.
HELPER = (
    "import os,subprocess,sys,time\n"
    "t=time.perf_counter()\n"
    "p=subprocess.Popen(sys.argv[1:],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)\n"
    "_,st,ru=os.wait4(p.pid,0)\n"
    "print(time.perf_counter()-t,ru.ru_maxrss,os.waitstatus_to_exitcode(st))\n"
)
PROGRAMS = ["oxiwatch", "oxiwatch-json", "zeek", "zeek-minimal"]
MINIMAL = [f"base/protocols/{p}" for p in ("conn", "dns", "http", "ssl")]


def build(capture: str) -> str:
    """The path of the named capture, made when needed."""
    kind, _, arg = capture.partition(":")
    if kind == "file":
        return os.path.abspath(arg)
    if capture == "varied":
        return f"{ROOT}/web/examples/varied.pcap"
    if capture.startswith("bigflows"):
        return bigflows.prepare(capture.partition("=")[2] or None)
    m = re.fullmatch(r"gen(\d+)", capture)
    if not m:
        sys.exit(f"unknown capture {capture}")
    path = f"{DATA}/{capture}.pcap"
    if not os.path.exists(path):
        os.makedirs(DATA, exist_ok=True)
        print(f"generating {path} ...", file=sys.stderr)
        subprocess.run(
            [sys.executable, f"{HERE}/gen_proto.py", path, m[1], "1"],
            check=True,
            stdout=subprocess.DEVNULL,
        )
    return path


def run_once(prog: str, path: str, oxiwatch: str, image: str) -> tuple[float, float, float]:
    """(program wall seconds, peak RSS MiB, whole command wall seconds) of one run."""
    started = time.perf_counter()
    if prog.startswith("oxiwatch"):
        out = tempfile.mkdtemp(prefix="oxiwatch-bench-")
        try:
            extra = ["--json"] if prog == "oxiwatch-json" else []
            command = [oxiwatch, "-r", path, "-d", out, *extra]
            r = subprocess.run(
                [sys.executable, "-I", "-S", "-c", HELPER, *command],
                capture_output=True,
                text=True,
                check=True,
            )
        finally:
            shutil.rmtree(out, ignore_errors=True)
    else:
        name = os.path.basename(path)
        zeek = ["zeek", "-C", "-r", f"/in/{name}"]
        if prog == "zeek-minimal":
            zeek = ["zeek", "-b", "-C", "-r", f"/in/{name}", *MINIMAL]
        r = subprocess.run(
            [
                "docker",
                "run",
                "--rm",
                "-v",
                f"{os.path.dirname(path)}:/in:ro",
                "--tmpfs",
                "/out",
                "-w",
                "/out",
                image,
                "python3",
                "-I",
                "-S",
                "-c",
                HELPER,
                *zeek,
            ],
            capture_output=True,
            text=True,
            check=True,
        )
    whole = time.perf_counter() - started
    wall, rss, code = r.stdout.split()[-3:]
    if int(code) != 0:
        sys.exit(f"{prog} exited with {code} on {path}")
    return float(wall), int(rss) / 1024, whole


def fmt(values: list[float], digits: int) -> str:
    med = statistics.median(values)
    return f"{med:.{digits}f} ({min(values):.{digits}f}-{max(values):.{digits}f})"


def frames(path: str) -> int:
    """Frames in a classic pcap file (0 when it is not one)."""
    n = 0
    with open(path, "rb") as f:
        head = f.read(24)
        if len(head) < 24 or head[:4] not in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            return 0
        while rec := f.read(16):
            if len(rec) < 16:
                break
            incl = int.from_bytes(rec[8:12], "little")
            f.seek(incl, 1)
            n += 1
    return n


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--captures", default="varied,gen100")
    ap.add_argument("--repeats", type=int, default=5)
    ap.add_argument("--programs", default=",".join(PROGRAMS))
    ap.add_argument("--oxiwatch", default=f"{ROOT}/target/release/oxiwatch")
    ap.add_argument("--image", default="zeek/zeek:latest")
    args = ap.parse_args()
    programs = args.programs.split(",")
    zeek_version = subprocess.run(
        ["docker", "run", "--rm", args.image, "zeek", "--version"],
        capture_output=True,
        text=True,
        check=False,
    ).stdout.strip()
    print(f"- CPU: {platform.processor() or platform.machine()}, {os.cpu_count()} logical CPUs")
    print(f"- {zeek_version} ({args.image}); oxiwatch: {args.oxiwatch}")
    print(f"- median of {args.repeats} runs after one warm-up run; (min-max) in brackets\n")
    print("| capture | size | frames | program | time, s | peak RSS, MiB | docker run, s |")
    print("|---|---|---|---|---|---|---|")
    for capture in args.captures.split(","):
        path = build(capture)
        size = os.path.getsize(path) / 1e6
        n = frames(path)
        for prog in programs:
            run_once(prog, path, args.oxiwatch, args.image)
            runs = [run_once(prog, path, args.oxiwatch, args.image) for _ in range(args.repeats)]
            wall = [r[0] for r in runs]
            rss = [r[1] for r in runs]
            whole = fmt([r[2] for r in runs], 2) if prog.startswith("zeek") else ""
            print(
                f"| {capture} | {size:.1f} MB | {n} | {prog} | {fmt(wall, 3)} "
                f"| {fmt(rss, 1)} | {whole} |",
                flush=True,
            )
    return 0


if __name__ == "__main__":
    sys.exit(main())
