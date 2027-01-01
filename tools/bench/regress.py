#!/usr/bin/env python3
"""Deterministic performance regression check for oxishark.

Wall time on a shared CI machine is noisy, so this does not gate on it. It gates on counts that do
not depend on the load of the machine:

* instructions executed (valgrind callgrind, `Ir`) for fixed workloads: the CPU cost;
* heap allocations: number of blocks and bytes allocated in total and at the peak (valgrind
  dhat): the memory cost and the allocator pressure;
* for the wasm build, the size of the wasm linear memory after opening a fixed capture.

The same binary on the same input gives the same numbers (to well under 0.1%), so a threshold of a
few percent separates a real change from noise without repeated runs. Wall time, peak RSS and the
CPU-time ratio against tshark are recorded for the log but never fail the check.

usage:
  regress.py measure [--out results.json] [--binary PATH] [--wasm-pkg DIR] [--frames N]
  regress.py compare BASE.json NEW.json [--md report.md]   (exit 1 on a regression)
"""

import argparse
import json
import os
import platform
import re
import resource
import shutil
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.environ.get("OXISHARK_BENCH_DATA", f"{ROOT}/bench-data")
SCHEMA = 1

FIELDS13 = [
    "frame.number", "frame.len", "frame.time_epoch", "eth.src", "eth.type", "ip.src", "ip.dst",
    "ip.proto", "ip.ttl", "tcp.srcport", "tcp.dstport", "tcp.flags", "udp.dstport",
]  # fmt: skip


# Keep this projection identical to the reproduction in issue #776.
FIELDS7 = [
    "frame.number", "frame.len", "ip.src", "ip.dst", "ip.proto", "tcp.srcport", "tcp.dstport",
]  # fmt: skip


def fields(*names):
    return ["-T", "fields", *[a for n in names for a in ("-e", n)]]


FLOW_OPTS = ["-o", "tcp.analyze_sequence_numbers:TRUE", "-o", "tcp.relative_sequence_numbers:TRUE"]

# name -> (capture generator args, oxishark arguments). The captures are deterministic.
WORKLOADS = {
    "fields13": (["gen"], fields(*FIELDS13)),
    # The same fields as JSON, and the packet list (#767).
    "json13": (["gen"], ["-T", "json", *fields(*FIELDS13)[2:]]),
    "packet_list": (["gen"], ["-n"]),
    # Use the same capture and options for both: the only difference is tcp.stream.
    "fields7": (["flows", "1000"], ["-n", *fields(*FIELDS7)]),
    "fields7_tcp_stream": (["flows", "1000"], ["-n", *fields(*FIELDS7, "tcp.stream")]),
    "flows_tcp_analysis": (
        ["flows", "1000"],
        [
            *FLOW_OPTS,
            *fields("frame.number", "tcp.stream", "tcp.seq", "tcp.ack", "tcp.analysis.flags"),
        ],
    ),  # fmt: skip
    "http_reassembly": (["flows", "1000", "http"], fields("frame.number", "http.request.method")),
}

# metric -> allowed relative growth before it counts as a regression.
THRESHOLDS = {
    "ir": 0.02,
    "alloc_blocks": 0.02,
    "alloc_bytes": 0.02,
    "heap_peak_bytes": 0.05,
    "wasm_mem_after_open": 0.05,
    "wasm_index_bytes": 0.05,
}
# Below this much absolute change a relative change is meaningless.
MIN_ABS = {"ir": 1_000_000, "alloc_blocks": 500, "alloc_bytes": 50_000, "heap_peak_bytes": 20_000}


def capture(name, frames):
    kind = WORKLOADS[name][0]
    tag = "_".join(kind)
    path = f"{DATA}/regress_{tag}_{frames}.pcap"
    if not os.path.exists(path):
        os.makedirs(DATA, exist_ok=True)
        script = "gen.py" if kind[0] == "gen" else "gen_flows.py"
        cmd = [sys.executable, f"{HERE}/{script}", path, str(frames), *kind[1:]]
        subprocess.run(cmd, check=True)
    return path


def valgrind(tool, binary, args, path):
    """Runs `binary args -r path` under valgrind; returns the stderr text."""
    extra = {
        "callgrind": ["--callgrind-out-file=/dev/null"],
        "dhat": ["--dhat-out-file=/dev/null"],
    }[tool]
    cmd = ["valgrind", f"--tool={tool}", *extra, binary, "-r", path, *args]
    p = subprocess.run(
        cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, check=False
    )
    if p.returncode != 0:
        sys.exit(f"{' '.join(cmd)} failed ({p.returncode}):\n{p.stderr[-2000:]}")
    return p.stderr


def num(text, pattern):
    m = re.search(pattern, text)
    if not m:
        sys.exit(f"cannot find /{pattern}/ in valgrind output:\n{text[-1500:]}")
    return int(m.group(1).replace(",", ""))


def run_plain(binary, args, path):
    """Wall seconds, CPU seconds and peak RSS KiB of one normal run (informational)."""
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    t = time.perf_counter()
    with open(path, "rb") as fin:
        subprocess.run([binary, *args], stdin=fin, stdout=subprocess.DEVNULL, check=True,
                       stderr=subprocess.DEVNULL, env={**os.environ, "LC_ALL": "C"})  # fmt: skip
    wall = time.perf_counter() - t
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    cpu = after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime
    return wall, cpu, after.ru_maxrss


def median(xs):
    return sorted(xs)[len(xs) // 2]


def measure_workload(name, binary, frames, with_tshark):
    path = capture(name, frames)
    args = WORKLOADS[name][1]
    cg = valgrind("callgrind", binary, args, path)
    dh = valgrind("dhat", binary, args, path)
    m = {
        "ir": num(cg, r"Collected : ([\d,]+)"),
        "alloc_bytes": num(dh, r"Total:\s+([\d,]+) bytes in"),
        "alloc_blocks": num(dh, r"Total:\s+[\d,]+ bytes in ([\d,]+) blocks"),
        "heap_peak_bytes": num(dh, r"At t-gmax:\s+([\d,]+) bytes"),
    }
    m["ir_per_frame"] = round(m["ir"] / frames, 1)
    m["alloc_blocks_per_frame"] = round(m["alloc_blocks"] / frames, 2)
    runs = [run_plain(binary, ["-r", "-", *args], path) for _ in range(3)]
    m["info_wall_s"] = round(median([r[0] for r in runs]), 4)
    m["info_cpu_s"] = round(median([r[1] for r in runs]), 4)
    m["info_peak_rss_kib"] = max(r[2] for r in runs)
    if with_tshark and name == "fields13" and shutil.which("tshark"):
        ts = []
        for _ in range(3):
            ts.append(run_plain("tshark", ["-r", "-", *fields(*FIELDS13)], path)[1])
        m["info_cpu_ratio_vs_tshark"] = round(m["info_cpu_s"] / median(ts), 4)
    return m


def measure_wasm(pkg, frames):
    path = capture("fields13", frames)
    p = subprocess.run(
        ["node", f"{HERE}/wasm_node.mjs", pkg, path], capture_output=True, text=True, check=True
    )  # fmt: skip
    r = json.loads(p.stdout)
    return {
        "wasm_mem_after_open": r["wasm_mem_after_open"],
        "wasm_index_bytes": int(r["index_bytes"]),
        "info_open_ms": round(r["open_ms"], 1),
        "info_scan_tcp443_ms": round(r["scan_tcp443_ms"], 1),
        "info_rows5000_ms": round(r["rows5000_ms"], 1),
    }


def tool_version(cmd):
    try:
        return (
            subprocess.run(cmd, capture_output=True, text=True, check=False)
            .stdout.strip()
            .splitlines()[0]
        )
    except (OSError, IndexError):
        return "unknown"


def environment():
    libc = platform.libc_ver()
    return {
        "valgrind": tool_version(["valgrind", "--version"]),
        "rustc": tool_version(["rustc", "--version"]),
        "libc": " ".join(libc),
        "arch": platform.machine(),
    }


def cmd_measure(a):
    binary = a.binary or f"{ROOT}/target/release/oxishark"
    if not os.path.exists(binary):
        sys.exit(f"{binary} not found: run `cargo build --release` first")
    out = {
        "schema": SCHEMA,
        "frames": a.frames,
        "environment": environment(),
        "commit": tool_version(["git", "-C", ROOT, "rev-parse", "HEAD"]),
        "workloads": {},
    }
    for name in WORKLOADS:
        print(f"measuring {name} ...", file=sys.stderr)
        out["workloads"][name] = measure_workload(name, binary, a.frames, not a.no_tshark)
    if a.wasm_pkg:
        print("measuring wasm ...", file=sys.stderr)
        out["workloads"]["wasm_open"] = measure_wasm(a.wasm_pkg, a.frames)
    text = json.dumps(out, indent=2, sort_keys=True)
    if a.out:
        with open(a.out, "w") as f:
            f.write(text + "\n")
    print(text)


def pct(old, new):
    return 0.0 if old == 0 else (new - old) / old


def cmd_compare(a):
    with open(a.base) as f:
        base = json.load(f)
    with open(a.new) as f:
        new = json.load(f)
    lines = [
        "| workload | metric | base | new | change | verdict |",
        "|---|---|---:|---:|---:|---|",
    ]
    regressions = []
    if base.get("environment") != new.get("environment") or base.get("frames") != new.get("frames"):
        msg = (
            "The measuring environment or the workload size differs from the baseline "
            f"({base.get('environment')} vs {new.get('environment')}); counts are not comparable. "
            "Record a new baseline instead of comparing."
        )
        print(msg)
        if a.md:
            with open(a.md, "w") as f:
                f.write(f"Not compared: {msg}\n")
        return 0 if a.allow_env_change else 2
    for wl, metrics in sorted(new["workloads"].items()):
        old = base["workloads"].get(wl)
        if old is None:
            continue
        for metric, thr in THRESHOLDS.items():
            if metric not in metrics or metric not in old:
                continue
            o, n = old[metric], metrics[metric]
            ch = pct(o, n)
            big = abs(n - o) >= MIN_ABS.get(metric, 0)
            verdict = "ok"
            if ch > thr and big:
                verdict = "REGRESSION"
                regressions.append((wl, metric, o, n, ch))
            elif ch < -thr and big:
                verdict = "improved"
            lines.append(f"| {wl} | {metric} | {o:,} | {n:,} | {ch:+.2%} | {verdict} |")
    report = "\n".join(lines)
    thr_text = ", ".join(f"{k} {v:.0%}" for k, v in THRESHOLDS.items())
    report += (
        f"\n\nThresholds: {thr_text}. Base commit {base.get('commit')}, new {new.get('commit')}."
    )
    print(report)
    if a.md:
        with open(a.md, "w") as f:
            f.write(report + "\n")
    if regressions:
        print(f"\n{len(regressions)} regression(s)", file=sys.stderr)
        return 1
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    m = sub.add_parser("measure")
    m.add_argument("--out")
    m.add_argument("--binary")
    m.add_argument("--wasm-pkg", help="wasm-bindgen --target nodejs output directory")
    m.add_argument("--frames", type=int, default=20000)
    m.add_argument("--no-tshark", action="store_true")
    c = sub.add_parser("compare")
    c.add_argument("base")
    c.add_argument("new")
    c.add_argument("--md")
    c.add_argument("--allow-env-change", action="store_true")
    a = ap.parse_args()
    if a.cmd == "measure":
        cmd_measure(a)
        return 0
    return cmd_compare(a)


if __name__ == "__main__":
    sys.exit(main())
