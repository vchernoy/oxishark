#!/usr/bin/env python3
"""Speed and peak-memory benchmark: oxishark vs tshark with identical `-T fields` invocations.

usage: bench.py speed|mem|flows [--sizes 10000,100000,...] [--repeats N] [--mawi MB]

Both tools get the capture on stdin (`-r -`): tshark's AppArmor profile blocks other paths and
stdin vs file reads differ in cost, so oxishark gets the same stdin. The file is in the page
cache (one warm-up run per case). Wall time, CPU time and peak RSS come from wait4() rusage of
the child, so memory is that of the tool alone (not of this script).
"""

import argparse
import hashlib
import os
import platform
import re
import statistics
import subprocess
import sys

import mawi

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OURS = f"{ROOT}/target/release/oxishark"
DATA = f"{ROOT}/bench-data"
FIELDS = [
    "frame.number",
    "frame.len",
    "frame.time_epoch",
    "eth.src",
    "eth.type",
    "ip.src",
    "ip.dst",
    "ip.proto",
    "ip.ttl",
    "tcp.srcport",
    "tcp.dstport",
    "tcp.flags",
    "udp.dstport",
]
ARGS = ["-r", "-", "-T", "fields", *[a for f in FIELDS for a in ("-e", f)]]
TOOLS = {"tshark": ["tshark", *ARGS], "oxishark": [OURS, *ARGS]}
DEFAULT_SIZES = [10_000, 100_000, 1_000_000, 4_000_000]


def capture(frames):
    path = f"{DATA}/gen_{frames}.pcap"
    if not os.path.exists(path):
        os.makedirs(DATA, exist_ok=True)
        print(f"generating {path} ...", file=sys.stderr)
        subprocess.run(
            [sys.executable, f"{ROOT}/tools/bench/gen.py", path, str(frames)], check=True
        )
    return path


# ru_maxrss of a child includes the memory of the process that forked it (the high-water mark
# carries over the exec), so measuring from this script, which holds big outputs (digests of
# 100+ MB), reports that instead of the tool's. A tiny fresh interpreter does the fork/wait4
# instead; its own ~10 MiB is the floor of every measured peak.
HELPER = (
    "import os,subprocess,sys,time\n"
    "t=time.perf_counter()\n"
    "p=subprocess.Popen(sys.argv[1:],stderr=subprocess.DEVNULL,env={**os.environ,'LC_ALL':'C'})\n"
    "_,st,ru=os.wait4(p.pid,0)\n"
    "print(time.perf_counter()-t,ru.ru_utime+ru.ru_stime,ru.ru_maxrss,os.waitstatus_to_exitcode(st),file=sys.stderr)\n"
)


def run_once(tool, path, sink, tools=None):
    """Returns (wall s, cpu s, peak RSS KiB, returncode)."""
    out = subprocess.DEVNULL if sink == "devnull" else open(f"{DATA}/out.txt", "wb")  # noqa: SIM115
    with open(path, "rb") as fin:
        p = subprocess.run(
            [sys.executable, "-I", "-S", "-c", HELPER, *(tools or TOOLS)[tool]],
            stdin=fin,
            stdout=out,
            stderr=subprocess.PIPE,
            text=True,
            check=True,
        )
    if out is not subprocess.DEVNULL:
        out.close()
    wall, cpu, rss, code = p.stderr.split()
    return float(wall), float(cpu), int(rss), int(code)


def digest(tool, path):
    """Stdout hash, to check both tools do the same work."""
    with open(path, "rb") as fin:
        out = subprocess.run(TOOLS[tool], stdin=fin, capture_output=True, check=True).stdout
    return hashlib.sha256(out).hexdigest()[:12], len(out), out.count(b"\n")


def machine():
    cpu = "?"
    with open("/proc/cpuinfo") as f:
        m = re.search(r"model name\s*:\s*(.*)", f.read())
        cpu = m.group(1) if m else cpu
    with open("/proc/meminfo") as f:
        mem = int(re.search(r"MemTotal:\s+(\d+)", f.read()).group(1)) // 1024
    ts = subprocess.run(
        ["tshark", "--version"], capture_output=True, text=True, check=False
    ).stdout.splitlines()[0]
    ox = subprocess.run(
        [OURS, "--version"], capture_output=True, text=True, check=False
    ).stdout.strip()
    return [
        f"- CPU: {cpu}, {os.cpu_count()} logical CPUs",
        f"- RAM: {mem} MiB; kernel {platform.release()}; {platform.python_version()=}".replace(
            "platform.python_version()=", "Python "
        ).replace("'", ""),
        f"- tshark: {ts}",
        f"- oxishark: {ox} (release build)",
        f"- fields ({len(FIELDS)}): {', '.join(FIELDS)}",
    ]


def cases(sizes, mawi_mb):
    """(label, path, frames) for generated captures, or for the MAWI prefix when mawi_mb is set."""
    if mawi_mb:
        path = mawi.prefix(mawi.download(), mawi_mb)
        return [(f"MAWI {mawi_mb} MB", path, digest("oxishark", path)[2])]
    return [(str(n), capture(n), n) for n in sizes]


def speed(cs, repeats):
    print("| frames | file MB | sink | tool | median s | min-max s | frames/s | MB/s | ratio |")
    print("|---:|---:|---|---|---:|---|---:|---:|---:|")
    for label, path, n in cs:
        mb = os.path.getsize(path) / 1e6
        h = {t: digest(t, path) for t in TOOLS}
        if h["tshark"][0] != h["oxishark"][0]:
            print(f"<!-- WARNING: outputs differ for {label}: {h} -->")
        reps = repeats if mb <= 500 else max(2, repeats - 2)
        for sink in ("devnull", "file"):
            med = {}
            for tool in TOOLS:
                run_once(tool, path, sink)  # warm-up
                ws = [run_once(tool, path, sink)[0] for _ in range(reps)]
                med[tool] = statistics.median(ws)
                ratio = "" if tool == "tshark" else f"{med[tool] / med['tshark']:.2f}x"
                span = f"{min(ws):.3f}-{max(ws):.3f}"
                print(
                    f"| {label} | {mb:.1f} | {sink} | {tool} | {med[tool]:.3f} | {span} "
                    f"| {n / med[tool]:,.0f} | {mb / med[tool]:.1f} | {ratio} |",
                    flush=True,
                )


def mem(cs, repeats):
    print("| frames | file MB | tool | peak RSS MiB (median) | RSS / file | CPU s | wall s |")
    print("|---:|---:|---|---:|---:|---:|---:|")
    for label, path, _ in cs:
        mb = os.path.getsize(path) / 1e6
        for tool in TOOLS:
            rs = [run_once(tool, path, "devnull") for _ in range(max(2, min(repeats, 3)))]
            rss = statistics.median(r[2] for r in rs) / 1024
            cpu = statistics.median(r[1] for r in rs)
            wall = statistics.median(r[0] for r in rs)
            print(
                f"| {label} | {mb:.1f} | {tool} | {rss:.1f} | {rss * 1.048576 / mb:.2f} "
                f"| {cpu:.2f} | {wall:.2f} |",
                flush=True,
            )


# Conversation-heavy captures (issue #31): the sequence analysis on, as tshark's defaults, and the
# fields it feeds. tshark keeps every conversation for the whole run; oxishark bounds its table.
FLOW_FIELDS = ["frame.number", "tcp.stream", "tcp.seq", "tcp.ack", "tcp.analysis.flags"]
# With TCP reassembly on (`flows --http`): the same plus the fields it adds.
REASM_FIELDS = [*FLOW_FIELDS, "tcp.reassembled.length", "tcp.segment.count", "http.request.method"]


def flow_tools(fields, desegment):
    args = [
        "-o",
        "tcp.analyze_sequence_numbers:TRUE",
        "-o",
        "tcp.relative_sequence_numbers:TRUE",
        "-o",
        f"tcp.desegment_tcp_streams:{'TRUE' if desegment else 'FALSE'}",
        "-r",
        "-",
        "-T",
        "fields",
        *[a for f in fields for a in ("-e", f)],
    ]
    return {
        "tshark": ["tshark", *args],
        "oxishark, no bound": [
            "env",
            "OXISHARK_MAX_FLOWS=0",
            "OXISHARK_MAX_SEGMENTS=0",
            "OXISHARK_MAX_REASM_BYTES=0",
            OURS,
            *args,
        ],
        "oxishark, default bound": [OURS, *args],
    }


FLOW_TOOLS = flow_tools(FLOW_FIELDS, False)
REASM_TOOLS = flow_tools(REASM_FIELDS, True)


def flow_capture(frames, flows, http=False):
    path = f"{DATA}/flows_{frames}_{flows}{'_http' if http else ''}.pcap"
    if not os.path.exists(path):
        os.makedirs(DATA, exist_ok=True)
        print(f"generating {path} ...", file=sys.stderr)
        subprocess.run(
            [
                sys.executable,
                f"{ROOT}/tools/bench/gen_flows.py",
                path,
                str(frames),
                str(flows),
                *(["http"] if http else []),
            ],
            check=True,
        )
    return path


def flows(frames, flow_counts, repeats, http=False):
    """Peak memory and time as the number of concurrent conversations grows."""
    print("| frames | conversations | file MB | tool | peak RSS MiB (median) | CPU s | wall s |")
    print("|---:|---:|---:|---|---:|---:|---:|")
    for n in flow_counts:
        path = flow_capture(frames, n, http)
        tools = REASM_TOOLS if http else FLOW_TOOLS
        mb = os.path.getsize(path) / 1e6
        for tool in tools:
            rs = [run_once(tool, path, "devnull", tools) for _ in range(repeats)]
            rss = statistics.median(r[2] for r in rs) / 1024
            cpu = statistics.median(r[1] for r in rs)
            wall = statistics.median(r[0] for r in rs)
            print(
                f"| {frames} | {n} | {mb:.0f} | {tool} | {rss:.1f} | {cpu:.2f} | {wall:.2f} |",
                flush=True,
            )


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["speed", "mem", "flows"])
    ap.add_argument("--frames", type=int, default=600_000, help="frames for flows mode")
    ap.add_argument(
        "--flows", default="1000,100000,200000,600000", help="conversation counts, flows mode"
    )
    ap.add_argument(
        "--http",
        action="store_true",
        help="flows mode: every conversation is an endless chunked HTTP message, reassembly on",
    )
    ap.add_argument("--sizes", default=",".join(map(str, DEFAULT_SIZES)))
    ap.add_argument("--repeats", type=int, default=5)
    ap.add_argument(
        "--mawi", type=int, metavar="MB", help="use the first MB of the pinned MAWI trace"
    )
    a = ap.parse_args()
    if not os.path.exists(OURS):
        sys.exit("build first: cargo build --release")
    print("\n".join(machine()) + "\n")
    if a.mode == "flows":
        flows(a.frames, [int(n) for n in a.flows.split(",")], max(2, min(a.repeats, 3)), a.http)
        return
    sizes = [int(s) for s in a.sizes.split(",")]
    (speed if a.mode == "speed" else mem)(cases(sizes, a.mawi), a.repeats)


if __name__ == "__main__":
    main()
