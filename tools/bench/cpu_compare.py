#!/usr/bin/env python3
"""CPU time, wall time and load of several programs on the same captures, one round after the other.

Used for the v0.3.2-rc.1 section of docs/benchmarks.md, where the machine was shared and wall time
alone meant little. Every round runs each program once, and every second round in reverse order, so
that drift on the machine hits all of them alike. The input is on standard input, the output goes to
/dev/null, LC_ALL=C. Each run appends one JSON line: wall seconds, user+sys CPU seconds from wait4,
peak RSS as the harness sees it (an upper bound: see peak_rss.c), and the load average before and
after. The field lists and options are those of tools/bench/repro.py.

  cpu_compare.py --capture gen100=PATH --capture bigflows=PATH --rounds 7 --max-load 2 \\
      --out runs.jsonl --tool 'glibc=env OXISHARK_COMPAT=4.6.10 ./gnu/oxishark' \\
      --tool 'tshark-4.2.2=/usr/bin/tshark'

`cpu_compare.py --summary runs.jsonl` prints, per cell, the median and minimum of CPU and wall
time, the ratios of the unrounded medians, the largest/smallest spread of CPU and wall time, the
wall medians of each `pass` if the lines have a `pass` field (concatenated runs), and the load at
the start. `--max-load` checks the 1-minute load average, which lags and includes the harness's
own previous runs (about 1): it is a coarse guard. If every attempt of a run exceeds it, the
sample is missing, a warning goes to stderr and the exit status is 1.
"""

import argparse
import collections
import json
import os
import shlex
import statistics
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import compare_capture as cc  # noqa: E402


def load():
    with open("/proc/loadavg") as f:
        return float(f.read().split()[0])


def run(cmd, args, capture):
    with open(capture, "rb") as stdin, open(os.devnull, "wb") as out:
        start = time.monotonic()
        proc = subprocess.Popen(
            cmd + args,
            stdin=stdin,
            stdout=out,
            stderr=subprocess.DEVNULL,
            env=dict(os.environ, LC_ALL="C"),
        )
        _, status, usage = os.wait4(proc.pid, 0)
        wall = time.monotonic() - start
    return wall, usage.ru_utime + usage.ru_stime, usage.ru_maxrss, os.waitstatus_to_exitcode(status)


def measure(a):
    tools = dict(spec.split("=", 1) for spec in a.tool)
    captures = dict(spec.split("=", 1) for spec in a.capture)
    missing = []
    with open(a.out, "a") as out:
        for cap, path in captures.items():
            for mode, (opts, fields) in cc.MODES.items():
                args = cc.command("X", opts, fields)[1:]
                for rnd in range(a.rounds):
                    names = list(tools) if rnd % 2 == 0 else list(reversed(tools))
                    for name in names:
                        for _attempt in range(a.retries + 1):
                            before = load()
                            wall, cpu, rss, code = run(shlex.split(tools[name]), args, path)
                            after = load()
                            # Too much load during the run: keep the line, marked, and run again.
                            busy = a.max_load is not None and max(before, after) > a.max_load
                            row = {
                                "cap": cap,
                                "mode": mode,
                                "tool": name,
                                "rnd": rnd,
                                "wall": wall,
                                "cpu": cpu,
                                "rss_kib": rss,
                                "load0": before,
                                "load1": after,
                                "rc": code,
                            }
                            if busy:
                                row["discarded"] = True
                            out.write(json.dumps(row) + "\n")
                            out.flush()
                            if not busy:
                                break
                        else:
                            missing.append(f"{cap} {mode} {name} round {rnd}")
    return missing


def pass_median(rows, number):
    return statistics.median(r["wall"] for r in rows if r.get("pass") == number)


def summary(path):
    runs = collections.defaultdict(list)
    with open(path) as f:
        for line in f:
            r = json.loads(line)
            if r.get("discarded"):
                continue
            runs[(r["cap"], r["mode"], r["tool"])].append(r)
    cells = sorted({k[:2] for k in runs})
    all_tools = sorted({k[2] for k in runs})
    for cap, mode in cells:
        print(f"{cap} {mode}")
        # A tool with no accepted run in this cell (for example every attempt was discarded by
        # --max-load) is printed as n/a and left out of the ratios and spreads.
        tools = [t for t in all_tools if runs.get((cap, mode, t))]
        for t in all_tools:
            if t not in tools:
                print(f"  {t}: n/a (no accepted runs)")
        if not tools:
            continue
        for key in ("cpu", "wall"):
            med = {t: statistics.median(r[key] for r in runs[(cap, mode, t)]) for t in tools}
            low = {t: min(r[key] for r in runs[(cap, mode, t)]) for t in tools}
            print(
                f"  {key} median (min): "
                + ", ".join(f"{t} {med[t]:.2f} ({low[t]:.2f})" for t in tools)
            )
            print(
                f"  {key} ratios of medians: "
                + ", ".join(
                    f"{a}/{b} {med[a] / med[b]:.1f}"
                    for a in tools
                    for b in tools
                    if a.startswith("tshark") and not b.startswith("tshark")
                )
            )
        spread = {
            t: max(r["cpu"] for r in runs[(cap, mode, t)])
            / min(r["cpu"] for r in runs[(cap, mode, t)])
            for t in tools
        }
        print("  cpu max/min: " + ", ".join(f"{t} {v:.2f}" for t, v in spread.items()))
        wall_spread = {
            t: max(r["wall"] for r in runs[(cap, mode, t)])
            / min(r["wall"] for r in runs[(cap, mode, t)])
            for t in tools
        }
        print("  wall max/min: " + ", ".join(f"{t} {v:.2f}" for t, v in wall_spread.items()))
        passes = sorted({r.get("pass") for t in tools for r in runs[(cap, mode, t)]} - {None})
        for number in passes if len(passes) > 1 else []:
            print(
                f"  wall median of pass {number}: "
                + ", ".join(f"{t} {pass_median(runs[(cap, mode, t)], number):.2f}" for t in tools)
            )
        loads = [r["load0"] for t in tools for r in runs[(cap, mode, t)]]
        print(f"  load at start: median {statistics.median(loads):.1f}, max {max(loads):.1f}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--tool", action="append", default=[], help="NAME='[env K=V] COMMAND'")
    ap.add_argument("--capture", action="append", default=[], help="NAME=PATH")
    ap.add_argument("--rounds", type=int, default=7)
    ap.add_argument("--out", default="runs.jsonl")
    ap.add_argument(
        "--max-load", type=float, help="discard and repeat a run if the load average exceeds this"
    )
    ap.add_argument("--retries", type=int, default=5, help="repeats of a discarded run")
    ap.add_argument("--summary", metavar="RUNS.JSONL", help="print the tables of a finished run")
    a = ap.parse_args()
    if a.summary:
        summary(a.summary)
    else:
        missing = measure(a)
        if missing:
            print(
                f"warning: no run below the load limit for {len(missing)} samples:", file=sys.stderr
            )
            print("\n".join(missing), file=sys.stderr)
            sys.exit(1)


if __name__ == "__main__":
    main()
