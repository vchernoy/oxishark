#!/usr/bin/env python3
"""The commands of `make oracle`, several at a time (#1201).

    python3 tools/ci/oracle.py        all of them
    python3 tools/ci/oracle.py 0 3    the first of three parts; CI has one job for each

The list is the recipe in the Makefile, as `make -n` prints it, so a command added there runs here
too. The first one builds the programs. The others must not depend on each other: they start in any
order. What a command prints comes in one piece when it has ended. If one fails, the rest still run.
"""

import re
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BUILD = "cargo build --release"
AT_ONCE = 4

# Seconds on a runner of CI with nothing else running, to start the long commands first and to give
# every part the same work. A command that is not here counts as a short one, so a new one needs no
# entry; add it when it takes over 10 seconds.
# One process at a time:
SINGLE = {
    "oracle/ip_defrag.py": 284,
    "oracle/name_resolution.py": 252,
    "oracle/icmp_pairs.py": 165,
    "oracle/json_output.py": 61,
    "oracle/decode_as.py": 53,
    "oracle/follow_udp.py": 50,
    "oracle/save.py": 45,
    "oracle/copy_blocks.py": 39,
    "oracle/run_all.py compare http_cuts --mode flows": 36,
    "oracle/run_all.py compare http_cuts --mode reasm": 36,
    "oracle/run_all.py compare generated --mode flows": 35,
    "oracle/run_all.py compare generated --mode reasm": 34,
    "oracle/run_all.py compare generated": 34,
    "oracle/record_fields.py": 34,
    "oracle/tcp_fields.py": 60,
    "oracle/raw_json.py": 28,
    "oracle/tls_cuts.py": 26,
    "oracle/udp_fragments.py": 23,
    "oracle/quoted.py": 20,
    "oracle/udp_cuts.py": 20,
    "oracle/run_all.py compare synthetic": 19,
    "oracle/run_all.py compare synthetic --mode flows": 19,
    "oracle/read_filter.py": 19,
    "oracle/hex_dump.py": 17,
    "oracle/tcp_reassembled_in.py": 16,
    "oracle/icmp_srt.py": 16,
    "oracle/text_summary.py": 15,
    "oracle/run_all.py compare reasm_edge --mode reasm": 14,
    "oracle/run_all.py compare tcp_cases --mode flows": 12,
    "oracle/run_all.py compare tcp_cases --mode reasm": 12,
    "oracle/run_all.py compare http_header --mode flows": 12,
    "oracle/run_all.py compare http_header --mode reasm": 12,
    "oracle/isb.py": 12,
    "oracle/link_fields.py": 11,
}
SHORT = 3
# As many processes as there are cores. These come last: they keep all cores busy to the end.
THREADED = {
    "oracle/run_all.py flags synthetic": 413,
    "oracle/filters.py all": 257,
    "oracle/run_all.py stats synthetic": 249,
    "oracle/follow_tcp.py": 239,
    "oracle/run_all.py flags generated": 127,
    "oracle/run_all.py stats generated": 91,
    "oracle/presence.py": 46,
    "oracle/packet_list.py": 38,
    "oracle/frame_protocols.py": 40,
    "oracle/versions.py --check-metrics": 32,
    "oracle/run_all.py flags loopback": 19,
    "oracle/run_all.py stats loopback": 11,
    "oracle/filter_layers.py": 9,
    "oracle/filter_emitted.py": 120,
    "oracle/filter_addresses.py": 5,
    "oracle/filter_numbers.py": 9,
}
# Nothing else may run meanwhile: one captures from the loopback interface, the other measures how
# soon an alert comes.
ALONE = {"replay/check.py": 46, "oracle/live.py": 39}
# The first part also has the tests of ci.yml that capture on loopback.
FIRST_PART = 70


def commands():
    """The recipe without its comments. `-n` still runs a line with $(MAKE), so that is `:` here."""
    done = subprocess.run(
        ["make", "-n", "--no-print-directory", "oracle", "MAKE=:"],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        text=True,
        check=True,
    )
    lines = [line for line in done.stdout.splitlines() if not line.startswith("#")]
    if lines[:1] != [BUILD]:
        raise SystemExit(f"`make oracle` does not begin with `{BUILD}`")
    if any(line.endswith("\\") for line in lines):
        raise SystemExit("a command of `make oracle` takes several lines, which is not supported")
    return [re.sub(r"^: ", "make ", line) for line in lines[1:]]


def name(command):
    """`oracle/run_all.py compare reasm` for the command that runs it, without the threshold."""
    found = re.search(r"tools/(\S+\.py[^;]*)", command)
    return re.sub(r" --min \S+", "", found[1]) if found else command


def work(command):
    """Seconds that the command takes of the whole machine. Single ones slow each other down."""
    key = name(command)
    return (ALONE | THREADED).get(key) or SINGLE.get(key, SHORT) / 3


def part(every, index, count):
    """What one of `count` parts runs: each command, the longest first, goes where the least is."""
    parts, load = [[] for _ in range(count)], [FIRST_PART, *[0] * (count - 1)]
    for command in sorted(every, key=work, reverse=True):
        least = load.index(min(load))
        parts[least].append(command)
        load[least] += work(command)
    return parts[index]


def order(chosen):
    """The commands that run alone, and the others in the order in which they start."""
    chosen = sorted(chosen, key=lambda c: (name(c) in THREADED, -work(c)))
    return [c for c in chosen if name(c) in ALONE], [c for c in chosen if name(c) not in ALONE]


def run_all(alone, others):
    """Runs them all, and gives those that failed."""
    printing = threading.Lock()

    def run(command):
        start = time.monotonic()
        done = subprocess.run(
            command,
            shell=True,
            cwd=ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            check=False,
        )
        end = f"exit code {done.returncode}, " if done.returncode else ""
        with printing:
            print(f"\n[{end}{time.monotonic() - start:.0f} s] {command}", flush=True)
            sys.stdout.buffer.write(done.stdout)
            sys.stdout.flush()
        return done.returncode

    codes = [run(command) for command in alone]
    pool = ThreadPoolExecutor(AT_ONCE)
    try:
        codes += pool.map(run, others)
    finally:  # Ctrl+C: do not start the rest
        pool.shutdown(cancel_futures=True)
    return [c for c, code in zip([*alone, *others], codes, strict=True) if code]


def main(args):
    index, count = map(int, args or (0, 1))
    every = commands()
    alone, others = order(part(every, index, count))
    chosen = [*alone, *others]
    print(f"{len(chosen)} of the {len(every)} commands of `make oracle` after the build:")
    print("\n".join(chosen), flush=True)
    subprocess.run(BUILD, shell=True, cwd=ROOT, check=True)
    start = time.monotonic()
    failed = run_all(alone, others)
    print(f"\n{len(chosen)} commands in {time.monotonic() - start:.0f} s, {len(failed)} failed")
    print("\n".join(failed))
    return bool(failed)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
