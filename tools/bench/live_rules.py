#!/usr/bin/env python3
"""Measure OxiWatch's incremental rules on offline, synthetic TCP connections (#944).

No network traffic or private inputs. The two modes read identical captures and rules,
emit only notice JSON and must produce the same complete positive-control notices.
The fixture holds ordinary connection count constant while varying source-group count.
An independent connection-log check in each mode verifies all fixture rows first.
No general claim about live capture latency, other rule kinds or tool versions.

Run (Linux/macOS, opt-in; the default 50-rule case may use around 1 GiB RSS):
    python3 tools/bench/live_rules.py --oxiwatch target/release/oxiwatch
Use --rows 15 --groups 3,15 --rules 1,3 --repeats 1 for a small smoke test.
Each fixture and output lives in a temporary directory; the JSON report includes
input/rule/binary hashes, every measured pair and median wall time/peak RSS.
Wall time includes process startup, reading and writing notice JSON; not fixture
construction or validation. All connections finish at EOF (a short capture),
so this measures the incremental rule evaluator, not sustained live sweeps.
The benchmark is not a CI performance gate and does not enforce a memory quota.
"""

import argparse
import hashlib
import ipaddress
import json
import os
import platform
import statistics
import struct
import subprocess
import sys
import tempfile
from decimal import Decimal
from pathlib import Path

EPOCH = 1_700_000_000
BASE = int(ipaddress.IPv4Address("198.18.0.0"))
HOT = int(ipaddress.IPv4Address("198.19.255.254"))
TARGET = ipaddress.IPv4Address("192.0.2.1").packed
ETH = bytes.fromhex("0200000000020200000000010800")
PCAP = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
# As in repro.py, one fresh small interpreter measures the tool, not the
# benchmark driver's fixture generation or validation.
HELPER = """
import json, resource, subprocess, sys, time
with open(sys.argv[1], "wb") as out, open(sys.argv[2], "wb") as err:
    t = time.perf_counter()
    p = subprocess.run(sys.argv[4:], stdout=out, stderr=err, timeout=float(sys.argv[3]))
    elapsed = time.perf_counter() - t
print(json.dumps([p.returncode, elapsed, resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss]))
"""


def checksum(data):
    value = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while value >> 16:
        value = (value & 65535) + (value >> 16)
    return ~value & 65535


def frame(src, port, index):
    source = struct.pack("!I", src)
    tcp = struct.pack("!HHIIBBHHH", port, 5001, 1, 0, 5 << 4, 2, 65535, 0, 0)
    check = checksum(source + TARGET + struct.pack("!BBH", 0, 6, len(tcp)) + tcp)
    tcp = tcp[:16] + struct.pack("!H", check) + tcp[18:]
    ip = struct.pack("!BBHHHBBH4s4s", 69, 0, 40, index % 65536, 0, 64, 6, 0, source, TARGET)
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    return ETH + ip + tcp


def sha(path):
    h = hashlib.sha256()
    with path.open("rb") as src:
        while chunk := src.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def make_capture(path, rows, groups):
    if not 1 <= groups <= min(rows, 100_000) or not 1 <= rows <= 500_000:
        raise ValueError("require 1 <= groups <= min(rows, 100000) and rows <= 500000")
    threshold = (rows + groups - 1) // groups
    if threshold > 64_000:
        raise ValueError("too many unique source ports per group")
    # The hot group appears only at the tail, and has exactly one more
    # connection than the largest ordinary group. No ordinary group alerts.
    hot_count = threshold + 1
    with path.open("wb") as out:
        out.write(PCAP)
        for i in range(rows + hot_count):
            if i < rows:
                src, port = BASE + i % groups, 1024 + i // groups
            else:
                src, port = HOT, 1024 + i - rows
            data = frame(src, port, i)
            out.write(
                struct.pack("<IIII", EPOCH + i // 1_000_000, i % 1_000_000, len(data), len(data))
            )
            out.write(data)
    return threshold


def make_rules(path, count, threshold):
    if not 1 <= count <= 50:
        raise ValueError("require 1 <= rules <= 50")
    names = [f"Bench::Count_{i:03d}" for i in range(count)]
    path.write_text(
        "".join(
            f"""rule {name} {{
    log conn
    where proto == tcp and conn_state == S0
    group id.orig_h
    above {threshold}
    window 60s
    msg "benchmark threshold {{n}}"
}}
"""
            for name in names
        ),
        encoding="utf-8",
    )
    return names


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def records(path):
    with path.open(encoding="utf-8") as stream:
        for line in stream:
            yield json.loads(line, parse_float=Decimal, object_pairs_hook=unique_object)


def timestamp_matches(actual, index):
    # OxiWatch JSON represents epoch seconds as f64, so the shortest
    # decimal may differ from the exact PCAP microsecond by a fraction
    # of a microsecond. Reject a neighboring record's timestamp.
    expected = Decimal(EPOCH) + Decimal(index) / 1_000_000
    return abs(actual - expected) < Decimal("0.0000005")


def check_connections(path, rows, groups, threshold):
    total = rows + threshold + 1
    seen = bytearray(total)
    for row in records(path):
        src = int(ipaddress.IPv4Address(row["id.orig_h"]))
        port = row["id.orig_p"] - 1024
        if src == HOT:
            index = rows + port
            valid = 0 <= port <= threshold
        else:
            offset = src - BASE
            index = port * groups + offset
            valid = 0 <= offset < groups and port >= 0 and index < rows
        if (
            not valid
            or seen[index]
            or row["proto"] != "tcp"
            or row["conn_state"] != "S0"
            or row["id.resp_h"] != str(ipaddress.IPv4Address(TARGET))
            or row["id.resp_p"] != 5001
            or row["orig_pkts"] != 1
            or row["resp_pkts"] != 0
            or row["missed_bytes"] != 0
            or not timestamp_matches(row["ts"], index)
        ):
            raise ValueError("unexpected or duplicate connection row")
        seen[index] = 1
    if not all(seen):
        raise ValueError("missing connections")
    return total


def check_notices(path, names, threshold, rows):
    seen = {}
    for row in records(path):
        name = row["note"]
        if (
            name not in names
            or name in seen
            or row["src"] != str(ipaddress.IPv4Address(HOT))
            or row["n"] != threshold + 1
            or not timestamp_matches(row["ts"], rows + threshold)
            or row["msg"] != f"benchmark threshold {threshold + 1}"
        ):
            raise ValueError("unexpected, duplicate or incorrect notice")
        seen[name] = row
    if set(seen) != set(names):
        raise ValueError("missing positive-control notices")
    return seen


def measure(command, directory, timeout):
    out, err = directory / "out.jsonl", directory / "stderr.txt"
    result = subprocess.run(
        [
            sys.executable,
            "-I",
            "-S",
            "-c",
            HELPER,
            str(out),
            str(err),
            str(timeout),
            *command,
        ],
        capture_output=True,
        text=True,
        check=True,
        env={**os.environ, "LC_ALL": "C", "TZ": "UTC"},
    )
    code, elapsed, rss = json.loads(result.stdout)
    # State-budget warnings and any other diagnostics invalidate the comparison,
    # even when the process exits zero. Never print a timing ratio for them.
    if code or err.stat().st_size:
        with err.open(encoding="utf-8", errors="replace") as diagnostics:
            message = diagnostics.read(1000)
        raise RuntimeError(f"oxiwatch exited {code} or reported diagnostics: {message}")
    unit = 1 << (20 if sys.platform == "darwin" else 10)
    return out, {"seconds": elapsed, "peak_rss_mib": rss / unit}


def benchmark(executable, rows, groups_list, counts, repeats, timeout, directory):
    version = subprocess.run([executable, "--version"], capture_output=True, text=True, check=True)
    result = {
        "binary": version.stdout.strip(),
        "binary_sha256": sha(Path(executable)),
        "platform": platform.platform(),
        "rows_per_fixture": rows,
        "repeats": repeats,
        "cases": [],
    }
    pcap, rules = directory / "synthetic.pcap", directory / "synthetic.rules"
    for groups in groups_list:
        threshold = make_capture(pcap, rows, groups)
        case = {
            "ordinary_groups": groups,
            "frames": rows + threshold + 1,
            "capture_sha256": sha(pcap),
            "capture_bytes": pcap.stat().st_size,
            "threshold": threshold,
            "rules": [],
        }
        base = [executable, "-r", str(pcap), "--stdout", "--json"]
        modes = {"end": [], "incremental": ["-l"]}
        for flags in modes.values():
            out, _ = measure([*base, *flags, "--log", "conn"], directory, timeout)
            check_connections(out, rows, groups, threshold)
        for count in counts:
            names = make_rules(rules, count, threshold)
            args = [*base, "--log", "notice", "--rules", str(rules)]
            timings = {mode: [] for mode in modes}
            expected = None
            # Warm both paths, then alternate ordering among measured pairs.
            for rep in range(repeats + 1):
                order = list(modes) if rep % 2 == 0 else list(reversed(modes))
                for mode in order:
                    out, metrics = measure([*args, *modes[mode]], directory, timeout)
                    actual = check_notices(out, names, threshold, rows)
                    if expected is None:
                        expected = actual
                    elif actual != expected:
                        raise ValueError("notice JSON differs across modes or repeats")
                    if rep:
                        timings[mode].append(metrics)
            case["rules"].append(
                {
                    "count": count,
                    "rules_sha256": sha(rules),
                    "verified_notices": len(names),
                    "timings": timings,
                    "median": {
                        mode: {key: statistics.median(r[key] for r in values) for key in values[0]}
                        for mode, values in timings.items()
                    },
                }
            )
        result["cases"].append(case)
    return result


def positive_list(value):
    try:
        items = [int(item) for item in value.split(",")]
    except ValueError as exc:
        raise argparse.ArgumentTypeError("expected comma-separated positive integers") from exc
    if not items or min(items) < 1 or len(set(items)) != len(items):
        raise argparse.ArgumentTypeError("expected distinct positive integers")
    return items


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--oxiwatch", type=Path, required=True, help="already built native executable"
    )
    parser.add_argument("--rows", type=int, default=50_000)
    parser.add_argument("--groups", type=positive_list, default=[500, 50_000])
    parser.add_argument("--rules", type=positive_list, default=[1, 10, 50])
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--timeout", type=int, default=120, help="seconds per child run")
    args = parser.parse_args()
    if sys.platform not in ("linux", "darwin"):
        parser.error("peak RSS measurement supports Linux and macOS")
    if not 1 <= args.repeats <= 10 or not 1 <= args.timeout <= 600:
        parser.error("require repeats 1..10 and timeout 1..600 seconds")
    if len(args.groups) > 10 or len(args.rules) > 10:
        parser.error("at most ten group counts and ten rule counts per run")
    try:
        with tempfile.TemporaryDirectory(prefix="oxiwatch-live-rules-") as scratch:
            result = benchmark(
                str(args.oxiwatch.resolve()),
                args.rows,
                args.groups,
                args.rules,
                args.repeats,
                args.timeout,
                Path(scratch),
            )
        print(json.dumps(result, indent=2))
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        RuntimeError,
        subprocess.SubprocessError,
    ) as exc:
        parser.exit(1, f"live-rules benchmark invalid: {exc}\n")


if __name__ == "__main__":
    main()
