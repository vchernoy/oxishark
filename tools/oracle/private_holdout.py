"""Aggregate-only comparison with tshark on a private capture set (see docs/private-holdout.md).

The source directory is private: it is read from --dir or OXISHARK_HOLDOUT_DIR and is never
printed. The output contains only rounded percentages over all captures together (and per
protocol when enough captures contribute). It never contains file names, frame numbers,
field values, per-capture numbers or child-process stderr. With fewer usable captures than
the minimum (--min or OXISHARK_HOLDOUT_MIN, default 5) it prints only "too few captures".
"""

import argparse
import os
import subprocess
import sys
from pathlib import Path

import tshark_table
from fields import KEY, PROTOCOLS, TSHARK_OPTS_STAGE0

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_MIN = 5
SUFFIXES = {".pcap", ".pcapng", ".cap"}


def captures(source):
    return sorted(p for p in Path(source).rglob("*") if p.suffix in SUFFIXES and p.is_file())


def columns(known):
    """Return the field names to request and the protocol owning each column."""
    names, owners = [KEY], ["frame-key"]
    for protocol, fields in PROTOCOLS.items():
        for name in fields:
            if name in known:
                names.append(name)
                owners.append(protocol)
    return names, owners


def invoke(command, data, env=None):
    """Run a child process; its stderr is discarded and never forwarded."""
    result = subprocess.run(
        command, input=data, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env, check=False
    )
    return result.returncode, result.stdout


def split(blob, width):
    rows = []
    for line in blob.splitlines():
        cells = line.split(b"\t")
        rows.append(cells if len(cells) == width else None)
    return rows


def tally(reference, actual, owners):
    """Compare two `-T fields` outputs. Returns (rows, same_rows, {protocol: [equal, cells]})."""
    width = len(owners)
    left, right = split(reference, width), split(actual, width)
    per = {}
    same = 0
    for i, row in enumerate(left):
        other = right[i] if i < len(right) else None
        if row is None:
            continue
        same += row == other
        for owner, x, y in zip(owners, row, other or [b""] * width, strict=True):
            if owner != "frame-key" and (x or y):
                entry = per.setdefault(owner, [0, 0])
                entry[1] += 1
                entry[0] += x == y
    return len(left), same, per


def measure(cli, files, min_captures, version, known):
    """Return aggregate counters, or None when too few captures were usable."""
    names, owners = columns(known)
    args = ["-n", *TSHARK_OPTS_STAGE0, "-T", "fields", *[x for n in names for x in ("-e", n)]]
    env = dict(os.environ, OXISHARK_COMPAT=version)
    rows = same = 0
    protocols = {}
    usable = 0
    for path in files:
        try:
            data = path.read_bytes()
        except OSError:
            continue
        code, reference = invoke(["tshark", "-r", "-", *args], data)
        if code or not reference:
            continue
        usable += 1
        code, actual = invoke([str(cli), "-r", "-", *args], data, env)
        if code:
            actual = b""
        r, s, per = tally(reference, actual, owners)
        rows += r
        same += s
        for owner, (equal, cells) in per.items():
            entry = protocols.setdefault(owner, [0, 0, 0])
            entry[0] += equal
            entry[1] += cells
            entry[2] += 1
    if usable < min_captures or not rows:
        return None
    return rows, same, protocols


def percent(a, b):
    """Round down so that an imperfect result is never shown as 100.0%."""
    return f"{int(1000 * a / b) / 10:.1f}%" if b else "n/a"


def report(result, min_captures):
    if result is None:
        return ["too few captures"]
    rows, same, protocols = result
    equal = sum(p[0] for p in protocols.values())
    cells = sum(p[1] for p in protocols.values())
    lines = [f"frames matching: {percent(same, rows)}", f"fields matching: {percent(equal, cells)}"]
    for owner in sorted(protocols):
        eq, total, seen = protocols[owner]
        # A protocol seen in fewer captures than the minimum could identify a capture.
        if seen >= min_captures:
            lines.append(f"{owner}: {percent(eq, total)}")
    return lines


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dir", type=Path, default=os.environ.get("OXISHARK_HOLDOUT_DIR"))
    parser.add_argument(
        "--min", type=int, default=int(os.environ.get("OXISHARK_HOLDOUT_MIN", DEFAULT_MIN))
    )
    parser.add_argument("--cli", type=Path, default=ROOT / "target/release/oxishark")
    args = parser.parse_args(argv)
    if not args.dir or not Path(args.dir).is_dir():
        print("holdout source not configured")
        return 0
    files = captures(args.dir)
    if len(files) < args.min:
        print("too few captures")
        return 0
    result = measure(args.cli, files, args.min, tshark_table.version(), tshark_table.known_fields())
    print(*report(result, args.min), sep="\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
