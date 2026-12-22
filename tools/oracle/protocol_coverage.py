#!/usr/bin/env python3
"""Per-protocol support compared with tshark -> docs/protocol-coverage.md.

For every protocol in crates/oxishark-cli/src/protocols.tsv the page lists:

- fields tshark registers (`tshark -G fields`) and how many of them oxishark emits;
- fields tshark actually fills on the tracked captures (PDML of every capture) and how many of
  those oxishark emits;
- agreement on populated cells: the same `-n -T fields -e ...` selection on both sides, in the
  stage-0 mode (no reassembly, no sequence analysis) and the flows mode (sequence analysis on),
  counting a cell when either side has a value.

Only tshark output is used (clean-room rule). The page keeps its date line when the numbers have
not changed, so rerunning it (the weekly workflow) only produces a diff when something moved.

Usage: python3 tools/oracle/protocol_coverage.py [--tshark tshark] [--out docs/protocol-coverage.md]
Needs target/release/oxishark (cargo build --release) and tshark on PATH.
"""

import argparse
import collections
import datetime
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OXISHARK = ROOT / "target/release/oxishark"
STAGE0 = [
    "-o",
    "tcp.desegment_tcp_streams:FALSE",
    "-o",
    "ip.defragment:FALSE",
    "-o",
    "tcp.analyze_sequence_numbers:FALSE",
    "-o",
    "tcp.relative_sequence_numbers:FALSE",
]
FLOWS = [
    "-o",
    "tcp.desegment_tcp_streams:FALSE",
    "-o",
    "ip.defragment:FALSE",
    "-o",
    "tcp.analyze_sequence_numbers:TRUE",
    "-o",
    "tcp.relative_sequence_numbers:TRUE",
]
DATE_PREFIX = "Measured on "


def protocols():
    rows = (ROOT / "crates/oxishark-cli/src/protocols.tsv").read_text().splitlines()
    return [(r.split("\t")[2], r.split("\t")[1]) for r in rows if r.strip()]


def registry(tshark):
    out = subprocess.check_output([tshark, "-G", "fields"], stderr=subprocess.DEVNULL)
    fields = {}
    for line in out.decode(errors="replace").splitlines():
        parts = line.split("\t")
        if parts[0] == "F" and len(parts) > 4:
            fields[parts[2]] = parts[4]
    return fields


def implemented():
    fields = {}
    for line in (ROOT / "crates/oxishark-cli/src/fields.txt").read_text().splitlines():
        parts = line.split("|")
        if len(parts) > 5 and parts[1] == "F":
            fields[parts[3]] = parts[5]
    return fields


def captures():
    patterns = [
        "corpus/*/*.pcap",
        "corpus/*/*.pcapng",
        "docs/samples/*.pcap*",
        "web/examples/*.pcap",
    ]
    names = subprocess.check_output(["git", "ls-files", *patterns], cwd=ROOT).decode().split()
    return [ROOT / n for n in names]


def populated(tshark, files):
    seen = set()
    for f in files:
        cmd = [tshark, "-n", "-r", str(f), "-T", "pdml"]
        xml = subprocess.run(cmd, capture_output=True, check=False).stdout
        seen.update(n.decode() for n in re.findall(rb'<field name="([^"]+)"', xml))
    return seen


def run(cmd, data, env=None):
    return subprocess.run(cmd, input=data, capture_output=True, check=False, env=env).stdout


def compare(tshark, version, files, names, opts):
    """Per field: [equal cells, cells populated on either side]."""
    result = collections.defaultdict(lambda: [0, 0])
    args = ["-n", *opts, "-T", "fields", *[x for n in names for x in ("-e", n)]]
    env = {**os.environ, "OXISHARK_COMPAT": version}
    for f in files:
        data = f.read_bytes()
        ref = run([tshark, "-r", "-", *args], data)
        got = run([str(OXISHARK), "-r", "-", *args], data, env)
        a = ref.decode(errors="replace").splitlines()
        b = got.decode(errors="replace").splitlines()
        for i in range(max(len(a), len(b))):
            x = a[i].split("\t") if i < len(a) else []
            y = b[i].split("\t") if i < len(b) else []
            x += [""] * (len(names) - len(x))
            y += [""] * (len(names) - len(y))
            for j, name in enumerate(names):
                if x[j] or y[j]:
                    result[name][1] += 1
                    result[name][0] += x[j] == y[j]
    return result


def pct(a, b):
    return f"{100 * a / b:.1f}%" if b else "–"


def render(version, files, rows, totals, unregistered, absent):
    lines = [
        "# Protocol coverage against tshark",
        "",
        "How much of each protocol oxishark dissects, measured against tshark "
        f"{version} with `tools/oracle/protocol_coverage.py`. The weekly *Protocol coverage* "
        "workflow reruns it, so the history of this file shows the trend.",
        "",
        "- **tshark fields**: fields tshark registers for the protocol (`tshark -G fields`).",
        "- **seen**: fields tshark fills on the tracked captures "
        f"({len(files)} files: `corpus/`, `docs/samples/`, `web/examples/`).",
        "- **cells**: populated cells (either side) that are byte-identical, `-n -T fields` with "
        "the same selection on both sides, stage-0 and flows modes added together.",
        "",
        "| Protocol | tshark fields | oxishark | % of tshark "
        "| seen | oxishark of seen | % of seen | cells |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for r in rows:
        lines.append(
            f"| {r['name']} (`{r['proto']}`) | {r['reg']} | {r['impl']} |"
            f" {pct(r['impl'], r['reg'])} |"
            f" {r['seen']} | {r['seen_impl']} | {pct(r['seen_impl'], r['seen'])} |"
            f" {r['eq']}/{r['cells']} ({pct(r['eq'], r['cells'])}) |"
        )
    t = totals
    lines.append(
        f"| **Total** | {t['reg']} | {t['impl']} | {pct(t['impl'], t['reg'])} | {t['seen']} |"
        f" {t['seen_impl']} | {pct(t['seen_impl'], t['seen'])} |"
        f" {t['eq']}/{t['cells']} ({pct(t['eq'], t['cells'])}) |"
    )
    lines += [
        "",
        "Protocols with no field seen above do not occur in the tracked captures. Their fields are "
        "checked on generated captures by the per-protocol scripts in `make oracle` instead.",
        "Protocols with zero tshark fields reuse another protocol's fields (mDNS and LLMNR use "
        "`dns.*`, SSDP uses `http.*`).",
        "Results on captures from outside the repository are in [blind checks](blind-checks.md), "
        "speed over time in [speed history](speed-history.md).",
    ]
    if absent:
        lines.append(f"Not in the tracked captures: {', '.join(absent)}.")
    if unregistered:
        lines.append(
            f"Emitted by oxishark but not registered in tshark {version} (left out of the counts): "
            + ", ".join(f"`{n}`" for n in unregistered)
            + "."
        )
    return lines


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--tshark", default="tshark")
    ap.add_argument("--out", default=str(ROOT / "docs/protocol-coverage.md"))
    args = ap.parse_args()
    if not OXISHARK.exists():
        sys.exit("build first: cargo build --release")
    banner = subprocess.check_output([args.tshark, "--version"], stderr=subprocess.DEVNULL)
    first = banner.decode().splitlines()[0]
    version = re.search(r"(\d+\.\d+\.\d+)", first).group(1)
    reg = registry(args.tshark)
    impl = implemented()
    files = captures()
    seen = populated(args.tshark, files) & set(reg)
    names = [n for n in impl if n in reg]
    unregistered = sorted(n for n in impl if n not in reg)
    stage0 = compare(args.tshark, version, files, names, STAGE0)
    flows = compare(args.tshark, version, files, names, FLOWS)
    reg_count = collections.Counter(reg.values())
    rows, absent = [], []
    totals = collections.Counter()
    for proto, name in protocols():
        mine = [n for n in names if reg[n] == proto]
        filled = [n for n in seen if reg[n] == proto]
        r = {
            "proto": proto,
            "name": name,
            "reg": reg_count.get(proto, 0),
            "impl": len(mine),
            "seen": len(filled),
            "seen_impl": len([n for n in filled if n in impl]),
            "eq": sum(stage0[n][0] + flows[n][0] for n in mine),
            "cells": sum(stage0[n][1] + flows[n][1] for n in mine),
        }
        rows.append(r)
        if r["reg"] and not r["seen"]:
            absent.append(name)
        totals.update({k: v for k, v in r.items() if isinstance(v, int)})
    body = render(version, files, rows, totals, unregistered, absent)
    head = subprocess.check_output(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT)
    commit = head.decode().strip()
    out = Path(args.out)
    old = out.read_text().splitlines() if out.exists() else []
    old_body = [line for line in old if not line.startswith(DATE_PREFIX)]
    if old_body[: len(body)] == body and len(old_body) == len(body) + 1:
        print(f"{out}: numbers unchanged")
        return
    stamp = f"{DATE_PREFIX}{datetime.date.today().isoformat()} at commit `{commit}`."
    out.write_text("\n".join([*body, "", stamp]) + "\n")
    fields = f"{totals['impl']}/{totals['reg']} fields"
    print(f"{out}: updated ({fields}, {totals['eq']}/{totals['cells']} cells)")


if __name__ == "__main__":
    main()
