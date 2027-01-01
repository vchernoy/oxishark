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
PREVIOUS_PREFIX = "Previous measurement: "
# The columns of the packet list are no protocol: packet_list.py compares them, with their marks.
COLUMNS = "_ws.col"


def protocols(version=None):
    """(filter name, short name) of each protocol, once, for the measured tshark version.

    A name in protocols.tsv may carry a `4.2,4.4|` prefix: the tshark series that has the row
    (the same protocol is spelled differently in some series). Rows of other series are skipped,
    and a protocol that is still listed twice is counted once.
    """
    rows = (ROOT / "crates/oxishark-cli/src/protocols.tsv").read_text().splitlines()
    series = ".".join(version.split(".")[:2]) if version else None
    seen, out = set(), []
    for r in rows:
        if not r.strip():
            continue
        cols = r.split("\t")
        head, _, _ = cols[0].partition("|")
        if "|" in cols[0] and series and series not in head.split(","):
            continue
        if cols[2] in seen or cols[2] == COLUMNS:
            continue
        seen.add(cols[2])
        out.append((cols[2], cols[1]))
    return out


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
        if len(parts) > 5 and parts[1] == "F" and parts[5] != COLUMNS:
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
    """Share of fields, one decimal. Never prints 100.0% unless a == b."""
    if not b:
        return "–"
    text = f"{100 * a / b:.1f}%"
    return ">99.9%" if a < b and text == "100.0%" else text


def agreement(equal, cells):
    """Cell agreement text: an unqualified 100% only for an exact match.

    Always carries the explicit count of differing cells. Near-perfect results are shown as a
    bound (`>99.99%`) instead of a rounded 100%, and an empty sample is `no sample`, which is
    not the same as perfect agreement.
    """
    if not cells:
        return "0/0 (no sample)"
    differ = cells - equal
    if not differ:
        return f"{equal}/{cells} (100%, 0 differ)"
    text = f"{100 * equal / cells:.2f}%"
    if text == "100.00%":
        text = ">99.99%"
    return f"{equal}/{cells} ({text}, {differ} differ)"


def render(version, files, rows, totals, unregistered, absent, banner=""):
    lines = [
        "# Protocol coverage against tshark",
        "",
        "How much of each protocol oxishark dissects, measured against tshark "
        f"{version} with `tools/oracle/protocol_coverage.py`. The weekly *Protocol coverage* "
        "workflow reruns it, so the history of this file shows the trend.",
        "",
        "Terms (each column counts something different, so the percentages are not "
        "interchangeable):",
        "",
        "- **registered**: fields tshark registers for the protocol (`tshark -G fields`).",
        "- **supported**: registered fields oxishark can emit.",
        "- **observed**: registered fields tshark fills on the tracked captures "
        f"({len(files)} files: `corpus/`, `docs/samples/`, `web/examples/`).",
        "- **supported of observed**: observed fields that oxishark also emits.",
        "- **untested**: supported fields with no populated cell on the tracked captures, so "
        "their agreement is not measured here.",
        "- **cells**: populated cells (either side) that are byte-identical, `-n -T fields` with "
        "the same selection on both sides, stage-0 and flows modes added together. Written "
        "`matched/compared (agreement, differing cells)`. An unqualified `100%` means exactly "
        "zero differing cells; a near-perfect result is shown as a bound (`>99.99%`) with the "
        "count of differing cells, and `no sample` means nothing was compared.",
        "",
        f"Measured with {(banner or 'tshark ' + version).rstrip('.')}; modes `stage-0` "
        "(no reassembly, no sequence analysis) and `flows` (sequence analysis on), "
        "`-n -T fields`. The revision and date are on the last line.",
        "",
        "| Protocol | registered | supported | % supported "
        "| observed | supported of observed | % of observed | untested | cells |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---|",
    ]
    for r in rows:
        lines.append(
            f"| {r['name']} (`{r['proto']}`) | {r['reg']} | {r['impl']} |"
            f" {pct(r['impl'], r['reg'])} |"
            f" {r['seen']} | {r['seen_impl']} | {pct(r['seen_impl'], r['seen'])} |"
            f" {r['untested']} | {agreement(r['eq'], r['cells'])} |"
        )
    t = totals
    lines.append(
        f"| **Total** | {t['reg']} | {t['impl']} | {pct(t['impl'], t['reg'])} | {t['seen']} |"
        f" {t['seen_impl']} | {pct(t['seen_impl'], t['seen'])} |"
        f" {t['untested']} | {agreement(t['eq'], t['cells'])} |"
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
    for proto, name in protocols(version):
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
            "untested": sum(1 for n in mine if stage0[n][1] + flows[n][1] == 0),
        }
        rows.append(r)
        if r["reg"] and not r["seen"]:
            absent.append(name)
        totals.update({k: v for k, v in r.items() if isinstance(v, int)})
    body = render(version, files, rows, totals, unregistered, absent, first)
    head = subprocess.check_output(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT)
    commit = head.decode().strip()
    out = Path(args.out)
    old = out.read_text().splitlines() if out.exists() else []
    stamps = [line for line in old if line.startswith(DATE_PREFIX)]
    old_body = [line for line in old if not line.startswith((DATE_PREFIX, PREVIOUS_PREFIX))]
    if old_body[: len(body)] == body and len(old_body) == len(body) + 1:
        print(f"{out}: numbers unchanged")
        return
    # The commit is the checkout the generator ran in (the base of a pull request, not the
    # commit that carries the regenerated page).
    stamp = f"{DATE_PREFIX}{datetime.date.today().isoformat()} at checkout `{commit}`."
    tail = ["", stamp]
    if stamps:
        # Keep the previous measurement identifiable (date and revision) next to the new one.
        tail.append(f"{PREVIOUS_PREFIX}{stamps[0].removeprefix(DATE_PREFIX)}")
    out.write_text("\n".join([*body, *tail]) + "\n")
    fields = f"{totals['impl']}/{totals['reg']} fields"
    print(f"{out}: updated ({fields}, {totals['eq']}/{totals['cells']} cells)")


if __name__ == "__main__":
    main()
