#!/usr/bin/env python3
"""Comparison of the analyzer's table with tshark.

Format of "our" table: TSV with a header; the frame.number column is required; the other columns are
tshark field names. Columns missing from our table mean "not supported" (they are not part of the
agreement metric, but they show up in coverage).

Metrics per protocol:
  coverage  = supported fields / fields in the map
  agreement = matching cells / cells where at least one side is non-empty
"""

import argparse
import csv
import re
from collections import defaultdict

import tshark_table
from fields import KEY, PROTOCOLS

HEX = re.compile(r"^0x[0-9a-fA-F]+$")


CONTROLS = {7: "\\a", 8: "\\b", 9: "\\t", 10: "\\n", 11: "\\v", 12: "\\f", 13: "\\r"}


def norm(v):
    # Text is compared as is: letter case, spaces and escapes are part of the value. Only hex
    # numbers are read as numbers (tshark and we may pad or case them differently).
    if not v:
        return ""
    # tshark writes the controls BEL to CR as C escapes in every release: so do we, in `-T fields`.
    v = v.translate(CONTROLS)
    return "|".join(str(int(p, 16)) if HEX.match(p) else p for p in v.split("|"))


def equal(field, a, b):
    if a == b:
        return True
    if field.endswith("time_epoch"):
        try:
            return abs(float(a) - float(b)) < 1e-6
        except ValueError:
            return False
    return False


def read_tsv(path):
    with open(path, newline="") as f:
        rd = csv.reader(f, delimiter="\t", quoting=csv.QUOTE_NONE)
        header = next(rd)
        rows = []
        for rec in rd:
            padded = [*rec, *[""] * (len(header) - len(rec))]
            rows.append(dict(zip(header, padded, strict=False)))
    return header, rows


def compare(ref_cols, ref_rows, our_cols, our_rows, protocols, max_examples=3):
    ours = {r[KEY]: r for r in our_rows}
    report, examples = {}, defaultdict(list)
    for proto in protocols:
        fields = PROTOCOLS[proto]
        supported = [f for f in fields if f in our_cols]
        cells = agree = 0
        per_field = {}
        for f in supported:
            fc = fa = 0
            for ref in ref_rows:
                n = ref[KEY]
                a = norm(ref.get(f, ""))
                b = norm(ours.get(n, {}).get(f, ""))
                if a == "" and b == "":
                    continue
                fc += 1
                if equal(f, a, b):
                    fa += 1
                elif len(examples[f]) < max_examples:
                    examples[f].append((n, a, b))
            per_field[f] = (fa, fc)
            cells += fc
            agree += fa
        report[proto] = {
            "cov": (len(supported), len(fields)),
            "cells": cells,
            "agree": agree,
            "per_field": per_field,
        }
    missing_frames = len({r[KEY] for r in ref_rows} - set(ours))
    return report, examples, missing_frames


def print_report(report, examples, missing_frames, title=""):
    if title:
        print(title)
    print(f"{'protocol':8} {'coverage':>10} {'agreement':>16}")
    for p, r in report.items():
        s, t = r["cov"]
        ag = f"{r['agree']}/{r['cells']}" + (
            f" ({100 * r['agree'] / r['cells']:.1f}%)" if r["cells"] else ""
        )
        print(f"{p:8} {s:>4}/{t:<4}    {ag:>16}")
    if missing_frames:
        print(f"! frames missing from our table: {missing_frames}")
    bad = [(f, e) for f, e in examples.items() if e]
    if bad:
        print("mismatches (frame, tshark, ours):")
        for f, e in bad:
            print(" ", f, e)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("pcap")
    ap.add_argument("ours", help="analyzer TSV")
    ap.add_argument("-p", "--protocols", nargs="*", default=list(PROTOCOLS))
    a = ap.parse_args()
    rc, rr = tshark_table.run(a.pcap, a.protocols)
    oc, orows = read_tsv(a.ours)
    rep, ex, mf = compare(rc, rr, oc, orows, a.protocols)
    print_report(rep, ex, mf, a.pcap)
