#!/usr/bin/env python3
"""Commands:
ref        reference TSVs from tshark for the whole corpus -> target/oracle/ref/
coverage   which fields actually occur in the corpus (no values at all = blind spot)
selftest   check of the comparator itself: swapped cells must be caught
compare    our analyzer (target/release/oxishark) against tshark over the whole corpus
flags      the same flags -> tshark and oxishark, byte-for-byte stdout comparison (see flags.py)
stats      `-z` statistics (conv, endpoints): byte-for-byte stdout comparison (see stats.py)
"""

import argparse
import copy
import glob
import os
import subprocess
import sys
import tempfile
from collections import defaultdict

sys.path.insert(0, os.path.dirname(__file__))
import compare
import flags
import stats
import tshark_table
from fields import KEY, MODES, PROTOCOLS

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
FILES = sorted(glob.glob(f"{ROOT}/corpus/*/*.pcap") + glob.glob(f"{ROOT}/corpus/*/*.pcapng"))


def rel(p):
    return os.path.relpath(p, ROOT)


def cmd_ref():
    os.makedirs(f"{ROOT}/target/oracle/ref", exist_ok=True)
    for f in FILES:
        cols, rows = tshark_table.run(f, extra_opts=MODES["reasm"])
        out = f"{ROOT}/target/oracle/ref/{os.path.basename(f)}.tsv"
        tshark_table.write_tsv(out, cols, rows)
        print(f"{rel(f):40} {len(rows):4} frames -> {rel(out)}")


def cmd_coverage():
    seen = defaultdict(int)  # field -> number of non-empty cells
    files_with = defaultdict(set)
    for f in FILES:
        cols, rows = tshark_table.run(f, extra_opts=MODES["reasm"])
        for r in rows:
            for c in cols:
                if c != KEY and r[c] != "":
                    seen[c] += 1
                    files_with[c].add(os.path.basename(f))
    total = blind = 0
    for proto, fs in PROTOCOLS.items():
        miss = [x for x in fs if seen[x] == 0]
        total += len(fs)
        blind += len(miss)
        print(
            f"{proto:7} {len(fs) - len(miss):2}/{len(fs):2} fields occur in the corpus"
            + (f"   blind: {', '.join(miss)}" if miss else "")
        )
    print(f"\ntotal blind spots: {blind} of {total}")


def cmd_selftest():
    pcap = f"{ROOT}/corpus/loopback/http_small.pcapng"
    cols, rows = tshark_table.run(pcap)
    protos = list(PROTOCOLS)
    # 1) identical table -> 100%
    rep, ex, mf = compare.compare(cols, rows, cols, rows, protos)
    assert all(r["agree"] == r["cells"] for r in rep.values()), "identical tables must agree"
    print("1. identical table: 100% for all protocols -- ok")
    # 2) corrupt 3 cells of tcp.seq_raw/ip.ttl and drop the udp.length column
    bad = copy.deepcopy(rows)
    bad[2]["tcp.seq_raw"] = "999"
    bad[4]["tcp.seq_raw"] = "998"
    bad[1]["ip.ttl"] = "1"
    our_cols = [c for c in cols if c != "udp.length"]
    rep, ex, mf = compare.compare(cols, rows, our_cols, bad, protos)
    assert rep["tcp"]["agree"] == rep["tcp"]["cells"] - 2, rep["tcp"]
    assert rep["ip"]["agree"] == rep["ip"]["cells"] - 1, rep["ip"]
    assert rep["udp"]["cov"][0] == 8 and rep["udp"]["cov"][1] == 9, rep["udp"]["cov"]
    print(
        "2. 3 cells swapped and a column removed: exactly these mismatches found, "
        "udp coverage 8/9 -- ok"
    )
    # 3) normalisation: hex vs decimal and case
    r2 = copy.deepcopy(rows)
    for r in r2:
        if r["tcp.flags"].startswith("0x"):
            r["tcp.flags"] = "0x{:X}".format(int(r["tcp.flags"], 16))  # 0x0010 -> 0x10
    rep, _, _ = compare.compare(cols, rows, cols, r2, ["tcp"])
    assert rep["tcp"]["agree"] == rep["tcp"]["cells"]
    print("3. 0x0010 and 0x10 are considered equal -- ok")
    # 4) missing frame
    rep, ex, mf = compare.compare(cols, rows, cols, rows[:-2], protos)
    assert mf == 2
    print("4. missing frames are recorded (2) -- ok")


def cmd_stats():
    stats.main(ARGS.subdir or "synthetic", ARGS.min if ARGS.min is not None else 100.0)


def cmd_flags():
    flags.main(ARGS.subdir or "synthetic", ARGS.min if ARGS.min is not None else 100.0)


def cmd_compare():
    pk = f"{ROOT}/target/release/oxishark"
    if not os.path.exists(pk):
        sys.exit("no binary: cargo build --release")
    protos = list(PROTOCOLS)
    sub = ARGS.subdir
    files = [f for f in FILES if not sub or f"/corpus/{sub}/" in f]
    total = {
        p: {"agree": 0, "cells": 0, "cov": None, "per_field": defaultdict(lambda: [0, 0])}
        for p in protos
    }
    ex_all = defaultdict(list)
    failed = []
    print(f"{'file':34} {'frames':>6}  {'agreement':>12}")
    for f in files:
        r = subprocess.run(
            [pk, "table", f, *MODES[ARGS.mode]],
            capture_output=True,
            text=True,
            check=False,
            env=tshark_table.our_env(),
        )
        if r.returncode != 0:
            failed.append((rel(f), r.stderr.strip()))
            continue
        with tempfile.NamedTemporaryFile("w", suffix=".tsv", delete=False) as t:
            t.write(r.stdout)
        oc, orows = compare.read_tsv(t.name)
        os.unlink(t.name)
        rc, rr = tshark_table.run(f, extra_opts=MODES[ARGS.mode])
        rep, ex, mf = compare.compare(rc, rr, oc, orows, protos)
        a = sum(x["agree"] for x in rep.values())
        c = sum(x["cells"] for x in rep.values())
        print(
            f"{rel(f):34} {len(rr):6}  {a:5}/{c:<5} {100 * a / max(c, 1):5.1f}%"
            + (f"  ! no frames: {mf}" if mf else "")
        )
        for p, x in rep.items():
            total[p]["agree"] += x["agree"]
            total[p]["cells"] += x["cells"]
            total[p]["cov"] = x["cov"]
            for fld, (fa, fc) in x["per_field"].items():
                total[p]["per_field"][fld][0] += fa
                total[p]["per_field"][fld][1] += fc
        for fld, e in ex.items():
            for item in e:
                if len(ex_all[fld]) < 4:
                    ex_all[fld].append((os.path.basename(f),) + item)
    print(f"\n{'protocol':8} {'coverage':>9} {'agreement':>18}")
    A = C = 0
    for p, x in total.items():
        s, t = x["cov"]
        A += x["agree"]
        C += x["cells"]
        ag = f"{x['agree']}/{x['cells']}" + (
            f" ({100 * x['agree'] / x['cells']:.1f}%)" if x["cells"] else ""
        )
        print(f"{p:8} {s:>4}/{t:<4} {ag:>20}")
    print(f"{'TOTAL':8} {'':9} {A}/{C} ({100 * A / max(C, 1):.2f}%)")
    bad = {f: v for f, v in ex_all.items() if v}
    if bad:
        print("\nmismatches (file, frame, tshark, ours):")
        for fld, v in bad.items():
            print(" ", fld)
            for item in v:
                print("     ", item)
    for name, err in failed:
        print("ERROR", name, err)
    pct = 100 * A / max(C, 1)
    if failed or (ARGS.min is not None and pct < ARGS.min):
        sys.exit(f"FAIL: agreement {pct:.2f}% < threshold {ARGS.min}% or there were errors")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("command", choices=["ref", "coverage", "selftest", "compare", "flags", "stats"])
    ap.add_argument("subdir", nargs="?", help="only corpus/<subdir>/ (for compare)")
    ap.add_argument(
        "--mode",
        choices=sorted(MODES),
        default="stage0",
        help=(
            "tshark preferences for compare: stage0 (all off), flows (sequence analysis on)\n"
            "or reasm (analysis and TCP reassembly on)"
        ),
    )
    ap.add_argument(
        "--min", type=float, help="agreement threshold, %%; below it the exit code is 1"
    )
    ARGS = ap.parse_args()
    {
        "ref": cmd_ref,
        "coverage": cmd_coverage,
        "selftest": cmd_selftest,
        "compare": cmd_compare,
        "flags": cmd_flags,
        "stats": cmd_stats,
    }[ARGS.command]()
