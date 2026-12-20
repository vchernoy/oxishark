#!/usr/bin/env python3
"""pcap -> таблица (TSV) эталонных значений от tshark (-T fields)."""

import argparse
import subprocess
import sys

from fields import KEY, PROTOCOLS, TSHARK_OPTS_STAGE0


def field_list(protocols):
    out = [KEY]
    for p in protocols:
        out += PROTOCOLS[p]
    return out


def run(pcap, protocols=None, extra_opts=None):
    """Возвращает (columns, rows); rows -- список словарей поле->строка ('' если нет)."""
    protocols = protocols or list(PROTOCOLS)
    cols = field_list(protocols)
    cmd = [
        "tshark",
        "-r",
        pcap,
        "-T",
        "fields",
        "-E",
        "header=y",
        "-E",
        "separator=/t",
        "-E",
        "occurrence=a",
        "-E",
        "aggregator=|",
        "-E",
        "quote=n",
    ]
    cmd += TSHARK_OPTS_STAGE0 if extra_opts is None else extra_opts
    for c in cols:
        cmd += ["-e", c]
    r = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if r.returncode != 0:
        sys.exit(f"tshark failed ({r.returncode}):\n{r.stderr}")
    lines = r.stdout.splitlines()
    header = lines[0].split("\t")
    assert header == cols, (header, cols)
    rows = []
    for ln in lines[1:]:
        vals = ln.split("\t")
        vals += [""] * (len(cols) - len(vals))
        rows.append(dict(zip(cols, vals, strict=False)))
    return cols, rows


def write_tsv(path, cols, rows):
    with open(path, "w") as f:
        f.write("\t".join(cols) + "\n")
        for r in rows:
            f.write("\t".join(r.get(c, "") for c in cols) + "\n")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("pcap")
    ap.add_argument("-p", "--protocols", nargs="*")
    ap.add_argument("-o", "--out", default="-")
    a = ap.parse_args()
    cols, rows = run(a.pcap, a.protocols)
    if a.out == "-":
        write_tsv("/dev/stdout", cols, rows)
    else:
        write_tsv(a.out, cols, rows)
