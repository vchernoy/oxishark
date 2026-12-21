#!/usr/bin/env python3
"""Compare oxishark with tshark on YOUR capture, field by field.

usage: compare_capture.py [options] CAPTURE      (normally started as tools/compare.sh)

Both programs get the capture on stdin and the same `-T fields` list, once with the TCP sessions
and reassembly options on and once with them off (the options of the oracle in tools/oracle).
The script prints the match percentage per field and overall, and the first differing cells.

This script UPLOADS NOTHING and makes no network calls: it only starts the two programs you point
it at, on this machine, and writes their output to a temporary file that is deleted at the end.
Python standard library only; needs `tshark` on PATH (or --tshark) and a built oxishark.

`--summary-only` prints aggregate numbers only: no capture name, no frame numbers, no field values.
Use it for a bug report. Without it the output shows real values from your capture, so do not paste
it anywhere you would not paste the capture itself.

Exit code: 0 all populated cells match, 1 some differ, 2 a tool failed or could not be started.
"""

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections import OrderedDict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# 29 base fields: frame, Ethernet, IP, ARP, ICMP, TCP, UDP, DNS and HTTP.
BASE_FIELDS = [
    "frame.number",
    "frame.len",
    "frame.time_epoch",
    "eth.src",
    "eth.dst",
    "eth.type",
    "ip.src",
    "ip.dst",
    "ip.proto",
    "ip.ttl",
    "ip.len",
    "ipv6.src",
    "ipv6.dst",
    "arp.opcode",
    "icmp.type",
    "tcp.srcport",
    "tcp.dstport",
    "tcp.flags",
    "tcp.len",
    "udp.srcport",
    "udp.dstport",
    "dns.id",
    "dns.qry.name",
    "dns.a",
    "http.request.method",
    "http.request.uri",
    "http.host",
    "http.response.code",
    "http.content_length",
]
# 9 fields that exist because of TCP sessions (conversation, sequence analysis, reassembly).
FLOW_FIELDS = [
    "tcp.stream",
    "tcp.seq",
    "tcp.ack",
    "tcp.nxtseq",
    "tcp.analysis.flags",
    "tcp.analysis.acks_frame",
    "tcp.analysis.bytes_in_flight",
    "tcp.reassembled.length",
    "tcp.segment.count",
]


def session_opts(on):
    v = "TRUE" if on else "FALSE"
    return [
        "-o",
        f"tcp.desegment_tcp_streams:{v}",
        "-o",
        f"tcp.analyze_sequence_numbers:{v}",
        "-o",
        f"tcp.relative_sequence_numbers:{v}",
        "-o",
        "ip.defragment:FALSE",
    ]


# name -> (TCP session options, fields)
MODES = OrderedDict(
    [
        ("sessions-on", (session_opts(True), BASE_FIELDS + FLOW_FIELDS)),
        ("sessions-off", (session_opts(False), BASE_FIELDS)),
    ]
)

HEX = re.compile(r"^0x[0-9a-fA-F]+$")


def norm(v):
    """As the oracle: text is compared as is, hex numbers as numbers (padding and case differ)."""
    if not v:
        return ""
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


def command(prog, opts, fields):
    cmd = [prog, "-n", "-r", "-", "-T", "fields", "-E", "separator=/t", "-E", "occurrence=a"]
    cmd += ["-E", "aggregator=|", "-E", "quote=n", "-E", "header=n", *opts]
    for f in fields:
        cmd += ["-e", f]
    return cmd


def tshark_compat(tshark):
    """`4.2.2` from `tshark -v`: oxishark imitates the release it is compared with."""
    try:
        out = subprocess.run([tshark, "-v"], capture_output=True, text=True, check=False).stdout
    except OSError:
        return None
    m = re.match(r"TShark \(Wireshark\) (\d+\.\d+\.\d+)", out)
    return m.group(1) if m else None


def run_tool(prog, opts, fields, capture, out_path, env):
    """Runs one tool with the capture on stdin, stdout to out_path. Returns the exit code."""
    try:
        with open(capture, "rb") as fin, open(out_path, "wb") as fout:
            r = subprocess.run(
                command(prog, opts, fields),
                stdin=fin,
                stdout=fout,
                stderr=subprocess.DEVNULL,
                env=env,
                check=False,
            )
    except OSError:
        return None
    return r.returncode


def rows(path, width):
    """Yields (frame number, line bytes, cells) for every output line."""
    with open(path, "rb") as f:
        for raw in f:
            line = raw.rstrip(b"\n")
            cells = line.decode("utf-8", "replace").split("\t")
            cells += [""] * (width - len(cells))
            try:
                key = int(cells[0])
            except ValueError:
                key = -1
            yield key, line, cells


class Stats:
    def __init__(self, fields):
        self.fields = fields
        self.cells = dict.fromkeys(fields[1:], 0)
        self.agree = dict.fromkeys(fields[1:], 0)
        self.frames = 0  # frames in the union of both outputs
        self.exact = 0  # frames whose output line is byte-identical
        self.only_tshark = 0
        self.only_ox = 0
        self.examples = []  # (field, frame, tshark value, oxishark value)

    def total(self):
        return sum(self.agree.values()), sum(self.cells.values())

    def cell(self, field, frame, a, b, limit):
        a, b = norm(a), norm(b)
        if a == "" and b == "":
            return
        self.cells[field] += 1
        if equal(field, a, b):
            self.agree[field] += 1
        elif len(self.examples) < limit:
            self.examples.append((field, frame, a, b))


def compare_outputs(fields, ts_path, ox_path, limit):
    """Merge join on the frame number; both outputs list frames in ascending order."""
    st = Stats(fields)
    width = len(fields)
    a_it, b_it = rows(ts_path, width), rows(ox_path, width)
    a, b = next(a_it, None), next(b_it, None)
    while a is not None or b is not None:
        st.frames += 1
        if b is None or (a is not None and a[0] < b[0]):
            st.only_tshark += 1
            for f, v in zip(fields[1:], a[2][1:], strict=True):
                st.cell(f, a[0], v, "", limit)
            a = next(a_it, None)
        elif a is None or b[0] < a[0]:
            st.only_ox += 1
            for f, v in zip(fields[1:], b[2][1:], strict=True):
                st.cell(f, b[0], "", v, limit)
            b = next(b_it, None)
        else:
            st.exact += a[1] == b[1]
            for f, x, y in zip(fields[1:], a[2][1:], b[2][1:], strict=True):
                st.cell(f, a[0], x, y, limit)
            a, b = next(a_it, None), next(b_it, None)
    return st


def pct(a, b):
    """Percentage rounded DOWN, so that 99.99 is never shown as 100."""
    if not b:
        return "n/a"
    return f"{int(10000 * a / b) / 100:.2f}%"


def clip(v, n=100):
    return v if len(v) <= n else v[:n] + "..."


def report(name, st, summary_only, show_zero=False):
    agree, cells = st.total()
    print(f"mode {name}")
    print(f"  frames compared: {st.frames}")
    print(f"  frames missing from tshark output: {st.only_ox}")
    print(f"  frames missing from oxishark output: {st.only_tshark}")
    print(f"  exact rows: {st.exact}/{st.frames} ({pct(st.exact, st.frames)})")
    print(f"  {'field':34} {'cells':>10} {'match':>10}")
    for f in st.fields[1:]:
        c = st.cells[f]
        if c or show_zero:
            print(f"  {f:34} {c:>10} {pct(st.agree[f], c):>10}")
    empty = [f for f in st.fields[1:] if not st.cells[f]]
    if empty:
        print(f"  fields with no populated cell on either side: {len(empty)}")
    print(f"  OVERALL: {agree}/{cells} cells ({pct(agree, cells)})")
    if not summary_only and st.examples:
        print("  first differing cells (field, frame, tshark, oxishark):")
        for f, n, a, b in st.examples:
            print(f"    {f}  frame {n}  tshark={clip(a)!r}  oxishark={clip(b)!r}")
    print()
    return agree == cells and not st.only_tshark and not st.only_ox


def find_oxishark(given):
    if given:
        return given
    for cand in (os.environ.get("OXISHARK"), os.path.join(ROOT, "target", "release", "oxishark")):
        if cand and os.path.exists(cand):
            return cand
    return shutil.which("oxishark") or os.path.join(ROOT, "target", "release", "oxishark")


def main(argv=None):
    ap = argparse.ArgumentParser(
        description=(__doc__ or "").split("\n\n")[0] + "\nUploads nothing; no network calls.",
        epilog="See docs/testing.md.",
    )
    ap.add_argument("capture", help="pcap or pcapng file (read locally, never uploaded)")
    ap.add_argument(
        "--oxishark",
        metavar="PATH",
        help="oxishark binary (default: $OXISHARK, target/release/oxishark, then PATH)",
    )
    ap.add_argument("--tshark", metavar="PATH", default="tshark", help="tshark binary")
    ap.add_argument(
        "--summary-only",
        action="store_true",
        help="print aggregate numbers only (no file name, frame numbers or values): safe to paste",
    )
    ap.add_argument(
        "--rows", type=int, default=10, metavar="N", help="differing cells to print (default 10)"
    )
    ap.add_argument(
        "--mode", choices=["both", *MODES], default="both", help="TCP session options on/off"
    )
    a = ap.parse_args(argv)

    ox = find_oxishark(a.oxishark)
    tshark = shutil.which(a.tshark) or a.tshark
    if not os.path.isfile(a.capture):
        print("error: the capture file cannot be read", file=sys.stderr)
        return 2
    if not (os.path.isfile(ox) and os.access(ox, os.X_OK)):
        print(
            "error: oxishark not found: `cargo build --release` or --oxishark PATH", file=sys.stderr
        )
        return 2
    if not shutil.which(tshark):
        print("error: tshark not found on PATH (or --tshark PATH)", file=sys.stderr)
        return 2

    env = dict(os.environ, LC_ALL="C")
    compat = env.get("OXISHARK_COMPAT") or tshark_compat(tshark)
    if compat:
        env["OXISHARK_COMPAT"] = compat
    ver = subprocess.run([ox, "--version"], capture_output=True, text=True, check=False).stdout
    print(f"tshark {tshark_compat(tshark) or '?'}; {ver.strip() or 'oxishark'}; compat {compat}")
    print("nothing is uploaded; no network calls\n")

    ok = True
    with tempfile.TemporaryDirectory() as tmp:
        for name, (opts, fields) in MODES.items():
            if a.mode not in ("both", name):
                continue
            paths = {"tshark": f"{tmp}/ts", "oxishark": f"{tmp}/ox"}
            for tool, prog in (("tshark", tshark), ("oxishark", ox)):
                code = run_tool(prog, opts, fields, a.capture, paths[tool], env)
                if code != 0:
                    print(f"error: {tool} failed (exit code {code})", file=sys.stderr)
                    return 2
            st = compare_outputs(fields, paths["tshark"], paths["oxishark"], a.rows)
            ok &= report(name, st, a.summary_only)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
