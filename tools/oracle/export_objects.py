#!/usr/bin/env python3
"""`--export-objects http,<dir>` (#50): the files tshark writes against the ones oxishark writes.

For each capture both tools write into a new directory; the file names and the SHA-256 of every
file must be the same. `--write-expected` instead records what tshark writes in
`crates/oxishark-cli/tests/data/export_objects.txt`, which `cargo test` checks oxishark against
(tests/export_objects.rs), so the comparison runs without tshark too.

  export_objects.py [--write-expected] [capture ...]
"""

import argparse
import hashlib
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import tshark_table

ROOT = Path(__file__).resolve().parents[2]
CLI = os.getenv("OXISHARK", str(ROOT / "target/release/oxishark"))
EXPECTED = ROOT / "crates/oxishark-cli/tests/data/export_objects.txt"
CAPTURES = [
    "web/examples/small.pcap",
    "web/examples/varied.pcap",
    "web/examples/httppipe.pcap",
    "web/examples/reassembly.pcap",
    "web/examples/retransmission.pcap",
    "web/examples/teardown.pcap",
    "web/examples/bad.pcap",
    "corpus/synthetic/http_pipelining_chunked.pcap",
    "corpus/synthetic/http_reassembly.pcap",
    "corpus/synthetic/tcp_http.pcap",
    "corpus/synthetic/tcp_retransmission.pcap",
    "corpus/synthetic/tcp_teardown.pcap",
    "corpus/synthetic/edge_seed100.pcap",
    "corpus/loopback/http_404.pcap",
    "corpus/loopback/http_keepalive.pcap",
    "corpus/loopback/http_small.pcapng",
    "crates/oxishark-cli/tests/data/http_objects.pcap",
]


def escape(name: bytes) -> str:
    """A file name as one printable line: other bytes (and the backslash) as \\xNN."""
    return "".join(chr(b) if 0x21 <= b <= 0x7E and b != 0x5C else f"\\x{b:02x}" for b in name)


def listing(directory: Path) -> list[str]:
    if not directory.is_dir():
        return []
    rows = []
    for entry in sorted(os.listdir(os.fsencode(directory))):
        data = (directory / os.fsdecode(entry)).read_bytes()
        rows.append(f"{hashlib.sha256(data).hexdigest()}  {escape(entry)}")
    return rows


def export(cmd: list[str], capture: Path, env=None) -> list[str]:
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "objects"
        subprocess.run(
            [*cmd, "-r", str(capture), "-q", "--export-objects", f"http,{out}"],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        return listing(out)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write-expected", action="store_true")
    ap.add_argument("captures", nargs="*")
    args = ap.parse_args()
    captures = args.captures or CAPTURES
    if args.write_expected:
        lines = [
            f"# tshark {tshark_table.version()} --export-objects http "
            "(tools/oracle/export_objects.py)"
        ]
        for c in captures:
            lines.append(f"== {c}")
            lines.extend(export(["tshark"], ROOT / c))
        EXPECTED.write_text("\n".join(lines) + "\n")
        print(f"wrote {EXPECTED}")
        return
    env = tshark_table.our_env()
    bad = 0
    files = 0
    for c in captures:
        want = export(["tshark"], ROOT / c)
        got = export([CLI], ROOT / c, env)
        files += len(want)
        if want != got:
            bad += 1
            print(f"{c}: differs (tshark {len(want)} files, oxishark {len(got)})")
            for line in sorted(set(want) ^ set(got))[:20]:
                print(f"  {'tshark  ' if line in want else 'oxishark'} {line}")
    print(
        f"export objects: {len(captures) - bad}/{len(captures)} captures, {files} files "
        f"identical to tshark {env['OXISHARK_COMPAT']}"
    )
    if bad:
        sys.exit(1)


if __name__ == "__main__":
    main()
