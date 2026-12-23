"""Which frames of a split TLS conversation are `tls` (#809): the `-Y tls` list and the `-z io,phs`
table of every capture in corpus/tls_reasm with TCP reassembly (the default), tshark vs oxishark.

A segment in the middle of a record has no field that tells it from one that shows TLS, so the
field comparison (`run_all.py compare tls_reasm`) cannot see this.
"""

import os
import subprocess
from pathlib import Path

import tshark_table

ROOT = Path(__file__).resolve().parents[2]
CLI = os.getenv("OXISHARK", ROOT / "target/release/oxishark")
QUERIES = (
    ["-Y", "tls", "-T", "fields", "-e", "frame.number"],
    ["-q", "-z", "io,phs"],
)


def check():
    env = tshark_table.our_env()
    captures = sorted((ROOT / "corpus/tls_reasm").glob("*.pcap"))
    if not captures:
        raise SystemExit("no captures in corpus/tls_reasm")
    tables = 0
    for capture in captures:
        data = capture.read_bytes()
        for query in QUERIES:
            args = ["-n", "-r", "-", *query]
            want, got = (
                subprocess.check_output([tool, *args], input=data, env=env)
                for tool in ("tshark", CLI)
            )
            if want != got or not want:
                raise SystemExit(
                    f"{capture.name}: {' '.join(args)} differs on {env['OXISHARK_COMPAT']}"
                )
            tables += 1
    print(f"TLS protocol presence: {len(captures)} captures, {tables} exact outputs")


if __name__ == "__main__":
    check()
