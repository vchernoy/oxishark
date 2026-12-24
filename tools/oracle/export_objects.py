#!/usr/bin/env python3
"""`--export-objects http,<dir>` (#50): the files tshark writes against the ones oxishark writes.

For each capture both tools write into a new directory; the file names and the SHA-256 of every
file must be the same. `--write-expected` instead records what tshark writes in
`crates/oxishark-cli/tests/data/export_objects.txt`, which `cargo test` checks oxishark against
(tests/export_objects.rs), so the comparison runs without tshark too.

tshark reads the capture from stdin and runs from a copy of its binary in a temporary directory:
Ubuntu's AppArmor profile for /usr/bin/tshark lets it neither read files nor create the output
directory outside a few locations (with the system binary it silently writes nothing).

One more capture is made here: more objects of one name than tshark has numbers for.

Differences listed in KNOWN for the tshark version compared against are reported, not counted.

  export_objects.py [--write-expected] [capture ...]
"""

import argparse
import hashlib
import os
import shutil
import struct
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


# Captures that differ on some tshark versions, with the issue that tracks it: version prefix ->
# capture -> issue.
KNOWN = {
    "4.6.": {
        # A flagged segment of six bytes behind a hole.
        "corpus/synthetic/edge_seed100.pcap": "#728",
    },
}


def known(version: str, capture: str) -> str | None:
    for prefix, captures in KNOWN.items():
        if version.startswith(prefix) and capture in captures:
            return captures[capture]
    return None


def tshark_copy(tmp: str) -> list[str]:
    """A copy of the tshark binary, which no AppArmor profile confines (the system one if the
    copy does not run)."""
    found = shutil.which("tshark")
    if not found:
        return ["tshark"]
    copy = Path(tmp) / "tshark"
    try:
        shutil.copy2(os.path.realpath(found), copy)
        ok = subprocess.run([copy, "-v"], capture_output=True, check=False).returncode == 0
    except OSError:
        ok = False
    return [str(copy)] if ok else ["tshark"]


def escape(name: bytes) -> str:
    """A file name as one printable line: other bytes (and the backslash) as \\xNN."""
    return "".join(chr(b) if 0x21 <= b <= 0x7E and b != 0x5C else f"\\x{b:02x}" for b in name)


def numbered(path: Path) -> Path:
    """A capture of 1005 requests with a body for one name and three for its last number."""
    seq = 1
    names = [b"a.txt"] * 1003 + [b"a(999).txt"] * 3 + [b"a.txt"] * 2
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1)
    for n, name in enumerate(names):
        data = b"POST /%s HTTP/1.1\r\nContent-Length: 4\r\n\r\n%04d" % (name, n)
        p = b"\2\0\0\0\0\2\2\0\0\0\0\1\x08\0\x45\0" + struct.pack(">H", 40 + len(data))
        p += b"\0\0\0\0\x40\6\0\0\x0a\0\0\1\x0a\0\0\2"
        p += struct.pack(">HHIIBBHHH", 40000, 80, seq, 1, 0x50, 0x18, 4096, 0, 0) + data
        out += struct.pack("<IIII", n // 1000, n % 1000 * 1000, len(p), len(p)) + p
        seq += len(data)
    path.write_bytes(out)
    return path


def listing(directory: Path) -> list[str]:
    if not directory.is_dir():
        return []
    rows = []
    for entry in sorted(os.listdir(os.fsencode(directory))):
        data = (directory / os.fsdecode(entry)).read_bytes()
        rows.append(f"{hashlib.sha256(data).hexdigest()}  {escape(entry)}")
    return rows


def export(cmd: list[str], capture: Path, env=None) -> list[str]:
    with tempfile.TemporaryDirectory() as tmp, open(capture, "rb") as data:
        out = Path(tmp) / "objects"
        subprocess.run(
            [*cmd, "-r", "-", "-q", "--export-objects", f"http,{out}"],
            stdin=data,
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
    with tempfile.TemporaryDirectory() as tmp:
        if not args.captures and not args.write_expected:
            captures = [*captures, str(numbered(Path(tmp) / "numbered.pcap"))]
        run(args, captures, tshark_copy(tmp))


def run(args, captures: list[str], tshark: list[str]) -> None:
    if args.write_expected:
        lines = [
            f"# tshark {tshark_table.version()} --export-objects http "
            "(tools/oracle/export_objects.py)"
        ]
        for c in captures:
            lines.append(f"== {c}")
            lines.extend(export(tshark, ROOT / c))
        EXPECTED.write_text("\n".join(lines) + "\n")
        print(f"wrote {EXPECTED}")
        return
    env = tshark_table.our_env()
    version = env["OXISHARK_COMPAT"]
    bad = 0
    files = 0
    reported = 0
    for c in captures:
        want = export(tshark, ROOT / c)
        got = export([CLI], ROOT / c, env)
        files += len(want)
        if want != got:
            issue = known(version, c)
            if issue:
                reported += 1
                counts = f"tshark {len(want)} files, oxishark {len(got)}"
                print(f"{c}: known difference ({issue}): {counts}")
            else:
                bad += 1
                print(f"{c}: differs (tshark {len(want)} files, oxishark {len(got)})")
            for line in sorted(set(want) ^ set(got))[:20]:
                print(f"  {'tshark  ' if line in want else 'oxishark'} {line}")
    print(
        f"export objects: {len(captures) - bad - reported}/{len(captures)} captures, {files} files "
        f"identical to tshark {version}, {reported} known differences"
    )
    if bad:
        sys.exit(1)


if __name__ == "__main__":
    main()
