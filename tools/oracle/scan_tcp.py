#!/usr/bin/env python3
"""Which TCP ports does tshark give to a dissector other than HTTP?

Sends an HTTP request to every port, once as the destination and once as the source port, each
segment in a conversation of its own (tshark remembers heuristic matches per conversation), and
lists the ports where `http.request.method` does not appear. The ports tshark hands to HTTP itself
(80, 8080 ...) are not in the list. The result is `OTHER_PORTS` in crates/oxishark-core/src/http.rs
and the per-release exceptions next to it (`claimed`). Run it with the tshark whose behaviour you
want to record, once per release, like `scan_ports.py` (the UDP counterpart):

    python3 tools/oracle/scan_tcp.py                       # tshark from PATH
    python3 tools/oracle/scan_tcp.py --json out.json
    python3 tools/oracle/scan_tcp.py --ours                # also check oxishark against it

The request is a GET; set `OXISHARK_SCAN_REQUEST` to another one (Python escapes allowed, for
example `POST / HTTP/1.1\\r\\nHost: a\\r\\n\\r\\n`) to see which ports take it.
"""

import argparse
import json
import os
import struct
import subprocess
import tempfile
from pathlib import Path

PEER = 33433  # the other port; never one of the ports under test
_DEFAULT_REQUEST = "GET / HTTP/1.1\\r\\nHost: a\\r\\n\\r\\n"
REQUEST = (
    os.environ.get("OXISHARK_SCAN_REQUEST", _DEFAULT_REQUEST)
    .encode()
    .decode("unicode_escape")
    .encode()
)
ROOT = Path(__file__).resolve().parents[2]


def frame(sport, dport, n):
    """Ethernet + IPv4 + TCP; the addresses come from `n`, so every probe is a conversation."""
    tcp = struct.pack(">HHIIBBHHH", sport, dport, 1, 1, 0x50, 0x18, 8192, 0, 0) + REQUEST
    src, dst = bytes([10, 1, n >> 8, n & 255]), bytes([10, 2, n >> 8, n & 255])
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0, src, dst)
    return bytes(12) + b"\x08\x00" + ip + tcp


def write_pcap(path):
    frames = [frame(PEER, p, p) for p in range(1, 65536)]  # the port is the destination
    frames += [frame(p, PEER, p) for p in range(1, 65536)]  # the port is the source
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for i, fr in enumerate(frames):
            f.write(struct.pack("<IIII", 1, i, len(fr), len(fr)) + fr)


def methods(cmd, pcap, env):
    """Frame numbers (1-based) where `http.request.method` is set."""
    out = subprocess.run(
        [*cmd, "-r", pcap, "-T", "fields", "-e", "frame.number", "-e", "http.request.method"]
        + ["-o", "tcp.desegment_tcp_streams:FALSE"],
        capture_output=True,
        text=True,
        check=True,
        env=env,
    ).stdout
    found = set()
    for line in out.splitlines():
        cols = line.split("\t")
        if len(cols) > 1 and cols[1]:
            found.add(int(cols[0]))
    return found


def not_http(found):
    return {
        "dst": [p for p in range(1, 65536) if p not in found],
        "src": [p for p in range(1, 65536) if 65535 + p not in found],
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tshark", default="tshark")
    ap.add_argument("--libdir", help="LD_LIBRARY_PATH for an unpacked release")
    ap.add_argument("--json", help="write the two lists here")
    ap.add_argument("--ours", action="store_true", help="compare target/release/oxishark with it")
    args = ap.parse_args()
    env = dict(os.environ)
    if args.libdir:
        env["LD_LIBRARY_PATH"] = args.libdir
    with tempfile.TemporaryDirectory() as tmp:
        pcap = os.path.join(tmp, "scan.pcap")
        write_pcap(pcap)
        found = methods([args.tshark], pcap, env)
        version = (
            subprocess.run(
                [args.tshark, "-v"], capture_output=True, text=True, env=env, check=False
            )
            .stdout.split()[2]
            .rstrip(".")
        )
        result = not_http(found)
        print(
            f"tshark {version}: not HTTP as destination {len(result['dst'])}, "
            f"as source {len(result['src'])}"
        )
        if args.json:
            Path(args.json).write_text(json.dumps(result))
        if args.ours:
            ours_env = dict(os.environ, OXISHARK_COMPAT=version)
            ours = methods([str(ROOT / "target/release/oxishark")], pcap, ours_env)
            diff = sorted(found ^ ours)
            print(f"oxishark differs on {len(diff)} frames", diff[:20])


if __name__ == "__main__":
    main()
