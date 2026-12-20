#!/usr/bin/env python3
"""Which UDP ports does tshark give to a dissector other than DNS?

Sends DNS-shaped datagrams (a query and a response) to every port, once as the destination and
once as the source port, each datagram in a conversation of its own (tshark remembers
heuristic matches per conversation), and lists the ports where `dns.id` does not appear.

The result is the table in crates/oxishark-core/src/ports.rs. Run it with the tshark whose
behaviour you want to record, once per release:

    python3 tools/oracle/scan_ports.py            # tshark from PATH
    python3 tools/oracle/scan_ports.py --json out.json
    # a release unpacked by fetch_tshark.py (the capture goes through stdin)
    python3 tools/oracle/scan_ports.py --tshark target/tshark-versions/4.4.19/root/usr/bin/tshark \\
        --libdir target/tshark-versions/4.4.19/root/usr/lib/x86_64-linux-gnu
"""

import argparse
import json
import os
import struct
import subprocess
import tempfile
from pathlib import Path

PEER = 33433  # the other port; never one of the ports under test
NAME = b"\x03www\x07example\x03com\x00"
QUERY = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + NAME + b"\x00\x01\x00\x01"
RESPONSE = (
    struct.pack(">HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
    + NAME
    + b"\x00\x01\x00\x01\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x01\x02\x03\x04"
)


def frame(sport, dport, payload, n):
    """Ethernet + IPv4 + UDP; the addresses are derived from `n` so every probe is its own flow."""
    udp = struct.pack(">HHHH", sport, dport, 8 + len(payload), 0) + payload
    src, dst = bytes([10, 1, n >> 8, n & 255]), bytes([10, 2, n >> 8, n & 255])
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0, src, dst)
    return bytes(12) + b"\x08\x00" + ip + udp


def write_pcap(path, frames):
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for i, fr in enumerate(frames):
            f.write(struct.pack("<IIII", 1, i, len(fr), len(fr)) + fr)


def not_dns(pcap, ports, tshark="tshark", libdir=None):
    env = dict(os.environ)
    if libdir:
        env["LD_LIBRARY_PATH"] = libdir
    out = (
        subprocess.run(
            [tshark, "-r", "-", "-T", "fields", "-e", "dns.id"],
            input=Path(pcap).read_bytes(),
            capture_output=True,
            check=True,
            env=env,
        )
        .stdout.decode()
        .split("\n")
    )
    return sorted(p for p, v in zip(ports, out, strict=False) if not v.strip())


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--json", help="write the result as JSON to this file")
    ap.add_argument("--tshark", default="tshark", help="the tshark executable (default: PATH)")
    ap.add_argument("--libdir", help="LD_LIBRARY_PATH for an unpacked tshark")
    args = ap.parse_args()
    ports = range(1, 65536)
    result = {}
    with tempfile.TemporaryDirectory() as tmp:
        pcap = Path(tmp) / "scan.pcap"
        for kind, payload in (("query", QUERY), ("response", RESPONSE)):
            for role in ("dst", "src"):
                frames = [
                    frame(PEER, p, payload, p) if role == "dst" else frame(p, PEER, payload, p)
                    for p in ports
                ]
                write_pcap(pcap, frames)
                result[f"{kind}|{role}"] = not_dns(pcap, ports, args.tshark, args.libdir)
    for key, found in result.items():
        print(key, len(found))
    if args.json:
        Path(args.json).write_text(json.dumps(result))


if __name__ == "__main__":
    main()
