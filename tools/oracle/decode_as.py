"""Check UDP Decode As when registered dissectors compete in both directions."""

import itertools
import os
import struct
import subprocess
from pathlib import Path

import tshark_table

ROOT = Path(__file__).resolve().parents[2]
CLI = os.getenv("OXISHARK", ROOT / "target/release/oxishark")


def capture():
    original = (ROOT / "corpus/loopback/dns_loopback.pcap").read_bytes()
    record = original[24 : 40 + int.from_bytes(original[32:36], "little")]
    # Ethernet, IPv4 without options, UDP. Only vary ports in the first query.
    return original[:24] + b"".join(
        record[:50] + struct.pack(">HH", src, dst) + record[54:]
        for src in (67, 1900, 5353, 5355, 60000, 61234)
        for dst in (67, 5353, 60000, 61000)
    )


def check():
    data = capture()
    env = tshark_table.our_env()
    columns = ["frame.number", "udp.srcport", "udp.dstport", "dns.id", "dns.qry.name"]
    rules = [
        ("60000",),
        ("5353",),
        ("67",),
        ("60000-61000",),
        ("60000:1000",),
        ("60000:1001",),
        ("67", "60000"),
        ("5353-5355", "5355", "60000"),
    ]
    cases = list(itertools.product(rules, ("", "dns", "mdns or llmnr"), ("fields", "json", "ek")))
    for ports, expr, fmt in cases:
        args = ["-n", "-r", "-", "-T", fmt]
        for port in ports:
            args.extend(["-d", f"udp.port=={port},dns"])
        args.extend(arg for name in columns for arg in ("-e", name))
        if expr:
            args.extend(["-Y", expr])
        expected = subprocess.check_output(["tshark", *args], input=data)
        actual = subprocess.check_output([CLI, *args], input=data, env=env)
        if actual != expected:
            raise SystemExit(f"Decode As differs for {fmt}, UDP {ports}, filter {expr!r}")
    print(f"UDP Decode As: {len(cases)} exact comparisons on {env['OXISHARK_COMPAT']}")


if __name__ == "__main__":
    check()
