"""Check raw frame metadata, filtered layer offsets and exact formatting."""

import json
import os
import struct
import subprocess
from pathlib import Path

import tshark_table

ROOT = Path(__file__).resolve().parents[2]
CLI = os.getenv("OXISHARK", ROOT / "target/release/oxishark")


def check():
    env = dict(tshark_table.our_env(), TZ="UTC")
    cases = [
        ("corpus/synthetic/dns_basic.pcap", []),
        ("corpus/synthetic/arp_icmp.pcap", []),
        ("corpus/synthetic/dns_basic.pcap", ["-Y", "frame.number == 2"]),
        ("corpus/synthetic/dns_basic.pcap", ["-Y", "frame.number == 0"]),
        ("web/examples/varied.pcap", ["-c", "3"]),
    ]
    for path, options in cases:
        compare(env, (ROOT / path).read_bytes(), path, options)

    # Add service and customer tags to a complete ARP request and DNS query. Adjust both lengths.
    tagged = 0
    for fixture in ("arp_icmp", "dns_basic"):
        original = (ROOT / f"corpus/synthetic/{fixture}.pcap").read_bytes()
        size = int.from_bytes(original[32:36], "little")
        for tags in (
            (0x8100,),
            (0x88A8,),
            (0x9100,),
            (0x88A8, 0x8100),
            (0x8100, 0x8100),
            (0x9100, 0x8100),
            (0x8100, 0x9100, 0x8100),
            (0x88A8, 0x8100, 0x8100),
        ):
            header = b"".join(struct.pack(">HH", tag, 100 + i) for i, tag in enumerate(tags))
            length = size + len(header)
            packet = (
                original[:32]
                + struct.pack("<II", length, length)
                + original[40:52]
                + header
                + original[52 : 40 + size]
            )
            compare(env, packet, f"{fixture} {tags}", [])
            compare(env, packet, f"{fixture} {tags}", ["--no-duplicate-keys"])
            tagged += 2

    # Repeat the first Ethernet/IPv4 DNS query with conflicting registrations
    # and two unregistered ports. No transport checksum validation is requested.
    capture = (ROOT / "corpus/loopback/dns_loopback.pcap").read_bytes()
    record = capture[24 : 40 + int.from_bytes(capture[32:36], "little")]
    ports = (53, 5353, 5355, 55225)
    queries = b"".join(
        record[:50] + struct.pack(">HH", src, dst) + record[54:] for src in ports for dst in ports
    )
    compare(env, capture[:24] + queries, "DNS port pairs", [])
    print(f"jsonraw -j frame: {len(cases) + 1 + tagged} exact cases on {env['OXISHARK_COMPAT']}")


def compare(env, data, path, options):
    args = ["-n", "-r", "-", "-T", "jsonraw", "-j", "frame", *options]
    expected = subprocess.check_output(["tshark", *args], env=env, input=data)
    actual = subprocess.check_output([CLI, *args], env=env, input=data)
    if json.loads(expected) != json.loads(actual) or expected != actual:
        raise SystemExit(f"raw JSON differs for {path} {options} with {env['OXISHARK_COMPAT']}")


if __name__ == "__main__":
    check()
