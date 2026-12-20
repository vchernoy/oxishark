"""Check raw frame metadata, filtered layer offsets and exact formatting."""

import json
import os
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
        args = ["-n", "-T", "jsonraw", "-j", "frame", *options]
        expected = subprocess.check_output(
            ["tshark", "-r", "-", *args], env=env, input=(ROOT / path).read_bytes()
        )
        actual = subprocess.check_output([CLI, "-r", ROOT / path, *args], env=env)
        if json.loads(expected) != json.loads(actual) or expected != actual:
            raise SystemExit(f"raw JSON differs for {path} {options} with {env['OXISHARK_COMPAT']}")
    print(f"jsonraw -j frame: {len(cases)} exact cases on {env['OXISHARK_COMPAT']}")


if __name__ == "__main__":
    check()
