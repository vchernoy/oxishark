"""Compare io,stat layout across the five-digit duration boundary (#179)."""

import os
import struct
import subprocess
from pathlib import Path

import tshark_table

ROOT = Path(__file__).resolve().parents[2]
CLI = os.getenv("OXISHARK", ROOT / "target/release/oxishark")


def check():
    env = tshark_table.our_env()
    source = (ROOT / "corpus/loopback/dns_loopback.pcap").read_bytes()
    packet = source[32 : 40 + int.from_bytes(source[32:36], "little")]
    first = source[:24] + struct.pack("<II", 1, 0) + packet
    for seconds, spec in [
        (99999, "40000.5"),
        (100000, "40000.25"),
        (123456, "0.5"),
        (123456, "40000.5,frame.number > 0 and frame.len > 0 and udp"),
        (1000000, "123456.125"),
        (1000000, "40000"),
        (1000000, "0"),
    ]:
        data = first + struct.pack("<II", seconds + 1, 500000) + packet
        args = ["-r", "-", "-n", "-q", "-z", "io,stat," + spec]
        expected = subprocess.check_output(["tshark", *args], input=data)
        actual = subprocess.check_output([CLI, *args], input=data, env=env)
        if actual != expected:
            raise SystemExit(f"io,stat layout differs for {seconds}.5 seconds, {spec}")
    print(f"Long io,stat: 7 exact tables on {env['OXISHARK_COMPAT']}")


if __name__ == "__main__":
    check()
