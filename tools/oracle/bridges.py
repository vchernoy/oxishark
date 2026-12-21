"""Ethernet tap counts through GRE bridging and VXLAN, including capture cuts."""

import os
import struct
import subprocess
from pathlib import Path

import tshark_table
from scapy.all import GRE, IP, UDP, Ether, IPv6, Raw

ROOT = Path(__file__).resolve().parents[2]
CLI = os.getenv("OXISHARK", ROOT / "target/release/oxishark")


def capture():
    eth = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
    inner = bytes(
        Ether(src="02:00:00:00:00:03", dst="02:00:00:00:00:04", type=0x88B5) / Raw(bytes(40))
    )
    v4 = IP(src="192.0.2.1", dst="192.0.2.2")
    v6 = IPv6(src="2001:db8::1", dst="2001:db8::2")
    tunnels = [v4 / GRE(proto=0x6558), v6 / GRE(proto=0x6558, key_present=1, key=7)]
    for src, dst in [(50001, 4789), (4789, 50001), (50001, 8472), (50001, 4790)]:
        tunnels.append(v4 / UDP(sport=src, dport=dst) / Raw(b"\x08" + bytes(7)))
    data = bytearray(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    tick = 0
    for tunnel in tunnels:
        packet = bytes(eth / tunnel / Raw(inner))
        start = len(packet) - len(inner)
        for size in [*range(start - 1, start + 16), len(packet)]:
            data.extend(struct.pack("<IIII", 1, tick, size, len(packet)))
            data.extend(packet[:size])
            tick += 1000
    return bytes(data)


def check():
    data = capture()
    env = tshark_table.our_env()
    for flags in [
        ["-T", "fields", "-e", "eth.src", "-e", "eth.dst", "-e", "eth.type"],
        ["-q", "-z", "conv,eth", "-z", "endpoints,eth"],
        ["-q", "-z", "conv,eth,eth.type == 0x88b5"],
    ]:
        args = ["-r", "-", "-n", *flags]
        expected = subprocess.check_output(["tshark", *args], input=data)
        actual = subprocess.check_output([CLI, *args], input=data, env=env)
        if expected != actual:
            raise SystemExit(f"bridged Ethernet differs for {flags} on {env['OXISHARK_COMPAT']}")
    print(f"bridged Ethernet matches tshark {env['OXISHARK_COMPAT']}")


if __name__ == "__main__":
    check()
