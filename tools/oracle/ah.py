"""Compare RFC 4302 fixed fields on both IP versions at each capture boundary."""

import os
import struct
import subprocess
from ipaddress import ip_address
from pathlib import Path

import tshark_table

ROOT = Path(__file__).resolve().parents[2]
CLI = os.getenv("OXISHARK", ROOT / "target/release/oxishark")


def record(v6, protocol, header, captured):
    if v6:
        network = struct.pack(">HIHBB", 0x86DD, 6 << 28, len(header), protocol, 64)
        addresses = ("2001:db8::1", "2001:db8::2")
    else:
        network = struct.pack(">HHHHHBBH", 0x0800, 0x4500, 20 + len(header), 1, 0, 64, protocol, 0)
        addresses = ("192.0.2.1", "192.0.2.2")
    prefix = bytes(12) + network + b"".join(ip_address(a).packed for a in addresses)
    lengths = struct.pack("<4I", 1, 0, len(prefix) + captured, len(prefix) + len(header))
    return lengths + prefix + header[:captured]


def check():
    env = tshark_table.our_env()
    data = bytearray(struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for v6 in (False, True):
        for spi, seq in ((1, 0), (0x12345678, 0xFFFFFFFF)):
            header = struct.pack(">BBHII", 59, 4, 0, spi, seq) + bytes(12)
            for cut in range(len(header) + 1):
                data.extend(record(v6, 51, header, cut))
            data.extend(record(v6, 253, header, len(header)))
    fields = ["frame.number", "ah.next_header", "ah.length", "ah.spi", "ah.sequence"]
    filters = [
        "",
        "ah",
        "ah.length == 4",
        "ah.next_header == 59",
        "ah.spi == 0x00000001",
        "ah.sequence == 4294967295",
        "ah && !ah.spi",
        "not ah",
    ]
    for expr in filters:
        args = ["-nr", "-", "-Tfields", *["-e" + field for field in fields]]
        if expr:
            args.extend(["-Y", expr])
        want = subprocess.check_output(["tshark", *args], input=data, env=env)
        got = subprocess.check_output([CLI, *args], input=data, env=env)
        if got != want:
            raise SystemExit(
                f"AH mismatch for {expr!r}: expected {want[:160]!r}, got {got[:160]!r}"
            )
    print(f"AH: {len(filters)} exact selections on {env['OXISHARK_COMPAT']}")


if __name__ == "__main__":
    check()
