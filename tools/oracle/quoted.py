"""Compare io,stat per frame for partial IPv6 and UDP quotes (#176)."""

import os
import struct
import subprocess
from ipaddress import IPv6Address
from pathlib import Path

import tshark_table

ROOT = Path(__file__).resolve().parents[2]
CLI = os.getenv("OXISHARK", ROOT / "target/release/oxishark")


def header(size, protocol):
    addresses = IPv6Address("2001:db8::1").packed + IPv6Address("2001:db8::2").packed
    return struct.pack(">IHBB", 6 << 28, size, protocol, 64) + addresses


def samples():
    inner = header(16, 17)
    for reported in range(1, 40):
        for captured in range(1, reported + 1):
            yield inner[:reported], captured
    udp = struct.pack(">HHHH", 61234, 60000, 16, 0)
    for first in range(256):
        quote = inner + udp + bytes([first]) + bytes(7)
        for captured in range(48, 57):
            yield quote, captured
    # Payloads of 4 to 31 bytes (#204): the first byte, a zero or 0xff tail, and a flagged third byte.
    for length in range(4, 32):
        inner = header(8 + length, 17)
        udp = struct.pack(">HHHH", 61234, 60000, 8 + length, 0)
        for first in (0, 4, 0x20, 0x24, 0x28, 0x2C, 0x3F, 0x40, 0xFF):
            for tail in (bytes(length - 1), b"\xff" * (length - 1), b"\0\x08" + bytes(length - 3)):
                quote = inner + udp + bytes([first]) + tail
                for captured in range(48, 49 + length):
                    yield quote, captured
    # A final complete record keeps the last tested sample in its own bucket.
    yield inner + udp + bytes(8), 56


def check():
    data = bytearray(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for second, (quoted, count) in enumerate(samples(), 1):
        outer = bytes(12) + b"\x86\xdd" + header(8 + len(quoted), 58) + b"\x02" + bytes(7)
        data.extend(struct.pack("<IIII", second, 0, len(outer) + count, len(outer) + len(quoted)))
        data.extend(outer + quoted[:count])
    args = ["-n", "-q", "-r", "-", "-z", "io,stat,1"]
    expected = subprocess.check_output(["tshark", *args], input=data)
    actual = subprocess.check_output([CLI, *args], input=data, env=tshark_table.our_env())
    if actual != expected:
        raise SystemExit("partial ICMPv6 quote counts differ")
    print(f"Exact io,stat on partial quote cases with {tshark_table.version()}")


if __name__ == "__main__":
    check()
