"""Compare captures that readers must stop at or read oddly: pcap header versions that swap the two
lengths of a record (2.0 to 2.3, 543.x), versions 0.x and 1.x, records above 262144 bytes, and
pcapng blocks with two different lengths, an option that does not fit, or a cut before the first
packet (#858, #859, #919, #920). Frame lengths and the exit status must be the same."""

import os
import struct
import subprocess
import tempfile
from pathlib import Path

import tshark_table

CLI = os.getenv("OXISHARK", Path(__file__).resolve().parents[2] / "target/release/oxishark")
FIELDS = ["-T", "fields", "-e", "frame.cap_len", "-e", "frame.len"]


def pcap(version, records, magic=0xA1B2C3D4, snap=1 << 20):
    """A little-endian classic pcap of (captured length, original length, data length) records."""
    data = struct.pack("<IHHiIII", magic, *version, 0, 0, snap, 1)
    for number, (caplen, orig, size) in enumerate(records, 1):
        data += struct.pack("<IIII", number, 0, caplen, orig) + bytes(size)
    return data


def block(kind, body, trailer=None):
    size = 12 + len(body)
    return struct.pack("<II", kind, size) + body + struct.pack("<I", trailer or size)


SHB = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
IDB = block(1, struct.pack("<HHI", 1, 0, 65535))
PACKET = struct.pack("<IIIII", 0, 0, 0, 36, 36) + bytes(36)
EPB = block(6, PACKET)


def option(code, length, value):
    return struct.pack("<HH", code, length) + value + bytes(-len(value) % 4)


def cases():
    out = {}
    for version in [(2, 0), (2, 2), (2, 3), (2, 4), (3, 0), (543, 0), (543, 3), (544, 0)]:
        for caplen, orig in [(36, 36), (36, 60), (60, 36), (0, 60), (60, 0)]:
            if caplen > orig and version not in [(2, 0), (2, 2), (2, 3), (543, 0), (543, 3)]:
                continue  # 4.6 takes such a file for Red Hat 6.1, 4.2 for plain pcap (#900)
            out[f"pcap {version} {caplen}/{orig}"] = pcap(version, [(caplen, orig, caplen)] * 2)
    for version in [(0, 0), (0, 4), (1, 0), (1, 4)]:
        for magic in (0xA1B2C3D4, 0xA1B23C4D):
            out[f"pcap {version} {magic:x}"] = pcap(version, [(4, 4, 4)], magic)
    for size in (262144, 262145):
        out[f"record of {size}"] = pcap((2, 4), [(36, 36, 36), (size, size, size)], 0xA1B23C4D)
        out[f"first record of {size}"] = pcap((2, 4), [(size, size, size)], 0xA1B23C4D)
    for name, kind, body in [
        ("packet", 6, PACKET),
        ("interface", 1, struct.pack("<HHI", 1, 0, 65535)),
        ("name resolution", 4, struct.pack("<HH", 0, 0)),
    ]:
        for place in ("first", "after a packet"):
            lead = SHB + IDB + (EPB if place == "after a packet" else b"")
            out[f"{name} trailer {place}"] = lead + block(kind, body, 99) + EPB
    long = option(1, 100, b"abcd")
    out["packet option too long"] = SHB + IDB + block(6, PACKET + long) + EPB
    out["second packet option too long"] = SHB + IDB + EPB + block(6, PACKET + long) + EPB
    out["packet option padded past the end"] = SHB + IDB + block(6, PACKET + option(1, 5, b"abcd"))
    out["packet option fits"] = SHB + IDB + block(6, PACKET + option(1, 8, b"abcdefgh")) + EPB
    out["option after the end"] = SHB + IDB + block(6, PACKET + option(0, 0, b"") + long) + EPB
    out["interface option too long"] = SHB + block(1, struct.pack("<HHI", 1, 0, 65535) + long) + EPB
    out["late interface option too long"] = (
        SHB + IDB + EPB + block(1, struct.pack("<HHI", 1, 0, 65535) + long) + EPB
    )
    out["section option too long"] = (
        block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1) + long) + IDB + EPB
    )
    out["name option too long"] = SHB + IDB + block(4, struct.pack("<HH", 0, 0) + long) + EPB
    out["statistics option too long"] = SHB + IDB + block(5, bytes(12) + long) + EPB
    for name, data in [
        ("five stray bytes", SHB + IDB + bytes(5)),
        ("cut interface", SHB + IDB[:10]),
        ("cut first packet", SHB + IDB + EPB[:30]),
        ("cut second packet", SHB + IDB + EPB + EPB[:30]),
        ("stray bytes after a packet", SHB + IDB + EPB + bytes(5)),
        ("cut block header", SHB + IDB + EPB[:5]),
    ]:
        out[name] = data
    return out


def check():
    env = tshark_table.our_env()
    count = 0
    with tempfile.TemporaryDirectory() as folder:
        for name, data in cases().items():
            path = Path(folder) / "case.cap"
            path.write_bytes(data)
            ref, got = [
                subprocess.run(
                    [exe, "-r", path, *FIELDS], env=env, capture_output=True, check=False
                )
                for exe in ("tshark", CLI)
            ]
            if (ref.returncode, ref.stdout) != (got.returncode, got.stdout):
                raise SystemExit(
                    f"{name}: tshark {ref.returncode} {ref.stdout!r}, "
                    f"CLI {got.returncode} {got.stdout!r}"
                )
            count += 1
    print(f"Reader faults: {count} cases on {env['OXISHARK_COMPAT']}")


if __name__ == "__main__":
    check()
