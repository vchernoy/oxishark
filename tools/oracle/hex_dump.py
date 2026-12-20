"""Compare frame dumps including alignment spaces, printable bytes and separators."""

import os
import struct
import subprocess
from pathlib import Path

import tshark_table
from fields import TSHARK_OPTS_STAGE0

ROOT = Path(__file__).resolve().parents[2]
CLI = os.getenv("OXISHARK", ROOT / "target/release/oxishark")


def cases(version):
    data = (ROOT / "corpus/synthetic/dns_basic.pcap").read_bytes()
    yield data, ["-x"]
    yield data, ["-x", "-S", "---", "-Y", "frame.number == 2"]
    yield data, ["-T", "tabs", "--hexdump", "frames", "--hexdump", "delimit"]
    yield data, ["-T", "text", "--hexdump", "noascii"]
    yield data, ["--hexdump", "ascii", "-c", "1"]
    if version.startswith("4.6."):
        for magic in (0xA1B2C3D4, 0xA1B23C4D):
            timed = bytearray(struct.pack("<IHHIIII", magic, 2, 4, 0, 0, 262144, 1))
            for sec, sub in ((4, 200), (4, 200), (4, 0), (3665, 12345)):
                timed.extend(struct.pack("<IIII", sec, sub, 1, 1) + b"x")
            # Leap day, last second of a leap year, non-leap century and u32 boundary.
            for sec in (951782400, 978307199, 4107542400, 4294967295):
                sub = 999999999 if magic == 0xA1B23C4D and sec == 4294967295 else 42
                timed.extend(struct.pack("<IIII", sec, sub, 1, 1) + b"x")
            for mode in ("e", "r", "d", "dd", "u", "ud", "udoy"):
                flags = ["--hexdump", "time", "-t", mode]
                yield bytes(timed), flags
                yield bytes(timed), [*flags, "-u", "hms"]
                if mode in ("d", "dd"):
                    yield bytes(timed), [*flags, "-u", "s"]
                    yield (
                        bytes(timed),
                        [*flags, "-u", "hms", "-Y", "frame.number == 2 || frame.number == 4"],
                    )
                yield bytes(timed), [*flags, "-Y", "frame.number == 2 || frame.number == 4"]
        yield data, ["--hexdump", "time"]
    header = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1)
    records = bytearray(header)
    for size in (0, 1, 15, 16, 17, 256, 65536, 65537):
        records.extend(struct.pack("<IIII", 1, 0, size, size))
        records.extend((bytes(range(256)) * (size // 256 + 1))[:size])
    yield bytes(records), ["--hexdump", "frames"]


def check():
    env = tshark_table.our_env()
    for data, flags in cases(env["OXISHARK_COMPAT"]):
        args = ["-n", "-r", "-", *TSHARK_OPTS_STAGE0, *flags]
        expected = subprocess.check_output(["tshark", *args], input=data)
        actual = subprocess.check_output([CLI, *args], input=data, env=env)
        if expected != actual:
            raise SystemExit(f"hex dump differs for {flags} on {env['OXISHARK_COMPAT']}")
    print(f"hex dumps identical on {env['OXISHARK_COMPAT']}")


if __name__ == "__main__":
    check()
