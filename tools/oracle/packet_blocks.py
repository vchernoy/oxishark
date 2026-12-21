"""Compare pcapng packet blocks, byte order, interface ids and timestamp options."""

import os
import struct
import subprocess
from pathlib import Path

import tshark_table


def section(order):
    def pack(fmt, *args):
        return struct.pack(order + fmt, *args)

    def block(kind, body):
        size = 12 + len(body)
        return pack("II", kind, size) + body + pack("I", size)

    data = block(0x0A0D0D0A, pack("IHHq", 0x1A2B3C4D, 1, 0, -1))
    for digits, offset in [(6, 7), (9, -3)]:
        data += block(1, pack("HHIHHB3xHHqI", 1, 0, 65535, 9, 1, digits, 14, 8, offset, 0))
    for kind in (2, 6):
        for index, ticks in enumerate((11234567, 12456789123)):
            header = pack("HH", index, 42) if kind == 2 else pack("I", index)
            time = pack("II", *divmod(ticks, 2**32))
            data += block(kind, header + time + pack("II", 3, 9) + b"abc\x00")
    return data


def check():
    env = tshark_table.our_env()
    cli = os.getenv("OXISHARK", Path(__file__).resolve().parents[2] / "target/release/oxishark")
    flags = ["-r", "-", "-n", "-T", "fields"]
    for name in ("frame.number", "frame.time_epoch", "frame.len", "frame.cap_len"):
        flags.extend(["-e", name])
    for data in (section("<"), section(">"), section("<") + section(">")):
        expected = subprocess.check_output(["tshark", *flags], input=data)
        actual = subprocess.check_output([cli, *flags], input=data, env=env)
        if expected != actual:
            raise SystemExit(
                f"packet block mismatch on {env['OXISHARK_COMPAT']}: {expected!r} vs {actual!r}"
            )
    print(f"Packet blocks: three exact captures on {env['OXISHARK_COMPAT']}")


if __name__ == "__main__":
    check()
