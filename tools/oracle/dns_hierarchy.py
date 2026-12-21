"""Compare per-frame DNS, mDNS and LLMNR hierarchy exceptions."""

import struct
import subprocess

import tshark_table
from ah import CLI
from ntp import packet


def cases():
    for port in (53, 5353, 5355):
        for n in range(13):
            yield port, bytes(n), n
            yield port, bytes(12), n
    for typ in (1, 16, 28, 65000):
        for n in (0, 1, 2, 3, 4, 5, 16):
            header = struct.pack(">6HBHHIH", 1, 0x8000, 0, 1, 0, 0, 0, typ, 1, 0, n)
            for size, cap in ((n, n), (3, 2), (4, 2), (16, 2), (20, 20)):
                yield 53, header + bytes(size), len(header) + cap
    # A TXT string overruns the message even before the snapshot cut matters.
    header = struct.pack(">6HBHHIH", 1, 0x8000, 0, 1, 0, 0, 0, 16, 1, 0, 39)
    yield 53, header + bytes([228]) + bytes(18), len(header) + 15
    for flags in (0x3000, 0xB000, 0xB001, 0x3001):
        for n in range(6):
            yield 53, struct.pack(">6H", 1, flags, 0, 0, 0, 0) + bytes(n), 12 + n
    for label in (0x40, 0x42, 0x4D, 0x7F, 0x80, 0xBF):
        yield 53, struct.pack(">6HB", 1, 0, 0, 1, 0, 0, label) + bytes(15), 26


def check():
    data = bytearray(struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    args = ["-n", "-r", "-", "-q"]
    env = tshark_table.our_env()
    for number, (port, body, cut) in enumerate(cases(), 1):
        data.extend(packet(False, 61000 + number, port, body, cut))
        args.extend(["-z", f"io,phs,frame.number=={number}"])
    want = subprocess.check_output(["tshark", *args], input=data, env=env)
    got = subprocess.check_output([CLI, *args], input=data, env=env)
    if want != got or want.count(b"Filter:") != number:
        raise SystemExit(f"DNS hierarchy differs on {env['OXISHARK_COMPAT']}")
    print(f"DNS hierarchy: {number} exact tables")


if __name__ == "__main__":
    check()
