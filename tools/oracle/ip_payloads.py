"""Packets of every IP protocol number that end in or before the header of the protocol (#1467).

For each number the payload holds 0 bytes or more, once the whole packet (a missing byte is
malformed) and once cut by the capture (short), behind IPv4, IPv6 and an authentication header. The
hierarchy of each frame is compared up to the length from which on tshark reads what the header
announces, which oxishark does not for most of these protocols (`HEADERS`). The marks are compared
for every length of the packet with every length of the capture, and with several contents.
"""

import struct
import subprocess
import sys

import tshark_table
from ah import CLI, record

# The lengths up to which the content does not matter, for the numbers that have a dissector.
HEADERS = {
    0: 3, 1: 7, 2: 1, 9: 11, 33: 8, 36: 31, 43: 3, 44: 7, 46: 7, 47: 3, 48: 3, 50: 8, 51: 11, 53: 7,
    54: 17, 58: 4, 60: 3, 62: 5, 80: 0, 83: 19, 88: 19, 89: 13, 93: 13, 97: 15, 103: 3, 106: 37,
    108: 4, 112: 7, 113: 19, 115: 3, 132: 15, 134: 7, 135: 5, 136: 7, 137: 4, 139: 39, 140: 2,
    143: 13, 145: 7, 147: 4, 173: 16, 224: 12,
}  # fmt: skip
# These have functions and comparisons of their own, and 29 is COTP when the content looks like it.
ELSEWHERE = {4, 6, 17, 29, 41}
NEW_IN_46 = {145, 147}
WHOLE = 44


def compare(name, frames):
    env = tshark_table.our_env()
    data = struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1) + b"".join(f for _, f in frames)
    args = ["-n", "-r", "-", "-q"]
    for number in range(1, len(frames) + 1):
        args += ["-z", f"io,phs,frame.number=={number}"]
    tables = []
    for tool in ("tshark", CLI):
        out = subprocess.run([tool, *args], input=data, capture_output=True, check=True, env=env)
        # (several tables come out in reverse order)
        tables.append(out.stdout.decode().split("Filter: ")[:0:-1])
    wanted, got = tables
    if len(wanted) != len(frames) or len(got) != len(frames):
        sys.exit(f"{name}: {len(wanted)} and {len(got)} tables for {len(frames)} frames")
    for (what, _), want, have in zip(frames, wanted, got, strict=True):
        if want != have:
            sys.exit(f"{name}, {what} on {env['OXISHARK_COMPAT']}:\n{want}\n{have}")
    print(f"{name}: {len(frames)} exact tables")


def check():
    is_46 = tshark_table.version().startswith("4.6.")
    for v6 in (False, True):
        for behind in (False, True):
            frames = []
            for proto in range(256):
                if proto in ELSEWHERE:
                    continue
                known = proto in HEADERS and (is_46 or proto not in NEW_IN_46)
                last = HEADERS[proto] if known else 2
                ah = bytes([proto, 1]) + bytes(10) if behind else b""
                outer = 51 if behind else proto
                for length in range(last + 1):
                    for cut in (False, True):
                        # (a packet that is whole and one of which the capture has as much)
                        content = bytes([1]) * (WHOLE if cut else length)
                        size = len(ah) + length
                        frame = record(v6, outer, ah + content, size)
                        frames.append((f"protocol {proto}, {length} bytes, cut {cut}", frame))
            name = f"IPv{6 if v6 else 4}{' and an authentication header' if behind else ''}"
            compare(name, frames)


def marks():
    env = tshark_table.our_env()
    contents = [bytes(64), bytes([255]) * 64, bytes(range(64)), bytes(range(255, 191, -1))]
    for v6 in (False, True):
        frames = [
            record(v6, proto, content[:length], captured)
            for proto, last in HEADERS.items()
            for content in contents
            for length in range(last + 1)
            for captured in range(length + 1)
        ]
        data = struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1) + b"".join(frames)
        for mark in ("_ws.short", "_ws.malformed"):
            args = ["-n", "-r", "-", "-T", "fields", "-e", "frame.number", "-Y", mark]
            wanted, got = (
                subprocess.run([tool, *args], input=data, capture_output=True, check=True, env=env)
                for tool in ("tshark", CLI)
            )
            if wanted.stdout != got.stdout or not wanted.stdout:
                differ = set(wanted.stdout.split()) ^ set(got.stdout.split())
                release = env["OXISHARK_COMPAT"]
                sys.exit(f"{mark}, IPv6 {v6} on {release}: {len(differ)} frames differ")
        print(f"IPv{6 if v6 else 4}: marks of {len(frames)} frames")


if __name__ == "__main__":
    check()
    marks()
