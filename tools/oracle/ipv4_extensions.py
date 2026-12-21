"""IPv6 extension protocol numbers directly inside IPv4 (#270)."""

import struct
import subprocess

import tshark_table
from ah import CLI, record


def check():
    env = tshark_table.our_env()
    for protocol in (0, 43, 44, 60):
        data = bytearray(struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        args = ["-nr", "-", "-q"]
        number = 0
        for next_header in (17, 253):
            pad = bytes([1, 4]) + bytes(4) if protocol in (0, 60) else bytes(6)
            body = bytes([next_header, 0]) + pad + struct.pack(">HHHH", 61000, 62000, 8, 1)
            for more in (0, 1):
                for snap in (False, True):
                    for n in range(17):
                        number += 1
                        frame = bytearray(record(False, protocol, body if snap else body[:n], n))
                        struct.pack_into(">HH", frame, 16 + 14 + 4, number, more << 13)
                        data.extend(frame)
                        args.extend(["-z", f"io,phs,frame.number=={number}"])
        for flags in ([], ["-o", "ip.defragment:FALSE"]):
            expected = subprocess.check_output(["tshark", *flags, *args], input=data)
            actual = subprocess.check_output([CLI, *flags, *args], input=data, env=env)
            if expected != actual or expected.count(b"Filter:") != number:
                raise SystemExit(
                    f"IPv4 extension {protocol} differs with {flags} on {env['OXISHARK_COMPAT']}"
                )
        print(f"IPv4 protocol {protocol}: {2 * number} exact tables")


if __name__ == "__main__":
    check()
