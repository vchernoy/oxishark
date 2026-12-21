"""Compare IPv6 extension and fragment boundaries in per-frame io,phs."""

import struct
import subprocess

import tshark_table
from ah import CLI, record


def check():
    data = bytearray(struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    args = ["-n", "-r", "-", "-q"]
    env = tshark_table.our_env()
    number = 0
    for protocol in (0, 43, 44, 60):
        for fragment in (0, 1, 8, 9) if protocol == 44 else (0,):
            for snap in (False, True):
                for cut in range(17):
                    number += 1
                    # A fresh identification prevents unrelated fragments from joining.
                    identifier = number if protocol == 44 else 0
                    ext = struct.pack(">BBHI", 17, 0, fragment, identifier)
                    payload = ext + struct.pack(">HHHH", 62000, 62001, 8, 1)
                    data.extend(record(True, protocol, payload if snap else payload[:cut], cut))
                    args.extend(["-z", f"io,phs,frame.number=={number}"])
    # No fragment bytes in the frame, but IPv6 declares more than the header.
    for declared in (8, 9, 20):
        number += 1
        fragment = struct.pack(">BBHI", 17, 0, 65, number)
        frame = bytearray(record(True, 44, fragment, 8))
        struct.pack_into(">H", frame, 16 + 14 + 4, declared)
        data.extend(frame)
        args.extend(["-z", f"io,phs,frame.number=={number}"])
    want = subprocess.check_output(["tshark", *args], input=data, env=env)
    got = subprocess.check_output([CLI, *args], input=data, env=env)
    if want != got or want.count(b"Filter:") != number:
        raise SystemExit(f"IPv6 extensions differ on {env['OXISHARK_COMPAT']}")
    print(f"IPv6 extensions: {number} exact tables")


if __name__ == "__main__":
    check()
