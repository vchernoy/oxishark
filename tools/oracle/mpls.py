"""Compare MPLS fields over unicast and multicast Ethernet at each header cut."""

import struct
import subprocess

import tshark_table
from ah import CLI


def check():
    env = tshark_table.our_env()
    data = bytearray(struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for kind in (0x8847, 0x8848, 0x88B5):
        for tag in (b"", bytes.fromhex("81000004")):
            prefix = bytes(12) + tag + struct.pack(">H", kind)
            for stack in (
                [16 << 12 | 0x1FF],
                [12345 << 12 | 0xC40, 1048575 << 12 | 0x103],
                [12345 << 12 | 0xC40, 12345 << 12 | 0xFFF, 555 << 12],
            ):
                labels = struct.pack(f">{len(stack)}I", *stack)
                for cut in range(len(labels) + 1):
                    frame = prefix + labels[:cut]
                    data.extend(
                        struct.pack("<4I", 1, 0, len(frame), len(prefix) + len(labels)) + frame
                    )
    names = ["frame.number", "mpls.label", "mpls.exp", "mpls.bottom", "mpls.ttl"]
    filters = (
        "",
        "mpls",
        "not mpls",
        "mpls.label == 12345",
        "mpls.exp == 6",
        "mpls.bottom == 1",
        "mpls.ttl == 64",
        "mpls.label == 1048575 && mpls.ttl == 3",
    )
    for expr in filters:
        args = ["-nr", "-", "-Tfields", *["-e" + name for name in names]]
        if expr:
            args += ["-Y", expr]
        want, got = [
            subprocess.check_output([cmd, *args], input=data, env=env) for cmd in ("tshark", CLI)
        ]
        if want != got:
            raise SystemExit(f"MPLS differs on {env['OXISHARK_COMPAT']} for {expr!r}")
    print(f"MPLS: {len(filters)} exact selections on {env['OXISHARK_COMPAT']}", flush=True)


if __name__ == "__main__":
    check()
