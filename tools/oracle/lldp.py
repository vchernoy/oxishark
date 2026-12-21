"""Compare LLDP fields on Ethernet with and without a VLAN tag at each header cut."""

import struct
import subprocess

import tshark_table
from ah import CLI


def check():
    env = tshark_table.our_env()
    data = bytearray(struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for kind in (0x88CC, 0x8942, 0x88B5):
        for tag in (b"", bytes.fromhex("81000004")):
            prefix = bytes.fromhex("0180c200000e020000000001") + tag + struct.pack(">H", kind)
            for body in (
                bytes.fromhex("020704020000000001040405657468060200780000"),
                bytes.fromhex("02030761620403076364060200000000"),
            ):
                for cut in range(len(body) + 1):
                    frame = prefix + body[:cut]
                    data.extend(
                        struct.pack("<4I", 1, 0, len(frame), len(prefix) + len(body)) + frame
                    )
    names = [
        "frame.number",
        "lldp",
        "lldp.chassis.subtype",
        "lldp.port.subtype",
        "lldp.time_to_live",
    ]
    filters = (
        "",
        "lldp",
        "not lldp",
        "lldp.chassis.subtype == 4",
        "lldp.port.subtype == 5",
        "lldp.time_to_live == 120",
        "lldp.port.subtype == 7 && lldp.time_to_live == 0",
    )
    for expr in filters:
        args = ["-nr", "-", "-Tfields", *["-e" + name for name in names]]
        if expr:
            args += ["-Y", expr]
        want, got = [
            subprocess.check_output([cmd, *args], input=data, env=env) for cmd in ("tshark", CLI)
        ]
        if want != got:
            raise SystemExit(f"LLDP differs on {env['OXISHARK_COMPAT']} for {expr!r}")
    print(f"LLDP: {len(filters)} exact selections on {env['OXISHARK_COMPAT']}", flush=True)


if __name__ == "__main__":
    check()
