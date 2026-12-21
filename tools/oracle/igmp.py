"""Compare RFC 1112 and 2236 membership headers, including partial and absent fields."""

import struct
import subprocess

import tshark_table
from ah import CLI, record
from scapy.contrib.igmp import IGMP


def membership():
    data = bytearray(struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for kind, response in [(0x11, 0), (0x11, 100), (0x12, 0), (0x16, 0), (0x17, 0)]:
        for group in ("0.0.0.0", "233.1.2.3"):
            msg = bytes(IGMP(type=kind, mrcode=response, gaddr=group))
            for cut in range(len(msg) + 1):
                data.extend(record(False, 2, msg, cut))
                data.extend(record(False, 2, msg[:cut], cut))
            data.extend(record(False, 253, msg, len(msg)))
    # The reported length distinguishes v3 queries even at a one-byte cut.
    for length in (11, 12, 16):
        query = bytes([0x11, 0]) + bytes(length - 2)
        for cut in range(length + 1):
            data.extend(record(False, 2, query, cut))
    data.extend(record(False, 2, bytes([0x22]) + bytes(7), 8))
    return data


def check():
    data = membership()
    fields = ["frame.number", "igmp", "igmp.type", "igmp.version", "igmp.maddr"]
    env = tshark_table.our_env()
    filters = (
        "",
        "igmp",
        "not igmp",
        "igmp && !igmp.maddr",
        "igmp.type == 0x11",
        "igmp.type == 23",
        "igmp.version == 1",
        "igmp.version == 2",
        "igmp.maddr == 233.1.2.3",
        "igmp.maddr == 0.0.0.0",
    )
    for expr in filters:
        args = ["-nr", "-", "-Tfields", *["-e" + name for name in fields]]
        if expr:
            args += ["-Y", expr]
        ref, got = [
            subprocess.check_output([tool, *args], input=data, env=env) for tool in ("tshark", CLI)
        ]
        if ref != got:
            raise SystemExit(f"IGMP differs on {env['OXISHARK_COMPAT']} for {expr!r}")
    print(f"IGMP: {len(filters)} exact selections on {env['OXISHARK_COMPAT']}")


if __name__ == "__main__":
    check()
