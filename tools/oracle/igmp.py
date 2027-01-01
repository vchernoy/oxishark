"""Compare IGMP: membership, version 0, traceroute and unknown types, also cut."""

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
    for report in v3_reports():
        for cut in range(len(report) + 1):
            data.extend(record(False, 2, report, cut))
    # (from one byte on: a packet without data is no matter of IGMP)
    for msg in other_messages():
        for cut in range(1, len(msg) + 1):
            data.extend(record(False, 2, msg, cut))
            data.extend(record(False, 2, msg[:cut], cut))
    return data


def other_messages():
    """A v3 query with sources, and messages of every type but the membership ones."""
    yield struct.pack(">BBH4sBBH", 0x11, 5, 0, bytes([224, 1, 1, 5]), 2, 5, 2) + bytes(range(1, 9))
    for kind in range(256):
        # (DVMRP, PIM 1 and IGAP are protocols of their own, and their fields are not ours)
        if kind not in (0x11, 0x12, 0x13, 0x14, 0x16, 0x17, 0x22, 0x40, 0x41, 0x42):
            tail = bytes(range(1, 17)) if kind in (0, 5, 0x0F, 0x1E, 0x1F, 0x20) else b""
            yield bytes([kind, 0, 0, 0, 224, 1, 1, 6]) + tail


def v3_reports():
    """Version 3 reports (RFC 3376): one or several group records, sources, auxiliary data."""

    def group(kind, address, sources=(), aux=b""):
        body = struct.pack(">BBH", kind, len(aux) // 4, len(sources))
        body += bytes(map(int, address.split(".")))
        for source in sources:
            body += bytes(map(int, source.split(".")))
        return body + aux

    def report(*records, count=None):
        count = len(records) if count is None else count
        return bytes([0x22, 0, 0, 0, 0, 0]) + struct.pack(">H", count) + b"".join(records)

    return [
        report(group(3, "239.255.255.250")),
        report(group(1, "224.1.1.1"), group(2, "224.1.1.2", ["10.0.0.1", "10.0.0.2"])),
        report(group(4, "224.1.1.3", ["10.0.0.3"], bytes(8)), group(5, "0.0.0.0")),
        report(group(1, "224.1.1.4"), count=3),
        report(count=0),
    ]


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
        "igmp.type > 0x22",
        "igmp.version == 0",
        "igmp && !igmp.version",
        "igmp && _ws.short",
        "igmp && _ws.malformed",
        "igmp.version == 1",
        "igmp.version == 2",
        "igmp.maddr == 233.1.2.3",
        "igmp.maddr == 0.0.0.0",
        "igmp.maddr == 224.1.1.2",
        "igmp.maddr == 239.255.255.250",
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
