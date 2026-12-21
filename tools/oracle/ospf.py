"""Compare common OSPF fields over both IP families at each header cut."""

import struct
import subprocess

import tshark_table
from ah import CLI, record


def check():
    env = tshark_table.our_env()
    data = bytearray(struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for v6 in (False, True):
        version, length = (3, 36) if v6 else (2, 44)
        for ver, kind, router, area in (
            (version, 1, 0xC0000201, 0x0A000001),
            (version, 5, 0xFFFFFFFF, 0),
            (9, 0, 0, 0xFFFFFFFF),
        ):
            header = struct.pack(">BBHII", ver, kind, length, router, area) + bytes(length - 12)
            for size in range(25):
                data.extend(record(v6, 89, header, size))
                data.extend(record(v6, 89, header[:size], size))
            data.extend(record(v6, 89, header, length))
            data.extend(record(v6, 253, header, length))
    names = [
        "frame.number",
        "ospf",
        "ospf.version",
        "ospf.msg",
        "ospf.packet_length",
        "ospf.srcrouter",
        "ospf.area_id",
    ]
    filters = (
        "",
        "ospf",
        "not ospf",
        "ospf.version == 2",
        "ipv6 && ospf.version == 3",
        "ospf.msg == 5",
        "ospf.packet_length == 44",
        "ospf.srcrouter == 192.0.2.1",
        "ospf.area_id == 10.0.0.1",
        "ospf.area_id == 0.0.0.0",
    )
    for expr in filters:
        args = ["-nr", "-", "-Tfields", *["-e" + name for name in names]]
        if expr:
            args += ["-Y", expr]
        want, got = [
            subprocess.check_output([cmd, *args], input=data, env=env) for cmd in ("tshark", CLI)
        ]
        if want != got:
            raise SystemExit(f"OSPF differs on {env['OXISHARK_COMPAT']} for {expr!r}")
    print(f"OSPF: {len(filters)} exact selections on {env['OXISHARK_COMPAT']}", flush=True)


if __name__ == "__main__":
    check()
