"""Compare common DCCP fields over both IP families at each header cut."""

import struct
import subprocess

import tshark_table
from ah import CLI, record


def check():
    env = tshark_table.our_env()
    data = bytearray(struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for v6 in (False, True):
        for src, dst, bits, coverage, checksum in (
            (4567, 9876, 4, 0xAB, 0x0123),
            (9876, 4567, 5, 0x00, 0xFFFF),
            (65535, 0, 0xFF, 0xFF, 0),
        ):
            offset = 4 if bits & 1 else 3
            header = struct.pack(">HHBBHB", src, dst, offset, coverage, checksum, bits)
            header += bytes(4 * offset - len(header))
            for size in range(len(header) + 1):
                data.extend(record(v6, 33, header, size))
                data.extend(record(v6, 33, header[:size], size))
            data.extend(record(v6, 253, header, len(header)))
    names = [
        "frame.number",
        "dccp.srcport",
        "dccp.dstport",
        "dccp.port",
        "dccp.data_offset",
        "dccp.ccval",
        "dccp.cscov",
        "dccp.checksum",
        "dccp.type",
    ]
    filters = (
        "",
        "dccp",
        "not dccp",
        "dccp.port == 9876",
        "dccp.srcport == 4567",
        "dccp.dstport == 4567",
        "dccp.data_offset == 3",
        "dccp.ccval == 10",
        "dccp.cscov == 11",
        "dccp.checksum == 0x0123",
        "dccp.type == 2",
        "ipv6 && dccp.type == 15",
    )
    for expr in filters:
        args = ["-nr", "-", "-Tfields", *["-e" + name for name in names]]
        if expr:
            args += ["-Y", expr]
        want, got = [
            subprocess.check_output([cmd, *args], input=data, env=env) for cmd in ("tshark", CLI)
        ]
        if want != got:
            raise SystemExit(f"DCCP differs on {env['OXISHARK_COMPAT']} for {expr!r}")
    print(f"DCCP: {len(filters)} exact selections on {env['OXISHARK_COMPAT']}", flush=True)


if __name__ == "__main__":
    check()
