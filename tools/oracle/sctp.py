"""Compare the SCTP common header (RFC 9260 section 3.1) with TShark."""

import struct
import subprocess

import tshark_table
from ah import CLI, record


def check():
    env = tshark_table.our_env()
    data = bytearray(struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for v6 in (False, True):
        for src, dst, tag in (
            (4567, 9876, 0x12345678),
            (9876, 4567, 0),
            (65535, 65535, 0xFFFFFFFF),
        ):
            header = struct.pack(">HHII", src, dst, tag, 0)
            for size in range(13):
                data.extend(record(v6, 132, header, size))
                data.extend(record(v6, 132, header[:size], size))
            data.extend(record(v6, 253, header, len(header)))
            # Four-byte SHUTDOWN COMPLETE chunk after the common header.
            data.extend(record(v6, 132, header + bytes([14, 0, 0, 4]), 16))
    names = [
        "frame.number",
        "sctp",
        "sctp.srcport",
        "sctp.dstport",
        "sctp.port",
        "sctp.verification_tag",
    ]
    filters = (
        "",
        "sctp",
        "not sctp",
        "sctp.port == 4567",
        "sctp.srcport == 9876",
        "sctp.dstport == 9876",
        "ipv6 && sctp.port == 65535",
        "sctp.verification_tag == 0",
        "sctp.verification_tag == 0x12345678",
        "sctp.verification_tag == 0xffffffff",
    )
    for expr in filters:
        args = ["-nr", "-", "-Tfields", *["-e" + name for name in names]]
        if expr:
            args += ["-Y", expr]
        want, got = [
            subprocess.check_output([cmd, *args], input=data, env=env) for cmd in ("tshark", CLI)
        ]
        if want != got:
            raise SystemExit(f"SCTP differs on {env['OXISHARK_COMPAT']} for {expr!r}")
    print(f"SCTP: {len(filters)} exact selections on {env['OXISHARK_COMPAT']}", flush=True)


if __name__ == "__main__":
    check()
