"""Check RFC 8415 message header fields and UDP bindings against TShark."""

import struct
import subprocess

import tshark_table
from ah import CLI
from ntp import packet


def check():
    env = tshark_table.our_env()
    data = bytearray(struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    count = 0
    for v6 in (False, True):
        for src, dst in [
            (546, 547),
            (547, 546),
            (547, 547),
            (546, 546),
            (40000, 547),
            (546, 40000),
            (40000, 546),
            (547, 40000),
            (40000, 40001),
        ]:
            data.extend(packet(v6, src, dst, b"\x01\x00\x01\x02"))
            count += 1
    for kind in range(256):
        body = bytes([kind, 0xAB, 0xCD, 0xEF]) + bytes(30)
        for cut in (0, 1, 2, 3, 4, 33, 34):
            data.extend(packet(True, 546, 547, body, cut))
            data.extend(packet(True, 546, 547, body[:cut]))
            count += 2
    filters = [
        "",
        "dhcpv6",
        "not dhcpv6",
        "dhcpv6.msgtype == 1",
        "dhcpv6.xid == 0xabcdef",
        "dhcpv6 && !dhcpv6.xid",
        "dhcpv6.msgtype == 12 || dhcpv6.msgtype == 13",
    ]
    for expr in filters:
        args = ["-nr-", "-Tfields", "-eframe.number", "-edhcpv6.msgtype", "-edhcpv6.xid"]
        if expr:
            args += ["-Y", expr]
        want = subprocess.check_output(["tshark", *args], input=data, env=env)
        for options in ([], ["--reference"]):
            got = subprocess.check_output([CLI, *args, *options], input=data, env=env)
            if want != got:
                diff = next(
                    (
                        (a, b)
                        for a, b in zip(want.splitlines(), got.splitlines(), strict=False)
                        if a != b
                    ),
                    None,
                )
                raise SystemExit(
                    f"DHCPv6 mismatch on {env['OXISHARK_COMPAT']}: {expr} {options} {diff}"
                )
    print(f"DHCPv6: {len(filters)} selections of {count} frames on {env['OXISHARK_COMPAT']}")


if __name__ == "__main__":
    check()
