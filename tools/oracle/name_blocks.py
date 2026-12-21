"""Check streaming pcapng name resolution without external DNS."""

import struct
import subprocess
from ipaddress import ip_address

import tshark_table
from captured_dns import answer
from ntp import CLI, packet


def capture(order="<", mixed=False):
    def pack(fmt, *a):
        return struct.pack(order + fmt, *a)

    def block(kind, data):
        return pack("II", kind, len(data) + 12) + data + pack("I", len(data) + 12)

    def nrb(names):
        out = b""
        for name in names:
            for ix, addr in enumerate(["192.0.2.1", "2001:db8::1"], 1):
                v = ip_address(addr).packed + name + b"\0"
                out += pack("HH", ix, len(v)) + v + bytes(-len(v) % 4)
        return block(4, out + bytes(4))

    def ep(record):
        raw = record[16:]
        return block(6, pack("IIIII", 0, 0, 0, len(raw), len(raw)) + raw + bytes(-len(raw) % 4))

    pair = b"".join(ep(packet(v6, 60000, 61000, b"x")) for v6 in (False, True))
    replies = b"".join(ep(answer(v6, bytes([192, 12]), (1, 0, 0), 60)) for v6 in (False, True))
    return (
        block(0xA0D0D0A, pack("IHHq", 0x1A2B3C4D, 1, 0, -1))
        + block(1, pack("HHI", 1, 0, 65535))
        + pair
        + (replies + pair if mixed else b"")
        + nrb([b"one.test\0alias.test"])
        + pair
        + (replies + pair if mixed else b"")
        + nrb([b"two.test", b"new.test"])
        + pair
    )


def check():
    env = tshark_table.our_env()
    fields = [
        "-eframe.number",
        "-eip.host",
        "-eip.src_host",
        "-eip.src",
        "-eipv6.host",
        "-eipv6.src_host",
        "-eipv6.src",
    ]
    checks = (
        ["-Nn", "-Tfields"],
        ["-Nn", "-Tjson", "-Yframe.number>3"],
        ["-Nn", "-Tek"],
        ["-n", "-Tfields"],
        ["-Nn", "-Tfields", "-c3"],
    )
    mixed_checks = (
        ["-Nnd", "-Tfields"],
        ["-Ndn", "-Tjson", "-Yudp.srcport==60000"],
        ["-Nnd", "-Tek"],
        ["-Nd", "-Tfields"],
    )
    count = 0
    for order in ("<", ">"):
        for mixed in (False, True):
            data = capture(order, mixed)
            for args in checks + mixed_checks if mixed else checks:
                count += 1
                flags = ["-r-", *args, *fields]
                ref, got = [
                    subprocess.check_output([exe, *flags], input=data, env=env)
                    for exe in ("tshark", CLI)
                ]
                if ref != got:
                    raise SystemExit(
                        f"NRB mismatch {mixed=} {order} {args}: {ref[:400]!r} vs {got[:400]!r}"
                    )
    print(f"Name resolution blocks: {count} exact comparisons on {env['OXISHARK_COMPAT']}")


if __name__ == "__main__":
    check()
