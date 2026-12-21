"""Check streaming pcapng name resolution without external DNS."""

import struct
import subprocess
from ipaddress import ip_address

import tshark_table
from ntp import CLI, packet


def capture(order="<"):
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

    def ep(v6):
        raw = packet(v6, 60000, 61000, b"x")[16:]
        return block(6, pack("IIIII", 0, 0, 0, len(raw), len(raw)) + raw + bytes(-len(raw) % 4))

    pair = ep(False) + ep(True)
    return (
        block(0xA0D0D0A, pack("IHHq", 0x1A2B3C4D, 1, 0, -1))
        + block(1, pack("HHI", 1, 0, 65535))
        + pair
        + nrb([b"one.test\0alias.test"])
        + pair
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
    for order in ("<", ">"):
        data = capture(order)
        for args in (
            ["-Nn", "-Tfields"],
            ["-Nn", "-Tjson", "-Yframe.number>3"],
            ["-Nn", "-Tek"],
            ["-n", "-Tfields"],
            ["-Nn", "-Tfields", "-c3"],
        ):
            flags = ["-r-", *args, *fields]
            ref, got = [
                subprocess.check_output([exe, *flags], input=data, env=env)
                for exe in ("tshark", CLI)
            ]
            if ref != got:
                raise SystemExit(
                    f"Name resolution differs for {order} {args}: {ref[:400]!r} vs {got[:400]!r}"
                )
    print(f"Name resolution blocks: 10 exact comparisons on {env['OXISHARK_COMPAT']}")


if __name__ == "__main__":
    check()
