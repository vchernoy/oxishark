"""DNS records of every type whose data is cut, too long or damaged (#1488).

A record with random data, announced with the right length or a wrong one, alone or with an
address record behind it: the same packets have to be malformed, and the same records have to be
shown, in tshark and in oxishark.
"""

import os
import random
import struct
import subprocess
from pathlib import Path

import tshark_table

ROOT = Path(__file__).resolve().parents[2]
CLI = os.getenv("OXISHARK", ROOT / "target/release/oxishark")
PER_TYPE = 40
TYPES = [*range(1, 70), 99, 100, *range(103, 112), 249, 250, 256, 257, 32768, 32769, 65281, 65282]
FIELDS = ["dns.resp.type", "dns.resp.name", "dns.resp.len", "dns.a", "dns.unsolicited"]


def content(rng, size):
    """Any bytes, small numbers, zeros or names: damaged in different ways."""
    kind = rng.randrange(4)
    if kind == 0:
        return rng.randbytes(size)
    if kind == 1:
        return bytes(rng.choices((0, 0, 0, 1, 2, 3, 4, 8), k=size))
    return bytes(size) if kind == 2 else (b"\x03abc\x00" * 10)[:size]


def message(rng, rtype):
    size = rng.choice([*range(45), 0, 1, 1, 2, 3, 4])
    data = content(rng, size)
    wrong = rng.random() < 0.4
    length = max(0, size + rng.choice((-3, -2, -1, 1, 2, 5, 20, 300))) if wrong else size
    dns_class = rng.choice((1, 1, 1, 1, 3, 255, 0))
    # (an URI record wants more bytes behind it the longer the name in front of it is)
    owner = rng.choice((b"\x00", b"\xc0\x0c", b"\x01a\x00", b"\x05alpha\x04beta\x00"))
    record = owner + struct.pack(">HHIH", rtype, dns_class, 60, length) + data
    more = rng.random() < 0.3
    if more:
        record += b"\x00" + struct.pack(">HHIH", 1, 1, 60, 4) + bytes([192, 0, 2, 1])
    header = struct.pack(">6H", rng.randrange(65536), 0x8180, 1, 1, 0, more)
    return header + b"\x01a\x00" + struct.pack(">HH", rtype, 1) + record


def capture():
    rng = random.Random(1488)
    data = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101))
    for rtype in TYPES:
        for _ in range(PER_TYPE):
            dns = message(rng, rtype)
            udp = struct.pack(">4H", 53, 50000, 8 + len(dns), 0) + dns
            ip = struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0)
            packet = ip + bytes([192, 0, 2, 53, 192, 0, 2, 2]) + udp
            data += struct.pack("<4I", 1700000000, 0, len(packet), len(packet)) + packet
    return bytes(data)


def check():
    env = tshark_table.our_env()
    data = capture()
    cases = [["-Y", "_ws.malformed", "-Tfields", "-eframe.number"]]
    cases += [["-Tfields", "-eframe.number", f"-e{name}"] for name in FIELDS]
    for args in cases:
        ref, got = (
            subprocess.run(
                [tool, "-nr", "-", *args], input=data, env=env, capture_output=True, check=True
            ).stdout.splitlines()
            for tool in ("tshark", CLI)
        )
        if ref != got:
            only = sorted(set(ref) ^ set(got), key=lambda line: int(line.split(b"\t")[0]))
            raise SystemExit(f"DNS records differ for {args}: {only[:4]}")
    packets = len(TYPES) * PER_TYPE
    version = env["OXISHARK_COMPAT"]
    print(f"DNS records: {packets} packets of {len(TYPES)} types, identical marks on {version}")


if __name__ == "__main__":
    check()
