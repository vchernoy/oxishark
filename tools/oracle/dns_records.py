"""DNS records of every type whose data is cut, too long or damaged (#1488).

A record with random data, announced with the right length or a wrong one, alone or with an
address record behind it: the same packets have to be malformed, and the same records have to be
shown, in tshark and in oxishark.

The same for two structures in the data: the configurations of Encrypted Client Hello in HTTPS
records (#730), with changed bytes, wrong lengths and cut by the capture, and the client subnet
option of EDNS with every size of address.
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
CONFIGS = 1500
INSIDE = ("dns.svcb.", "dns.opt.client.", "dns.txt", "tls.ech", "tls.malformed.")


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


def config(number, name, extensions):
    suites = struct.pack(">3H", 4, 1, 1)
    data = struct.pack(">BHH", number, 32, 32) + bytes(32) + suites + bytes([64, len(name)]) + name
    data += struct.pack(">H", len(extensions)) + extensions
    return struct.pack(">HH", 0xFE0D, len(data)) + data


def configs(rng):
    """An HTTPS record with one or two configurations, whole or with up to three wrong bytes."""
    data = config(7, b"public.example", b"")
    if rng.random() < 0.5:
        data += config(8, b"x", b"\x00\x01\x00\x03abc")
    value = bytearray(struct.pack(">H", len(data)) + data)
    for _ in range(rng.randrange(4)):
        value[rng.randrange(len(value))] = rng.choice((0, 1, 2, 4, 8, 255, rng.randrange(256)))
    if rng.random() < 0.3:
        del value[rng.randrange(len(value)) :]
    length = max(0, len(value) + rng.choice((0, 0, 0, 0, 1, -1, 5, -7, 300)))
    rdata = b"\x00\x01\x00" + struct.pack(">HH", 5, length) + value
    if rng.random() < 0.5:
        rdata += struct.pack(">HH", 1, 3) + b"\x02h2"
    record = b"\x00" + struct.pack(">HHIH", 65, 1, 60, len(rdata)) + rdata
    more = rng.random() < 0.5
    if more:
        record += b"\x00" + struct.pack(">HHIH", 16, 1, 60, 101) + b"\x64" + bytes(100)
    return struct.pack(">6H", 7, 0x8180, 0, 1 + more, 0, 0) + record


def subnets():
    """The client subnet option: each kind of address in each size."""
    for family in (0, 1, 2, 3):
        for size in range(22):
            option = struct.pack(">HHHBB", 8, 4 + size, family, 24, 0) + bytes(range(1, size + 1))
            record = b"\x00" + struct.pack(">HHIH", 41, 1232, 0, len(option)) + option
            yield struct.pack(">6H", 7, 0x8180, 0, 0, 0, 1) + record


def capture(messages):
    """The messages, each with the number of bytes that the capture keeps of it."""
    data = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101))
    for dns, kept in messages:
        udp = struct.pack(">4H", 53, 50000, 8 + len(dns), 0) + dns
        ip = struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0)
        packet = ip + bytes([192, 0, 2, 53, 192, 0, 2, 2]) + udp
        cut = packet[: 28 + kept]
        data += struct.pack("<4I", 1700000000, 0, len(cut), len(packet)) + cut
    return bytes(data)


def every_type():
    rng = random.Random(1488)
    for rtype in TYPES:
        for _ in range(PER_TYPE):
            dns = message(rng, rtype)
            yield dns, len(dns)


def structures():
    rng = random.Random(730)
    for _ in range(CONFIGS):
        dns = configs(rng)
        yield dns, len(dns) if rng.random() < 0.7 else rng.randrange(12, len(dns))
    for dns in subnets():
        yield dns, len(dns)


def compare(what, data, cases):
    env = tshark_table.our_env()
    for args in cases:
        ref, got = (
            subprocess.run(
                [tool, "-nr", "-", *args], input=data, env=env, capture_output=True, check=True
            ).stdout.splitlines()
            for tool in ("tshark", CLI)
        )
        if ref != got:
            only = sorted(set(ref) ^ set(got), key=lambda line: int(line.split(b"\t")[0]))
            raise SystemExit(f"{what} differ for {args}: {only[:4]}")


def check():
    version = tshark_table.our_env()["OXISHARK_COMPAT"]
    marks = [
        ["-Y", mark, "-Tfields", "-eframe.number"] for mark in ("_ws.malformed", "_ws.short", "tls")
    ]
    fields = [["-Tfields", "-eframe.number", f"-e{name}"] for name in FIELDS]
    compare("DNS records", capture(every_type()), marks[:1] + fields)
    packets = len(TYPES) * PER_TYPE
    print(f"DNS records: {packets} packets of {len(TYPES)} types, identical marks on {version}")
    inside = [name for name in tshark_table.field_list(("dns", "tls")) if name.startswith(INSIDE)]
    messages = list(structures())
    compare(
        "DNS structures",
        capture(messages),
        [*marks, ["-Tfields", "-eframe.number", *(f"-e{name}" for name in inside)]],
    )
    print(f"DNS structures: {len(messages)} packets, {len(inside)} fields identical on {version}")


if __name__ == "__main__":
    check()
