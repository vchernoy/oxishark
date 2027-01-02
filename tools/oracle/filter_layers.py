"""Display filters on one layer of a protocol, `ip.src#2` and `udp#[1-2]` (#1397).

Random tunnels (Ethernet and VLAN tags, IPv4 and IPv6 in each other, extension headers, packets
quoted by ICMP errors) and random filters with the number of a layer: the same packets must pass.
"""

import os
import random
import struct
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import tshark_table

ROOT = Path(__file__).resolve().parents[2]
CLI = os.getenv("OXISHARK", ROOT / "target/release/oxishark")
FRAMES = 400
FILTERS = 300
IPV4, IPV6, IN_IPV4, IN_IPV6, NO_NEXT = 0x800, 0x86DD, 4, 41, 59
VALUES = {
    "ip.src": ("10.0.0.1", "10.0.0.2", "10.0.0.0/30"),
    "ip.addr": ("10.0.0.1", "10.0.0.3"),
    "ip.ttl": ("1", "2", "64"),
    "ip.version": ("4", "6"),
    "ip.proto": ("4", "17", "41"),
    "ipv6.dst": ("fe80::1", "fe80::2"),
    "ipv6.plen": ("8", "48"),
    "ipv6.nxt": ("0", "17", "60"),
    "ipv6.opt.type": ("1", "5", "30"),
    "ipv6.hopopts.nxt": ("17", "60"),
    "ipv6.dstopts.nxt": ("17", "60"),
    "ipv6.fraghdr.ident": ("1", "2"),
    "vlan.id": ("1", "2", "3"),
    "eth.type": ("0x0800", "0x8100"),
    "udp.port": ("1", "2", "3"),
    "udp.length": ("8", "9"),
    "tcp.dstport": ("1", "2"),
    "tcp.flags.syn": ("1", "0"),
    "icmp.type": ("3", "11"),
    "icmpv6.type": ("1", "3"),
}
PROTOCOLS = ("frame", "eth", "vlan", "ip", "ipv6", "udp", "tcp", "icmp", "icmpv6")


def checksum(data):
    total = sum(struct.unpack(f">{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def options(rng, following):
    data = b"".join(
        rng.choice((b"\x05\x02\0\0", b"\x1e\x02ab", b"\x01\x02\0\0"))
        for _ in range(rng.choice((1, 3)))
    )
    padding = -(len(data) + 2) % 8
    data += bytes([1, padding - 2, *bytes(padding - 2)]) if padding else b""
    return bytes([following, (len(data) + 2) // 8 - 1]) + data


def extensions(rng, protocol, payload):
    for _ in range(rng.choice((0, 0, 1, 2))):
        kind = rng.choice((0, 60, 44))
        if kind == 44:
            payload = struct.pack(">BBHI", protocol, 0, 0, rng.randrange(1, 4)) + payload
        else:
            payload = options(rng, protocol) + payload
        protocol = kind
    return protocol, payload


def packet(rng, depth, quotes=True):
    """An IPv4 or IPv6 packet with up to `depth` others in it: its version and bytes."""
    version = rng.choice((4, 6))
    what = rng.choice(("tunnel", "tunnel", "udp", "tcp", "error" if quotes else "udp"))
    if depth == 0 and what in ("tunnel", "error"):
        what = "udp"
    ports = struct.pack(">HH", rng.randrange(1, 4), rng.randrange(1, 4))
    if what == "tunnel":
        inner, payload = packet(rng, depth - 1, quotes)
        protocol = IN_IPV4 if inner == 4 else IN_IPV6
    elif what == "udp":
        protocol, payload = 17, ports + struct.pack(">HH", 9, 0) + b"x"
    elif what == "tcp":
        protocol, payload = (
            6,
            ports + struct.pack(">IIBBHHH", 1, 0, 0x50, rng.choice((2, 16)), 9, 0, 0),
        )
    elif version == 4:
        while (quoted := packet(rng, depth - 1, False))[0] != 4:
            pass
        protocol, payload = 1, struct.pack(">BBHI", rng.choice((3, 11)), 0, 0, 0) + quoted[1]
    else:
        while (quoted := packet(rng, depth - 1, False))[0] != 6:
            pass
        protocol, payload = 58, struct.pack(">BBHI", rng.choice((1, 3)), 0, 0, 0) + quoted[1]
    if version == 6:
        protocol, payload = extensions(rng, protocol, payload)
        hosts = b"".join(b"\xfe\x80" + bytes(13) + bytes([rng.randrange(1, 4)]) for _ in "sd")
        return 6, struct.pack(">IHBB", 6 << 28, len(payload), protocol, 64) + hosts + payload
    ttl = rng.choice((1, 2, 64))
    header = struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(payload), 1, 0, ttl, protocol, 0)
    header += b"".join(bytes([10, 0, 0, rng.randrange(1, 5)]) for _ in "sd")
    return 4, header[:10] + struct.pack(">H", checksum(header)) + header[12:] + payload


def capture(rng):
    data = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for number in range(FRAMES):
        version, payload = packet(rng, rng.randrange(4))
        kind = IPV4 if version == 4 else IPV6
        for _ in range(rng.choice((0, 0, 1, 2))):
            payload = struct.pack(">HH", rng.randrange(1, 4), kind) + payload
            kind = 0x8100
        frame = b"\x02\0\0\0\0\x01\x02\0\0\0\0\x02" + struct.pack(">H", kind) + payload
        frame += bytes(max(0, 60 - len(frame)))
        data += struct.pack("<4I", number, 0, len(frame), len(frame)) + frame
    return bytes(data)


def layers(rng):
    n, m = rng.randrange(1, 4), rng.randrange(1, 4)
    return rng.choice(
        (
            f"#{n}",
            f"#{n}",
            f"#{rng.randrange(5)}",
            f"#[{n}]",
            f"#[-{n}]",
            f"#[{n}-{n + m}]",
            f"#[{n}:{m}]",
            f"#[-{n}:{m}]",
            f"#[:{m}]",
            f"#[{n}:]",
            f"#[-{n}:]",
            f"#[{n},-{m}]",
        )
    )


def condition(rng):
    if rng.random() < 0.2:
        name = rng.choice(PROTOCOLS) + layers(rng)
        return rng.choice(
            (name, f"count({name}) == 1", f"{name}[0:2] == 45:00", f"len({name}) > 20")
        )
    field = rng.choice(list(VALUES))
    name = field + layers(rng)
    value = rng.choice(VALUES[field])
    return rng.choice(
        (
            name,
            f"{name} == {value}",
            f"{name} == {value}",
            f"{name} != {value}",
            f"!({name} == {value})",
            f"all {name} == {value}",
            f"{name} in {{{value}}}",
            f"count({name}) == {rng.randrange(1, 4)}",
            f"{name} == {field}{layers(rng)}",
        )
    )


def passing(tool, data, text):
    result = subprocess.run(
        [tool, "-nr", "-", "-Y", text, "-Tfields", "-eframe.number"],
        input=data,
        env=tshark_table.our_env(),
        capture_output=True,
        check=False,
    )
    return result.returncode, result.stdout


def check():
    rng = random.Random(1397)
    data = capture(rng)
    texts = [condition(rng) for _ in range(FILTERS)]
    with ThreadPoolExecutor(os.cpu_count()) as pool:
        pairs = list(
            pool.map(lambda text: [passing(tool, data, text) for tool in ("tshark", CLI)], texts)
        )
    wrong = [text for text, (want, got) in zip(texts, pairs, strict=True) if want != got]
    if wrong:
        raise SystemExit(f"{len(wrong)} filters on layers differ: {wrong[:30]}")
    some = sum(bool(want[1]) for want, _ in pairs)
    if any(want[0] for want, _ in pairs) or some < FILTERS // 2:
        raise SystemExit(f"weak comparison: only {some} of {FILTERS} filters select a packet")
    print(f"Filters on layers: {FILTERS} random ones equal on {FRAMES} packets, {some} select some")


if __name__ == "__main__":
    check()
