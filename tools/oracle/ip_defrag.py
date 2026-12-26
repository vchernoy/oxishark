"""IPv4 and IPv6 defragmentation fields (#624, #689): ip.fragment*, ip.reassembled.*, upper layers.

Seeded random fragmentation of UDP, ICMP, TCP-like and raw datagrams (out of order, duplicated,
overlapping, interleaved under one identification, cut short, with wrong lengths), compared with
tshark field by field through `-T fields` with the default `ip.defragment`.
"""

import itertools
import os
import random
import struct
import subprocess
import sys
import tempfile

import tshark_table

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CLI = os.getenv("OXISHARK", os.path.join(ROOT, "target/release/oxishark"))

FIELDS = [
    "frame.number",
    "ip.fragments",
    "ipv6.fragments",
    "ipv6.fragment",
    "ipv6.fragment.overlap",
    "ipv6.fragment.overlap.conflict",
    "ipv6.fragment.multipletails",
    "ipv6.fragment.toolongfragment",
    "ipv6.fragment.error",
    "ipv6.fragment.count",
    "ipv6.reassembled.length",
    "ipv6.reassembled.data",
    "ipv6.nxt",
    "ipv6.plen",
    "icmpv6.type",
    "icmpv6.checksum.status",
    "tcp.len",
    "ip.fragment",
    "ip.fragment.overlap",
    "ip.fragment.overlap.conflict",
    "ip.fragment.multipletails",
    "ip.fragment.toolongfragment",
    "ip.fragment.error",
    "ip.fragment.count",
    "ip.reassembled.length",
    "ip.reassembled.data",
    "ip.proto",
    "ip.len",
    "ip.flags.mf",
    "ip.frag_offset",
    "udp.length",
    "udp.srcport",
    "udp.dstport",
    "udp.checksum",
    "icmp.type",
    "icmp.checksum",
    "tcp.srcport",
]


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f">{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def fragment(payload, offset=0, more=False, ident=0x309, proto=17, total=None, cut=None):
    """One Ethernet frame with an IPv4 fragment: (captured bytes, original length)."""
    flags = (0x2000 if more else 0) | offset // 8
    length = 20 + len(payload) if total is None else total
    head = struct.pack(
        ">BBHHHBBH4s4s",
        0x45,
        0,
        length,
        ident,
        flags,
        64,
        proto,
        0,
        bytes([10, 0, 0, 5]),
        bytes([10, 0, 0, 1]),
    )
    head = head[:10] + struct.pack(">H", checksum(head)) + head[12:]
    frame = bytes.fromhex("aabbcc000002aabbcc0000010800") + head + payload
    return (frame if cut is None else frame[:cut]), len(frame)


def fragment6(payload, offset=0, more=False, ident=0x309, proto=17, total=None, cut=None):
    """One Ethernet frame with an IPv6 fragment (fragment header after the base header)."""
    word = ((offset // 8) << 3) | (1 if more else 0)
    rest = struct.pack(">BBHI", proto, 0, word, ident) + payload
    length = len(rest) if total is None else total
    head = struct.pack(">IHBB", 0x60000000, length, 44, 64)
    head += bytes([0x20, 1, 0xD, 0xB8] + [0] * 11 + [1]) + bytes(
        [0x20, 1, 0xD, 0xB8] + [0] * 11 + [2]
    )
    frame = bytes.fromhex("aabbcc000002aabbcc00000186dd") + head + rest
    return (frame if cut is None else frame[:cut]), len(frame)


def body(kind, size):
    data = bytes((i * 7 + 3) & 0xFF for i in range(size))
    if kind == 17:
        return struct.pack(">HHHH", 5000, 6000, 8 + size, 0) + data
    if kind == 1:
        head = struct.pack(">BBHHH", 8, 0, 0, 0x77, 1) + data
        return head[:2] + struct.pack(">H", checksum(head)) + head[4:]
    if kind == 58:
        return struct.pack(">BBHHH", 128, 0, 0, 0x77, 1) + data
    if kind == 6:
        return struct.pack(">HHIIBBHHH", 1000, 80, 1, 0, 0x50, 0x18, 1000, 0, 0) + data
    return data


def scenario(rnd, simple, v6=False):
    make = fragment6 if v6 else fragment
    frames = []
    for number in range(rnd.randint(1, 3)):
        kind = rnd.choice([17, 17, 58, 6, 253] if v6 else [17, 17, 1, 6, 253])
        payload = body(kind, rnd.choice([20, 100, 500, 1000, 2900]))
        ident = 0x309 + number if simple else rnd.choice([0x309, 0x309, 0x30A])
        blocks = len(payload) // 8
        cuts = sorted(rnd.sample(range(1, blocks), min(rnd.randint(1, 4), blocks - 1)))
        bounds = [0] + [c * 8 for c in cuts] + [len(payload)]
        pieces = [(bounds[i], bounds[i + 1], i < len(bounds) - 2) for i in range(len(bounds) - 1)]
        if not simple:
            if rnd.random() < 0.3:
                pieces.append(rnd.choice(pieces))
            if rnd.random() < 0.3 and len(payload) > 64:
                a = rnd.randrange(0, len(payload) - 16) // 8 * 8
                b = min(len(payload), a + rnd.randint(1, 200))
                pieces.append((a, b, b < len(payload) and b % 8 == 0 and rnd.random() < 0.5))
            if rnd.random() < 0.1:
                pieces = [p for p in pieces if rnd.random() > 0.2]
        if rnd.random() < 0.6:
            rnd.shuffle(pieces)
        frames += [make(payload[a:b], a, more, ident, kind) for a, b, more in pieces]
    if rnd.random() < 0.5:
        rnd.shuffle(frames)
    if simple:
        return frames
    if v6:
        return mutate6(rnd, frames)
    mutated = []
    for frame, original in frames:
        data = bytearray(frame)
        roll = rnd.random()
        if roll < 0.06:
            mutated.append((bytes(data[: rnd.randint(34, len(data))]), original))
        elif roll < 0.1:
            data += bytes(rnd.randint(1, 10))
            mutated.append((bytes(data), len(data)))
        elif roll < 0.15:
            total = struct.unpack(">H", data[16:18])[0]
            data[16:18] = struct.pack(">H", max(20, total + rnd.choice([-8, -1, 5, 40])) & 0xFFFF)
            mutated.append((bytes(data), original))
        elif roll < 0.18:
            data[16:18] = b"\0\0"
            mutated.append((bytes(data), original))
        elif roll < 0.21:
            data[20] |= 0x40
            mutated.append((bytes(data), original))
        elif roll < 0.24:
            data[29] ^= 1
            mutated.append((bytes(data), original))
        elif roll < 0.27:
            mutated.append(fragment(b"", rnd.randint(0, 10) * 8, rnd.random() < 0.5))
        elif roll < 0.3:
            mutated.append(
                fragment(
                    bytes(rnd.randint(8, 64)),
                    0x1FFF * 8 - rnd.randint(0, 3) * 8,
                    rnd.random() < 0.5,
                )
            )
        else:
            mutated.append((bytes(data), original))
    return mutated


def mutate6(rnd, frames):
    mutated = []
    for frame, original in frames:
        data = bytearray(frame)
        roll = rnd.random()
        if roll < 0.06:
            mutated.append((bytes(data[: rnd.randint(54, len(data))]), original))
        elif roll < 0.1:
            data += bytes(rnd.randint(1, 10))
            mutated.append((bytes(data), len(data)))
        elif roll < 0.15:
            length = struct.unpack(">H", data[18:20])[0]
            data[18:20] = struct.pack(">H", max(8, length + rnd.choice([-8, -1, 5, 40])) & 0xFFFF)
            mutated.append((bytes(data), original))
        elif roll < 0.18:
            data[56] |= 0x00
            data[57] |= 0x06
            mutated.append((bytes(data), original))
        elif roll < 0.21:
            data[62] ^= 1
            mutated.append((bytes(data), original))
        elif roll < 0.24:
            mutated.append(fragment6(b"", rnd.randint(0, 10) * 8, rnd.random() < 0.5))
        elif roll < 0.27:
            mutated.append(fragment6(bytes(rnd.randint(8, 64)), 0x1FFF * 8 - 8, rnd.random() < 0.5))
        elif roll < 0.3:
            data[54] = rnd.choice([6, 17, 58, 59])
            mutated.append((bytes(data), original))
        else:
            mutated.append((bytes(data), original))
    return mutated


def pcap(frames):
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for i, (data, original) in enumerate(frames):
        out += struct.pack("<IIII", 1700000000 + i, 1000 * i, len(data), original) + data
    return out


def nested(outer, inner, cut=False):
    """A fragment tunnelled in a fragmented datagram (or, `cut`, in a fragment that the capture cut
    short). The rest of the inner datagram never comes: with all of its fragments tshark
    reassembles it too, which is not done here."""
    make = fragment6 if outer else fragment
    data = (fragment6 if inner else fragment)(body(17, 64)[:48], 0, True, 0x55)[0][14:]
    proto = 41 if inner else 4
    if cut:
        data += bytes(200)
        return [make(data, 0, True, 0x66, proto, cut=54 + len(data) - 80)]
    return [make(data[:40], 0, True, 0x66, proto), make(data[40:], 40, False, 0x66, proto)]


def large(rnd, order, v6=False):
    """One datagram in thousands of tiny fragments, some repeated, a few of them changed (#830)."""
    make = fragment6 if v6 else fragment
    data = body(17, 16376)
    pieces = [(at, at + 8, at + 8 < len(data)) for at in range(0, len(data), 8)]
    frames = [make(data[a:b], a, more) for a, b, more in pieces]
    for a, b, more in rnd.sample(pieces[:-1], 200):
        repeated = data[a:b] if rnd.random() < 0.8 else bytes(8)
        frames.insert(rnd.randrange(len(frames)), make(repeated, a, more))
    if order == "reverse":
        frames.reverse()
    elif order == "random":
        rnd.shuffle(frames)
    return frames


def tagged(frame, vlan):
    """The frame with an 802.1Q tag of that number (none for 0)."""
    data, original = frame
    if not vlan:
        return frame
    return data[:12] + b"\x81\x00" + struct.pack(">H", vlan) + data[12:], original + 4


def collide(rnd):
    """Two IPv4 datagrams whose identification, protocol and VLAN number mix to one value (#887):
    tshark joins their fragments, and tells ones with the same identification apart."""
    frames = []
    first = None
    for _ in range(2):
        proto = rnd.choice([17, 17, 1, 6, 253])
        vlan = rnd.choice([0, 0, 5, 6])
        ident = rnd.randrange(1, 40) if first is None else first ^ proto ^ vlan
        if first is None:
            first = ident ^ proto ^ vlan
        elif rnd.random() < 0.3:
            ident = rnd.randrange(1, 40)
        payload = body(proto, 8 + rnd.choice([8, 16]))
        cut = len(payload) - 8
        pieces = [(0, cut, True), (cut, len(payload), False)]
        rnd.shuffle(pieces)
        frames += [tagged(fragment(payload[a:b], a, m, ident, proto), vlan) for a, b, m in pieces]
    if rnd.random() < 0.5:
        rnd.shuffle(frames)
    return frames


def crowd(rnd):
    """Many datagrams of a few fragments each, all of them open at the same time."""
    data = body(17, 120)
    frames = []
    for at in rnd.sample(range(0, 128, 32), 4):
        batch = [fragment(data[at : at + 32], at, at < 96, ident) for ident in range(1000)]
        rnd.shuffle(batch)
        frames += batch
    return frames


def under(rnd, frame):
    """The packet of a frame behind further layers: IPv6 extension headers and tunnels."""
    v6 = frame[12:14] == b"\x86\xdd"
    packet = frame[14:]
    for _ in range(rnd.choice([0, 0, 1, 1, 2]) if v6 else 0):
        # Hop-by-hop options, a routing header, destination options with four bytes of padding.
        kind, rest = rnd.choice(
            [(0, b"\1\4\0\0\0\0"), (43, b"\xfd\0\0\0\0\0"), (60, b"\1\4\0\0\0\0")]
        )
        length = struct.pack(">H", len(packet) - 32)
        extension = bytes([packet[6], 0]) + rest
        packet = packet[:4] + length + bytes([kind]) + packet[7:40] + extension + packet[40:]
    for _ in range(rnd.choice([0, 0, 1, 2])):
        outer = rnd.choice(["ip", "ipv6", "gre"])
        if outer == "ipv6":
            head = struct.pack(">IHBB", 0x60000000, len(packet), 41 if v6 else 4, 33)
            packet = head + bytes(15) + b"\1" + bytes(15) + b"\2" + packet
        else:
            if outer == "gre":
                packet = struct.pack(">HH", 0, 0x86DD if v6 else 0x800) + packet
            protocol = 47 if outer == "gre" else 41 if v6 else 4
            head = struct.pack(">BBHHHBB", 0x45, 0, 20 + len(packet), 5, 0, 33, protocol)
            packet = head + bytes([0, 0, 10, 9, 0, 1, 10, 9, 0, 2]) + packet
        v6 = outer == "ipv6"
    return (b"\x86\xdd" if v6 else b"\x08\0") + packet


def layered(rnd, v6):
    """Fragments of two datagrams, some of which the read filter rejects, below a varying number of
    layers (#774). The VLAN number is part of the key of an IPv4 datagram in tshark, not here: such
    a capture has one tag or two on every frame."""
    data = body(17, rnd.choice([8, 16]))
    rejected = rnd.choice([0.3, 0.6, 0.8])
    tags = rnd.choice([[0, 1, 2], [0], [0]]) if v6 else rnd.choice([[1, 2], [0], [0]])
    frames = []
    for _ in range(rnd.randint(4, 20)):
        at = rnd.randrange(0, len(data), 8)
        ident = rnd.choice([0x309, 0x309, 0x309, 0x30A])
        frame = (fragment6 if v6 else fragment)(data[at : at + 8], at, at + 8 < len(data), ident)[0]
        if rnd.random() < rejected:
            hops = 21 if v6 else 22
            frame = frame[:hops] + b"\x09" + frame[hops + 1 :]
        tagged = b"\x81\0\0\5" * rnd.choice(tags)
        frame = frame[:12] + tagged + under(rnd, frame)
        frames.append((frame, len(frame)))
    return frames


READ_FILTERS = [
    None,
    "udp",
    "!udp",
    "ip.flags.mf == 0",
    "ip.flags.mf == 1",
    "ip.fragment",
    "ip.fragment.count > 2",
    "ip.frag_offset > 0 || ipv6.fraghdr.offset > 0",
    "ipv6",
    "frame.number > 2",
    "frame.number != 3",
]


def two_pass(rnd):
    """Options of a two-pass run: read filter, display filter and packet count (#774, #832)."""
    options = ["-2"]
    for flag, values in (
        ("-R", READ_FILTERS),
        ("-Y", [None, None, "udp", "ip.fragment || ipv6.fragment", "frame.number > 1"]),
        ("-c", [None, *map(str, range(1, 21))]),
    ):
        value = rnd.choice(values)
        if value is not None and (flag != "-c" or rnd.random() < 0.5):
            options += [flag, value]
    return options


def run_file(program, path, args, env=None):
    """The rows of a run that must work, over a file (`-2` cannot read the standard input)."""
    command = [program, "-n", "-r", path, "-T", "fields", *args]
    return subprocess.run(command, capture_output=True, env=env, check=True).stdout


def run(program, data, args, env=None):
    result = subprocess.run(
        [program, "-n", "-r", "-", "-T", "fields", *args],
        input=data,
        capture_output=True,
        env=env,
        check=False,
    )
    return result.stdout, result.returncode


def check(count=300):
    env = tshark_table.our_env()
    known = tshark_table.known_fields()
    names = [name for name in FIELDS if name in known]
    args = [arg for name in names for arg in ("-e", name)]
    bad = 0
    total = 0
    for seed in range(count):
        for simple, v6 in itertools.product((True, False), (False, True)):
            rnd = random.Random(seed * 4 + simple * 2 + v6)
            data = pcap(scenario(rnd, simple, v6))
            pref = "ipv6.defragment" if v6 else "ip.defragment"
            for flags in ([], ["-o", f"{pref}:TRUE"], ["-o", f"{pref}:FALSE"]):
                total += 1
                expected = run("tshark", data, [*flags, *args])
                actual = run(CLI, data, [*flags, *args], env)
                if expected != actual:
                    bad += 1
                    print(
                        f"IP defragmentation differs: seed {seed} simple={simple} v6={v6} {flags}"
                    )
    corpus = os.path.join(ROOT, "corpus/synthetic")
    captures = {
        f"nested {flags}": pcap(nested(*flags)) for flags in itertools.product((0, 1), repeat=3)
    }
    for order, v6 in itertools.product(("in order", "reverse", "random"), (False, True)):
        frames = large(random.Random(len(captures)), order, v6)
        captures[f"many fragments {order} v6={v6}"] = pcap(frames)
    captures["many datagrams"] = pcap(crowd(random.Random(1)))
    for seed in range(40):
        captures[f"collisions {seed}"] = pcap(collide(random.Random(seed)))
    for seed in range(8):
        captures[f"seed {seed}"] = pcap(scenario(random.Random(seed), False, bool(seed % 2)))
    files = [os.path.join(corpus, name) for name in ("ipv4_fragments.pcap", "ip_fragments.pcap")]
    files.append(os.path.join(ROOT, "crates/oxishark-core/tests/data/ipv6_fragments.pcap"))
    for file in files:
        with open(file, "rb") as handle:
            captures[os.path.basename(file)] = handle.read()
    # The read filter of two-pass mode sees whole datagrams, whose first fragments it may reject,
    # and `-e ip` labels belong to the frame that completes one.
    short = ["-e", "frame.number", "-e", "udp.dstport"]
    # The frame that completes a datagram, known to the second of two passes (without -R).
    later = ["-e", "ip.reassembled_in", "-e", "ipv6.reassembled.in"]
    modes = (
        args,
        ["-2", *args, *later],
        ["-2", "-Y", "ip.reassembled_in || ipv6.reassembled.in", *short, *later],
        ["-2", "-R", "udp", *args],
        ["-2", "-R", "ip.fragment || ipv6.fragment", "-Y", "udp", *args],
        [*short, "-e", "ip", "-e", "ipv6"],
        ["-Y", "udp", *short],
        ["-o", "ip.defragment:FALSE", *args],
        ["-o", "ipv6.defragment:FALSE", *args],
        ["-o", "ip.defragment:FALSE", "-2", "-R", "udp", *short],
    )
    with tempfile.TemporaryDirectory() as folder:
        path = os.path.join(folder, "case.pcap")
        for name, data in captures.items():
            with open(path, "wb") as handle:
                handle.write(data)
            for mode in modes:
                total += 1
                if run_file("tshark", path, mode) != run_file(CLI, path, mode, env):
                    bad += 1
                    print(f"IP defragmentation differs on {name}: {' '.join(mode[:6])}")
        for seed in range(count):
            rnd = random.Random(seed)
            frames = [scenario(rnd, rnd.random() < 0.4, rnd.random() < 0.4) for _ in range(3)]
            with open(path, "wb") as handle:
                handle.write(pcap(itertools.chain(*frames)))
            options = two_pass(rnd)
            total += 1
            mode = [*options, *args]
            if run_file("tshark", path, mode) != run_file(CLI, path, mode, env):
                bad += 1
                print(f"IP defragmentation differs: two-pass seed {seed} {options}")
            with open(path, "wb") as handle:
                handle.write(pcap(layered(rnd, bool(seed % 2))))
            total += 1
            mode = ["-2", "-R", "ip.ttl == 64 || ipv6.hlim == 64", *args]
            if run_file("tshark", path, mode) != run_file(CLI, path, mode, env):
                bad += 1
                print(f"IP defragmentation differs: layers seed {seed}")
    if bad:
        raise SystemExit(f"{bad} of {total} IP defragmentation comparisons differ")
    print(f"IP defragmentation: {total} exact comparisons on {env['OXISHARK_COMPAT']}")


if __name__ == "__main__":
    check(int(sys.argv[1]) if len(sys.argv) > 1 else 100)
