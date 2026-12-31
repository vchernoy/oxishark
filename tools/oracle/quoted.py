"""Statistics of ICMP and ICMPv6 errors that quote a packet: `io,stat` per frame for partial quotes
(#176, #1345), `io,phs`, and the conversation and endpoint tables (#649, #731). The header of a
quoted UDP datagram: lengths that cannot be, a zero checksum (#869)."""

import os
import random
import struct
import subprocess
from ipaddress import IPv4Address, IPv6Address
from pathlib import Path

import tshark_table
from ah import record

ROOT = Path(__file__).resolve().parents[2]
CLI = os.getenv("OXISHARK", ROOT / "target/release/oxishark")


def header(size, protocol):
    addresses = IPv6Address("2001:db8::1").packed + IPv6Address("2001:db8::2").packed
    return struct.pack(">IHBB", 6 << 28, size, protocol, 64) + addresses


def samples():
    inner = header(16, 17)
    for reported in range(1, 40):
        for captured in range(1, reported + 1):
            yield inner[:reported], captured
    udp = struct.pack(">HHHH", 61234, 60000, 16, 0)
    for first in range(256):
        quote = inner + udp + bytes([first]) + bytes(7)
        for captured in range(48, 57):
            yield quote, captured
    # Payloads of 4 to 31 bytes (#204): the first byte, three kinds of tail.
    for length in range(4, 32):
        inner = header(8 + length, 17)
        udp = struct.pack(">HHHH", 61234, 60000, 8 + length, 0)
        for first in (0, 4, 0x20, 0x24, 0x28, 0x2C, 0x3F, 0x40, 0xFF):
            for tail in (bytes(length - 1), b"\xff" * (length - 1), b"\0\x08" + bytes(length - 3)):
                quote = inner + udp + bytes([first]) + tail
                for captured in range(48, 49 + length):
                    yield quote, captured
    # A final complete record keeps the last tested sample in its own bucket.
    yield inner + udp + bytes(8), 56


def hierarchy_samples():
    for kind in (135, 136):
        body = bytes([kind]) + bytes(23)
        link = bytes([1 if kind == 135 else 2, 1]) + bytes(6)
        for tail in (b"", link, link + bytes(1), link * 2):
            msg = body + tail
            for cut in (1, 7, 8, 23, 24, 25, 26, 31, 32, 33, 39, 40):
                if cut <= len(msg):
                    yield record(True, 58, msg, cut)
                    yield record(True, 58, msg[:cut], cut)
        yield record(True, 58, body + bytes([1, 0]), 26)
    # Unclaimed data inside a quoted packet. Keep the transport headers
    # searchable, independently of whether the hierarchy includes data.
    tcp = struct.pack(">HHIIHHHH", 61001, 61002, 1, 0, 0x5018, 4096, 0, 0) + b"abc!"
    udp = struct.pack(">HHHH", 61234, 60000, 16, 0) + bytes(8)
    for v6 in (False, True):
        for protocol, content in ((6, tcp), (17, udp)):
            inner = record(v6, protocol, content, len(content))[30:]  # skip record and Ethernet
            error = bytes([3]) + bytes(7) + inner
            yield record(v6, 58 if v6 else 1, error, len(error))


def hierarchy():
    packets = list(hierarchy_samples())
    data = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1) + b"".join(packets)
    taps = []
    for n in range(1, len(packets) + 1):
        taps.extend(["-z", f"io,phs,frame.number=={n}"])
    for flags in (["-q", *taps], ["-Tfields", "-eframe.number", "-etcp.srcport", "-eudp.srcport"]):
        args = ["-n", "-r", "-", *flags]
        want = subprocess.check_output(["tshark", *args], input=data)
        got = subprocess.check_output([CLI, *args], input=data, env=tshark_table.our_env())
        if want != got or not want:
            raise SystemExit("ICMP hierarchy or quoted transport fields differ")
    print(f"ICMP hierarchy: {len(packets)} exact tables and quoted ports")


GLOBAL = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
TABLES = [
    f"{kind},{proto}" for kind in ("conv", "endpoints") for proto in ("udp", "ip", "ipv6", "tcp")
]


def packet(v6, src, dst, protocol, content):
    """An IP packet between hosts number `src` and `dst`."""
    if v6:
        ends = b"".join(IPv6Address(f"2001:db8::{h}").packed for h in (src, dst))
        return struct.pack(">IHBB", 6 << 28, len(content), protocol, 64) + ends + content
    ends = b"".join(IPv4Address(f"192.0.2.{h}").packed for h in (src, dst))
    head = struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(content), 1, 0, 64, protocol, 0)
    return head + ends + content


def datagram(v6, src, dst, sport, dport, size=32):
    udp = struct.pack(">HHHH", sport, dport, 8 + size, 0)
    return packet(v6, src, dst, 17, udp + bytes(size))


def error(v6, src, dst, quote, kind=None):
    """An ICMP (time exceeded unless `kind` says otherwise) or ICMPv6 error."""
    kind = (3 if v6 else 11) if kind is None else kind
    return packet(v6, src, dst, 58 if v6 else 1, bytes([kind]) + bytes(7) + quote)


def capture(items):
    """`(second, packet, captured bytes of the packet or None)` in this order, on Ethernet."""
    data = bytearray(GLOBAL)
    for second, content, captured in items:
        ethertype = b"\x86\xdd" if content[0] >> 4 == 6 else b"\x08\x00"
        frame = bytes(12) + ethertype + content
        cut = frame if captured is None else frame[: 14 + captured]
        data.extend(struct.pack("<IIII", 1000 + second, 0, len(cut), len(frame)) + cut)
    return bytes(data)


def conversation_cases():
    """An error before, between and after the packets it quotes, in both directions."""
    for v6 in (False, True):
        probe = datagram(v6, 1, 2, 40100, 33434)
        reply = datagram(v6, 2, 1, 33434, 40100)
        other = datagram(v6, 5, 6, 1, 2)
        late = error(v6, 3, 1, probe)
        nested = error(v6, 4, 3, late)
        start = (0, other, None)
        yield [start, (2, probe, None), (5, late, None)]
        yield [start, (1, late, None), (5, probe, None), (6, probe, None)]
        yield [start, (1, late, None), (2, other, None), (5, reply, None), (6, probe, None)]
        yield [start, (5, probe, None), (9, late, None), (6, reply, None)]
        yield [start, (9, late, None), (5, probe, None)]
        yield [(0, late, None), (3, nested, None), (7, probe, None)]
        yield [start, (3, late, None), (4, late, None)]
        # Only the header and eight bytes are quoted; the quote is cut by the snapshot length.
        short = error(v6, 3, 1, probe[: (40 if v6 else 20) + 8])
        yield [start, (2, probe, None), (5, short, None), (6, late, 60), (7, nested, 100)]


def random_conversations(seed):
    """Datagrams, segments and errors that quote each other between three hosts."""
    rng = random.Random(seed)

    def make(depth, v6):
        src, dst = rng.sample((1, 2, 3), 2)
        choice = rng.random()
        if depth < 3 and choice < 0.45:
            quote = make(depth + 1, v6)
            cut = rng.choice((None, None, 28, 48, rng.randrange(1, len(quote) + 1)))
            kinds = (1, 2, 3, 4) if v6 else (3, 4, 5, 11, 12)
            return error(v6, src, dst, quote[:cut], rng.choice(kinds))
        ports = rng.choice((1000, 1001)), rng.choice((2000, 2001))
        if choice < 0.85:
            return datagram(v6, src, dst, *ports, size=rng.choice((0, 4, 32)))
        tcp = struct.pack(">HHIIHHHH", *ports, 1, 1, 0x5010, 4096, 0, 0)
        return packet(v6, src, dst, 6, tcp)

    second = 10
    for _ in range(40):
        second += rng.choice((1, 1, 2, -1))
        content = make(0, rng.random() < 0.5)
        yield second, content, rng.randrange(20, len(content)) if rng.random() < 0.2 else None


def conversations():
    captures = [*conversation_cases(), *(random_conversations(seed) for seed in range(20))]
    filters = ("", ",udp", ",frame.number > 2", ",icmp || icmpv6")
    count = 0
    for number, data in enumerate(map(capture, captures)):
        for suffix in filters:
            args = ["-n", "-q", "-r", "-", *(x for t in TABLES for x in ("-z", t + suffix))]
            want = subprocess.check_output(["tshark", *args], input=data)
            got = subprocess.check_output([CLI, *args], input=data, env=tshark_table.our_env())
            if want != got or not want:
                raise SystemExit(f"conversation tables differ: capture {number}, filter {suffix!r}")
            count += len(TABLES)
    print(f"Quoted packets in {count} conversation and endpoint tables")


def transports():
    """Quoted TCP segments with options, and UDP datagrams, with a port of their own each."""
    syn = bytes.fromhex("020405b40402080a000000010000000001030307")
    options = (
        b"",
        syn,
        b"\1" * 20,
        bytes.fromhex("1e0c0081000102030405060701030307"),  # MPTCP
        bytes.fromhex("050a0000000100000009010101010204"),  # MSS that runs past the options
        bytes.fromhex("0204000505110000"),  # SACK that runs past the options
        bytes.fromhex("0803000002030000"),  # lengths that the kinds do not have
    )
    segments = []
    for opts in options:
        words = (20 + len(opts)) // 4 << 12
        for flags, data in ((2, b""), (0x10, b"abcdefgh"), (0x10, b"ab")):
            fixed = struct.pack(">IIHHHH", 1, 0, words | flags, 4096, 0, 0)
            segments += [(fixed + opts + data, cut) for cut in range(21 + len(opts) + len(data))]
    for port, (rest, cut) in enumerate(segments, 47001):
        yield 6, struct.pack(">HH", port, 60000) + rest, cut
    datagrams = [
        (port, text[:size], cut)
        for port in (123, 1900)
        for size in (1, 4, 8, 20, 48, 60)
        for text in (
            bytes(size),
            b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: x\r\n\r\n",
        )
        for cut in range(9 + size)
    ]
    for source, (port, data, cut) in enumerate(datagrams, 20000):
        yield 17, struct.pack(">HHHH", source, port, 8 + len(data), 1) + data, cut


def cut_transports():
    """The same frames are short, and missing in the statistics (#1345)."""
    for v6 in (False, True):
        frames, quotes = [], 48 if v6 else 28
        for second, (protocol, body, cut) in enumerate(transports(), 1):
            frame = error(v6, 1, 2, packet(v6, 2, 1, protocol, body))
            frames.append((second, frame, len(frame) - len(body) + cut))
        assert all(cut >= quotes for _, _, cut in frames)
        data = capture(frames)
        for what in (
            ["-Tfields", "-eframe.number", "-Y_ws.short"],
            ["-Tfields", "-eframe.number", "-Y_ws.malformed"],
            ["-q", "-zio,stat,1"],
            ["-q", "-zio,phs"],
        ):
            args = ["-n", "-r", "-", *what]
            want = subprocess.check_output(["tshark", *args], input=data)
            got = subprocess.check_output([CLI, *args], input=data, env=tshark_table.our_env())
            if want != got:
                raise SystemExit(f"cut transport headers differ: IPv6 {v6}, {what}")
        print(f"Cut TCP and UDP in {len(frames)} errors over IPv{6 if v6 else 4}")


def udp_headers(v6):
    """Quoted UDP headers with every kind of length and checksum: complete ones in packets whose
    own length is right, too large or too small, cut ones, and those in fragments."""

    def quote(body, claim, fragment=None):
        content = body
        if v6 and fragment is not None:
            content = struct.pack(">BBHI", 17, 0, fragment, 77) + body
        inner = bytearray(packet(v6, 2, 1, 44 if v6 and fragment is not None else 17, content))
        if v6:
            struct.pack_into(">H", inner, 4, len(content) + claim)
        else:
            struct.pack_into(">H", inner, 2, len(inner) + claim)
            struct.pack_into(">H", inner, 6, fragment or 0)
        return bytes(inner)

    for size in (0, 1, 7, 8, 9, 12, 16, 20, 21, 100, 65535):
        for checksum in (0, 0x1234):
            for data in (0, 4, 12):
                for port in (53, 60000):
                    ports = struct.pack(">HHHH", 61234, port, size, checksum)
                    for claim in (0, 40, -2):
                        yield quote(ports + bytes(range(1, data + 1)), claim)
        for cut in range(8):
            yield quote(struct.pack(">HHHH", 61234, 60000, size, 0)[:cut], 20 - cut)
        # The first fragment: whole (it shows as data), and with an end that the quote lacks.
        for claim in (0, 40):
            yield quote(struct.pack(">HHHH", 61234, 60000, size, 0), claim, 1 if v6 else 0x2000)


def quoted_datagrams():
    """The UDP fields and the marks of the frames (#869)."""
    names = ("srcport", "length", "checksum", "checksum.status", "stream", "payload")
    for inner in (False, True):
        quotes = list(udp_headers(inner))
        data = capture(
            (second, error(outer, 1, 2, body, 3 if not outer else 1), None)
            for second, (outer, body) in enumerate((o, q) for o in (False, True) for q in quotes)
        )
        for what in (
            [word for name in names for word in ("-e", f"udp.{name}")],
            ["-Y_ws.short"],
            ["-Y_ws.malformed"],
        ):
            args = ["-n", "-r", "-", "-Tfields", "-eframe.number", *what]
            want = subprocess.check_output(["tshark", *args], input=data)
            got = subprocess.check_output([CLI, *args], input=data, env=tshark_table.our_env())
            if want != got:
                raise SystemExit(f"quoted UDP headers differ: IPv6 {inner}, {what}")
        print(f"UDP headers in {2 * len(quotes)} quoted IPv{6 if inner else 4} packets")


def check():
    hierarchy()
    conversations()
    cut_transports()
    quoted_datagrams()
    data = bytearray(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for second, (quoted, count) in enumerate(samples(), 1):
        outer = bytes(12) + b"\x86\xdd" + header(8 + len(quoted), 58) + b"\x02" + bytes(7)
        data.extend(struct.pack("<IIII", second, 0, len(outer) + count, len(outer) + len(quoted)))
        data.extend(outer + quoted[:count])
    args = ["-n", "-q", "-r", "-", "-z", "io,stat,1"]
    expected = subprocess.check_output(["tshark", *args], input=data)
    actual = subprocess.check_output([CLI, *args], input=data, env=tshark_table.our_env())
    if actual != expected:
        raise SystemExit("partial ICMPv6 quote counts differ")
    print(f"Exact io,stat on partial quote cases with {tshark_table.version()}")


if __name__ == "__main__":
    check()
