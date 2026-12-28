"""Compare the echo pairing fields (`icmp.resp_to`, `icmp.resptime`, and the `icmpv6` pair).

The captures of `icmp_srt.py` (matching rules: identifier, sequence, adjusted checksum, endpoints)
are read through `-T fields`, `-T json` and `-T ek`, with and without a display filter on the
field, and a seeded sweep of 2 x 3000 reply delays checks how the double is printed (fifteen
significant digits, an exponent below 1e-4).
"""

import os
import random
import socket
import struct
import subprocess
import tempfile
from pathlib import Path

import tshark_table
from icmp_srt import HEADER, packet, sample
from scapy.all import (
    ICMP,
    IP,
    Ether,
    ICMPv6EchoReply,
    ICMPv6EchoRequest,
    IPv6,
    IPv6ExtHdrDestOpt,
    IPv6ExtHdrHopByHop,
    fragment,
    fragment6,
    raw,
)

M1, M2 = "02:00:00:00:00:01", "02:00:00:00:00:02"
ROOT = Path(__file__).resolve().parents[2]
CLI = os.getenv("OXISHARK", ROOT / "target/release/oxishark")


def run(exe, args, data):
    return subprocess.run(
        [exe, "-nr", "-", *args],
        check=False,
        input=data,
        capture_output=True,
        env=tshark_table.our_env(),
    ).stdout


def expect(name, args, data):
    want, got = run("tshark", args, data), run(CLI, args, data)
    if want != got:
        raise SystemExit(f"{name} {args}: expected {want[:200]!r}, got {got[:200]!r}")


def stamped(v6, sec, nsec, reply, seq):
    frame = packet(v6, 0, seq, 42, 0, reply)
    struct.pack_into("<II", frame, 0, sec, nsec)
    return bytes(frame)


def sweep(v6):
    rng = random.Random(7 + v6)
    frames = []
    for seq in range(1, 3001):
        base = rng.choice([10, 10**9, 2 * 10**9])
        kind = rng.random()
        if kind < 0.3:
            delta = rng.randint(-(10**6), 10**6)
        elif kind < 0.6:
            delta = rng.randint(-(10**10), 10**10)
        elif kind < 0.9:
            delta = int(rng.random() * 10 ** rng.randint(1, 18)) * rng.choice([1, -1])
        else:
            delta = rng.choice([1, -1, 10**6, 5 * 10**5, 999999999, 10**9, -(10**9)])
        t = max(0, min(base * 10**9 + delta, 4294967295 * 10**9 + 999999999))
        frames.append(stamped(v6, base, 0, False, seq))
        frames.append(stamped(v6, t // 10**9, t % 10**9, True, seq))
    return HEADER + b"".join(frames)


def fragments(v6):
    """Echo pairs in which the request, the reply or both arrive in IP fragments (issue #775)."""

    body = bytes(range(256)) * 6

    def message(reply, seq):
        if v6:
            kind = ICMPv6EchoReply if reply else ICMPv6EchoRequest
            return kind(id=7, seq=seq, data=body)
        return ICMP(type=0 if reply else 8, id=7, seq=seq) / body

    def pieces(reply, seq, whole, t, ext=None):
        a, b = ("10.0.0.9", "10.0.0.5") if reply else ("10.0.0.5", "10.0.0.9")
        if v6:
            a, b = ("fe80::9", "fe80::5") if reply else ("fe80::5", "fe80::9")
            packet = IPv6(src=a, dst=b) / (ext or b"") / message(reply, seq)
            parts = [packet] if whole else fragment6(packet, 600)
        else:
            packet = IP(src=a, dst=b, id=seq + 10 * reply) / message(reply, seq)
            parts = [packet] if whole else fragment(packet, 600)
        out = []
        for part in parts:
            frame = raw(Ether() / part)
            out.append(struct.pack("<IIII", 1, t, len(frame), len(frame)) + frame)
        return out

    def build(cases):
        return b"".join(b"".join(pieces(*case)) for case in cases)

    yield "reply fragmented", build([(False, 1, True, 0), (True, 1, False, 1000)])
    yield "request fragmented", build([(False, 1, False, 0), (True, 1, True, 1000)])
    yield "both fragmented", build([(False, 1, False, 0), (True, 1, False, 1000)])
    yield (
        "two pairs",
        build(
            [(False, 1, False, 0), (False, 2, True, 1), (True, 2, False, 5), (True, 1, False, 9)]
        ),
    )
    if v6:
        # An extension header at the start of the fragmentable part (#1006).
        for label, ext in (("destination", IPv6ExtHdrDestOpt), ("hop-by-hop", IPv6ExtHdrHopByHop)):
            yield (
                f"{label} options",
                b"".join(
                    b"".join(pieces(*case, ext=ext()))
                    for case in [(False, 1, False, 0), (True, 1, False, 1000)]
                ),
            )
    swapped = [pieces(True, 1, False, 1000), pieces(False, 1, False, 0)]
    yield "reply first", b"".join(b"".join(group) for group in swapped)


def v6_cases():
    """ICMPv6 echo pairs with extension headers in the fragmentable part (#1006): routing headers
    (types 0, 2 and 4, with and without segments left), chained headers, and fragments that are
    lost, repeated, overlapping or quoted in an error. Built from raw bytes."""
    a, b, c = "fe80::5", "fe80::9", "fe80::77"

    def pack(text):
        return socket.inet_pton(socket.AF_INET6, text)

    def echo(src, dst, reply, seq, final=None):
        data = bytes((i * 7 + seq) & 0xFF for i in range(900))
        msg = bytes([129 if reply else 128, 0, 0, 0]) + struct.pack(">HH", 7, seq) + data
        pseudo = pack(src) + pack(final or dst) + struct.pack(">IxxxB", len(msg), 58) + msg
        total = sum(struct.unpack(f">{len(pseudo) // 2}H", pseudo))
        while total >> 16:
            total = (total & 0xFFFF) + (total >> 16)
        return msg[:2] + struct.pack(">H", ~total & 0xFFFF) + msg[4:]

    def header(nxt, body):
        body = bytes(body)
        size = 8
        while 2 + len(body) > size:
            size += 8
        pad = size - 2 - len(body)
        body += (bytes([1, pad - 2]) + bytes(pad - 2)) if pad >= 2 else bytes(pad)
        return bytes([nxt, size // 8 - 1]) + body

    def routing(nxt, kind, left):
        return header(nxt, bytes([kind, left]) + bytes(4) + pack(c))

    def frame(src, dst, nxt, payload):
        ip = struct.pack(">IHBB", 0x60000000, len(payload), nxt, 64) + pack(src) + pack(dst)
        return bytes(12) + b"\x86\xdd" + ip + payload

    def record(data, t):
        return struct.pack("<IIII", 1, t, len(data), len(data)) + data

    def fragments(src, dst, nxt, payload, ident, size=400, order=None, drop=(), dup=(), t=0):
        parts = []
        for off in range(0, len(payload), size):
            more = off + size < len(payload)
            head = struct.pack(">BBHI", nxt, 0, (off // 8) << 3 | more, ident)
            parts.append(frame(src, dst, 44, head + payload[off : off + size]))
        order = [i for i in order or range(len(parts)) if i not in drop]
        for i in dup:
            order.insert(order.index(i) + 1, i)
        return [record(parts[i], t + n) for n, i in enumerate(order)]

    for kind in (0, 2, 4):
        for left in (1, 0):
            for sender in (c, b):
                final = c if left else b
                request = fragments(
                    a, b, 43, routing(58, kind, left) + echo(a, b, False, 1, final), 5
                )
                reply = fragments(
                    sender, a, 60, header(58, b"") + echo(sender, a, True, 1), 6, t=100
                )
                yield f"routing {kind} left {left} reply from {sender}", b"".join(request + reply)
    chain = header(43, b"") + routing(58, 0, 0)
    request = fragments(a, b, 60, chain + echo(a, b, False, 1), 7)
    reply = fragments(b, a, 0, header(60, b"") + echo(b, a, True, 1), 8, t=100)
    yield "chained headers", b"".join(request + reply)
    plain = header(58, b"") + echo(a, b, False, 1)
    answer = fragments(b, a, 60, header(58, b"") + echo(b, a, True, 1), 9, t=100)
    for name, kw in (
        ("lost fragment", {"drop": (1,)}),
        ("repeated fragment", {"dup": (1,)}),
        ("reordered fragments", {"order": (2, 0, 1)}),
    ):
        yield name, b"".join(fragments(a, b, 60, plain, 10, **kw) + answer)
    # A fragment that overlaps the next one, and an error that quotes the first fragment.
    part = fragments(a, b, 60, plain, 11, size=400)
    first = part[0][16:]
    overlap = fragments(a, b, 60, plain, 12, size=400, t=50)
    yield "overlapping fragments", b"".join(part + overlap[:1] + overlap[1:] + answer)
    error = bytes([1, 3, 0, 0]) + bytes(4) + first[14:]
    pseudo = pack(b) + pack(a) + struct.pack(">IxxxB", len(error), 58) + error
    total = sum(struct.unpack(f">{len(pseudo) // 2}H", pseudo))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    error = error[:2] + struct.pack(">H", ~total & 0xFFFF) + error[4:]
    yield "quoted fragment", b"".join(part[:2] + [record(frame(b, a, 58, error), 200)])


GROUPS4 = [
    "224.0.0.1",
    "224.0.0.251",
    "225.1.1.1",
    "239.255.255.250",
    "239.255.255.255",
    "223.255.255.255",
    "240.0.0.0",
    "240.0.0.1",
    "255.255.255.255",
    "10.0.0.255",
    "10.255.255.255",
    "169.254.255.255",
    "0.0.0.0",
    "127.0.0.1",
]
GROUPS6 = ["ff02::1", "ff05::2", "ff0e::1", "ff02::1:ff00:1", "ff00::1", "fe80::1", "::1", "::"]


def group_cases(v6):
    """Echo requests to multicast, broadcast and other special destinations, alone and answered.

    Multicast (IPv4 224.0.0.0/4, IPv6 ff00::/8) and the limited broadcast address never get
    `no_resp` from tshark; the neighbours of those ranges do."""
    src, other = ("fe80::5", "fe80::9") if v6 else ("10.0.0.5", "10.0.0.9")
    for dst in GROUPS6 if v6 else GROUPS4:
        for answered in (False, True):
            frames = []
            for seq in (1, 2):
                ip = (IPv6 if v6 else IP)(src=src, dst=dst)
                msg = (ICMPv6EchoRequest if v6 else ICMP)(id=7, seq=seq)
                frames.append(bytes(Ether(src=M1, dst=M2) / ip / msg))
                if answered and seq == 1:
                    ip = (IPv6 if v6 else IP)(src=other, dst=src)
                    msg = ICMPv6EchoReply(id=7, seq=seq) if v6 else ICMP(type=0, id=7, seq=seq)
                    frames.append(bytes(Ether(src=M2, dst=M1) / ip / msg))
            data = b"".join(
                struct.pack("<IIII", 1, n * 1000, len(f), len(f)) + f
                for n, f in enumerate(frames, 1)
            )
            yield f"to {dst}{' answered' if answered else ''}", data


def run_file(exe, args, path):
    """Rows of a run over a file (`-2` cannot read the standard input)."""
    return subprocess.run(
        [exe, "-n", "-r", path, *args],
        check=False,
        capture_output=True,
        env=tshark_table.our_env(),
    ).stdout


def two_pass():
    """`icmp.resp_in` and `icmp.no_resp` need `-2`: the first pass pairs requests and replies."""
    count = 0
    with tempfile.TemporaryDirectory() as folder:
        path = os.path.join(folder, "case.pcap")
        for v6 in (False, True):
            proto = "icmpv6" if v6 else "icmp"
            fields = [
                "frame.number",
                f"{proto}.resp_in",
                f"{proto}.no_resp",
                f"{proto}.resp_to",
                f"{proto}.resptime",
            ]
            selected = [arg for name in fields for arg in ("-e", name)]
            cases = [(f"sample {name}", HEADER + b"".join(p)) for name, p in sample(v6)]
            cases += [(f"fragments {name}", HEADER + p) for name, p in fragments(v6)]
            cases += [(name, HEADER + p) for name, p in group_cases(v6)]
            if v6:
                cases += [(f"ipv6 {name}", HEADER + p) for name, p in v6_cases()]
            for name, data in cases:
                with open(path, "wb") as handle:
                    handle.write(data)
                modes = [
                    ["-2", "-Tfields", *selected],
                    ["-2", "-Tfields", *selected, "-Y", f"{proto}.resp_in"],
                    ["-2", "-Tfields", *selected, "-Y", f"{proto}.no_resp"],
                    ["-2", "-Tfields", *selected, "-Y", f"{proto}.resp_in == 2"],
                    ["-2", "-T", "json", *selected],
                    ["-2", "-T", "ek", *selected],
                ]
                for mode in modes:
                    want, got = run_file("tshark", mode, path), run_file(CLI, mode, path)
                    if want != got:
                        raise SystemExit(
                            f"two passes {name} {mode}: expected {want[:300]!r}, got {got[:300]!r}"
                        )
                count += 1
    return count


def check():
    count = two_pass()
    selected = [
        arg
        for name in (
            "frame.number",
            "icmpv6.type",
            "icmpv6.checksum.status",
            "icmpv6.resp_to",
            "icmpv6.resptime",
        )
        for arg in ("-e", name)
    ]
    for name, packets in v6_cases():
        expect(f"ipv6 {name}", ["-Tfields", *selected], HEADER + packets)
        count += 1
    for v6 in (False, True):
        proto = "icmpv6" if v6 else "icmp"
        selected = [
            arg
            for name in ("frame.number", f"{proto}.resp_to", f"{proto}.resptime")
            for arg in ("-e", name)
        ]
        for name, packets in fragments(v6):
            data = HEADER + packets
            expect(f"fragments {name}", ["-Tfields", *selected], data)
            expect(f"fragments {name}", ["-Tfields", *selected, "-Y", f"{proto}.resp_to"], data)
            count += 1
    for v6 in (False, True):
        proto = "icmpv6" if v6 else "icmp"
        seq = "icmpv6.echo.sequence_number" if v6 else "icmp.seq"
        fields = ["frame.number", f"{proto}.resp_to", f"{proto}.resptime", seq]
        selected = [arg for name in fields for arg in ("-e", name)]
        for name, packets in sample(v6):
            data = HEADER + b"".join(packets)
            for tail in ([], ["-Y", f"{proto}.resp_to"], ["-Y", f"{proto}.resp_to == 1"]):
                expect(name, ["-Tfields", *selected, *tail], data)
            for fmt in ("json", "ek"):
                expect(name, ["-T", fmt, *selected], data)
            count += 1
        expect("sweep", ["-Tfields", *selected], sweep(v6))
    version = tshark_table.our_env()["OXISHARK_COMPAT"]
    print(f"ICMP pairs: {count} captures (two passes included) and 2 delay sweeps on {version}")


if __name__ == "__main__":
    check()
