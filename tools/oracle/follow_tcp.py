#!/usr/bin/env python3
"""Byte comparisons for `-z follow,tcp` (#46): hand-made streams plus every TCP stream of the
repository captures, in the ascii, hex, raw and yaml forms.

The hand-made cases cover what the follow code does with retransmissions, overlaps, segments out of
order, holes that the other side acknowledges (the `[N bytes missing in capture file]` note) and
holes that nobody acknowledges, frames cut by the snapshot length, SYN data, RST data, keep-alives,
sequence numbers that wrap and streams without a handshake. The observations behind them are in
docs/tshark-behaviour.md ("Follow TCP stream").

  follow_tcp.py [--max-streams N]
"""

import argparse
import concurrent.futures
import os
import struct
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, os.path.dirname(__file__))
import tshark_table

ROOT = Path(__file__).resolve().parents[2]
CLI = os.getenv("OXISHARK", str(ROOT / "target/release/oxishark"))
HEADER = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
FLAGS = {"F": 1, "S": 2, "R": 4, "P": 8, "A": 16}
MODES = ("ascii", "hex", "raw", "yaml")
CAPTURES = sorted(
    p
    for pattern in ("corpus/**/*.pcap", "corpus/**/*.pcapng", "web/examples/*.pcap")
    for p in ROOT.glob(pattern)
)


class Conv:
    """One TCP conversation between 10.0.0.c:cp and 10.0.0.s:sp (or ::c and ::s)."""

    def __init__(self, c=1, s=2, cp=40000, sp=80, ciss=1000, siss=5000, v6=False):
        self.c, self.s, self.cp, self.sp, self.v6 = c, s, cp, sp, v6
        self.iss = {True: ciss, False: siss}
        self.nxt = dict(self.iss)
        self.frames = []
        self.t = 0

    def raw(self, client, seq, flags, data=b"", ack=None, cut=0):
        a, b = (self.c, self.s) if client else (self.s, self.c)
        pa, pb = (self.cp, self.sp) if client else (self.sp, self.cp)
        ack = self.nxt[not client] if ack is None else ack
        bits = sum(FLAGS[f] for f in flags)
        tcp = struct.pack(
            ">HHIIBBHHH", pa, pb, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, 0x50, bits, 8192, 0, 0
        )
        tcp += data
        if self.v6:
            ip = bytes.fromhex("86dd60000000") + struct.pack(
                ">HBBQQQQ", len(tcp), 6, 64, 0, a, 0, b
            )
        else:
            ip = bytes.fromhex("08004500") + struct.pack(">H4xBB2x", 20 + len(tcp), 64, 6)
            ip += bytes([10, 0, 0, a, 10, 0, 0, b])
        frame = bytes(12) + ip + tcp
        self.t += 1000
        size = len(frame) - cut
        self.frames.append(
            struct.pack("<IIII", 1 + self.t // 10**6, self.t % 10**6, size, len(frame))
            + frame[:size]
        )

    def handshake(self):
        self.raw(True, self.nxt[True], "S", ack=0)
        self.nxt[True] += 1
        self.raw(False, self.nxt[False], "SA")
        self.nxt[False] += 1
        self.raw(True, self.nxt[True], "A")
        return self

    def send(self, client, data, flags="PA", at=None, cut=0):
        """Data at the next sequence number, or at offset `at` of the direction's data."""
        seq = self.nxt[client] if at is None else self.iss[client] + 1 + at
        self.raw(client, seq, flags, data, cut=cut)
        end = seq + len(data) + (1 if set(flags) & {"F", "S"} else 0)
        if (end - self.nxt[client]) & 0xFFFFFFFF < 0x80000000:
            self.nxt[client] = end
        return self

    def ack(self, upto, flags="A"):
        """The server acknowledges the client's data up to offset `upto`."""
        self.raw(False, self.nxt[False], flags, ack=self.iss[True] + 1 + upto)
        return self

    def pcap(self):
        return HEADER + b"".join(self.frames)


def hole():
    """Client data at 0, then at 8 and 16: holes at 4 and 12."""
    c = Conv().handshake()
    return c.send(True, b"AAAA").send(True, b"CCCC", at=8).send(True, b"EEEE", at=16)


def cases():
    yield "basic", Conv().handshake().send(True, b"hello").send(False, b"world").send(True, b"x")
    yield "server first", Conv().handshake().send(False, b"220 ready\r\n").send(True, b"HELO\r\n")
    yield "no handshake", Conv().send(True, b"mid1").send(False, b"resp").send(True, b"mid2")
    yield "no handshake, server first", Conv().send(False, b"first").send(True, b"req")
    yield "empty", Conv().handshake()
    c = Conv()
    c.raw(False, 5001, "A", ack=1001)
    yield "empty first packet", c.send(True, b"req").send(False, b"resp")
    c = Conv()
    c.raw(True, 1000, "S", b"syndata", ack=0)
    c.nxt[True] = 1008
    c.raw(False, 5000, "SA")
    c.nxt[False] = 5001
    yield "SYN data", c.send(True, b"more")
    yield "out of order", Conv().handshake().send(True, b"BBBB", at=4).send(True, b"AAAA", at=0)
    c = Conv().handshake().send(True, b"CCCC", at=8).send(True, b"BBBB", at=4)
    yield "late start", c.send(False, b"r").send(True, b"AAAA", at=0)
    c = Conv().handshake().send(True, b"AAAA").send(True, b"AAAA", at=0)
    yield "retransmission", c.send(True, b"BBBB")
    c = Conv().handshake().send(True, b"AAAA").send(True, b"AABBBB", at=2)
    yield "overlap", c.send(True, b"CC")
    yield "overlap, other bytes", Conv().handshake().send(True, b"AAAA").send(True, b"xxBBBB", at=2)
    c = Conv().handshake().send(True, b"AAAA")
    c.raw(True, c.nxt[True] - 1, "A", b"\x00")
    yield "keep-alive", c.send(True, b"BBBB")
    yield "cut", Conv().handshake().send(True, b"AAAAAAAA", cut=3).send(True, b"BBBB")
    c = Conv().handshake().send(True, b"AAAA").send(True, b"CCCCCC", at=8, cut=2)
    yield "cut, waiting", c.send(True, b"BBBB", at=4).send(True, b"DDDD", at=14)
    yield "RST data", Conv().handshake().send(True, b"AAAA").send(True, b"RRRR", flags="RA")
    c = Conv().handshake().send(True, b"last", flags="FPA")
    yield "FIN data", c.send(False, b"bye", flags="FPA")
    c = Conv(ciss=0xFFFFFFFA).handshake()
    yield "wrap", c.send(True, b"0123456789").send(True, b"abc")
    yield "hole never acknowledged", hole()
    yield "hole, data back", hole().send(False, b"resp")
    for upto in (5, 8, 9, 12, 13, 17, 20, 30):
        yield f"hole, ack {upto}", hole().ack(upto).send(True, b"ZZ", at=upto)
    yield "hole, filled late", hole().ack(12).send(True, b"BBBB", at=4).send(True, b"DDDD", at=12)
    yield "hole filled", hole().send(True, b"BBBB", at=4).send(True, b"DDDD", at=12)
    yield "hole, overlapping fill", hole().send(True, b"bbbbCC", at=4)
    yield "hole, covering fill", hole().send(True, b"bbbbCCCCDDDD", at=4)
    yield "hole, part filled", hole().send(True, b"bb", at=4).send(True, b"bb", at=6)
    for flags in ("", "P", "F", "R", "RA", "FA"):
        yield f"hole, flags {flags or 'none'}", hole().ack(2, flags)
    for raw in (9, 10, 0x7FFFFFFF, 0x80000005, 0xFFFFFFF0):
        c = hole()
        c.raw(False, c.nxt[False], "", ack=raw)
        yield f"hole, raw ack {raw:#x}", c
    c = Conv().handshake().send(True, b"AAAA").send(True, b"EEEE", at=16)
    yield "waiting order", c.send(True, b"CCCC", at=8).ack(17)
    c = Conv().handshake().send(True, b"AAAA").send(True, b"dddd", at=10)
    yield "waiting overlap", c.send(True, b"CCCC", at=8).ack(9)
    c = Conv().handshake().send(True, b"AAAA").send(True, b"CCCC", at=8).send(True, b"CCCC", at=8)
    yield "waiting twice", c.send(True, b"BBBB", at=4)
    c = Conv()
    c.raw(True, 1005, "PA", b"BBBB", ack=5001)
    c.raw(True, 1001, "PA", b"AAAA", ack=5001)
    yield "first segment out of order", c.ack(8)
    c = Conv()
    c.raw(True, 1001, "A", ack=5001)
    c.raw(True, 1005, "PA", b"XXXX", ack=5001)
    yield "empty first, then a hole", c.ack(8)
    c = Conv(v6=True).handshake()
    yield "IPv6", c.send(True, b"six").send(False, b"ok")
    c = Conv().handshake().send(True, bytes(range(256)) * 3).send(False, bytes(range(255, -1, -1)))
    yield "binary", c
    c = Conv().handshake()
    for n in range(1, 18):
        c.send(True, b"a" * (n - 1) + b" ")
        c.send(False, b"a" * max(n - 2, 0) + b"  ")
    yield "trailing spaces", c


def fragments(src, dst, ports, seq, ack, data, split, ident, only=None, cut=0, wire=False):
    """A TCP segment carried in two IPv4 fragments (only one of them with `only`), each frame cut
    by `cut` bytes (also on the wire with `wire`: the frame is shorter than its IP header says)."""
    tcp = struct.pack(">HHIIBBHHH", *ports, seq, ack, 0x50, 0x18, 8192, 0, 0) + data
    out = []
    for i, (offset, body, more) in enumerate(
        [(0, tcp[:split], True), (split // 8, tcp[split:], False)]
    ):
        if only not in (None, i):
            continue
        word = (0x2000 if more else 0) | offset
        ip = bytes.fromhex("08004500") + struct.pack(">HHHBB2x", 20 + len(body), ident, word, 64, 6)
        frame = bytes(12) + ip + bytes([10, 0, 0, src, 10, 0, 0, dst]) + body
        size = len(frame) - cut
        orig = size if wire else len(frame)
        out.append(struct.pack("<IIII", 1, 500000 + i, size, orig) + frame[:size])
    return out


def fragment_cases():
    """(name, capture, tshark preferences): fragmented TCP, which tshark reassembles by default."""
    c = Conv().handshake().send(True, b"AAAA")
    c.frames += fragments(1, 2, (40000, 80), 1005, 5001, b"B" * 40, 24, 77)
    complete = c.send(True, b"CCCC", at=44).pcap()
    c = Conv().handshake().send(True, b"AAAA")
    c.frames += fragments(1, 2, (40000, 80), 1005, 5001, b"B" * 40, 24, 77, only=0)
    first = c.send(True, b"CCCC", at=44).pcap()
    lone = fragments(5, 6, (1234, 4321), 100, 0, b"X" * 40, 24, 9, only=0)
    second = Conv(c=7, s=8).handshake().send(True, b"second")
    new_stream = HEADER + b"".join(lone + second.frames)
    # A first piece cut by the snapshot length is not reassembled: TCP takes it as it is.
    cut = fragments(5, 6, (1234, 4321), 100, 0, b"X" * 40, 24, 9, only=0, cut=4)
    cut_stream = HEADER + b"".join(cut + second.frames)
    short = fragments(5, 6, (1234, 4321), 100, 0, b"X" * 40, 24, 9, only=0, cut=4, wire=True)
    short_stream = HEADER + b"".join(short + second.frames)
    off = ("-o", "ip.defragment:FALSE")
    # A complete datagram with ip.defragment on is not reassembled yet (#715).
    yield "fragments, complete, defragment off", complete, off
    for prefs in ((), off):
        yield f"fragments, first piece only {prefs}", first, prefs
        yield f"fragments, lone first piece {prefs}", new_stream, prefs
        yield f"fragments, lone first piece cut short {prefs}", cut_stream, prefs
        yield (
            f"fragments, lone first piece shorter than its header says {prefs}",
            short_stream,
            prefs,
        )


def two_streams():
    a = Conv().handshake().send(True, b"one")
    b = Conv(c=3, s=4, cp=40001).handshake().send(True, b"two").send(False, b"back")
    frames = [f for pair in zip(a.frames, b.frames, strict=False) for f in pair] + b.frames[
        len(a.frames) :
    ]
    return HEADER + b"".join(frames)


def compare(data, spec, env, prefs=()):
    args = ["-n", "-q", "-r", "-", *prefs, "-z", f"follow,tcp,{spec}"]
    ref = subprocess.run(["tshark", *args], input=data, capture_output=True, check=False)
    got = subprocess.run([CLI, *args], input=data, capture_output=True, check=False, env=env)
    return (ref.returncode, ref.stdout) == (got.returncode, got.stdout), ref, got


def streams(data):
    out = subprocess.run(
        ["tshark", "-n", "-r", "-", "-T", "fields", "-e", "tcp.stream", "-Y", "tcp"],
        input=data,
        capture_output=True,
        check=False,
    ).stdout.decode()
    return sorted({int(x) for x in out.split() if x.isdigit()})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--max-streams", type=int, default=12)
    opts = parser.parse_args()
    env = tshark_table.our_env()
    jobs = []
    for name, conv in cases():
        data = conv.pcap()
        jobs += [(name, data, f"{mode},0") for mode in MODES]
    for name, data, prefs in fragment_cases():
        jobs += [(name, data, f"{mode},0", prefs) for mode in ("ascii", "yaml")]
    data = two_streams()
    for spec in (
        "ascii,1",
        "hex,1",
        "yaml,1",
        "ascii,7",
        "yaml,7",
        "raw,10.0.0.4:80,10.0.0.3:40001",
        "ascii,10.0.0.1:40000,10.0.0.2:80",
        "ascii,10.0.0.1:40000,10.0.0.2:81",
        "utf8,0",
        "raw,x",
        "raw,1x",
        "raw,0,0",
    ):
        jobs.append(("two streams", data, spec))
    data = Conv(v6=True).handshake().send(True, b"six").send(False, b"ok").pcap()
    jobs.append(("IPv6 pair", data, "hex,[::2]:80,[::1]:40000"))
    data = hole().ack(12).send(False, b"back").send(True, b"ZZ", at=12).pcap()
    for chunks in ("1", "2", "2-3", "3-9", "5"):
        jobs += [("chunks", data, f"{mode},0,{chunks}") for mode in MODES]
    for path in CAPTURES:
        data = path.read_bytes()
        found = streams(data)
        label = str(path.relative_to(ROOT))
        for n in found[: opts.max_streams]:
            jobs += [(label, data, f"{mode},{n}") for mode in MODES]
        if found:
            jobs.append((label, data, f"ascii,{found[-1] + 1}"))
    failures = []
    with concurrent.futures.ThreadPoolExecutor(os.cpu_count() or 4) as pool:
        results = pool.map(lambda job: (job, compare(job[1], job[2], env, *job[3:])), jobs)
        for (label, _, spec, *prefs), (same, ref, got) in results:
            if not same:
                shown = " ".join(p for group in prefs for p in group)
                failures.append((f"{label}: {spec} {shown}", ref.stdout, got.stdout))
    if failures:
        for label, ref, got in failures[:5]:
            print(f"{label}\n  tshark {ref[:300]!r}\n  ours   {got[:300]!r}")
        print("\n".join(label for label, _, _ in failures))
        raise SystemExit(f"TCP follow: {len(failures)} of {len(jobs)} outputs differ")
    print(f"TCP follow: {len(jobs)} exact outputs")


if __name__ == "__main__":
    main()
