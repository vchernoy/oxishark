"""TLS records over segments that are lost, late, repeated or cut anywhere (#819, #820, #823).

Generated conversations (fixed seeds) on port 443 and on 9443, where only the heuristic finds TLS:
records, bytes that are no record and text, cut into segments of 1 to 200 bytes, then with segments
dropped, moved, repeated or sent again with other limits. Compared frame by frame with tshark:
which frames are `tls`, the records read, and the segments listed for a reassembled record.

    tls_segments.py            the gate of `make oracle`
    tls_segments.py --show N   print N conversations that differ, frame by frame
"""

import argparse
import os
import random
import struct
import subprocess
from pathlib import Path

import tshark_table

ROOT = Path(__file__).resolve().parents[2]
CLI = os.getenv("OXISHARK", ROOT / "target/release/oxishark")
CONVERSATIONS = 300
CLIENT, SERVER = bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2])
START = (0x01020304, 1000)  # the first data byte of the client and of the server
SYN, PSH_ACK, ACK = 0x02, 0x18, 0x10
NO_REASSEMBLY = ["-o", "tcp.desegment_tcp_streams:FALSE"]
FIELDS = [
    "frame.number",
    "tcp.seq",
    "tcp.len",
    "tcp.segment",
    "tcp.reassembled.length",
    "tls.record.length",
    "tls.record.content_type",
]


def record(size, fill=0xAA, content_type=23):
    return struct.pack(">BHH", content_type, 0x0303, size) + bytes([fill]) * size


def segment(ports, from_client, seq, ack, flags, data=b""):
    ends = [(CLIENT, ports[0]), (SERVER, ports[1])]
    (src, sport), (dst, dport) = ends if from_client else ends[::-1]
    tcp = struct.pack(">HHIIBBHHH", sport, dport, seq, ack, 0x50, flags, 0xFFFF, 0, 0)
    head = struct.pack(">BBHHHBBH", 0x45, 0, 40 + len(data), 1, 0, 64, 6, 0)
    return head + src + dst + tcp + data


def stream(rng, port, garbage):
    out = record(rng.randrange(1, 60)) if port != 443 or rng.random() < 0.8 else b""
    for _ in range(rng.randrange(1, 6)):
        kind = rng.random()
        if kind < 0.8 or not garbage:
            data = record(rng.choice([1, 2, 3, 10, 40, 100, 150]), rng.choice([0xAA, 1, 0x61]))
            out += rng.choice([data] * 5 + [record(1, 1, 20), record(2, 1, 21)])
        elif kind < 0.9:
            # (no first byte of 0x80 and more: an SSL 2 header, #796)
            first = rng.choice([1, 2, 0x30, 0x1F, 0x17, 0x16])
            out += bytes([first, *(rng.randrange(256) for _ in range(rng.randrange(40)))])
        else:
            out += b"some text "[: rng.randrange(1, 10)]
    return out


def cut(rng, size):
    at, out = 0, []
    while at < size:
        step = min(rng.choice([1, 2, 3, 5, 8, 20, 40, 60, 100, 200]), size - at)
        out.append((at, at + step))
        at += step
    return out


def damage(rng, sent, sizes):
    for _ in range(rng.choice([0, 1, 1, 2, 3])):
        if not sent:
            return
        k = rng.randrange(len(sent))
        kind = rng.random()
        if kind < 0.35:
            sent.pop(k)
        elif kind < 0.65:
            moved = sent.pop(k)
            sent.insert(k + rng.randrange(1, 4), moved)
        elif kind < 0.9:
            sent.insert(k + rng.randrange(1, 5), sent[k])
        else:
            side, (a, b) = sent[k]
            again = max(0, a - rng.randrange(30)), min(sizes[side], b + rng.randrange(60))
            sent.insert(k + rng.randrange(1, 4), (side, again))


def conversation(rng, number, mode):
    port = rng.choice([443, 443, 9443])
    ports = (50000 + number, port)
    data = [stream(rng, port, mode != "clean") for _ in range(2)]
    if rng.random() < 0.5:
        data[1] = b""
    waiting = [[(side, piece) for piece in cut(rng, len(data[side]))] for side in (0, 1)]
    sent = []
    while any(waiting):
        side = int(bool(waiting[1]) and (not waiting[0] or rng.random() < 0.4))
        sent.append(waiting[side].pop(0))
    if mode != "in order":
        damage(rng, sent, [len(d) for d in data])
    yield 0.1, segment(ports, True, START[0] - 1, 0, SYN)
    yield 0.1, segment(ports, False, START[1] - 1, START[0], SYN | ACK)
    yield 0.1, segment(ports, True, *START, ACK)
    top = [0, 0]
    for side, (a, b) in sent:
        seq, ack = START[side] + a, START[1 - side] + top[1 - side]
        yield (
            rng.choice([0.001, 0.05, 0.3]),
            segment(ports, side == 0, seq, ack, PSH_ACK, data[side][a:b]),
        )
        top[side] = max(top[side], b)


def capture(seed, mode):
    """The capture, and the conversation of every frame."""
    rng = random.Random(seed)
    out = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101))
    now, owner = 0, []
    for number in range(CONVERSATIONS):
        for wait, frame in conversation(rng, number, mode):
            now += round(wait * 1e6)
            size = len(frame)
            out += struct.pack("<4I", 1 + now // 10**6, now % 10**6, size, size) + frame
            owner.append(number)
    return bytes(out), owner


def rows(tool, data, options, env):
    args = [tool, "-r", "-", "-n", *options]
    run = lambda *more: subprocess.check_output([*args, *more], input=data, env=env).decode()  # noqa: E731
    fields = [arg for name in FIELDS for arg in ("-e", name)]
    tls = set(run("-Y", "tls", "-T", "fields", "-e", "frame.number").split())
    table = [line.split("\t") for line in run("-T", "fields", *fields).splitlines()]
    return [(*row, "tls" if row[0] in tls else "-") for row in table]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--show", type=int, default=0)
    ap.add_argument("--seed", type=int, default=1)
    a = ap.parse_args()
    env = tshark_table.our_env()
    # What still differs is rare and filed (#836): a repeat inside a header cut into pieces of a
    # few bytes and, on tshark 4.6, what a late segment leaves waiting.
    version = tuple(int(n) for n in tshark_table.version().split(".")[:2])
    damaged = 99.5 if version < (4, 6) else 99.0
    failed = False
    for mode, options, least in (
        ("in order", [], 99.9),
        ("in order", NO_REASSEMBLY, 99.9),
        ("clean", [], damaged),
        ("clean", NO_REASSEMBLY, 99.9),
        ("garbage", [], damaged),
        ("garbage", NO_REASSEMBLY, 99.9),
    ):
        data, owner = capture(a.seed, mode)
        want, got = (rows(tool, data, options, env) for tool in ("tshark", CLI))
        if not len(want) == len(got) == len(owner):
            raise SystemExit(f"{len(want)} and {len(got)} rows for {len(owner)} frames")
        differ = [k for k in range(len(want)) if want[k] != got[k]]
        share = 100 * (1 - len(differ) / len(want))
        ok = share >= least
        failed |= not ok
        name = f"{mode}{', no reassembly' if options else ''}"
        print(
            f"TLS segments, {name}: {len(differ)} of {len(want)} frames differ"
            f"{'' if ok else f' (at least {least}% must agree)'}"
        )
        for number in sorted({owner[k] for k in differ})[: a.show]:
            print(f"  conversation {number}")
            for k, own in enumerate(owner):
                if own == number and want[k][2] != "0":
                    mine = "" if want[k] == got[k] else f"   ours: {' '.join(got[k][3:])}"
                    print("   ", " ".join(v or "." for v in want[k]), mine)
    if failed:
        raise SystemExit("TLS segments differ")


if __name__ == "__main__":
    main()
