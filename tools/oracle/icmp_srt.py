"""Compare filtered and unfiltered ICMP echo response times using synthetic RFC 792 messages."""

import struct
import subprocess

import tshark_table
from ah import CLI, record

HEADER = struct.pack("<IHH4I", 0xA1B23C4D, 2, 4, 0, 0, 65535, 1)


def packet(t, seq=1, ident=42, code=0, reply=False, cut=None, rev=False, body=b"abc"):
    message = bytearray(struct.pack(">BBHHH", 0 if reply else 8, code, 0, ident, seq) + body)
    words = message + bytes(len(message) % 2)
    total = sum(word for (word,) in struct.iter_unpack(">H", words))
    while total > 65535:
        total = (total & 65535) + (total >> 16)
    struct.pack_into(">H", message, 2, 65535 - total)
    frame = bytearray(record(False, 1, message, len(message) if cut is None else cut))
    struct.pack_into("<II", frame, 0, 1, t)
    if reply != rev:
        frame[42:50] = frame[46:50] + frame[42:46]
    return frame


def request(t=0, n=1, **kw):
    return packet(t, n, **kw)


def reply(t=1000000, n=1, **kw):
    return packet(t, n, reply=True, **kw)


def sample():
    yield "empty", []
    yield "request", [request()]
    yield "reply", [reply()]
    yield "simple", [request(), reply(1055555)]
    yield "two", [request(), reply(), request(2000000, 2), reply(5000000, 2)]
    yield (
        "three",
        [
            request(),
            reply(),
            request(2000000, 2),
            reply(5000000, 2),
            request(6000000, 3),
            reply(14000000, 3),
        ],
    )
    yield "lost", [request(), request(1, 2), request(2, 3), reply()]
    yield "dup_q", [request(), request(500000), reply()]
    yield "dup_a", [request(), reply(), reply(2000000)]
    yield "reuse", [request(), reply(), request(2000000), reply(5000000)]
    yield "same", [request(), reply(rev=True)]
    yield "other", [request(), reply(ident=43)]
    yield "code", [request(code=1), reply()]
    yield "body", [request(), reply(body=b"xyz")]
    yield "cut", [request(cut=7), reply()]
    yield "trunc", [request(cut=8), reply()]
    yield "truncreply", [request(), reply(cut=7)]
    yield "neg", [request(2000000), reply()]
    yield "zero", [request(), reply(0)]
    yield "other address", [request(), flip(reply(), 42)]
    yield "id only", [request(), flip(reply(), 55)]
    yield "sequence only", [request(), flip(reply(), 57)]
    yield "checksum only", [request(), flip(reply(), 53)]
    yield "code only", [request(), flip(reply(), 51)]
    yield "tie", [request(), reply(), request(2000000), reply(3000000)]
    yield "both codes", [request(code=1), reply(code=1)]
    yield "wrap", [request(body=b"\xf9\x00"), reply(body=b"\xf9\x00")]
    yield "reordered", [request(), request(500000, 2), reply(1000000, 2), reply(3000000)]
    yield "minimum header", [request(body=b"", cut=8), reply(body=b"", cut=8)]
    yield "different sequence", [request(), reply(n=2)]


def flip(data, offset):
    data[offset] ^= 1
    return data


def check():
    env = tshark_table.our_env()
    cases = list(sample())
    filters = [
        "",
        "icmp",
        "udp",
        "icmp.type == 8",
        "icmp.type == 0",
        "frame.number > 1",
        "frame.number == 1 or icmp.type == 0",
        "frame.number == 1 or frame.number == 6",
    ]
    cases = [(name, packets, "") for name, packets in cases] + [
        (name, packets, "," + expr)
        for name, packets in sample()
        if name in ("three", "lost", "dup_a")
        for expr in filters
    ]
    for name, packets, suffix in cases:
        args = ["-nqr", "-", "-zicmp,srt" + suffix]
        data = HEADER + b"".join(packets)
        want = subprocess.check_output(["tshark", *args], input=data, env=env)
        got = subprocess.check_output([CLI, *args], input=data, env=env)
        if got != want:
            raise SystemExit(f"ICMP SRT {name}{suffix}: expected {want!r}, got {got!r}")
    print(f"ICMP SRT: {len(cases)} exact tables on {env['OXISHARK_COMPAT']}")


if __name__ == "__main__":
    check()
