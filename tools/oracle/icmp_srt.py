"""Compare filtered and unfiltered ICMP echo response times using RFC 792 and 4443 messages."""

import struct
import subprocess

import tshark_table
from ah import CLI, record

HEADER = struct.pack("<IHH4I", 0xA1B23C4D, 2, 4, 0, 0, 65535, 1)


def packet(v6, t, seq=1, ident=42, code=0, reply=False, cut=None, rev=False, body=b"abc"):
    kind = (129 if reply else 128) if v6 else (0 if reply else 8)
    message = struct.pack(">BBHHH", kind, code, 0, ident, seq) + body
    frame = bytearray(record(v6, 58 if v6 else 1, message, len(message) if cut is None else cut))
    struct.pack_into("<II", frame, 0, 1, t)
    addr, size = (38, 16) if v6 else (42, 4)
    mid, start = addr + size, addr + 2 * size
    if reply != rev:
        frame[addr:start] = frame[mid:start] + frame[addr:mid]
    pseudo = frame[addr:start] + struct.pack(">II", len(message), 58) if v6 else b""
    words = pseudo + message + bytes(len(message) % 2)
    total = sum(word for (word,) in struct.iter_unpack(">H", words))
    while total > 65535:
        total = (total & 65535) + (total >> 16)
    if len(frame) >= start + 4:
        struct.pack_into(">H", frame, start + 2, 65535 - total)
    return frame


def sample(v6):
    def request(t=0, n=1, **kw):
        return packet(v6, t, n, **kw)

    def reply(t=1000000, n=1, **kw):
        return packet(v6, t, n, reply=True, **kw)

    start = 70 if v6 else 50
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
    yield "other address", [request(), flip(reply(), 38 if v6 else 42)]
    yield "id only", [request(), flip(reply(), start + 5)]
    yield "sequence only", [request(), flip(reply(), start + 7)]
    yield "checksum only", [request(), flip(reply(), start + 3)]
    yield "code only", [request(), flip(reply(), start + 1)]
    yield "tie", [request(), reply(), request(2000000), reply(3000000)]
    yield "both codes", [request(code=1), reply(code=1)]
    yield "wrap", [request(body=b"\xf9\x00"), reply(body=b"\xf9\x00")]
    # The adjusted request checksum is negative zero for these payloads.
    body = bytes.fromhex("231b" if v6 else "ffd4")
    for checksum in (0, 65535):
        answer = reply(body=body)
        struct.pack_into(">H", answer, start + 2, checksum)
        yield f"zero checksum {checksum}", [request(body=body), answer]
        yield f"unrelated checksum {checksum}", [request(), answer]
    yield "reordered", [request(), request(500000, 2), reply(1000000, 2), reply(3000000)]
    yield "minimum header", [request(body=b"", cut=8), reply(body=b"", cut=8)]
    yield "different sequence", [request(), reply(n=2)]


def flip(data, offset):
    data[offset] ^= 1
    return data


def check(v6):
    env = tshark_table.our_env()
    cases = list(sample(v6))
    proto = "icmpv6" if v6 else "icmp"
    request, reply = (128, 129) if v6 else (8, 0)
    filters = [
        "",
        proto,
        "udp",
        f"{proto}.type == {request}",
        f"{proto}.type == {reply}",
        "frame.number > 1",
        f"frame.number == 1 or {proto}.type == {reply}",
        "frame.number == 1 or frame.number == 6",
    ]
    cases = [(name, packets, "") for name, packets in cases] + [
        (name, packets, "," + expr)
        for name, packets in sample(v6)
        if name in ("three", "lost", "dup_a")
        for expr in filters
    ]
    for name, packets, suffix in cases:
        args = ["-nqr", "-", f"-z{proto},srt" + suffix]
        data = HEADER + b"".join(packets)
        want = subprocess.check_output(["tshark", *args], input=data, env=env)
        got = subprocess.check_output([CLI, *args], input=data, env=env)
        if got != want:
            raise SystemExit(f"{proto} SRT {name}{suffix}: expected {want!r}, got {got!r}")
    print(f"{proto} SRT: {len(cases)} exact tables on {env['OXISHARK_COMPAT']}")


if __name__ == "__main__":
    check(False)
    check(True)
    for name in ("icmp", "icmpv6"):
        data = HEADER + b"".join(
            packet(v6, t, reply=answer)
            for v6, t, answer in [
                (False, 0, False),
                (True, 0, False),
                (True, 1000000, True),
                (False, 2000000, True),
            ]
        )
        args = ["-nqr", "-", "-z" + name + ",srt"]
        want, got = [
            subprocess.check_output([exe, *args], input=data, env=tshark_table.our_env())
            for exe in ("tshark", CLI)
        ]
        if want != got:
            raise SystemExit(f"Mixed families: {name} SRT differs")
