"""UDP datagrams that the capture cuts inside their data (#1355): which frames are short, and the
protocol hierarchy. On a port without a protocol the heuristic dissectors read the first bytes, so
it depends on the content how many have to be there."""

import os
import random
import struct
import subprocess
from pathlib import Path

import tshark_table
from quoted import capture, error, packet

ROOT = Path(__file__).resolve().parents[2]
CLI = os.getenv("OXISHARK", ROOT / "target/release/oxishark")
LENGTHS = (1, 2, 3, 4, 5, 8, 11, 12, 13, 15, 20, 32, 60, 101, 102, 103, 200)
PORTS = (60000, 53, 5353, 5355, 67, 123, 1900)
CASES = [(port, None, []) for port in PORTS] + [
    (60000, "no DNS heuristic", ["--disable-heuristic", "dns_udp"]),
    (60000, "decoded as data", ["-d", "udp.port==60000,data"]),
    (60000, "decoded as DNS", ["-d", "udp.port==60000,dns"]),
]


def payloads(tls):
    """Contents of up to 200 bytes that lead the heuristic dissectors to different places. `tls`:
    those with a first byte of DTLS 1.3, which 4.4 and later look at."""
    query = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + b"\1a\0\0\1\0\1"
    answer = struct.pack(">HHHHHH", 0x1234, 0x8180, 1, 101, 0, 0)
    contents = [
        bytes(200),
        b"hello world, a text!" * 10,
        b"\0\0\x78" + bytes(197),  # the operation code of no query
        b"\0\0\x80" + bytes(197),  # an answer without a question
        query.ljust(200, b"\0"),
        answer.ljust(200, b"\0"),  # more answers than the heuristic accepts
    ]
    rng = random.Random(1355)
    # (Not the first bytes of DTLS and RTCP, which read on.)
    contents += [bytes([rng.randrange(0x40, 0x80)]) + rng.randbytes(199) for _ in range(6)]
    if tls:
        contents = [bytes([first]) + bytes(199) for first in range(0x20, 0x40)]
    for content in contents:
        for length in LENGTHS:
            yield content[:length]


def frames(port, v6, quote, tls):
    """Every cut of the first 16 bytes."""
    items = []
    for content in payloads(tls):
        for there in range(min(len(content), 16) + 1):
            udp = struct.pack(">HHHH", 61234, port, 8 + len(content), 1) + content
            # Other hosts for each, so that no conversation remembers a protocol.
            host = 1 + len(items) % 200, 1 + len(items) // 200 % 200
            body = packet(v6, *host, 17, udp)
            if quote:
                body = error(v6, 1, 2, body, 1 if v6 else 3)
            items.append((len(items), body, len(body) - len(content) + there))
    return items


def compare(port, options, tls):
    """Returns the number of frames."""
    count = 0
    outputs = [["-Y_ws.short", "-Tfields", "-eframe.number"]]
    if not tls:  # (whole DTLS records are not dissected here)
        outputs.append(["-Y_ws.malformed", "-Tfields", "-eframe.number"])
        if not options:  # (no statistics with them yet)
            outputs.append(["-q", "-zio,phs"])
    for v6, quote in ((False, False), (True, False), (False, True), (True, True)):
        items = frames(port, v6, quote, tls)
        data = capture(items)
        count += len(items)
        for what in outputs:
            args = ["-n", "-r", "-", *options, *what]
            want = subprocess.check_output(["tshark", *args], input=data)
            got = subprocess.check_output([CLI, *args], input=data, env=tshark_table.our_env())
            if want != got:
                odd = sorted(set(want.split()) ^ set(got.split()))[:8]
                raise SystemExit(f"cut UDP data differs: {port} {v6=} {quote=} {args}: {odd}")
    return count


def check():
    for port, label, options in CASES:
        count = compare(port, options, False)
        if port == 60000:
            count += compare(port, options, True)
        print(f"Cut data of {count} datagrams to port {port}, {label or 'as registered'}: equal")


if __name__ == "__main__":
    check()
