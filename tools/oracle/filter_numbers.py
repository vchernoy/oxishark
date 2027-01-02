"""Floating-point numbers in display filters: `icmp.resptime > 1.5`, `double(ip.ttl) / 10` (#1397).

Echo replies after chosen and random times, and filters on the response time, on `float()` and
`double()` and on times with an exponent: the same packets must pass, or both tools must refuse.
"""

import os
import random
import struct
from concurrent.futures import ThreadPoolExecutor

import tshark_table
from filter_layers import CLI, passing

# Nanoseconds from a request to its reply; the last ones come before their request.
TIMES = (500_000, 1_000_000, 1_500_000, 2_000_000, 33_300_000, 64_000_000, 64_000_001, 100_000_000)
TIMES += (123_456_789, 999_999_999, 10**9, 2_500_000_000, 1, 1000, 0, -1_500_000, -64_000_000)
# More digits than the field shows up to 4.4.
TIMES += (1_234_567_890_123_456, 1_000_000_000_000_001, 9_876_543_210_987_654)
# Every one behind `icmp.resptime ==`, `<` and in a set.
LITERALS = """\
0 1 64 -64 +64 064 0100 08 0x40 0X40 0b1000000 64.0 64. .5 0.5 00.5 01.5 1.5 -1.5 +1.5 1.5.2 1.5f
1e0 1e+0 1E0 1e-3 1.5e0 15e-1 15E-1 1.5e+0 6.4e1 6.4e+1 0e0 0e5 0e+5 0.0e5 01e1 1.e1 1e 1e5.5 1e1e1
0x1p6 0x1P+6 0x1.8p0 0x1.8 0x40.0 0x.8 0x1. 0x1p 0x1e1 0x1.g 0x10000000000000000 0xffffffffffffffff
18446744073709551615 18446744073709551616 99999999999999999999 1e300 1e308 1e309
1e-310 1e-400 1e-307 inf -inf +inf INF infinity Infinity infinit NaN -NaN 1_0 1,5 64x GET True 'a'
"64" 1:30 10.0.0.1
"""
TESTS = """\
icmp.resptime; not icmp.resptime; count(icmp.resptime) == 1; icmp.resptime#1 > 1; icmp.resptime#2
icmp.resptime != 64; icmp.resptime !== 64; icmp.resptime === 64; all icmp.resptime >= 64
icmp.resptime not in {1 .. 64}; icmp.resptime in {0.5..1.5, 64}; 1 < icmp.resptime <= 64
64 == icmp.resptime; 63.5 < icmp.resptime; -1.5 == icmp.resptime; inf > icmp.resptime
icmp.resptime + 1 == 65; 1 + icmp.resptime == 65; icmp.resptime * 3 == 99.9; icmp.resptime / 3 > 21
icmp.resptime - 64; icmp.resptime * 0; icmp.resptime / 3 == 11.1; 128 / icmp.resptime == 2
-icmp.resptime > 1; abs(icmp.resptime) == 1.5; abs(icmp.resptime - 100) < 40; --icmp.resptime == 64
max(icmp.resptime, 64) == 64; min(icmp.resptime, 1.5) == 1.5; max(icmp.resptime, ip.ttl) == 64
icmp.resptime < 1 / 0; icmp.resptime < 1e308 * 10; icmp.resptime == 1.5 * 2 - 2; icmp.resptime % 2
icmp.resptime & 1; icmp.resptime + ip.ttl > 1; icmp.resptime + frame.time_delta > 1
icmp.resptime[0]; icmp.resptime / 0; icmp.resptime / 0 == 1; icmp.resptime / 0 != 1
icmp.resptime / 0 === 1; icmp.resptime / 0 !== 1; icmp.resptime / 0 <= 1; icmp.resptime / 0 >= 1
all icmp.resptime / 0 < 1; icmp.resptime / 0 == icmp.resptime / 0
icmp.resptime / 0 < icmp.resptime / 0; icmp.resptime in {icmp.resptime / 0}
icmp.resptime not in {icmp.resptime / 0, 1}; icmp.resptime in {icmp.resptime / 0 .. 5}
icmp.resptime == ip.ttl; ip.ttl == icmp.resptime
icmp.resptime == icmp.resp_to; icmp.resptime contains "6"; icmp.resptime matches "6"
upper(icmp.resptime) == "64"; ip.ttl == 64.0; ip.ttl > 1e1; ip.ttl * 1.5 == 96
frame.time_delta == 1e-3; frame.time_delta < 1e-2; 1e-3 < frame.time_delta; frame.time_delta > 1e0
frame.time_delta == 5e-4; frame.time_delta == 15e-4; frame.time_delta in {1e-4 .. 1e-2}
frame.time_delta == 25e-1; frame.time_delta > 0x1; frame.time_delta == -1e-3
"""
# From 4.6 on.
FUNCTIONS = """\
{f}(ip.ttl) == 64; {f}(ip.ttl) / 10 == 6.4; {f}(icmp.resptime) == 64; {f}(icmp.resptime) == 33.3
{f}(icmp.resptime) * 3 > 99.9; {f}(icmp.resptime) == icmp.resptime; icmp.resptime < {f}(ip.ttl)
icmp.resptime in {{{f}(ip.ttl)}}; {f}(ip.ttl) in {{64}}; {f}(ip.ttl) == ip.ttl; {f}(ip.ttl) % 2 == 0
{f}(frame.time_delta) == 0.0005; {f}(frame.time_delta) * 1000 == 1.5; {f}(frame.time_epoch) > 1.7e9
{f}(frame.time_relative) / {f}(frame.time_relative) == 1; {f}(ip.ttl - 100) == -36; {f}(-ip.ttl) < 0
{f}(ip.flags.df) == 0; {f}(len(frame)) > 40; {f}(count(ip.addr)) == 2; {f}({{ip.ttl + 1}}) == 65
{f}(max(icmp.resptime, 2)) == 2; {f}(max(ip.ttl, 2)) == 64; max({f}(ip.ttl), icmp.resptime) == 64
{f}(ip.ttl / 0) != 1; {f}(ip.ttl) / 0 > 1; {f}(udp.srcport) != 1; not {f}(udp.srcport); {f}(ip.src)
{f}(1 + ip.ttl) == 65; {f}(1 + 2) == 3; {f}(5) == 5; {f}() == 1; {f}(ip.ttl, 1) == 1; {f}(ip) == 1
{f}(eth.src) == 1; string({f}(ip.ttl)) == "64"; {f}(ip.ttl) contains "6"; {f}({f}(ip.ttl)) == 64
"""


def capture(times):
    """Requests ten seconds apart, each with its reply."""
    frames = []
    for number, wait in enumerate(times, 1):
        start = (1_700_000_000 + 10 * number) * 10**9
        for reply, when in ((False, start), (True, start + wait)):
            message = struct.pack(">BBHHH", 0 if reply else 8, 0, 0, 7, number) + b"abcd"
            total = sum(struct.unpack(f">{len(message) // 2}H", message))
            total = (total & 0xFFFF) + (total >> 16)
            message = message[:2] + struct.pack(">H", ~total & 0xFFFF) + message[4:]
            ends = [bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2])]
            head = struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(message), number, 0, 64, 1, 0)
            packet = (
                b"\2\0\0\0\0\1" * 2 + b"\x08\0" + head + b"".join(ends[::-1] if reply else ends)
            )
            frames.append((when, packet + message))
    data = bytearray(struct.pack("<IHHiIII", 0xA1B23C4D, 2, 4, 0, 0, 65535, 1))
    for when, packet in sorted(frames):
        data += struct.pack("<4I", *divmod(when, 10**9), len(packet), len(packet)) + packet
    return bytes(data)


def duration(nanos):
    """Milliseconds as tshark calculates them: the whole seconds, then the rest."""
    seconds = abs(nanos) // 10**9
    return (seconds * 1000.0 + (abs(nanos) - seconds * 10**9) / 1e6) * (-1 if nanos < 0 else 1)


def filters(version, times):
    texts = [text.strip() for line in TESTS.splitlines() for text in line.split(";")]
    for literal in LITERALS.split():
        texts.append(f"icmp.resptime == {literal}")
        texts.append(f"icmp.resptime < {literal}")
        texts.append(f"icmp.resptime in {{{literal}, 2}}")
    for nanos in times:
        value = duration(nanos)
        digits = repr(value) if version.startswith("4.6.") else f"{value:.17g}"
        texts += [f"icmp.resptime == {value!r}", f'string(icmp.resptime) == "{digits}"']
    for function in ("float", "double"):
        line = FUNCTIONS.format(f=function).replace("\n", ";")
        texts += [text.strip() for text in line.split(";") if text.strip()]
    return texts


def compare(version, data, text):
    """The answers of both tools. What is no filter ends tshark 4.0 with another exit code."""
    (code, want), got = (passing(tool, data, text) for tool in ("tshark", CLI))
    return (4 if code == 2 and version.startswith("4.0.") else code, want), got


def check():
    version = tshark_table.version()
    rng = random.Random(1397)
    times = [*TIMES, *(rng.randrange(1, 10 ** rng.randrange(4, 10)) for _ in range(40))]
    data = capture(times)
    texts = filters(version, times)
    with ThreadPoolExecutor(os.cpu_count()) as pool:
        pairs = list(pool.map(lambda text: compare(version, data, text), texts))
    wrong = [text for text, (want, got) in zip(texts, pairs, strict=True) if want != got]
    if wrong:
        raise SystemExit(f"{len(wrong)} filters with floating-point numbers differ: {wrong[:30]}")
    passed = sum(not want[0] and bool(want[1]) for want, _ in pairs)
    if passed < 200:
        raise SystemExit(f"weak comparison: only {passed} filters find a packet")
    print(f"Floating-point numbers: {len(texts)} filters equal, {passed} of them find packets")


if __name__ == "__main__":
    check()
