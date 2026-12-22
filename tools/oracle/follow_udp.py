"""Byte comparisons for standalone numeric UDP streams (#46)."""

import itertools
import os
import struct
import subprocess
from pathlib import Path

import tshark_table
import udp_fragments

ROOT = Path(__file__).resolve().parents[2]
CLI = os.getenv("OXISHARK", ROOT / "target/release/oxishark")
HEADER = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)


def packet(payload, src=1, dst=2, cut=0, v6=False):
    udp = struct.pack(">HHHH", 60000 + src, 60000 + dst, 8 + len(payload), 0) + payload
    if v6:
        ip = bytes.fromhex("86dd60000000") + struct.pack(
            ">HBBQQQQ", len(udp), 17, 64, 0, src, 0, dst
        )
    else:
        ip = bytes.fromhex("08004500") + struct.pack(">H4xBB2x", 20 + len(udp), 64, 17)
        ip += bytes([10, 0, 0, src, 10, 0, 0, dst])
    frame = bytes(12) + ip + udp
    size = len(frame) - cut
    return struct.pack("<IIII", 1, 0, size, len(frame)) + frame[:size]


def cases():
    empty = packet(b"")
    other = packet(b"second", 3, 4)
    reply = packet(bytes(range(256)), 2, 1)
    yield HEADER + empty, 0
    yield HEADER + packet(b"abcdefghij") + reply + packet(b"z" * 17) + packet(b"12345678", 2, 1), 0
    yield HEADER + empty + reply + other + packet(b"back"), 0
    yield HEADER + empty + other, 1
    yield HEADER + packet(b"abcdef", cut=2) + reply, 0
    yield HEADER + packet(b"hi", v6=True) + packet(b"ok", 2, 1, v6=True), 0
    yield HEADER + reply, 42
    yield HEADER + b"".join(packet(bytes(n)) for n in (56, 57, 58, 114, 115)), 0
    # A hex line that ends in a space prints one space less, except after the eighth byte.
    yield HEADER + b"".join(packet(b"a" * n + b" ") for n in range(17)) + packet(b"x  ", 2, 1), 0
    yield (ROOT / "corpus/synthetic/dns_basic.pcap").read_bytes(), 0
    yield (ROOT / "web/examples/varied.pcap").read_bytes(), 0


def pairs():
    for v6 in (False, True):
        data = (
            HEADER
            + packet(b"", v6=v6)
            + packet(b"other", 3, 4, v6=v6)
            + packet(b"reply", 2, 1, v6=v6)
            + packet(b"query", v6=v6)
            + packet(b"last", 2, 1, v6=v6)
        )
        a, b, c = (
            ("[::1]:60001", "[::2]:60002", "[::4]:60004")
            if v6
            else ("10.0.0.1:60001", "10.0.0.2:60002", "10.0.0.4:60004")
        )
        for spec in (f"{a},{b}", f"{b},{a}", f"{a},{c}", f"{a},{b},2", f"{b},{a},2-3"):
            yield data, spec


def ranges(env):
    data = (
        HEADER
        + packet(b"abc")
        + packet(b"XYZ", 2, 1)
        + packet(b"")
        + packet(b"first", 3, 4)
        + packet(b"de")
        + packet(b"uv", 2, 1)
    )
    count = 0
    for mode in ("ascii", "raw", "hex", "yaml"):
        for chunks in (
            "1",
            "2",
            "2-3",
            "2-2",
            "3",
            "2-4",
            "5-8",
            "4-2",
            "0",
            "1-",
            "-2",
            "-4294967295",
            "4294967297",
            "1--2",
            "+1",
        ):
            args = ["-nr-", "-q", "-z", f"follow,udp,{mode},0,{chunks}"]
            expected = subprocess.run(
                ["tshark", *args], input=data, capture_output=True, check=False
            )
            actual = subprocess.run(
                [CLI, *args], input=data, capture_output=True, check=False, env=env
            )
            if (actual.returncode, actual.stdout) != (expected.returncode, expected.stdout):
                raise SystemExit(f"UDP follow range differs for {mode} {chunks}")
            count += 1
    return count


def mixed_fragments():
    # Odd final length. Reuse the same IPv4 ID on the reverse path.
    def part(src, dst, offset, more, data):
        flags = (0x2000 if more else 0) | (offset // 8)
        ip = bytes.fromhex("08004500") + struct.pack(">HHHBBH", 20 + len(data), 7, flags, 64, 17, 0)
        frame = bytes(12) + ip + bytes([10, 0, 0, src, 10, 0, 0, dst]) + data
        return struct.pack("<IIII", 1, 0, len(frame), len(frame)) + frame

    payload = bytes(range(35))
    question = struct.pack(">4H", 60001, 60002, 43, 0) + payload
    reply = struct.pack(">4H", 60002, 60001, 43, 0) + payload[::-1]
    return (
        HEADER
        + part(1, 2, 16, False, question[16:])
        + packet(b"other", 3, 4)
        + part(2, 1, 0, True, reply[:24])
        + part(1, 2, 0, True, question[:16])
        + part(2, 1, 24, False, reply[24:])
    )


def ipv6_cases():
    def part(start, stop, ident=1, reverse=False, cut=0, options=()):
        a, b = (2, 1) if reverse else (1, 2)
        payload = bytes(range(35)) if ident == 1 else bytes(range(35, 70))
        udp = struct.pack(">4H", 60000 + a, 60000 + b, 43, 0) + payload
        frag = struct.pack(">BBHI", 17, 0, start | int(stop < len(udp)), ident) + udp[start:stop]
        # PadN fills each complete options header up to its declared length.
        nxt = 44
        for kind, size in reversed(options):
            frag = bytes([nxt, size // 8 - 1, 1, size - 4]) + bytes(size - 4) + frag
            nxt = kind
        ip = bytes.fromhex("86dd60000000") + struct.pack(">HBBQQQQ", len(frag), nxt, 64, 0, a, 0, b)
        frame = bytes(12) + ip + frag
        size = len(frame) - cut
        return struct.pack("<IIII", 1, 0, size, len(frame)) + frame[:size]

    first, last = part(0, 16), part(16, 43)
    yield "normal", first + last
    yield "reversed", last + first
    yield "missing tail", first
    yield "missing head", last
    yield "short first", part(0, 16, cut=1) + last
    yield "short last", first + part(16, 43, cut=1)
    yield "duplicate", first + first + last
    yield "atomic", part(0, 43)
    yield "middle last", part(0, 8) + part(24, 43) + part(8, 24)
    yield "full id", first + part(0, 16, 65537) + last + part(16, 43, 65537)
    yield "both directions", first + part(0, 24, reverse=True) + last + part(24, 43, reverse=True)
    yield "other first", last + packet(b"second", 3, 4, v6=True) + first
    for options in (((0, 8),), ((60, 16),), ((0, 16), (60, 8))):
        head = part(0, 16, options=options)
        tail = part(16, 43, options=options)
        yield f"options {options}", head + tail
        yield f"reversed options {options}", tail + head
        yield f"short payload {options}", part(0, 16, cut=1, options=options) + tail
        yield f"short options {options}", part(0, 16, cut=25, options=options) + tail


def ipv6_fragments(env):
    count = 0
    for name, frames in ipv6_cases():
        for spec, pref in (
            ("raw,0", []),
            ("yaml,0", ["-oip.defragment:FALSE"]),
            ("raw,0", ["-oipv6.defragment:FALSE"]),
            ("yaml,0", ["-oipv6.defragment:FALSE", "-oip.defragment:TRUE"]),
            ("ascii,0", ["-oipv6.defragment:FALSE", "-oipv6.defragment:TRUE"]),
            ("hex,0", ["-oip.defragment:FALSE", "-o", "ipv6.defragment:FALSE"]),
            ("hex,[::1]:60001,[::2]:60002", []),
        ):
            args = ["-nqr", "-", *pref, "-z", f"follow,udp,{spec}"]
            ref, got = [
                subprocess.check_output([exe, *args], input=HEADER + frames, env=env)
                for exe in ("tshark", CLI)
            ]
            if ref != got:
                raise SystemExit(f"IPv6 UDP fragments differ for {name}, {spec}, {pref}")
            count += 1
    return count


def fragments(env):
    count = 0
    for name, data in udp_fragments.cases():
        for mode, pref in (
            ("raw", []),
            ("yaml", ["-oip.defragment:TRUE"]),
            ("ascii", ["-oip.defragment:FALSE"]),
        ):
            args = ["-nqr", "-", *pref, "-z", f"follow,udp,{mode},0"]
            ref, got = [
                subprocess.check_output([exe, *args], input=data, env=env)
                for exe in ("tshark", CLI)
            ]
            if ref != got:
                raise SystemExit(f"UDP fragments differ for {name}, {mode}, {pref}")
            count += 1
    for spec in ("raw,0", "raw,1", "hex,1", "yaml,1,2", "ascii,10.0.0.1:60001,10.0.0.2:60002"):
        args = ["-nqr", "-", "-z", f"follow,udp,{spec}"]
        ref, got = [
            subprocess.check_output([exe, *args], input=mixed_fragments(), env=env)
            for exe in ("tshark", CLI)
        ]
        if ref != got:
            raise SystemExit(f"Mixed UDP fragments differ for {spec}")
        count += 1
    return count


def main():
    env = tshark_table.our_env()
    count = ranges(env) + fragments(env) + ipv6_fragments(env)
    for data, number in itertools.chain(cases(), pairs()):
        for mode in ("ascii", "raw", "hex", "yaml"):
            args = [
                "-n",
                "-q",
                "-r",
                "-",
                "-o",
                "ip.defragment:FALSE",
                "-z",
                f"follow,udp,{mode},{number}",
            ]
            expected = subprocess.run(
                ["tshark", *args], input=data, capture_output=True, check=True
            )
            actual = subprocess.run(
                [CLI, *args], input=data, capture_output=True, check=True, env=env
            )
            if actual.stdout != expected.stdout:
                raise SystemExit(
                    f"UDP {count} {actual.stdout[:230]!r} != {expected.stdout[:230]!r}"
                )
            count += 1
    print(f"UDP follow: {count} exact outputs")


if __name__ == "__main__":
    main()
