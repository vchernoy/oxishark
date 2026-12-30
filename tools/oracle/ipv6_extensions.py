"""Compare IPv6 extension and fragment boundaries in per-frame io,phs, and the UDP conversations
behind routing headers (#671), and which routing headers `_ws.malformed` matches (#892)."""

import struct
import subprocess

import tshark_table
from ah import CLI, record


def check():
    data = bytearray(struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    args = ["-n", "-r", "-", "-q"]
    env = tshark_table.our_env()
    number = 0
    for protocol in (0, 43, 44, 60):
        for fragment in (0, 1, 8, 9) if protocol == 44 else (0,):
            for snap in (False, True):
                for cut in range(17):
                    number += 1
                    # A fresh identification prevents unrelated fragments from joining.
                    identifier = number if protocol == 44 else 0
                    ext = struct.pack(">BBHI", 17, 0, fragment, identifier)
                    payload = ext + struct.pack(">HHHH", 62000, 62001, 8, 1)
                    data.extend(record(True, protocol, payload if snap else payload[:cut], cut))
                    args.extend(["-z", f"io,phs,frame.number=={number}"])
    # No fragment bytes in the frame, but IPv6 declares more than the header.
    for declared in (8, 9, 20):
        number += 1
        fragment = struct.pack(">BBHI", 17, 0, 65, number)
        frame = bytearray(record(True, 44, fragment, 8))
        struct.pack_into(">H", frame, 16 + 14 + 4, declared)
        data.extend(frame)
        args.extend(["-z", f"io,phs,frame.number=={number}"])
    compare(data, args, number, env)


def options():
    data = bytearray(struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    args = ["-n", "-r", "-", "-q"]
    env = tshark_table.our_env()
    number = 0
    for protocol in (0, 60):
        for option in (0, 1, 99):
            for port in (1, 257, 1537, 1792, 2048, 62000):
                payload = (
                    bytes([17])
                    + bytes(6)
                    + bytes([option])
                    + struct.pack(">HHHH", port, 62001, 8, 1)
                )
                for cut in (8, 9, 11, 12, 13, 15, 16):
                    number += 1
                    data.extend(record(True, protocol, payload, cut))
                    args.extend(["-z", f"io,phs,frame.number=={number}"])
    fields = ["-n", "-r", "-", "-T", "fields", "-e", "udp.srcport", "-e", "udp.dstport"]
    want = subprocess.check_output(["tshark", *fields], input=data, env=env)
    got = subprocess.check_output([CLI, *fields], input=data, env=env)
    if want != got or len(want.splitlines()) != number:
        raise SystemExit(f"IPv6 option ports differ on {env['OXISHARK_COMPAT']}")
    compare(data, args, number, env)


def routing():
    """The chain and the UDP conversation behind routing headers: every type, with segments left or
    not, with half an address too much and too short for what they announce, and two in a row."""
    data = bytearray(struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    args = ["-n", "-r", "-", "-q"]
    env = tshark_table.our_env()
    number = 0
    # Two bytes after the segments left. Type 3: the bytes the addresses leave out (all but the
    # last one, the last one), the padding. Type 4: the last entry.
    kinds = [(kind, 0, 0) for kind in (0, 1, 2, 5, 6, 43, 253)]
    shortened = ((0x00, 0), (0x88, 0), (0x40, 0), (0x04, 4), (0xFF, 7), (0x3C, 5), (0xC3, 1))
    kinds.extend((3, compressed, pad << 4) for compressed, pad in shortened)
    kinds.extend(
        (3, compressed, pad << 4) for compressed, pad in ((0xF0, 0), (0xF0, 7), (0xC8, 12))
    )
    kinds.extend((4, last, 0) for last in (0, 1, 2, 255))
    kinds.append((6, 1, 0))

    def header(following, length, kind, left, compressed, pad, word):
        addresses = bytes((word + 7 * i) % 251 + 1 for i in range(length * 8))
        return bytes([following, length, kind, left, compressed, pad, 0, 0]) + addresses

    chains = [
        [(length, kind, left, *rest)]
        for kind, *rest in kinds
        for length in range(8)
        for left in (0, 1, 3, 9)
    ]
    chains += [
        [(4, kind, left, 0, 0), (length, 3, then, 0x88, 0)]
        for kind in (0, 1, 2, 3, 4)
        for left in (0, 1)
        for length in (1, 3)
        for then in (0, 1)
    ]
    for chain in chains:
        ext = b"".join(
            header(17 if at + 1 == len(chain) else 43, *values, 17 + at)
            for at, values in enumerate(chain)
        )
        number += 1
        payload = ext + struct.pack(">HHHH", 62000, 62001, 8, 1)
        data.extend(record(True, 43, payload, len(payload)))
        args.extend(["-z", f"conv,udp,frame.number=={number}"])
        args.extend(["-z", f"io,phs,frame.number=={number}"])
    compare(data, args, 2 * number, env)


def marks():
    """Which frames `_ws.malformed` and `_ws.short` match: routing headers of every type and
    length, captured up to every byte, in the quote of an ICMPv6 error and in a reassembled
    datagram; also in the protocol hierarchy."""
    data = bytearray(struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    env = tshark_table.our_env()
    udp = struct.pack(">HHHH", 62000, 62001, 24, 1) + b"\xee" * 16
    number = 0
    for kind in range(8):
        for length in range(6):
            for entry in (0, 1, 0x88) if kind in (3, 4) else (0,):
                routing = bytes([17, length, kind, 0, entry]) + bytes(3 + 8 * length)
                packet = routing + udp
                for cut in range(len(routing) + 9):
                    data.extend(record(True, 43, packet, cut))
                quoted = struct.pack(">IHBB", 6 << 28, len(packet), 43, 64) + bytes(32) + packet
                error = bytes([1, 4, 0, 0, 0, 0, 0, 0]) + quoted
                data.extend(record(True, 58, error, len(error)))
                number += len(routing) + 10
                for start, more in ((0, 1), (16, 0)):
                    part = packet[:16] if more else packet[16:]
                    fragment = struct.pack(">BBHI", 43, 0, start | more, number) + part
                    data.extend(record(True, 44, fragment, len(fragment)))
                    number += 1
    runs = [["-Y", mark, "-Tfields", "-eframe.number"] for mark in ("_ws.malformed", "_ws.short")]
    for args in (*runs, ["-q", "-z", "io,phs"]):
        want, got = [
            subprocess.check_output([exe, "-n", "-r", "-", *args], input=data, env=env)
            for exe in ("tshark", CLI)
        ]
        if want != got:
            differ = sorted(set(want.split(b"\n")) ^ set(got.split(b"\n")))[:20]
            raise SystemExit(f"IPv6 routing headers, {args}: {differ}")
    print(f"IPv6 routing headers: marks of {number} frames on {env['OXISHARK_COMPAT']}")


def compare(data, args, number, env):
    want = subprocess.check_output(["tshark", *args], input=data, env=env)
    got = subprocess.check_output([CLI, *args], input=data, env=env)
    if want != got or want.count(b"Filter:") != number:
        raise SystemExit(f"IPv6 extensions differ on {env['OXISHARK_COMPAT']}")
    print(f"IPv6 extensions: {number} exact tables")


if __name__ == "__main__":
    check()
    options()
    routing()
    marks()
