#!/usr/bin/env python3
"""Seed the per-layer fuzz targets from the synthetic captures.

Usage: make_seeds.py <corpus dir> <out dir>. Each frame becomes one seed per target that
parses it: a selector byte followed by the bytes after the headers the harness prepends.
"""
import struct
import sys
from pathlib import Path


def frames(path):
    d = path.read_bytes()
    if d[:4] not in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4"):
        return
    end = "<" if d[:4] == b"\xd4\xc3\xb2\xa1" else ">"
    if struct.unpack_from(end + "I", d, 20)[0] != 1:
        return
    off = 24
    while off + 16 <= len(d):
        incl = struct.unpack_from(end + "I", d, off + 8)[0]
        yield d[off + 16 : off + 16 + incl]
        off += 16 + incl


def main(src, out):
    out = Path(out)
    for t in "ethernet vlan arp ipv4 ipv6 icmp icmpv6 mpls".split():
        (out / t).mkdir(parents=True, exist_ok=True)
    n = 0
    for p in sorted(Path(src).rglob("*.pcap")):
        for f in frames(p):
            n += 1
            if len(f) < 14:
                continue
            et, body = struct.unpack_from(">H", f, 12)[0], f[14:]
            put = lambda t, b: (out / t / f"{p.stem}-{n}").write_bytes(b)
            put("ethernet", b"\0" + f)
            while et in (0x8100, 0x88A8) and len(body) >= 4:
                et, body = struct.unpack_from(">H", body, 2)[0], body[4:]
                put("vlan", b"\0" + body)
            if et == 0x0806:
                put("arp", b"\0" + body)
            elif et in (0x8847, 0x8848):
                put("mpls", b"\0" + body)
            elif et == 0x0800 and len(body) >= 20:
                put("ipv4", b"\x80" + body)
                ihl = (body[0] & 15) * 4
                if body[9] == 1:
                    put("icmp", b"\0" + body[ihl:])
            elif et == 0x86DD and len(body) >= 40:
                put("ipv6", b"\x80" + body)
                if body[6] == 58:
                    put("icmpv6", b"\0" + body[40:])


main(*sys.argv[1:3])
