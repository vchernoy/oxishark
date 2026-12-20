#!/usr/bin/env python3
"""Raw-IP captures (no link-layer header): pcap linktypes 101 (LINKTYPE_RAW), 228 (IPv4), 229
(IPv6), 12 and 14 (DLT_RAW on different systems), and a pcapng with one interface per linktype.

`synthetic(dir)` writes small hand-picked files (good frames, empty frame, every version nibble,
truncations, ip.len 0). `generate(dir, seed)` writes seeded random frames, cut short, damaged,
or random bytes, for every linktype.
Usage: gen_rawip.py <outdir> [seed]   (no seed: synthetic files)
"""

import os
import random
import struct
import sys

from scapy.all import ICMP, IP, TCP, UDP, ICMPv6EchoRequest, IPv6, Raw

LINKTYPES = {"101": 101, "228": 228, "229": 229, "dlt12": 12, "dlt14": 14}
T0 = 1700000000


def pcap_bytes(linktype, frames, t0=T0):
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype)
    for i, frame in enumerate(frames):
        # a frame is bytes, or (captured bytes, original length)
        data, orig = frame if isinstance(frame, tuple) else (frame, len(frame))
        out += struct.pack("<IIII", t0 + i, 1000 * i, len(data), orig) + data
    return out


def _block(btype, body):
    body += bytes(-len(body) % 4)
    n = 12 + len(body)
    return struct.pack("<II", btype, n) + body + struct.pack("<I", n)


def pcapng_bytes(frames_by_linktype, t0=T0):
    """One section, one interface per linktype, packets of all interfaces interleaved."""
    out = _block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    for lt in frames_by_linktype:
        out += _block(1, struct.pack("<HHI", lt, 0, 65535))
    n = max(len(v) for v in frames_by_linktype.values())
    for i in range(n):
        for idx, frames in enumerate(frames_by_linktype.values()):
            if i < len(frames):
                f = frames[i]
                ts = (t0 + i) * 1_000_000 + idx
                body = struct.pack("<IIIII", idx, ts >> 32, ts & 0xFFFFFFFF, len(f), len(f)) + f
                out += _block(6, body)
    return out


def _good():
    v4 = [
        IP(src="10.1.2.3", dst="93.184.216.34", id=7) / TCP(sport=40000, dport=80, flags="S"),
        IP(src="10.1.2.3", dst="93.184.216.34") / UDP(sport=5000, dport=53) / Raw(b"\0" * 12),
        IP(src="10.1.2.3", dst="10.9.9.9") / ICMP(type=8) / Raw(b"abcd"),
        IP(src="10.1.2.3", dst="10.9.9.9", flags="MF", frag=0) / Raw(b"A" * 40),
    ]
    v6 = [
        IPv6(src="2001:db8::1", dst="2001:db8::2") / TCP(sport=40000, dport=443, flags="S"),
        IPv6(src="2001:db8::1", dst="::1") / UDP(sport=5000, dport=53) / Raw(b"\0" * 12),
        IPv6(src="fe80::1", dst="ff02::1") / ICMPv6EchoRequest(),
    ]
    return [bytes(p) for p in v4], [bytes(p) for p in v6]


def synthetic(out_dir):
    v4, v6 = _good()
    zero_len = bytearray(v4[0])
    zero_len[2:4] = b"\0\0"  # ip.len 0 ("TCP segmentation offload")
    cut = v4[0]
    odd = [bytes([v << 4 | 5]) + bytes(range(1, 40)) for v in range(16)]
    trunc = [v4[0][:n] for n in (1, 4, 7, 8, 12, 19, 20, 33, 39)]
    trunc += [v6[0][:n] for n in (1, 6, 7, 8, 23, 39, 40, 43)]
    bad = [b"", bytes(zero_len), (cut[:30], len(cut))]
    # tshark 4.2.2 and 4.6 differ on `ip.version` of a version-6 packet in linktype 228 (see
    # docs/tshark-behaviour.md), so that linktype gets no such frames.
    sets = {
        "101": v4 + v6,
        "228": v4,
        "229": v6 + v4,
        "dlt12": v4 + v6,
        "dlt14": v6 + v4,
    }
    for name, frames in sets.items():
        write(out_dir, f"rawip_{name}", LINKTYPES[name], frames)
        malformed = bad + odd + trunc
        if name == "228":
            malformed = [m for m in malformed if not is_v6(m)]
        write(out_dir, f"rawip_{name}_malformed", LINKTYPES[name], malformed)
    ng = {101: v4[:2] + v6[:2], 228: v4, 229: v6, 12: v4[:1], 14: v6[:1]}  # no v6 in 228
    with open(os.path.join(out_dir, "rawip_mixed.pcapng"), "wb") as f:
        f.write(pcapng_bytes(ng))


def is_v6(frame):
    data = frame[0] if isinstance(frame, tuple) else frame
    return bool(data) and data[0] >> 4 == 6


def write(out_dir, name, linktype, frames):
    with open(os.path.join(out_dir, name + ".pcap"), "wb") as f:
        f.write(pcap_bytes(linktype, frames))


def generate(out_dir, seed, per_file=400):
    rnd = random.Random(f"rawip{seed}")

    def rb(n):
        return bytes(rnd.randrange(256) for _ in range(n))

    def l4():
        k = rnd.choice(["tcp", "udp", "icmp", "raw"])
        if k == "tcp":
            return TCP(sport=rnd.randrange(65536), dport=rnd.choice([80, 443, 53, 8080, 22])), k
        if k == "udp":
            return UDP(sport=rnd.randrange(65536), dport=rnd.choice([53, 123, 4000])), k
        if k == "icmp":
            return ICMP(type=rnd.choice([0, 3, 8, 11])), k
        return Raw(rb(rnd.randrange(0, 30))), k

    def packet():
        up, k = l4()
        if rnd.random() < 0.5:
            ip = IP(
                src=".".join(str(rnd.randrange(256)) for _ in range(4)),
                dst=".".join(str(rnd.randrange(256)) for _ in range(4)),
                ttl=rnd.randrange(256),
                id=rnd.randrange(65536),
                flags=rnd.choice([0, "DF", "MF"]),
                frag=rnd.choice([0, 0, 0, 5]),
            )
        else:
            if k == "icmp":
                up = ICMPv6EchoRequest(id=rnd.randrange(65536), seq=rnd.randrange(65536))
            ip = IPv6(
                src=":".join(f"{rnd.choice([0, rnd.randrange(65536)]):x}" for _ in range(8)),
                dst=":".join(f"{rnd.choice([0, rnd.randrange(65536)]):x}" for _ in range(8)),
                hlim=rnd.randrange(256),
                tc=rnd.randrange(256),
                fl=rnd.randrange(2**20),
            )
        return bytes(ip / up / Raw(rb(rnd.randrange(0, 40))))

    def frame():
        b = bytearray(packet())
        r = rnd.random()
        if r < 0.04:
            return b""
        if r < 0.10:
            return rb(rnd.randrange(1, 60))  # random bytes, any version nibble
        if r < 0.15:
            b[0] = rnd.randrange(256)  # wrong version / header length
        elif r < 0.20:
            b[rnd.randrange(len(b))] = rnd.randrange(256)
        elif r < 0.23 and b[0] >> 4 == 4:
            b[2:4] = b"\0\0"
        if rnd.random() < 0.25:
            b = b[: rnd.randrange(0, len(b) + 1)]  # cut short, also below 8 bytes
        return bytes(b)

    for name, lt in LINKTYPES.items():
        frames = [frame() for _ in range(per_file)]
        if lt == 228:
            frames = [x for x in frames if not is_v6(x)]
        write(out_dir, f"rawip_{name}_seed{seed}", lt, frames)
    ng = {lt: [frame() for _ in range(per_file // 4)] for lt in (101, 228, 229, 12, 14)}
    ng[228] = [x for x in ng[228] if not is_v6(x)]
    with open(os.path.join(out_dir, f"rawip_seed{seed}.pcapng"), "wb") as f:
        f.write(pcapng_bytes(ng))


if __name__ == "__main__":
    out = sys.argv[1]
    os.makedirs(out, exist_ok=True)
    if len(sys.argv) > 2:
        generate(out, int(sys.argv[2]))
    else:
        synthetic(out)
