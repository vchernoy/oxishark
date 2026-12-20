#!/usr/bin/env python3
"""Seeded TCP conversations with the pathologies tshark's sequence analysis reports: handshakes and
captures that start mid-stream, retransmissions (plain, fast, spurious), out-of-order and lost
segments, duplicate ACKs, keep-alives, zero windows and window updates, window-full, RST, FIN, a
5-tuple reused after a close or by a SYN with another ISN, IPv4 and IPv6, window scaling, SACK and
timestamps. Flows are interleaved by time, as on a real link.
Usage: gen_flows.py <outdir> <seed>
"""

import os
import random
import sys

from scapy.all import IP, TCP, Ether, IPv6, Raw, wrpcap

FLOWS = 60


def generate(out_dir, seed):
    rnd = random.Random(f"flows{seed}")
    pkts = []  # (time, order, bytes)

    def build(src, dst, v6, sp, dp, seq, ack, flags, win, payload, opts, mac_swap):
        eth = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
        if mac_swap:
            eth = Ether(src="02:00:00:00:00:02", dst="02:00:00:00:00:01")
        ip = (
            IPv6(src=src, dst=dst) if v6 else IP(src=src, dst=dst, id=rnd.randrange(65536))
        ) / TCP(sport=sp, dport=dp, seq=seq, ack=ack, flags=flags, window=win, options=opts)
        return bytes(eth / ip / Raw(payload))

    def one_flow(t0, idx):
        v6 = rnd.random() < 0.2
        if v6:
            c, s = f"2001:db8::{idx + 1:x}", f"2001:db8:1::{rnd.randrange(1, 9):x}"
        else:
            c, s = f"10.0.{idx // 200}.{idx % 200 + 1}", f"192.0.2.{rnd.randrange(1, 9)}"
        cp = rnd.randrange(1024, 65535)
        sp = rnd.choice([80, 80, 443, 8080, 5001, 22])
        chaos = rnd.choice([0.0, 0.0, 0.05, 0.15, 0.3])
        mss = rnd.choice([536, 1000, 1460])
        wscale = rnd.choice([None, None, 0, 3, 7])
        sack = rnd.random() < 0.5
        ts_on = rnd.random() < 0.4
        isn = {"c": rnd.choice([0, 1000, rnd.randrange(2**32), 2**32 - 3000]), "s": 0}
        isn["s"] = rnd.choice([rnd.randrange(2**32), 2**32 - 100])
        nxt = dict(isn)  # next sequence number each side will send
        acked = {"c": 0, "s": 0}  # highest ack each side has sent
        win = {"c": rnd.choice([65535, 8192, 1024]), "s": rnd.choice([65535, 29200, 4096])}
        t = [t0]
        out = []
        tsval = {"c": rnd.randrange(2**31), "s": rnd.randrange(2**31)}

        def tick(lo=0.0002, hi=0.05):
            t[0] += rnd.uniform(lo, hi)
            return t[0]

        def opts(side, syn=False, sack_blocks=None):
            o = []
            if syn:
                o.append(("MSS", mss))
                if sack:
                    o.append(("SAckOK", b""))
                if wscale is not None:
                    o += [("NOP", None), ("WScale", wscale)]
            if ts_on:
                tsval[side] += rnd.randrange(1, 40)
                o += [("NOP", None), ("NOP", None), ("Timestamp", (tsval[side], 0))]
            if sack_blocks and sack:
                o += [("NOP", None), ("NOP", None), ("SAck", tuple(x % 2**32 for x in sack_blocks))]
            return o

        def emit(side, seq, ack, flags, payload=b"", syn=False, sack_blocks=None, w=None):
            a, b, ap, bp = (c, s, cp, sp) if side == "c" else (s, c, sp, cp)
            raw = build(
                a,
                b,
                v6,
                ap,
                bp,
                seq % 2**32,
                ack % 2**32,
                flags,
                win[side] if w is None else w,
                payload,
                opts(side, syn, sack_blocks),
                side == "s",
            )
            out.append((tick(), raw))

        midstream = rnd.random() < 0.2
        rounds = rnd.randrange(1, 9)
        for conn in range(2 if rnd.random() < 0.25 else 1):
            if conn:
                # Reuse of the 5-tuple: a new ISN, or a retransmitted SYN of the same connection.
                isn["c"] = rnd.randrange(2**32)
                nxt["c"] = isn["c"]
                isn["s"] = rnd.randrange(2**32)
                nxt["s"] = isn["s"]
                tick(0.5, 2.0)
            if not midstream or conn:
                # A reused 5-tuple sometimes shows up with the SYN-ACK only (SYN not captured).
                if not (conn and rnd.random() < 0.3):
                    emit("c", nxt["c"], 0, 0x02, syn=True)
                    if rnd.random() < 0.15:
                        tick(0.9, 1.1)
                        emit("c", nxt["c"], 0, 0x02, syn=True)  # SYN retransmission
                nxt["c"] += 1
                if rnd.random() < 0.9:
                    if rnd.random() < 0.1:
                        # a SYN-ACK with another ISN, then the one the client accepts
                        emit("s", rnd.randrange(2**32), nxt["c"], 0x12, syn=True)
                    emit("s", nxt["s"], nxt["c"], 0x12, syn=True)
                    nxt["s"] += 1
                    acked["c"] = nxt["s"]
                    emit("c", nxt["c"], nxt["s"], 0x10)
                else:
                    emit("s", 0, nxt["c"], 0x14)  # connection refused
                    return out
            else:
                nxt["c"] += rnd.randrange(1, 5000)
                nxt["s"] += rnd.randrange(1, 5000)
            for _ in range(rounds):
                side = rnd.choice(["c", "s"])
                other = "s" if side == "c" else "c"
                segs = []
                for _ in range(rnd.randrange(1, 7)):
                    n = rnd.choice([mss, mss, mss, 100, 1, 0 if rnd.random() < 0.1 else 300])
                    n = min(n, mss)
                    segs.append((nxt[side], rnd.randbytes(n)))
                    nxt[side] += n
                order = list(range(len(segs)))
                if rnd.random() < chaos and len(order) > 1:
                    i = rnd.randrange(len(order) - 1)
                    order[i], order[i + 1] = order[i + 1], order[i]  # out of order
                lost = [rnd.random() < chaos * 0.6 for _ in segs]
                for i in order:
                    seq, data = segs[i]
                    if not lost[i]:
                        emit(side, seq, nxt[other], 0x18 if data else 0x10, data)
                    else:
                        lost_late = rnd.random() < 0.7
                        if lost_late:
                            segs[i] = (seq, data, True)  # retransmit it later
                # ACKs from the other side, some duplicate
                first_hole = None
                for i, sg in enumerate(segs):
                    if lost[i]:
                        first_hole = sg[0]
                        break
                ackno = nxt[side] if first_hole is None else first_hole
                if first_hole is not None and rnd.random() < 0.8:
                    blocks = (segs[-1][0], nxt[side])
                    for _ in range(rnd.choice([1, 3, 3, 3])):
                        emit(other, nxt[other], ackno, 0x10, sack_blocks=blocks)  # duplicate ACK
                    # fast retransmit or timeout retransmit of the lost segment
                    for i, sg in enumerate(segs):
                        if lost[i]:
                            if rnd.random() < 0.5:
                                tick(0.2, 1.5)
                            emit(side, sg[0], nxt[other], 0x18 if sg[1] else 0x10, sg[1])
                    emit(other, nxt[other], nxt[side], 0x10)
                else:
                    if len(segs[-1][1]) > 1 and rnd.random() < 0.25:
                        # acknowledges only part of the last segment
                        emit(other, nxt[other], nxt[side] - len(segs[-1][1]) // 2, 0x10)
                    emit(other, nxt[other], ackno, 0x10)
                    if rnd.random() < chaos:
                        emit(other, nxt[other], ackno, 0x10)  # lone duplicate ACK
                    if rnd.random() < chaos:
                        # SACK blocks on an ACK that also changes the window
                        emit(
                            other,
                            nxt[other],
                            ackno,
                            0x10,
                            w=rnd.choice([1000, win[other]]),
                            sack_blocks=(nxt[side] - 1, nxt[side]),
                        )
                # extras
                r = rnd.random()
                if r < chaos and segs:
                    seq, data = segs[-1][0], segs[-1][1]
                    tick(0.001, 0.2)
                    emit(side, seq, nxt[other], 0x18 if data else 0x10, data)  # spurious/fast retr.
                elif r < chaos * 2:
                    emit(
                        side,
                        nxt[side] - 1,
                        nxt[other],
                        0x10,
                        b"\x00" if rnd.random() < 0.5 else b"",
                    )  # keep-alive
                    emit(other, nxt[other], nxt[side], 0x10)
                elif r < chaos * 3:
                    emit(other, nxt[other], nxt[side], 0x10, w=0)  # zero window
                    tick(0.5, 1.0)
                    emit(side, nxt[side], nxt[other], 0x10, b"\x00")  # window probe
                    emit(other, nxt[other], nxt[side], 0x10, w=0)
                    tick(0.5, 1.0)
                    emit(other, nxt[other], nxt[side], 0x10, w=win[other])  # window update
                elif r < chaos * 4:
                    emit(other, nxt[other], nxt[side], 0x10, w=rnd.choice([100, 2000, 60000]))
                elif r < chaos * 5:
                    # fills the receiver's advertised window exactly
                    w = rnd.choice([200, 600])
                    emit(other, nxt[other], nxt[side], 0x10, w=w)
                    emit(side, nxt[side], nxt[other], 0x18, rnd.randbytes(w))
                    nxt[side] += w
                    emit(other, nxt[other], nxt[side], 0x10, w=win[other])
            r = rnd.random()
            if r < 0.5:
                emit("c", nxt["c"], nxt["s"], 0x11)
                nxt["c"] += 1
                emit("s", nxt["s"], nxt["c"], 0x10)
                emit("s", nxt["s"], nxt["c"], 0x11)
                nxt["s"] += 1
                emit("c", nxt["c"], nxt["s"], 0x10)
            elif r < 0.7:
                emit(rnd.choice(["c", "s"]), nxt["c"], nxt["s"], 0x14)
            elif r < 0.8:
                emit("c", nxt["c"], nxt["s"], 0x11)
                nxt["c"] += 1
                emit("c", nxt["c"] - 1, nxt["s"], 0x11)  # FIN retransmission
        return out

    for i in range(FLOWS):
        for ts, raw in one_flow(1700000000 + rnd.uniform(0, 30), i):
            pkts.append((ts, len(pkts), raw))
    pkts.sort()
    frames = []
    for ts, _, raw in pkts:
        p = Raw(raw)
        p.time = ts
        frames.append(p)
    wrpcap(os.path.join(out_dir, f"flows_seed{seed}.pcap"), frames)
    print("ok", len(frames), os.path.join(out_dir, f"flows_seed{seed}.pcap"))
    generate_options_scan(out_dir)


def generate_options_scan(out_dir):
    """One data segment per (option kind, option length): which options make tshark throw, and
    so hide the sequence analysis and the payload (an HTTP request), differs from kind to kind."""
    pkts = []
    n = 0
    for kind in range(256):
        for olen in [2, 3, 4, 5, 6, 8, 10, 12, 16, 18, 20, 24, 40]:
            body = bytes([kind, olen]) + bytes((7 * i + kind) % 251 for i in range(olen - 2))
            if kind in (0, 1):
                body = bytes([kind]) * olen
            body = body[:olen]
            pad = (-len(body)) % 4
            opts = body + b"\x00" * pad
            if len(opts) > 40:
                continue
            tcp = TCP(sport=2000 + n % 60000, dport=80, seq=1000, ack=2000, flags="PA", window=100)
            raw = bytes(
                Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
                / IP(src="10.9.0.1", dst="10.9.0.2", id=n)
                / tcp
                / Raw(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            )
            # splice the options in: header length field and IP total length change
            ip_hl = 14 + 20
            thl = 20 + len(opts)
            tcp_hdr = bytearray(raw[ip_hl : ip_hl + 20])
            tcp_hdr[12] = (thl // 4) << 4
            payload = raw[ip_hl + 20 :]
            ip_part = bytearray(raw[14:ip_hl])
            total = 20 + thl + len(payload)
            ip_part[2:4] = total.to_bytes(2, "big")
            ip_part[10:12] = b"\x00\x00"
            frame = bytes(raw[:14]) + bytes(ip_part) + bytes(tcp_hdr) + opts + payload
            p = Raw(frame)
            p.time = 1700500000 + n * 0.001
            pkts.append(p)
            n += 1
    wrpcap(os.path.join(out_dir, "options_scan.pcap"), pkts)
    print("ok", n, os.path.join(out_dir, "options_scan.pcap"))


if __name__ == "__main__":
    os.makedirs(sys.argv[1], exist_ok=True)
    generate(sys.argv[1], int(sys.argv[2]))
