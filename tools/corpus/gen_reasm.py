#!/usr/bin/env python3
"""Seeded HTTP conversations whose messages span several TCP segments, for the reassembly check
(tshark's tcp.desegment_tcp_streams): requests and responses with Content-Length bodies, chunked
bodies, bodies that run to the FIN, header blocks cut anywhere (also inside the request line),
pipelined messages, a message ending in the middle of a segment, bodies that are not HTTP; on port
80, a port tshark owns for HTTP, and on others where only its heuristic applies. Some flows lose,
reorder, repeat or retransmit segments.
Usage: gen_reasm.py <outdir> <seed>
"""

import os
import random
import sys

from scapy.all import IP, TCP, Ether, IPv6, Raw
from scapy.utils import PcapWriter

FLOWS = 70
# Defaults of `generate`; the environment overrides them for ad-hoc runs.
CHAOS = float(os.environ["REASM_CHAOS"]) if "REASM_CHAOS" in os.environ else None
STYLES = os.environ.get("REASM_STYLES", "mss,mss,random").split(",")
PIPELINE = [int(x) for x in os.environ.get("REASM_PIPELINE", "1,1,1,2").split(",")]
PORTS = [80, 80, 80, 8080, 8000, 3000, 5555]


def _body(rnd, n):
    return bytes(rnd.choice(b"abcdefghij \n") for _ in range(n))


def _message(rnd, request, head=False):  # noqa: PLR0911
    """One HTTP message and whether it runs to the FIN (no length). `head`: a response to HEAD."""
    kind = rnd.choice(["cl", "cl", "cl", "chunked", "nolen", "none", "head", "garbage"])
    host = rnd.choice(["example.com", "a.test", "10.0.0.1:8080"])
    hdr = b"Host: " + host.encode() + b"\r\nUser-Agent: oxi\r\n"
    for _ in range(rnd.randrange(0, 12)):
        hdr += b"X-H%d: %s\r\n" % (
            rnd.randrange(100),
            _body(rnd, rnd.randrange(1, 60)).replace(b"\n", b"_"),
        )
    if request:
        method = rnd.choice([b"GET", b"POST", b"PUT", b"HEAD", b"DELETE", b"OPTIONS", b"NOTIFY"])
        line = method + b" /p%d?q=%d HTTP/1.1\r\n" % (rnd.randrange(50), rnd.randrange(999))
        if kind == "garbage":
            return _body(rnd, rnd.randrange(1, 3000)), False
        if kind in ("cl", "chunked", "nolen") and method in (b"POST", b"PUT"):
            n = rnd.choice([0, 10, 700, 1500, 4000, 12000])
            if kind == "chunked":
                parts = [_body(rnd, rnd.randrange(1, 900)) for _ in range(rnd.randrange(1, 5))]
                body = b"".join(b"%x\r\n%s\r\n" % (len(p), p) for p in parts) + b"0\r\n\r\n"
                return line + hdr + b"Transfer-Encoding: chunked\r\n\r\n" + body, False
            return line + hdr + b"Content-Length: %d\r\n\r\n" % n + _body(rnd, n), False
        return line + hdr + b"\r\n", False
    code, text = rnd.choice(
        [
            (200, b"OK"),
            (200, b"OK"),
            (404, b"Not Found"),
            (301, b"Moved"),
            (204, b"No Content"),
            (304, b"Not Modified"),
            (100, b"Continue"),
        ]
    )
    line = b"HTTP/1.1 %d %s\r\n" % (code, text)
    if kind == "garbage":
        return _body(rnd, rnd.randrange(1, 3000)), False
    if head:
        # a response to HEAD: the headers a GET would have, and no body
        return line + hdr + b"Content-Length: %d\r\n\r\n" % rnd.choice([0, 100, 5000]), False
    if code in (204, 304, 100) or kind in ("none", "head"):
        return line + hdr + b"\r\n", False
    n = rnd.choice([0, 10, 500, 1400, 3000, 9000, 30000])
    if kind == "cl":
        return line + hdr + b"Content-Length: %d\r\n\r\n" % n + _body(rnd, n), False
    if kind == "chunked":
        parts = [_body(rnd, rnd.randrange(1, 1500)) for _ in range(rnd.randrange(1, 8))]
        body = b"".join(b"%x\r\n%s\r\n" % (len(p), p) for p in parts) + b"0\r\n\r\n"
        return line + hdr + b"Transfer-Encoding: chunked\r\n\r\n" + body, False
    return line + hdr + b"\r\n" + _body(rnd, n), True  # runs to the FIN


def _chop(rnd, blob, mss, styles):
    style = rnd.choice(styles)
    cuts = []
    pos = 0
    while pos < len(blob):
        if style == "mss":
            n = mss
        elif style == "small":
            n = rnd.randrange(1, 80)
        elif style == "headers":
            n = rnd.choice([rnd.randrange(1, 120), mss])
        else:
            n = rnd.randrange(1, mss + 1)
        cuts.append(blob[pos : pos + n])
        pos += n
    return cuts


def generate(out_dir, seed, name="reasm", chaos=CHAOS, pipeline=None, styles=None):
    """Writes `<name>_seed<seed>.pcap`. `chaos` is the loss/reorder/repeat rate (None: random per
    flow), `pipeline` the choices for the number of requests sent back to back, `styles` how the
    byte stream is cut into segments."""
    pipeline = pipeline or PIPELINE
    styles = styles or STYLES
    rnd = random.Random(f"reasm{seed}")
    pkts = []  # (time, order, bytes)

    def flow(idx, t0):
        v6 = rnd.random() < 0.15
        if v6:
            c, s = f"2001:db8::{idx + 1:x}", "2001:db8:1::1"
        else:
            c, s = f"10.1.{idx // 200}.{idx % 200 + 1}", "192.0.2.80"
        cp = 30000 + idx
        sp = rnd.choice(PORTS)
        mss = rnd.choice([536, 1000, 1460])
        rate = rnd.choice([0.0, 0.0, 0.0, 0.0, 0.1, 0.3])
        if chaos is not None:
            rate = chaos
        seqs = {
            "c": rnd.choice([1000, rnd.randrange(2**32), 2**32 - 2000]),
            "s": rnd.randrange(2**32),
        }
        t = [t0]
        out = []

        def emit(side, seq, ack, flags, data=b""):
            t[0] += rnd.uniform(0.0002, 0.01)
            a, b, ap, bp = (c, s, cp, sp) if side == "c" else (s, c, sp, cp)
            eth = Ether(
                src=f"02:00:00:00:00:0{1 if side == 'c' else 2}",
                dst=f"02:00:00:00:00:0{2 if side == 'c' else 1}",
            )
            ip = IPv6(src=a, dst=b) if v6 else IP(src=a, dst=b, id=rnd.randrange(65536))
            out.append(
                (
                    t[0],
                    bytes(
                        eth
                        / ip
                        / TCP(
                            sport=ap,
                            dport=bp,
                            seq=seq % 2**32,
                            ack=ack % 2**32,
                            flags=flags,
                            window=65535,
                        )
                        / Raw(data)
                    ),
                )
            )

        emit("c", seqs["c"], 0, "S")
        seqs["c"] += 1
        emit("s", seqs["s"], seqs["c"], "SA")
        seqs["s"] += 1
        emit("c", seqs["c"], seqs["s"], "A")
        fin_side = None
        for _ in range(rnd.randrange(1, 4)):
            reqs = [_message(rnd, True)[0] for _ in range(rnd.choice(pipeline))]
            heads = [r.startswith(b"HEAD ") for r in reqs]
            blob = b"".join(reqs)
            for side, first in (("c", blob), ("s", None)):
                if side == "s":
                    msgs = [_message(rnd, False, h) for h in heads]
                    data_all = b"".join(m[0] for m in msgs)
                    until_fin = msgs[-1][1]
                    # a message that runs to the FIN must be the last one
                else:
                    data_all = first
                    until_fin = False
                other = "s" if side == "c" else "c"
                segs = []
                for piece in _chop(rnd, data_all, mss, styles):
                    segs.append((seqs[side], piece))
                    seqs[side] += len(piece)
                order = list(range(len(segs)))
                sent = []
                for i in order:
                    r = rnd.random()
                    if r < rate * 0.3:
                        continue  # lost
                    sent.append(i)
                    if r > 1 - rate * 0.3 and len(sent) > 1:
                        sent[-1], sent[-2] = sent[-2], sent[-1]  # reordered
                for i in sent:
                    seq, data = segs[i]
                    emit(side, seq, seqs[other], "PA", data)
                    if rnd.random() < rate * 0.3:
                        emit(side, seq, seqs[other], "PA", data)  # repeated
                    if rnd.random() < 0.5:
                        emit(other, seqs[other], segs[i][0] + len(data), "A")
                if until_fin:
                    emit(side, seqs[side], seqs[other], "FA")
                    seqs[side] += 1
                    fin_side = side
                    break
            if fin_side:
                break
        if not fin_side and rnd.random() < 0.6:
            emit("c", seqs["c"], seqs["s"], "FA")
        return out

    t = 0.0
    for i in range(FLOWS):
        t += rnd.uniform(0.0, 0.5)
        pkts += flow(i, t)
    pkts.sort(key=lambda x: x[0])
    os.makedirs(out_dir, exist_ok=True)
    w = PcapWriter(os.path.join(out_dir, f"{name}_seed{seed}.pcap"), linktype=1)
    for ts, raw in pkts:
        p = Ether(raw)
        p.time = 1_700_000_000 + ts
        w.write(p)
    w.close()


if __name__ == "__main__":
    generate(sys.argv[1], int(sys.argv[2]))
