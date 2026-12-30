#!/usr/bin/env python3
"""A random (but reproducible) set for checking generalisation rather than overfitting."""

import os
import random
import sys

from scapy.all import (
    ARP,
    ICMP,
    IP,
    TCP,
    UDP,
    Dot1AD,
    Dot1Q,
    Ether,
    ICMPv6EchoReply,
    ICMPv6EchoRequest,
    IPv6,
    IPv6ExtHdrDestOpt,
    IPv6ExtHdrHopByHop,
    Raw,
    wrpcap,
)

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "corpus", "generated")
SEED = int(sys.argv[2]) if len(sys.argv) > 2 else 1
os.makedirs(OUT, exist_ok=True)
R = random.Random(SEED)
# Types 13 and 14: Scapy would fill in the time of day, and the file would differ on every run.
ICMP_TIMES = {"ts_ori": 36_000_000, "ts_rx": 36_000_020, "ts_tx": 36_000_021}


def rb(n):
    return bytes(R.randrange(256) for _ in range(n))


def mac():
    return ":".join(f"{R.randrange(256):02x}" for _ in range(6))


def ip4():
    return ".".join(str(R.randrange(256)) for _ in range(4))


def ip6():
    return ":".join(f"{R.choice([0, 0, R.randrange(65536)]):x}" for _ in range(8))


def tcp_opts():
    o = []
    if R.random() < 0.6:
        o.append(("MSS", R.randrange(536, 9000)))
    if R.random() < 0.4:
        o.append(("NOP", None))
    if R.random() < 0.5:
        o.append(("WScale", R.randrange(15)))
    if R.random() < 0.5:
        o.append(("SAckOK", b""))
    if R.random() < 0.5:
        o.append(("Timestamp", (R.randrange(2**32), R.randrange(2**32))))
    return o


def l4():
    k = R.choice(["tcp", "tcp", "udp", "icmp"])
    if k == "tcp":
        return "tcp", TCP(
            sport=R.randrange(65536),
            dport=R.randrange(65536),
            seq=R.randrange(2**32),
            ack=R.randrange(2**32),
            flags=R.randrange(0x200),
            window=R.randrange(65536),
            urgptr=R.randrange(65536) if R.random() < 0.1 else 0,
            options=tcp_opts(),
        ) / Raw(rb(R.choice([0, 0, 1, 50, 400])))
    if k == "udp":
        return "udp", UDP(sport=R.randrange(65536), dport=R.randrange(65536)) / Raw(
            rb(R.choice([0, 8, 100, 700]))
        )
    head = ICMP(type=R.randrange(19), code=R.randrange(4), **ICMP_TIMES)
    return "icmp", head / Raw(rb(R.choice([0, 8, 56])))


def packet():
    e = Ether(src=mac(), dst=mac())
    for _ in range(R.choice([0, 0, 0, 1, 2])):  # VLAN / QinQ
        e = e / (
            Dot1AD(vlan=R.randrange(4096)) if R.random() < 0.3 else Dot1Q(vlan=R.randrange(4096))
        )
    k = R.choice(["v4", "v4", "v4", "v6", "arp"])
    if k == "arp":
        return e / ARP(op=R.choice([1, 2]), hwsrc=mac(), psrc=ip4(), pdst=ip4())
    if k == "v4":
        name, up = l4()
        flags = R.choice([0, "DF", "MF", "DF"])
        frag = R.choice([0, 0, 0, 5, 100])
        opts = [b"\x01\x01\x01\x00"] if R.random() < 0.1 else []
        ip = IP(
            src=ip4(),
            dst=ip4(),
            ttl=R.randrange(256),
            id=R.randrange(65536),
            flags=flags,
            frag=frag,
            options=[__import__("scapy.all", fromlist=["IPOption"]).IPOption(b"\x01\x01\x01\x00")]
            if opts
            else [],
        )
        return e / ip / up
    name, up = l4()
    if name == "icmp":
        up = R.choice([ICMPv6EchoRequest, ICMPv6EchoReply])(
            id=R.randrange(65536), seq=R.randrange(65536)
        )
    ip = IPv6(
        src=ip6(), dst=ip6(), hlim=R.randrange(256), tc=R.randrange(256), fl=R.randrange(2**20)
    )
    for _ in range(R.choice([0, 0, 1, 2])):
        ip = ip / R.choice([IPv6ExtHdrHopByHop, IPv6ExtHdrDestOpt])()
    return e / ip / up


pkts = []
for i in range(1500):
    p = packet()
    raw = bytes(p)
    r = R.random()
    if r < 0.08:
        p = Raw(raw[: R.randrange(1, len(raw))])  # truncated
    elif r < 0.12:
        b = bytearray(raw)
        b[R.randrange(len(b))] = R.randrange(256)
        p = Raw(bytes(b))  # corrupted byte
    else:
        p = Raw(raw)
    p.time = 1700000000 + i * 0.001
    pkts.append(p)
wrpcap(os.path.join(OUT, f"random_seed{SEED}.pcap"), pkts)
print("ok", len(pkts))

# ICMP/ICMPv6 errors that quote a packet (own seeded RNG: the frames above stay unchanged).
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gen_nested  # noqa: E402

gen_nested.generate(OUT, SEED)

import gen_dns  # noqa: E402

gen_dns.generate(OUT, SEED)

import gen_http  # noqa: E402

gen_http.generate(OUT, SEED)

import gen_rawip  # noqa: E402

gen_rawip.generate(OUT, SEED)

import gen_edge  # noqa: E402

gen_edge.generate(OUT, SEED)

import gen_flows  # noqa: E402

gen_flows.generate(OUT, SEED)

import gen_reasm  # noqa: E402

CORPUS = os.path.dirname(os.path.abspath(OUT))
# Gated (`corpus/reasm/`): realistic HTTP conversations: one request at a time, no loss.
gen_reasm.generate(os.path.join(CORPUS, "reasm"), SEED, chaos=0.0, pipeline=[1])
# Edge corpus (`corpus/reasm_edge/`, known differences, see docs/tshark-behaviour.md): pipelined
# messages, loss, reordering, repeats, tiny segments. `make oracle` reports it, no gate.
gen_reasm.generate(
    os.path.join(CORPUS, "reasm_edge"),
    SEED,
    name="reasm_edge",
    styles=["mss", "random", "small", "headers"],
)

import gen_detect  # noqa: E402

# Protocol detection by heuristics on ports nobody owns (`corpus/detect/`, #32).
gen_detect.generate(os.path.join(CORPUS, "detect"), SEED)

import gen_hart  # noqa: E402

# HART-IP on port 5094 next to HTTP (`corpus/hart/`, #98, #209).
gen_hart.generate(os.path.join(CORPUS, "hart"), SEED)

import gen_overlap  # noqa: E402

# Segments that overlap the previous one (`corpus/overlap/`, #202).
gen_overlap.generate(os.path.join(CORPUS, "overlap"), SEED)

import gen_payload_ports  # noqa: E402

# Ports that take a segment by its payload (`corpus/payload_ports/`, #210).
gen_payload_ports.generate(os.path.join(CORPUS, "payload_ports"), SEED)

import gen_http_header  # noqa: E402

# HTTP header ends, FIN placement, spurious retransmissions and long chunked bodies
# (`corpus/http_header/`, #556, #557).
gen_http_header.generate(os.path.join(CORPUS, "http_header"), SEED)

import gen_http_cuts  # noqa: E402

# HTTP streams cut anywhere, and CONNECT tunnels (`corpus/http_cuts/`, #853, #854, #304).
gen_http_cuts.generate(os.path.join(CORPUS, "http_cuts"), SEED)
