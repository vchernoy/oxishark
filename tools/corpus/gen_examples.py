#!/usr/bin/env python3
"""Examples for the web page (web/examples/): small.pcap, reassembly.pcap, retransmission.pcap,
nxdomain.pcap, arp.pcap, icmp.pcap, ndp.pcap, dhcp.pcap, fragments.pcap, portscan.pcap,
teardown.pcap, vlan.pcap, httppipe.pcap, tls.pcap, varied.pcap, bad.pcap.

small.pcap  copy of corpus/synthetic/tcp_http.pcap (5 hand-built frames: handshake, GET, 200).
varied.pcap real kernel traffic on the loopback interface of this machine (needs root,
            dumpcap, openssl, curl): HTTP, DNS, UDP, TCP connect/reset, ICMP ping,
            TLS. Only local traffic and the names example.com / localhost. Re-recorded on every
            run, so the bytes differ each time.
bad.pcap    built with scapy, deterministic: truncated and corrupted frames,
            retransmits, duplicates.

reassembly.pcap
            built with scapy, deterministic: one HTTP connection whose requests and responses are
            split into several TCP segments, so the messages can only be read after reassembly.
            Also written to corpus/synthetic/http_reassembly.pcap for the tshark comparison.

retransmission.pcap
            built with scapy, deterministic: a download in which one segment is lost, the receiver
            answers with duplicate ACKs, the sender retransmits it (fast retransmission) and later
            retransmits a segment after a timeout. Also in corpus/synthetic.

nxdomain.pcap
            built with scapy, deterministic: DNS queries answered with NXDOMAIN, SERVFAIL, REFUSED
            and "no data", between normal answers. Also in corpus/synthetic.

arp.pcap    built with scapy, deterministic: ARP who-has / is-at, a probe, a gratuitous ARP, a
            request that nobody answers. Also in corpus/synthetic.

icmp.pcap   built with scapy, deterministic: ping (echo request and reply) and a UDP traceroute
            seen through the capture filter "icmp": TTL exceeded from three routers and port
            unreachable from the target, each quoting the probe, and an error for a host that
            cannot be reached. Also in corpus/synthetic.

ndp.pcap    built with scapy, deterministic: IPv6 neighbor discovery: duplicate address detection,
            router solicitation and advertisement, neighbor solicitation and advertisement, and a
            neighbor advertisement that claims an address. Also in corpus/synthetic.

dhcp.pcap   built with scapy, deterministic: a DHCP lease (discover, offer, request, ack), a
            renewal, a request for an address on another network that is refused (NAK) and a
            release. Also in corpus/synthetic.

fragments.pcap
            built with scapy, deterministic: UDP datagrams and a ping that are cut into IP
            fragments, one in order, one out of order. Also in corpus/synthetic.

portscan.pcap
            built with scapy, deterministic: a SYN scan of twelve ports: open (SYN/ACK, then a
            reset), closed (RST/ACK) and filtered (no answer). Also in corpus/synthetic.

teardown.pcap
            built with scapy, deterministic: four TCP connections that end in different ways:
            FIN/ACK, half-close, reset in the middle of a transfer, zero window. Also in
            corpus/synthetic.

vlan.pcap   built with scapy, deterministic: frames in two VLANs, an untagged frame, a double-tagged
            (QinQ) frame and a priority tag. Also in corpus/synthetic.

httppipe.pcap
            built with scapy, deterministic: one HTTP connection with three pipelined requests in
            one segment, a chunked response and a chunked request body. Also in corpus/synthetic.

tls.pcap    two real TLS handshakes (TLS 1.2 and TLS 1.3, recorded against a local openssl
            s_server by gen_tls_dissect.py), read from corpus/synthetic, so deterministic. Also
            in corpus/synthetic as tls_handshakes.pcap.

Usage: tools/corpus/gen_examples.py [out_dir] [name ...]
names: small reassembly retransmission nxdomain arp icmp ndp dhcp fragments portscan teardown
      vlan httppipe tls varied bad
"""

import contextlib
import ipaddress
import json
import os
import random
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from scapy.all import (
    ARP,
    BOOTP,
    DHCP,
    DNS,
    DNSQR,
    DNSRR,
    DNSRRSOA,
    ICMP,
    IP,
    TCP,
    UDP,
    Dot1AD,
    Dot1Q,
    Ether,
    ICMPv6ND_NA,
    ICMPv6ND_NS,
    ICMPv6ND_RA,
    ICMPv6ND_RS,
    ICMPv6NDOptDstLLAddr,
    ICMPv6NDOptMTU,
    ICMPv6NDOptPrefixInfo,
    ICMPv6NDOptSrcLLAddr,
    IPerror,
    IPv6,
    Raw,
    UDPerror,
    fragment,
    mac2str,
    rdpcap,
)

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
NAMES = (
    "small",
    "reassembly",
    "retransmission",
    "nxdomain",
    "arp",
    "icmp",
    "ndp",
    "dhcp",
    "fragments",
    "portscan",
    "teardown",
    "vlan",
    "httppipe",
    "tls",
    "varied",
    "bad",
)
args = sys.argv[1:]
OUT = args[0] if args and args[0] not in NAMES else os.path.join(ROOT, "web", "examples")
ONLY = {a for a in args if a in NAMES}
os.makedirs(OUT, exist_ok=True)
LO = "127.0.0.1"
HTTP_PORT, TLS_PORT, DNS_PORT, UDP_PORT, CLOSED = 8080, 4433, 53, 9999, 9
CAPTURE_FILTER = (
    f"port {HTTP_PORT} or port {TLS_PORT} or port {DNS_PORT} or port {UDP_PORT} "
    f"or port {UDP_PORT + 1} or port {CLOSED} or icmp"
)


def want(name):
    return not ONLY or name in ONLY


# ---------------------------------------------------------------- small
def make_small():
    shutil.copy(
        os.path.join(ROOT, "corpus", "synthetic", "tcp_http.pcap"), os.path.join(OUT, "small.pcap")
    )


# ---------------------------------------------------------------- varied
PAGE = (
    b"<html><body>"
    + b"".join(b"<p>line %d of the oxishark demo page</p>\n" % i for i in range(3000))
    + b"</body></html>"
)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"  # keep-alive

    def log_message(self, *args):
        pass

    def reply(self, code, ctype, body):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/":
            self.reply(200, "text/html", b"<html><body>hello</body></html>")
        elif self.path == "/big.html":
            self.reply(200, "text/html", PAGE)
        elif self.path == "/data.json":
            self.reply(200, "application/json", json.dumps({"items": list(range(200))}).encode())
        else:
            self.reply(404, "text/plain", b"not found\n")

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.reply(201, "application/json", json.dumps({"received": len(data)}).encode())


def dns_server(stop):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((LO, DNS_PORT))
    s.settimeout(0.2)
    while not stop.is_set():
        try:
            data, addr = s.recvfrom(512)
        except TimeoutError:
            continue
        q = DNS(data)
        name = q.qd.qname.decode()
        common = {"id": q.id, "qr": 1, "rd": 1, "ra": 1, "qd": q.qd}
        if name.startswith("nosuch"):
            r = DNS(rcode=3, **common)  # NXDOMAIN
        elif q.qd.qtype == 28:
            r = DNS(
                an=DNSRR(rrname=q.qd.qname, type="AAAA", ttl=300, rdata="2001:db8::7"), **common
            )
        else:
            r = DNS(an=DNSRR(rrname=q.qd.qname, ttl=300, rdata="192.0.2.7"), **common)
        s.sendto(bytes(r), addr)
    s.close()


def dns_queries():
    c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    c.settimeout(2)
    todo = [
        ("example.com", "A"),
        ("example.com", "AAAA"),
        ("www.example.com", "A"),
        ("localhost", "A"),
        ("nosuch.example.com", "A"),
        ("nosuch-host.example.com", "AAAA"),
        ("example.com", "A"),
    ]
    for i, (name, qt) in enumerate(todo):
        c.sendto(bytes(DNS(id=0x1000 + i, rd=1, qd=DNSQR(qname=name, qtype=qt))), (LO, DNS_PORT))
        c.recvfrom(512)
    c.close()


def udp_traffic():
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind((LO, UDP_PORT))
    srv.settimeout(2)

    def echo():
        for _ in range(5):
            data, addr = srv.recvfrom(2048)
            srv.sendto(data.upper(), addr)

    t = threading.Thread(target=echo)
    t.start()
    c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    c.settimeout(2)
    for n in (5, 50, 300, 1000, 1400):
        c.sendto(b"udp-payload-" * (n // 12 + 1), (LO, UDP_PORT))
        c.recvfrom(2048)
    t.join()
    srv.close()
    # nobody listens here: the kernel answers with ICMP port unreachable
    c.connect((LO, UDP_PORT + 1))
    c.send(b"anyone there?")
    time.sleep(0.2)
    c.close()


def tcp_connect_reset():
    for _ in range(2):  # closed port: SYN -> RST,ACK
        s = socket.socket()
        with contextlib.suppress(ConnectionRefusedError):
            s.connect((LO, CLOSED))
        s.close()
    # established connection torn down with RST (SO_LINGER 0)
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((LO, CLOSED))
    srv.listen(1)
    c = socket.create_connection((LO, CLOSED))
    conn, _ = srv.accept()
    c.sendall(b"hello, about to be reset\n")
    conn.recv(100)
    conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    conn.close()
    time.sleep(0.2)
    c.close()
    srv.close()


def icmp_ping():
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    s.settimeout(1)
    for seq in range(1, 6):
        body = struct.pack("!BBHHH", 8, 0, 0, 0x4F58, seq) + b"oxishark-ping-" + bytes(range(32))
        csum = 0
        for i in range(0, len(body), 2):
            csum += (body[i] << 8) + body[i + 1]
        csum = ~((csum & 0xFFFF) + (csum >> 16)) & 0xFFFF
        s.sendto(body[:2] + struct.pack("!H", csum) + body[4:], (LO, 0))
        time.sleep(0.05)
    s.close()


def curl(*cargs):
    urls = [a for a in cargs if a.startswith("http")]
    opts = [a for a in cargs if not a.startswith("http")]
    # -o is needed per URL, otherwise the body goes to stdout
    outs = [x for u in urls for x in ("-o", "/dev/null", u)]
    subprocess.run(["curl", "-s", *opts, *outs], check=False, timeout=30)


def http_traffic():
    base = f"http://127.0.0.1:{HTTP_PORT}"
    # one connection, several requests (keep-alive)
    curl(
        "-H",
        "Host: example.com",
        f"{base}/",
        f"{base}/data.json",
        f"{base}/big.html",
        f"{base}/missing.png",
    )
    curl("-H", "Host: example.com", f"{base}/nope", "-A", "oxishark-demo/1.0")
    curl("--data", "name=oxishark&mode=demo", f"{base}/submit")
    curl(
        "-H",
        "Content-Type: application/json",
        "--data",
        json.dumps({"k": "v" * 400}),
        f"{base}/api",
    )
    curl("-H", "Connection: close", f"{base}/big.html")


def tls_traffic(workdir):
    key, crt = os.path.join(workdir, "k.pem"), os.path.join(workdir, "c.pem")
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
        ]
        + ["-keyout", key, "-out", crt, "-days", "2", "-subj", "/CN=example.com"],
        check=True,
        capture_output=True,
    )
    www = os.path.join(workdir, "www")
    os.makedirs(www)
    with open(os.path.join(www, "index.html"), "wb") as f:
        f.write(PAGE[:20000])
    srv = subprocess.Popen(
        ["openssl", "s_server", "-accept", f"{LO}:{TLS_PORT}", "-cert", crt, "-key", key, "-WWW"],
        cwd=www,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    time.sleep(1.0)
    try:
        url = f"https://example.com:{TLS_PORT}/index.html"
        resolve = ["--resolve", f"example.com:{TLS_PORT}:{LO}"]
        curl("-k", *resolve, url, url)  # TLS 1.3
        curl("-k", "--tls-max", "1.2", *resolve, url)  # TLS 1.2
        subprocess.run(
            [
                "openssl",
                "s_client",
                "-connect",
                f"{LO}:{TLS_PORT}",
                "-servername",
                "example.com",
                "-quiet",
            ],
            input=b"GET /index.html HTTP/1.0\r\n\r\n",
            capture_output=True,
            timeout=15,
            check=False,
        )
    finally:
        srv.terminate()
        srv.wait()


def make_varied():
    out = os.path.join(OUT, "varied.pcap")
    work = tempfile.mkdtemp()
    stop = threading.Event()
    http = ThreadingHTTPServer((LO, HTTP_PORT), Handler)
    threading.Thread(target=http.serve_forever, daemon=True).start()
    dns = threading.Thread(target=dns_server, args=(stop,))
    dns.start()
    cap = subprocess.Popen(
        ["dumpcap", "-q", "-i", "lo", "-f", CAPTURE_FILTER, "-P", "-w", out],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    time.sleep(1.5)
    try:
        for _ in range(4):
            for step in (http_traffic, dns_queries, udp_traffic, tcp_connect_reset, icmp_ping):
                step()
                time.sleep(0.2)
        tls_traffic(work)
        time.sleep(0.7)
    finally:
        cap.send_signal(signal.SIGINT)
        cap.wait(timeout=10)
        http.shutdown()
        stop.set()
        dns.join()
        shutil.rmtree(work, ignore_errors=True)
    os.chmod(out, 0o644)
    print(f"varied.pcap {os.path.getsize(out)} bytes, {len(rdpcap(out))} frames")


# ---------------------------------------------------------------- bad
def make_bad():
    rng = random.Random(38)
    m1, m2 = "aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02"
    c, s = "10.0.0.5", "93.184.216.34"
    fwd, rev = Ether(src=m1, dst=m2) / IP(src=c, dst=s), Ether(src=m2, dst=m1) / IP(src=s, dst=c)
    req = b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n"
    body = b"<html>" + b"x" * 1200 + b"</html>"
    resp = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body) + body
    sp, dp = 40001, 80
    syn = fwd / TCP(sport=sp, dport=dp, flags="S", seq=1000)
    synack = rev / TCP(sport=dp, dport=sp, flags="SA", seq=5000, ack=1001)
    ack = fwd / TCP(sport=sp, dport=dp, flags="A", seq=1001, ack=5001)
    get = fwd / TCP(sport=sp, dport=dp, flags="PA", seq=1001, ack=5001) / Raw(req)
    seg = [
        rev
        / TCP(
            sport=dp,
            dport=sp,
            flags="PA" if i == 2 else "A",
            seq=5001 + 500 * i,
            ack=1001 + len(req),
        )
        / Raw(resp[500 * i : 500 * (i + 1)])
        for i in range(3)
    ]
    dup_ack = fwd / TCP(sport=sp, dport=dp, flags="A", seq=1001 + len(req), ack=5001)
    frames = [syn, synack, ack, get, get, get]  # request retransmitted twice
    frames += [seg[0], seg[2], seg[1], seg[1], seg[0]]  # out of order, then duplicates
    frames += [dup_ack] * 4
    frames += [synack, syn]  # late duplicate handshake
    frames += [fwd / TCP(sport=sp, dport=dp, flags="R", seq=99999, ack=0)]
    frames += [
        fwd / TCP(sport=sp, dport=dp, flags="FSRPAUEC", seq=1, ack=1, urgptr=65535, window=0)
    ]
    dnsq = (
        Ether(src=m1, dst=m2)
        / IP(src=c, dst="10.0.0.1")
        / UDP(sport=5000, dport=53)
        / DNS(id=7, rd=1, qd=DNSQR(qname="example.com"))
    )
    raw = [bytes(f) for f in frames] + [bytes(dnsq)]

    icmp_err = rev / ICMP(type=3, code=3) / IP(src=c, dst=s) / UDP(sport=1, dport=2)
    good = [bytes(f) for f in (syn, get, seg[0], dnsq, icmp_err)]
    bad = []
    for g in good:  # truncated at every interesting offset
        for n in (0, 1, 6, 13, 14, 15, 20, 33, 34, 35, 40, 47, 53, 54, 60):
            if n < len(g):
                bad.append(g[:n])

    def patch(g, off, val):
        b = bytearray(g)
        b[off : off + len(val)] = val
        return bytes(b)

    ip = 14
    sb, db = bytes(syn), bytes(dnsq)
    bad += [
        patch(sb, ip, b"\x42"),  # IHL 2
        patch(sb, ip, b"\x4f"),  # IHL 15, header longer than the frame
        patch(sb, ip, b"\x75"),  # IP version 7
        patch(sb, ip + 2, b"\xff\xff"),  # total length > frame
        patch(sb, ip + 2, b"\x00\x05"),  # total length < header
        patch(sb, ip + 6, b"\x1f\xff"),  # fragment offset at the end
        patch(sb, ip + 9, b"\xfd"),  # unknown protocol
        patch(sb, ip + 8, b"\x00"),  # TTL 0
        patch(sb, ip + 10, b"\xde\xad"),  # bad IP checksum
        patch(sb, ip + 20 + 12, b"\x00"),  # TCP data offset 0
        patch(sb, ip + 20 + 12, b"\xf0"),  # TCP data offset 15, options beyond the frame
        patch(sb, ip + 20 + 16, b"\x00\x00"),  # TCP checksum 0
        patch(bytes(get), ip + 20 + 20, b"\x07\xff\x00\x00"),  # garbage payload
        patch(sb, 12, b"\x08\x06"),  # ethertype ARP on an IPv4 payload
        patch(sb, 12, b"\x86\xdd"),  # ethertype IPv6 on an IPv4 payload
        patch(sb, 12, b"\x81\x00"),  # VLAN tag cut short
        patch(db, ip + 20 + 4, b"\x00\x03"),  # UDP length 3
        patch(db, ip + 20 + 4, b"\xff\xff"),  # UDP length > frame
        patch(db, ip + 28 + 4, b"\xff" * 8),  # absurd DNS counts
        patch(db, ip + 28 + 12, b"\xc0\x0c"),  # DNS name = compression pointer to itself
        patch(db, ip + 28 + 12, b"\x3f" + b"A" * 8),  # DNS label longer than the message
    ]
    for g in good:  # a few random byte flips each (seeded)
        for _ in range(12):
            b = bytearray(g)
            for _ in range(rng.randint(1, 4)):
                b[rng.randrange(len(b))] = rng.randrange(256)
            bad.append(bytes(b))
    for n in (1, 2, 5, 14, 60, 200):  # junk frames
        bad.append(bytes(rng.randrange(256) for _ in range(n)))
    bad += [b"", bytes(1600)]  # empty and all-zero jumbo frame
    path = os.path.join(OUT, "bad.pcap")
    with open(path, "wb") as f:  # classic pcap, Ethernet; the broken frames are just bytes
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for i, x in enumerate(raw + bad):
            t = 1700000000 + i // 100, (i % 100) * 10000
            f.write(struct.pack("<IIII", *t, len(x), len(x)) + x)
    pkts = raw + bad
    print(f"bad.pcap {os.path.getsize(path)} bytes, {len(pkts)} frames")


# ---------------------------------------------------------------- reassembly
def make_reassembly():
    m1, m2 = "aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02"
    c, s = "10.0.0.5", "93.184.216.34"
    sp, dp, mss = 41234, 80, 600
    fwd, rev = Ether(src=m1, dst=m2) / IP(src=c, dst=s), Ether(src=m2, dst=m1) / IP(src=s, dst=c)
    seq = {"c": 1000, "s": 5000}
    frames = []

    def send(who, payload=b"", flags="A"):
        """One frame from the client ("c") or the server ("s"); advances its sequence number."""
        mine, other = ("c", "s") if who == "c" else ("s", "c")
        base, ports = (fwd, (sp, dp)) if who == "c" else (rev, (dp, sp))
        tcp = TCP(sport=ports[0], dport=ports[1], flags=flags, seq=seq[mine], ack=seq[other])
        frames.append(base / tcp / Raw(payload) if payload else base / tcp)
        seq[mine] += len(payload) + ("S" in flags or "F" in flags)

    def message(who, data, cuts):
        """Send `data` cut at given offsets and every `mss` bytes; every second segment is acked."""
        points = sorted(set(cuts) | set(range(mss, len(data), mss)))
        parts = [data[a:b] for a, b in zip([0, *points], [*points, len(data)], strict=True)]
        other = "s" if who == "c" else "c"
        for i, part in enumerate(parts):
            send(who, part, "PA" if i == len(parts) - 1 else "A")
            if i % 2 == 1 or i == len(parts) - 1:
                send(other)

    send("c", flags="S")
    send("s", flags="SA")
    send("c")
    request = (
        b"GET /reports/summary.html HTTP/1.1\r\nHost: example.com\r\n"
        b"User-Agent: oxishark-demo\r\nAccept: text/html\r\n\r\n"
    )
    # cut inside the header names: no segment alone is a complete request
    message("c", request, [request.index(b"Host") + 2, request.index(b"Agent") + 2])
    body = (
        b"<html><body>\n"
        + b"".join(
            b"<p>Row %02d of the summary: reassembled from several TCP segments.</p>\n" % i
            for i in range(40)
        )
        + b"</body></html>\n"
    )
    head = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: %d\r\n\r\n" % len(body)
    # the first cut is inside "Content-Length", the second inside the body
    message("s", head + body, [head.index(b"Length") + 3])
    post_body = (
        b'{"report": "summary", "rows": [' + b", ".join(b"%d" % i for i in range(90)) + b"]}"
    )
    post = (
        b"POST /reports/archive HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/json\r\n"
        b"Content-Length: %d\r\n\r\n" % len(post_body)
    ) + post_body
    message("c", post, [post.index(b"Content-Type") + 4, post.index(b"\r\n\r\n") + 4])
    reply = b'{"status": "archived"}'
    message(
        "s",
        b"HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n"
        % len(reply)
        + reply,
        [20],
    )
    send("c", flags="FA")
    send("s", flags="FA")
    send("c")
    save("reassembly", "http_reassembly", frames)


def save(name, corpus_name, frames, times=None):
    """Writes a classic pcap (Ethernet); `times` are seconds per frame, default 10 ms apart."""
    path = os.path.join(OUT, f"{name}.pcap")
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for i, frame in enumerate(frames):
            raw = bytes(frame)
            t = round((times[i] if times else i * 0.01) * 1e6)
            f.write(
                struct.pack("<IIII", 1700000000 + t // 10**6, t % 10**6, len(raw), len(raw)) + raw
            )
    if os.path.join(ROOT, "web", "examples") == OUT:
        shutil.copy(path, os.path.join(ROOT, "corpus", "synthetic", f"{corpus_name}.pcap"))
    print(f"{name}.pcap {os.path.getsize(path)} bytes, {len(frames)} frames")


# ---------------------------------------------------------------- retransmission
def make_retransmission():
    m1, m2 = "aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02"
    c, s = "10.0.0.5", "93.184.216.34"
    sp, dp, mss, n = 41300, 80, 1000, 7
    fwd, rev = Ether(src=m1, dst=m2) / IP(src=c, dst=s), Ether(src=m2, dst=m1) / IP(src=s, dst=c)
    seq = {"c": 2000, "s": 9000}
    frames, times = [], []
    clock = [0.0]

    def send(who, payload=b"", flags="A", dt=0.001, ack=None, seqno=None):
        """One frame after `dt` s; `seqno` resends old data, `ack` overrides the ACK number."""
        mine, other = ("c", "s") if who == "c" else ("s", "c")
        base, ports = (fwd, (sp, dp)) if who == "c" else (rev, (dp, sp))
        tcp = TCP(
            sport=ports[0],
            dport=ports[1],
            flags=flags,
            seq=seq[mine] if seqno is None else seqno,
            ack=seq[other] if ack is None else ack,
        )
        frames.append(base / tcp / Raw(payload) if payload else base / tcp)
        clock[0] += dt
        times.append(clock[0])
        if seqno is None:
            seq[mine] += len(payload) + ("S" in flags or "F" in flags)

    send("c", flags="S", dt=0)
    send("s", flags="SA", dt=0.020)
    send("c", dt=0.020)
    send("c", b"GET /files/archive.bin HTTP/1.1\r\nHost: example.com\r\n\r\n", "PA", dt=0.001)
    template = (
        b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: %d\r\n\r\n"
    )
    size = next(k for k in range(n * mss) if len(template % k) + k == n * mss)
    head = template % size
    data = head + bytes(i % 251 for i in range(n * mss - len(head)))
    chunks = [data[i : i + mss] for i in range(0, n * mss, mss)]
    first = seq["s"]
    # seven segments go out back to back; the capture is near the server, so all of them show
    # up, but the second one is lost on the way to the client
    for i, chunk in enumerate(chunks[:5]):
        send("s", chunk, "A", dt=0.015 if i == 0 else 0.0005)
    send("c", ack=first + mss, dt=0.020)  # the client has segment 1 only
    for _ in range(3):  # segments 3, 4 and 5 arrive: the same ACK again (duplicate ACKs)
        send("c", ack=first + mss, dt=0.0006)
    send("s", chunks[1], "A", dt=0.001, seqno=first + mss)  # fast retransmission
    send("c", ack=first + 5 * mss, dt=0.020)
    # segments 6 and 7: the sixth is lost and nothing follows it, so the timer has to fire
    send("s", chunks[5], "A", dt=0.002)
    send("s", chunks[6], "PA", dt=0.0005)
    send("c", ack=first + 5 * mss, dt=0.020)  # the client still waits for segment 6
    send("s", chunks[5], "A", dt=0.250, seqno=first + 5 * mss)  # retransmission after a timeout
    send("c", ack=first + n * mss, dt=0.020)
    send("c", flags="FA", dt=0.100)
    send("s", flags="FA", dt=0.020)
    send("c", dt=0.020)
    save("retransmission", "tcp_retransmission", frames, times)


# ---------------------------------------------------------------- nxdomain
def make_nxdomain():
    m1, m2 = "aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02"
    c, r = "10.0.0.5", "10.0.0.1"
    soa = DNSRRSOA(
        rrname="example.com",
        ttl=900,
        mname="ns1.example.com",
        rname="hostmaster.example.com",
        serial=2026122201,
        refresh=7200,
        retry=900,
        expire=1209600,
        minimum=300,
    )
    answer = {"A": "93.184.216.34", "TXT": "v=spf1 -all"}
    # (name, type, outcome): "ok" is a normal answer, "nodata" a successful answer without records
    queries = [
        ("www.example.com", "A", "ok"),
        ("wwww.example.com", "A", "nxdomain"),
        ("www.example.com", "AAAA", "nodata"),
        ("nosuchhost.example.org", "A", "nxdomain"),
        ("lame.broken-zone.example", "A", "servfail"),
        ("intranet.corp.example", "A", "refused"),
        ("example.com", "TXT", "ok"),
        ("_ldap._tcp.example.invalid", "SRV", "nxdomain"),
    ]
    frames, times, clock = [], [], 0.0
    for i, (name, kind, outcome) in enumerate(queries):
        sport, ident = 50000 + i * 7, 0x1A00 + i * 0x11
        qd = DNSQR(qname=name, qtype=kind)
        up = Ether(src=m1, dst=m2) / IP(src=c, dst=r) / UDP(sport=sport, dport=53)
        down = Ether(src=m2, dst=m1) / IP(src=r, dst=c) / UDP(sport=53, dport=sport)
        frames.append(up / DNS(id=ident, rd=1, qd=qd))
        clock += 1.0 if i else 0.0
        times.append(clock)
        common = {"id": ident, "qr": 1, "rd": 1, "ra": 1, "qd": qd}
        if outcome == "ok":
            records = DNSRR(rrname=name, type=kind, ttl=300, rdata=answer[kind])
            reply = DNS(an=records, **common)
        elif outcome == "nodata":
            reply = DNS(ns=soa, **common)
        elif outcome == "nxdomain":
            reply = DNS(rcode=3, ns=soa, **common)
        else:
            reply = DNS(rcode={"servfail": 2, "refused": 5}[outcome], **common)
        frames.append(down / reply)
        clock += 0.012 + 0.003 * (i % 3)
        times.append(clock)
    save("nxdomain", "dns_nxdomain", frames, times)


# ---------------------------------------------------------------- arp
def make_arp():
    a, b, r = "aa:bb:cc:00:00:0a", "aa:bb:cc:00:00:0b", "aa:bb:cc:00:00:01"
    bc, zero = "ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"
    ia, ib, ir, ic = "192.168.1.10", "192.168.1.20", "192.168.1.1", "192.168.1.77"
    frames, times = [], []
    clock = [0.0]

    def add(frame, dt):
        clock[0] += dt
        frames.append(frame)
        times.append(clock[0])

    def who_has(src, hwsrc, psrc, pdst):
        return Ether(src=hwsrc, dst=bc) / ARP(op=1, hwsrc=hwsrc, psrc=psrc, hwdst=zero, pdst=pdst)

    def is_at(src, dst, psrc, pdst):
        return Ether(src=src, dst=dst) / ARP(op=2, hwsrc=src, psrc=psrc, hwdst=dst, pdst=pdst)

    # A resolves the router and B, each answered in a few milliseconds
    add(who_has(a, a, ia, ir), 0)
    add(is_at(r, a, ir, ia), 0.0008)
    add(who_has(a, a, ia, ib), 0.4)
    add(is_at(b, a, ib, ia), 0.0011)
    # B refreshes its entry for A with a request that is sent straight to A (unicast)
    add(Ether(src=b, dst=a) / ARP(op=1, hwsrc=b, psrc=ib, hwdst=a, pdst=ia), 2.0)
    add(is_at(a, b, ia, ib), 0.0007)
    # a probe (sender address 0.0.0.0) for an address that is free, then an announcement of it
    add(Ether(src=a, dst=bc) / ARP(op=1, hwsrc=a, psrc="0.0.0.0", hwdst=zero, pdst=ic), 3.0)
    add(Ether(src=a, dst=bc) / ARP(op=1, hwsrc=a, psrc="0.0.0.0", hwdst=zero, pdst=ic), 1.0)
    add(Ether(src=a, dst=bc) / ARP(op=1, hwsrc=a, psrc=ic, hwdst=zero, pdst=ic), 2.0)
    # a gratuitous reply: the router tells everybody its address again
    add(Ether(src=r, dst=bc) / ARP(op=2, hwsrc=r, psrc=ir, hwdst=bc, pdst=ir), 5.0)
    # a request for a host that is not there: asked three times, never answered
    for dt in (4.0, 1.0, 2.0):
        add(who_has(a, a, ia, "192.168.1.99"), dt)
    save("arp", "arp_resolution", frames, times)


# ---------------------------------------------------------------- icmp
def make_icmp():
    m1, m2 = "aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02"
    c, t = "10.0.0.5", "93.184.216.34"
    hops = ["10.0.0.1", "172.16.4.1", "198.51.100.9"]
    frames, times = [], []
    clock = [0.0]

    def add(frame, dt):
        clock[0] += dt
        frames.append(frame)
        times.append(clock[0])

    # ping: three echo requests, one second apart
    for i in range(3):
        payload = bytes(range(32))
        request = Ether(src=m1, dst=m2) / IP(src=c, dst=t, id=0x2000 + i)
        add(request / ICMP(type=8, id=0x4D2, seq=i + 1) / Raw(payload), 1.0 if i else 0)
        add(
            Ether(src=m2, dst=m1)
            / IP(src=t, dst=c, id=0x7000 + i)
            / ICMP(type=0, id=0x4D2, seq=i + 1)
            / Raw(payload),
            0.021 + 0.002 * i,
        )
    # traceroute: UDP probes to a high port with TTL 1, 2, 3 (three per hop) and finally to the
    # target. The capture was taken with the filter "icmp", so the probes are not in the file;
    # what is left are the error messages, each quoting the probe that caused it
    ident = 0x3000
    for ttl in (1, 2, 3, 4):
        for k in range(3):
            sport, dport = 40100 + (ttl - 1) * 3 + k, 33434 + (ttl - 1) * 3 + k
            quoted = (
                IPerror(src=c, dst=t, ttl=1 if ttl < 4 else 64, id=ident)
                / UDPerror(sport=sport, dport=dport, len=40)
                / Raw(bytes(32))
            )
            if ttl < 4:
                err, src = ICMP(type=11, code=0), hops[ttl - 1]  # TTL exceeded in transit
            else:
                err, src = ICMP(type=3, code=3), t  # port unreachable: the probe arrived
            add(
                Ether(src=m2, dst=m1)
                / IP(src=src, dst=c, id=0x7100 + ident - 0x3000, ttl=64 - ttl)
                / err
                / quoted,
                1.5 if ident == 0x3000 else 0.004 * ttl + 0.001 * k,
            )
            ident += 1
    # a ping to a host on a remote network that the first router cannot reach: host unreachable
    add(
        Ether(src=m2, dst=m1)
        / IP(src=hops[0], dst=c, id=0x7200)
        / ICMP(type=3, code=1)
        / IPerror(src=c, dst="203.0.113.7", id=0x3100, proto=1)
        / ICMP(type=8, id=0x4D3, seq=1)
        / Raw(bytes(32)),
        3.0,
    )
    save("icmp", "icmp_ping_traceroute", frames, times)


def timeline():
    """Returns (frames, times, add); `add(frame, dt)` appends a frame `dt` s after the last."""
    frames, times, clock = [], [], [0.0]

    def add(frame, dt):
        clock[0] += dt
        frames.append(frame)
        times.append(clock[0])

    return frames, times, add


# ---------------------------------------------------------------- ndp
def solicited_node(addr):
    """Solicited-node multicast address and Ethernet address of an IPv6 unicast address."""
    low = ipaddress.IPv6Address(addr).packed[-3:]
    group = f"ff02::1:ff{low[0]:02x}:{low[1] << 8 | low[2]:04x}"
    return group, "33:33:ff:" + ":".join(f"{b:02x}" for b in low)


def make_ndp():
    host, rtr, peer = "aa:bb:cc:00:00:0a", "aa:bb:cc:00:00:01", "aa:bb:cc:00:00:0b"
    h_ll, r_ll, p_ll = "fe80::a8bb:ccff:fe00:a", "fe80::a8bb:ccff:fe00:1", "fe80::a8bb:ccff:fe00:b"
    h_gl, p_gl = "2001:db8:0:1::a", "2001:db8:0:1::b"
    all_nodes, all_nodes_mac = "ff02::1", "33:33:00:00:00:01"
    all_routers, all_routers_mac = "ff02::2", "33:33:00:00:00:02"
    frames, times, add = timeline()

    def nd(src_mac, dst_mac, src, dst, message, *options):
        packet = Ether(src=src_mac, dst=dst_mac) / IPv6(src=src, dst=dst, hlim=255) / message
        for option in options:
            packet = packet / option
        return packet

    def lladdr(mac):
        return ICMPv6NDOptSrcLLAddr(lladdr=mac)

    def target(mac):
        return ICMPv6NDOptDstLLAddr(lladdr=mac)

    def advertisement():
        prefix = ICMPv6NDOptPrefixInfo(
            prefixlen=64,
            L=1,
            A=1,
            validlifetime=86400,
            preferredlifetime=14400,
            prefix="2001:db8:0:1::",
        )
        message = ICMPv6ND_RA(chlim=64, routerlifetime=1800)
        return message, lladdr(rtr), ICMPv6NDOptMTU(mtu=1500), prefix

    def solicit(src_mac, src, tgt, dst=None, dst_mac=None):
        group, group_mac = solicited_node(tgt)
        dst, dst_mac = dst or group, dst_mac or group_mac
        options = [lladdr(src_mac)] if src != "::" else []
        return nd(src_mac, dst_mac, src, dst, ICMPv6ND_NS(tgt=tgt), *options)

    # the host joins the link: duplicate address detection for its link-local address (the source
    # is the unspecified address and nobody answers), then a router solicitation
    add(solicit(host, "::", h_ll), 0)
    add(nd(host, all_routers_mac, h_ll, all_routers, ICMPv6ND_RS(), lladdr(host)), 1.0)
    add(nd(rtr, host, r_ll, h_ll, *advertisement()), 0.0012)
    # duplicate address detection for the global address configured from the advertised prefix
    add(solicit(host, "::", h_gl), 1.0)
    # the host resolves the router and a neighbor (multicast request, unicast answer)
    add(solicit(host, h_gl, r_ll), 2.0)
    answer = ICMPv6ND_NA(R=1, S=1, O=1, tgt=r_ll)
    add(nd(rtr, host, r_ll, h_gl, answer, target(rtr)), 0.0009)
    add(solicit(host, h_gl, p_gl), 3.0)
    answer = ICMPv6ND_NA(R=0, S=1, O=1, tgt=p_gl)
    add(nd(peer, host, p_ll, h_gl, answer, target(peer)), 0.0011)
    # later the neighbor entry is checked again with a unicast solicitation
    add(solicit(host, h_gl, p_gl, dst=p_gl, dst_mac=peer), 30.0)
    add(nd(peer, host, p_gl, h_gl, ICMPv6ND_NA(R=0, S=1, O=0, tgt=p_gl)), 0.0008)
    # an unsolicited advertisement (S=0) to everybody, then a router advertisement nobody asked for
    unsolicited = ICMPv6ND_NA(R=1, S=0, O=1, tgt=r_ll)
    add(nd(rtr, all_nodes_mac, r_ll, all_nodes, unsolicited, target(rtr)), 20.0)
    add(nd(rtr, all_nodes_mac, r_ll, all_nodes, *advertisement()), 40.0)
    save("ndp", "ipv6_neighbor_discovery", frames, times)


# ---------------------------------------------------------------- dhcp
def make_dhcp():
    cm, sm = "aa:bb:cc:00:00:0a", "aa:bb:cc:00:00:01"
    server, mine, other = "192.168.1.1", "192.168.1.50", "10.9.8.7"
    bc, bc_ip = "ff:ff:ff:ff:ff:ff", "255.255.255.255"
    frames, times, add = timeline()
    host = ("hostname", "laptop")
    wanted = ("param_req_list", [1, 3, 6, 15, 51, 58, 59])
    lease = [
        ("server_id", server),
        ("lease_time", 3600),
        ("renewal_time", 1800),
        ("rebinding_time", 3150),
        ("subnet_mask", "255.255.255.0"),
        ("router", server),
        ("name_server", server),
        ("domain", "home.example"),
    ]

    def message(xid, op, options, ciaddr="0.0.0.0", yiaddr="0.0.0.0", flags=0x8000):
        boot = BOOTP(op=op, xid=xid, chaddr=mac2str(cm) + bytes(10), ciaddr=ciaddr, yiaddr=yiaddr)
        boot.flags = flags
        boot.siaddr = server if op == 2 else "0.0.0.0"
        return boot / DHCP(options=[*options, "end"])

    def client(xid, options, src="0.0.0.0", dst=bc_ip, ciaddr="0.0.0.0", flags=0x8000):
        eth = Ether(src=cm, dst=bc if dst == bc_ip else sm) / IP(src=src, dst=dst)
        return eth / UDP(sport=68, dport=67) / message(xid, 1, options, ciaddr, flags=flags)

    def reply(xid, options, yiaddr="0.0.0.0", ciaddr="0.0.0.0"):
        unicast = ciaddr != "0.0.0.0"
        eth = Ether(src=sm, dst=cm if unicast else bc) / IP(
            src=server, dst=ciaddr if unicast else bc_ip
        )
        flags = 0 if unicast else 0x8000
        return eth / UDP(sport=67, dport=68) / message(xid, 2, options, ciaddr, yiaddr, flags)

    # discover, offer, request, ack
    xid = 0x3903F326
    add(client(xid, [("message-type", "discover"), host, wanted]), 0)
    add(reply(xid, [("message-type", "offer"), *lease], yiaddr=mine), 0.012)
    request = [("message-type", "request"), ("requested_addr", mine), ("server_id", server)]
    add(client(xid, [*request, host, wanted]), 0.004)
    add(reply(xid, [("message-type", "ack"), *lease], yiaddr=mine), 0.010)
    # half a lease later: the client renews, talking to its server directly (unicast)
    xid = 0x5A1B2C3D
    renew = [("message-type", "request"), host, wanted]
    add(client(xid, renew, src=mine, dst=server, ciaddr=mine, flags=0), 1800.0)
    add(reply(xid, [("message-type", "ack"), *lease], yiaddr=mine, ciaddr=mine), 0.003)
    # the laptop moves to another network and asks to keep its address: that server refuses
    xid = 0x77C0FFEE
    add(client(xid, [("message-type", "request"), ("requested_addr", mine), wanted]), 600.0)
    refusal = [("message-type", "nak"), ("server_id", server), ("message", "wrong network")]
    add(reply(xid, refusal), 0.006)
    xid = 0x77C0FFEF
    add(client(xid, [("message-type", "discover"), host, wanted]), 0.9)
    add(reply(xid, [("message-type", "offer"), *lease], yiaddr=other), 0.010)
    # the host is shut down: it gives the address back
    xid = 0x1122AABB
    release = [("message-type", "release"), ("server_id", server)]
    add(client(xid, release, src=mine, dst=server, ciaddr=mine, flags=0), 900.0)
    save("dhcp", "dhcp_lease", frames, times)


# ---------------------------------------------------------------- fragments
def make_fragments():
    m1, m2 = "aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02"
    c, s = "10.0.0.5", "10.0.0.9"
    frames, times, add = timeline()

    def datagram(src, dst, payload, ident, proto):
        base = IP(src=src, dst=dst, id=ident, proto=proto)
        return fragment(base / Raw(payload), fragsize=1480)

    def wire(packets, src_mac, dst_mac):
        return [Ether(src=src_mac, dst=dst_mac) / p for p in packets]

    body = bytes(i % 251 for i in range(3000))
    # 1. a UDP datagram of 3008 bytes in three fragments, in order; a reply of the same size
    udp = bytes(UDP(sport=40001, dport=7) / Raw(body))
    for i, f in enumerate(wire(datagram(c, s, udp, 0x1111, 17), m1, m2)):
        add(f, 0 if not i else 0.0002)
    udp = bytes(UDP(sport=7, dport=40001) / Raw(body))
    for i, f in enumerate(wire(datagram(s, c, udp, 0x2222, 17), m2, m1)):
        add(f, 0.0005 if not i else 0.0002)
    # 2. the next datagram arrives out of order: last fragment, first, then the middle one
    udp = bytes(UDP(sport=40002, dport=7) / Raw(body))
    parts = wire(datagram(c, s, udp, 0x1112, 17), m1, m2)
    for dt, i in zip((1.0, 0.0003, 0.0004), (2, 0, 1), strict=True):
        add(parts[i], dt)
    # 3. a ping with a 4000 byte payload: the request and the reply are both fragmented
    icmp = bytes(ICMP(type=8, id=0x77, seq=1) / Raw(bytes(range(256)) * 15 + bytes(160)))
    for i, f in enumerate(wire(datagram(c, s, icmp, 0x1113, 1), m1, m2)):
        add(f, 2.0 if not i else 0.0002)
    icmp = bytes(ICMP(type=0, id=0x77, seq=1) / Raw(bytes(range(256)) * 15 + bytes(160)))
    for i, f in enumerate(wire(datagram(s, c, icmp, 0x2223, 1), m2, m1)):
        add(f, 0.001 if not i else 0.0002)
    # 4. a datagram whose middle fragment never arrives (the others stay unassembled)
    udp = bytes(UDP(sport=40003, dport=7) / Raw(body))
    parts = wire(datagram(c, s, udp, 0x1114, 17), m1, m2)
    add(parts[0], 3.0)
    add(parts[2], 0.0003)
    save("fragments", "ip_fragments", frames, times)


# ---------------------------------------------------------------- portscan
def make_portscan():
    ms, mt = "aa:bb:cc:00:00:66", "aa:bb:cc:00:00:05"
    scanner, target = "10.0.0.66", "10.0.0.5"
    frames, times, add = timeline()
    sport, isn_s, isn_t = 54321, 0x5CA11000, 0x70000000
    open_ports, closed, filtered = {22, 80, 443}, {21, 23, 25, 110, 3306}, {139, 445, 8080}
    out = Ether(src=ms, dst=mt) / IP(src=scanner, dst=target, ttl=47)
    back = Ether(src=mt, dst=ms) / IP(src=target, dst=scanner)
    first = True
    for port in sorted(open_ports | closed | filtered):
        isn = isn_s + port
        syn = TCP(sport=sport, dport=port, flags="S", seq=isn, window=1024)
        add(out / syn, 0.0 if first else 0.0004)
        first = False
        if port in open_ports:
            synack = TCP(sport=port, dport=sport, flags="SA", seq=isn_t + port, ack=isn + 1)
            add(back / synack, 0.0003)
            # a half-open scan: the scanner never completes the handshake, it resets it
            rst = TCP(sport=sport, dport=port, flags="R", seq=isn + 1, window=0)
            add(out / rst, 0.0002)
        elif port in closed:
            rst = TCP(sport=port, dport=sport, flags="RA", seq=0, ack=isn + 1)
            add(back / rst, 0.0003)
        else:
            # nothing comes back: the scanner tries once more a second later and gives up
            add(out / TCP(sport=sport, dport=port, flags="S", seq=isn, window=1024), 1.0)
    save("portscan", "tcp_port_scan", frames, times)


# ---------------------------------------------------------------- teardown
def make_teardown():
    m1, m2 = "aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02"
    c, s = "10.0.0.5", "10.0.0.9"
    frames, times, add = timeline()

    class Conn:
        """One TCP connection; `send` keeps sequence numbers consistent (data and FIN count)."""

        def __init__(self, sport, dport, isn_c, isn_s):
            self.ports = {"c": (sport, dport), "s": (dport, sport)}
            self.seq = {"c": isn_c, "s": isn_s}
            self.ip = {
                "c": Ether(src=m1, dst=m2) / IP(src=c, dst=s),
                "s": Ether(src=m2, dst=m1) / IP(src=s, dst=c),
            }

        def send(self, who, flags="A", data=b"", dt=0.001, win=64240, ack=None, seq=None):
            other = "s" if who == "c" else "c"
            tcp = TCP(
                sport=self.ports[who][0],
                dport=self.ports[who][1],
                flags=flags,
                seq=self.seq[who] if seq is None else seq,
                ack=self.seq[other] if ack is None else ack,
                window=win,
            )
            add(self.ip[who] / tcp / Raw(data) if data else self.ip[who] / tcp, dt)
            if seq is None:
                self.seq[who] += len(data) + ("S" in flags) + ("F" in flags)

        def open(self, dt):
            self.send("c", "S", dt=dt)
            self.send("s", "SA", dt=0.010)
            self.send("c", dt=0.010)

    # 1. an orderly close: the client sends FIN first, the server answers with its own FIN
    a = Conn(40001, 80, 1000, 5000)
    a.open(0)
    a.send("c", "PA", b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n", 0.001)
    a.send("s", "A", dt=0.005)
    a.send("s", "PA", b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", 0.002)
    a.send("c", "FA", dt=0.020)
    a.send("s", "A", dt=0.002)
    a.send("s", "FA", dt=0.002)
    a.send("c", "A", dt=0.010)
    # 2. a half-close: the client is done sending and says so, the server keeps sending
    b = Conn(40002, 5001, 2000, 7000)
    b.open(0.5)
    b.send("c", "PA", b"upload 100 bytes\n", 0.001)
    b.send("c", "FA", dt=0.001)
    b.send("s", "A", dt=0.005)
    b.send("s", "PA", bytes(range(200)), 0.050)
    b.send("c", "A", dt=0.010)
    b.send("s", "PA", bytes(range(100)), 0.050)
    b.send("c", "A", dt=0.010)
    b.send("s", "FA", dt=0.050)
    b.send("c", "A", dt=0.010)
    # 3. an abortive close: the server drops the connection with a reset in the middle of a transfer
    r = Conn(40003, 5002, 3000, 9000)
    r.open(0.5)
    r.send("c", "PA", b"send me the file\n", 0.001)
    r.send("s", "PA", bytes(1000), 0.005)
    r.send("c", "A", dt=0.010)
    r.send("s", "RA", dt=0.200)
    r.send("c", "PA", b"hello?\n", 0.300)
    r.send("s", "R", dt=0.001, seq=r.seq["s"], ack=0)
    # 4. a receiver that runs out of buffer space: zero window, then a window update (the 1-byte
    # window probe is left out, see the issue about io,phs counting it as data)
    z = Conn(40004, 5003, 4000, 11000)
    z.open(0.5)
    z.send("c", "PA", bytes(1000), 0.001)
    z.send("s", "A", dt=0.005, win=1000)
    z.send("c", "PA", bytes(1000), 0.001)
    z.send("s", "A", dt=0.005, win=0)
    z.send("s", "A", dt=1.000, win=4000)
    z.send("c", "PA", bytes(1000), 0.002)
    z.send("s", "A", dt=0.005, win=3000)
    z.send("c", "FA", dt=0.020)
    z.send("s", "A", dt=0.002, win=3000)
    z.send("s", "FA", dt=0.002, win=3000)
    z.send("c", "A", dt=0.010)
    save("teardown", "tcp_teardown", frames, times)


# ---------------------------------------------------------------- vlan
def make_vlan():
    ma, mb, mr = "aa:bb:cc:00:00:0a", "aa:bb:cc:00:00:0b", "aa:bb:cc:00:00:01"
    frames, times, add = timeline()
    bc = "ff:ff:ff:ff:ff:ff"

    def tagged(src, dst, *tags):
        """An Ethernet frame behind one or more tags: (vlan id, priority) pairs, outermost first."""
        first = 0x88A8 if len(tags) > 1 else 0x8100
        frame = Ether(src=src, dst=dst, type=first)
        for i, (vid, prio) in enumerate(tags):
            cls = Dot1AD if i == 0 and len(tags) > 1 else Dot1Q
            frame = frame / cls(vlan=vid, prio=prio)
        return frame

    ping = ICMP(type=8, id=0x10, seq=1) / Raw(bytes(range(32)))
    pong = ICMP(type=0, id=0x10, seq=1) / Raw(bytes(range(32)))
    # VLAN 10: ARP, then a ping (all frames carry the tag)
    add(tagged(ma, bc, (10, 0)) / ARP(op=1, hwsrc=ma, psrc="10.10.0.5", pdst="10.10.0.1"), 0)
    add(
        tagged(mr, ma, (10, 0)) / ARP(op=2, hwsrc=mr, psrc="10.10.0.1", hwdst=ma, pdst="10.10.0.5"),
        0.001,
    )
    add(tagged(ma, mr, (10, 0)) / IP(src="10.10.0.5", dst="10.10.0.1") / ping, 0.001)
    add(tagged(mr, ma, (10, 0)) / IP(src="10.10.0.1", dst="10.10.0.5") / pong, 0.001)
    # VLAN 20: another subnet (the same host numbers), voice traffic marked with priority 5
    udp = UDP(sport=16384, dport=16384) / Raw(bytes(160))
    add(tagged(mb, mr, (20, 5)) / IP(src="10.20.0.5", dst="10.20.0.1", tos=0xB8) / udp, 0.5)
    add(tagged(mr, mb, (20, 5)) / IP(src="10.20.0.1", dst="10.20.0.5", tos=0xB8) / udp, 0.020)
    # a frame without a tag, the same ping as on VLAN 10
    add(Ether(src=ma, dst=mr) / IP(src="10.0.0.5", dst="10.0.0.1") / ping, 0.5)
    # QinQ: a provider tag (VLAN 100, type 0x88a8) around the customer tag (VLAN 10)
    add(tagged(ma, mr, (100, 0), (10, 0)) / IP(src="10.10.0.5", dst="10.10.0.1") / ping, 0.5)
    add(tagged(mr, ma, (100, 0), (10, 0)) / IP(src="10.10.0.1", dst="10.10.0.5") / pong, 0.001)
    # a second customer behind another provider tag, and a priority tag (VLAN 0)
    add(tagged(mb, mr, (200, 0), (10, 0)) / IP(src="10.30.0.5", dst="10.30.0.1") / ping, 0.5)
    add(tagged(mb, mr, (0, 6)) / IP(src="10.40.0.5", dst="10.40.0.1") / ping, 0.5)
    save("vlan", "vlan_qinq", frames, times)


# ---------------------------------------------------------------- httppipe
def make_httppipe():
    m1, m2 = "aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02"
    c, s = "10.0.0.5", "93.184.216.34"
    sp, dp = 41500, 80
    fwd, rev = Ether(src=m1, dst=m2) / IP(src=c, dst=s), Ether(src=m2, dst=m1) / IP(src=s, dst=c)
    seq = {"c": 7000, "s": 3000}
    frames = []

    def send(who, payload=b"", flags="A"):
        mine, other = ("c", "s") if who == "c" else ("s", "c")
        base, ports = (fwd, (sp, dp)) if who == "c" else (rev, (dp, sp))
        tcp = TCP(sport=ports[0], dport=ports[1], flags=flags, seq=seq[mine], ack=seq[other])
        frames.append(base / tcp / Raw(payload) if payload else base / tcp)
        seq[mine] += len(payload) + ("S" in flags or "F" in flags)

    def answer(*parts):
        """Segments from the server, then one acknowledgement from the client."""
        for i, part in enumerate(parts):
            send("s", part, "PA" if i == len(parts) - 1 else "A")
        send("c")

    def chunked(*chunks):
        body = b"".join(b"%x\r\n" % len(chunk) + chunk + b"\r\n" for chunk in chunks)
        return body + b"0\r\n\r\n"

    def response(status, body, headers=b""):
        head = b"HTTP/1.1 %s\r\nContent-Type: text/plain\r\n%s" % (status, headers)
        return head + b"Content-Length: %d\r\n\r\n" % len(body) + body

    send("c", flags="S")
    send("s", flags="SA")
    send("c")
    # 1. pipelining: three requests leave in one segment, before the first answer is back
    host = b"Host: example.com\r\n\r\n"
    pipelined = b"".join(
        b"GET /static/%s HTTP/1.1\r\n%s" % (n, host) for n in (b"a.css", b"b.js", b"c.txt")
    )
    send("c", pipelined, "PA")
    send("s")
    answer(response(b"200 OK", b"body { margin: 0 }\n"))
    answer(response(b"200 OK", b"console.log('b');\n"))
    # the third answer is cut in two segments
    third = response(b"200 OK", b"third file, the last of the pipeline\n")
    answer(third[:40], third[40:])
    # 2. a chunked response: the size of the body is not known when the headers are sent
    send("c", b"GET /stream HTTP/1.1\r\n" + host, "PA")
    head = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n"
    lines = [
        b"first chunk of the stream\n",
        b"second chunk, a little longer than the first\n",
        b"third\n",
    ]
    body = chunked(*lines)
    cut = head + body[:30]  # the first chunk and the beginning of the second one share a segment
    answer(cut, body[30:75], body[75:])
    # 3. a chunked request: an upload of unknown size; the answer has a Content-Length
    upload = (
        b"POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Type: text/plain\r\n"
        b"Transfer-Encoding: chunked\r\n\r\n"
    )
    parts = [b"uploaded in two chunks, ", b"the first and the second"]
    request = upload + chunked(*parts)
    send("c", request[: len(upload) + 10], "A")
    send("s")
    send("c", request[len(upload) + 10 :], "PA")
    answer(response(b"201 Created", b"stored 48 bytes\n", b"Location: /uploads/1\r\n"))
    send("c", flags="FA")
    send("s", flags="FA")
    send("c")
    save("httppipe", "http_pipelining_chunked", frames)


# ---------------------------------------------------------------- tls
def make_tls():
    """Two real handshakes from corpus/synthetic (recorded by gen_tls_dissect.py against a local
    `openssl s_server` / `s_client`): TLS 1.2 (ECDHE, SNI example.com) and TLS 1.3 (SNI
    www.example.org). The frames are copied as they are; only the times are laid out again so that
    the file is the same every time."""
    frames, times, start = [], [], 0.0
    for name in ("tls12_443", "tls13_443"):
        for i, frame in enumerate(
            rdpcap(os.path.join(ROOT, "corpus", "synthetic", f"{name}.pcap"))
        ):
            frames.append(Raw(load=bytes(frame)))
            times.append(start + i * 0.01)
        start = times[-1] + 1.0
    save("tls", "tls_handshakes", frames, times)


if want("small"):
    make_small()
if want("bad"):
    make_bad()
if want("varied"):
    make_varied()
if want("reassembly"):
    make_reassembly()
if want("retransmission"):
    make_retransmission()
if want("nxdomain"):
    make_nxdomain()
if want("arp"):
    make_arp()
if want("icmp"):
    make_icmp()
if want("ndp"):
    make_ndp()
if want("dhcp"):
    make_dhcp()
if want("fragments"):
    make_fragments()
if want("portscan"):
    make_portscan()
if want("teardown"):
    make_teardown()
if want("vlan"):
    make_vlan()
if want("httppipe"):
    make_httppipe()
if want("tls"):
    make_tls()
