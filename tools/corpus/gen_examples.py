#!/usr/bin/env python3
"""Examples for the web page (web/examples/): small.pcap, reassembly.pcap, retransmission.pcap,
nxdomain.pcap, arp.pcap, icmp.pcap, varied.pcap, bad.pcap.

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

Usage: tools/corpus/gen_examples.py [out_dir] [name ...]
names: small reassembly retransmission nxdomain arp icmp varied bad
"""

import contextlib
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
    DNS,
    DNSQR,
    DNSRR,
    DNSRRSOA,
    ICMP,
    IP,
    TCP,
    UDP,
    Ether,
    IPerror,
    Raw,
    UDPerror,
    rdpcap,
)

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
NAMES = ("small", "reassembly", "retransmission", "nxdomain", "arp", "icmp", "varied", "bad")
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
