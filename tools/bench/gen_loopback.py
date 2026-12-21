#!/usr/bin/env python3
"""Records real Linux loopback traffic for the benchmark: HTTP from 16 clients plus DNS.

usage: gen_loopback.py <out.pcap> <size MB>      (needs root or CAP_NET_RAW, and tshark/dumpcap)

An HTTP/1.1 server (Python's ThreadingHTTPServer, keep-alive) answers 16 client threads that
request bodies of mixed sizes (0.3 KB to 2 MB); a DNS responder on UDP 53 answers queries from
the same clients. The kernel builds every TCP and UDP header, so this is real stack behaviour
(loopback MTU 65536: segments are large). Capture stops when the file reaches the size.
Not deterministic byte for byte (the kernel decides timing and sequence numbers).
"""

import http.client
import os
import random
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = 8766
DNS_PORT = 53
SIZES = [300, 1200, 5000, 20000, 100000, 500000, 2_000_000]
BODIES = {n: os.urandom(n) for n in SIZES}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        body = BODIES[int(self.path.rsplit("/", 1)[1])]
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


def dns_server(stop):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", DNS_PORT))
    s.settimeout(0.2)
    while not stop.is_set():
        try:
            data, addr = s.recvfrom(512)
        except TimeoutError:
            continue
        qend = 12 + data[12:].index(0) + 5
        rsp = struct.pack("!HHHHHH", struct.unpack("!H", data[:2])[0], 0x8180, 1, 1, 0, 0)
        rsp += (
            data[12:qend] + b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + bytes([192, 0, 2, 7])
        )
        s.sendto(rsp, addr)


def query(rng, sock):
    name = f"host{rng.randrange(500)}.example.test"
    q = b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\x00"
    sock.sendto(
        struct.pack("!HHHHHH", rng.getrandbits(16), 0x0100, 1, 0, 0, 0)
        + q
        + struct.pack("!HH", 1, 1),
        ("127.0.0.1", DNS_PORT),
    )
    sock.recvfrom(512)


def client(seed, stop):
    rng = random.Random(seed)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(2)
    conn = http.client.HTTPConnection("127.0.0.1", PORT)
    while not stop.is_set():
        try:
            if rng.random() < 0.1:  # new connection now and then
                conn.close()
                conn = http.client.HTTPConnection("127.0.0.1", PORT)
            query(rng, sock)
            conn.request("GET", f"/{rng.choice(SIZES)}")
            conn.getresponse().read()
        except (OSError, http.client.HTTPException):
            if stop.is_set():
                return
            conn = http.client.HTTPConnection("127.0.0.1", PORT)


def main():
    out, mb = sys.argv[1], float(sys.argv[2])
    flt = f"tcp port {PORT} or udp port {DNS_PORT}"
    cap = subprocess.Popen(
        ["tshark", "-q", "-i", "lo", "-f", flt, "-F", "pcap", "-w", out],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    for line in cap.stderr:
        if "Capturing on" in line:
            break
    time.sleep(0.5)
    stop = threading.Event()
    srv = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    threads = [threading.Thread(target=srv.serve_forever, daemon=True)]
    threads.append(threading.Thread(target=dns_server, args=(stop,), daemon=True))
    threads += [threading.Thread(target=client, args=(i, stop), daemon=True) for i in range(16)]
    for t in threads:
        t.start()
    while os.path.getsize(out) < mb * 1_000_000:
        time.sleep(0.05)
    stop.set()
    time.sleep(1.0)
    cap.send_signal(signal.SIGINT)
    cap.wait(timeout=30)
    print(f"{out}: {os.path.getsize(out)} bytes", file=sys.stderr)
    srv.shutdown()


if __name__ == "__main__":
    main()
