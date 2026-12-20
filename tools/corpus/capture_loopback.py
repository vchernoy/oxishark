#!/usr/bin/env python3
"""Captures real Linux kernel traffic on lo (needs root or CAP_NET_RAW)."""

import os
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

from scapy.all import DNS, DNSQR, DNSRR

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "corpus", "loopback")
os.makedirs(OUT, exist_ok=True)
PORT = 8765
ONLY = set(sys.argv[2:])  # optional: capture only these scenarios


def capture(name, fmt, filt, action):
    if ONLY and name not in ONLY:
        return
    path = os.path.join(OUT, f"{name}.{'pcapng' if fmt == 'pcapng' else 'pcap'}")
    cap = subprocess.Popen(
        ["tshark", "-q", "-i", "lo", "-f", filt, "-F", fmt, "-w", path],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    for line in cap.stderr:  # wait until the capture has really started
        if "Capturing on" in line:
            break
    time.sleep(0.5)
    action()
    time.sleep(0.7)
    cap.send_signal(signal.SIGINT)
    cap.wait(timeout=10)
    n = (
        subprocess.run(
            ["tshark", "-r", path, "-T", "fields", "-e", "frame.number"],
            capture_output=True,
            text=True,
            check=False,
        )
        .stdout.split()
        .__len__()
    )
    print(f"{name:18} {fmt:7} {n:4} packets")


def serve(bind):
    srv = subprocess.Popen(
        [sys.executable, "-m", "http.server", str(PORT), "--bind", bind],
        cwd=WEB,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    time.sleep(1.0)
    return srv


WEB = tempfile.mkdtemp()
with open(os.path.join(WEB, "small.txt"), "w") as fh:
    fh.write("hello\n")
with open(os.path.join(WEB, "big.bin"), "wb") as fh:
    fh.write(os.urandom(2_000_000))


def curl(*urls):
    args = []
    for u in urls:
        args += ["-o", "/dev/null", u]  # -o is needed for every URL, otherwise the body is printed
    subprocess.run(["curl", "-s", *args], check=False)


# --- HTTP over IPv4 ---
srv = serve("127.0.0.1")
base = f"http://127.0.0.1:{PORT}"
capture("http_small", "pcapng", f"tcp port {PORT}", lambda: curl(f"{base}/small.txt"))
capture("http_404", "pcap", f"tcp port {PORT}", lambda: curl(f"{base}/nope"))
capture("http_big", "pcap", f"tcp port {PORT}", lambda: curl(f"{base}/big.bin"))  # many segments
capture(
    "http_keepalive",
    "pcap",
    f"tcp port {PORT}",
    lambda: curl(f"{base}/small.txt", f"{base}/small.txt"),
)
srv.terminate()
srv.wait()
time.sleep(0.5)

# IPv6 on lo is unavailable in this container: IPv6 coverage comes from synthetic/arp_icmp.pcap


# --- UDP: the kernel builds the headers, scapy builds the DNS payload ---
def dns_exchange():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 5353))

    def server():
        data, addr = s.recvfrom(512)
        q = DNS(data)
        s.sendto(
            bytes(
                DNS(
                    id=q.id,
                    qr=1,
                    rd=1,
                    ra=1,
                    qd=q.qd,
                    an=DNSRR(rrname=q.qd.qname, ttl=60, rdata="192.0.2.7"),
                )
            ),
            addr,
        )

    t = threading.Thread(target=server)
    t.start()
    c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    c.sendto(bytes(DNS(id=0xBEEF, rd=1, qd=DNSQR(qname="local.test"))), ("127.0.0.1", 5353))
    c.settimeout(3)
    c.recvfrom(512)
    t.join()


capture("dns_loopback", "pcap", "udp port 5353", dns_exchange)
