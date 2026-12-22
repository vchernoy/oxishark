#!/usr/bin/env python3
"""TLS captures for corpus/synthetic (issue #566).

Real handshakes against a local `openssl s_server` / `s_client` on the loopback interface (needs
root or CAP_NET_RAW, tshark and openssl), cut down to the TCP conversation. Then synthetic
captures built with scapy from the recorded bytes: the same flights in other segmentations and
a few hand-built records. Nothing third-party is used.

  gen_tls_dissect.py [OUTDIR]     default corpus/synthetic
"""

import os
import signal
import subprocess
import sys
import tempfile
import time

from scapy.all import IP, TCP, Ether, Raw, rdpcap, wrpcap

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "corpus", "synthetic")


def capture(path, port, server_args, client_args, tmp):
    key, cert = os.path.join(tmp, "k.pem"), os.path.join(tmp, "c.pem")
    if not os.path.exists(cert):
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
                "-keyout",
                key,
                "-out",
                cert,
                "-days",
                "3650",
                "-subj",
                "/CN=example.test",
            ],
            check=True,
            capture_output=True,
        )
    cap = subprocess.Popen(
        ["tshark", "-q", "-i", "lo", "-f", f"tcp port {port}", "-F", "pcap", "-w", path],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    for line in cap.stderr:
        if "Capturing on" in line:
            break
    time.sleep(0.5)
    srv = subprocess.Popen(
        [
            "openssl",
            "s_server",
            "-accept",
            str(port),
            "-cert",
            cert,
            "-key",
            key,
            "-www",
            *server_args,
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    time.sleep(0.5)
    subprocess.run(
        ["openssl", "s_client", "-connect", f"127.0.0.1:{port}", *client_args],
        input=b"GET / HTTP/1.0\r\n\r\n",
        capture_output=True,
        check=False,
        timeout=20,
    )
    time.sleep(0.5)
    srv.terminate()
    srv.wait()
    time.sleep(0.3)
    cap.send_signal(signal.SIGINT)
    cap.wait(timeout=10)


def flights(path):
    """The payload of each direction's data segments, as (direction, bytes), and the ports."""
    pkts = rdpcap(path)
    first = pkts[0]
    client = (first[IP].src, first[TCP].sport)
    out = []
    for p in pkts:
        if TCP in p and len(bytes(p[TCP].payload)) > 0:
            d = 0 if (p[IP].src, p[TCP].sport) == client else 1
            out.append((d, bytes(p[TCP].payload)))
    return out, first[TCP].sport, first[TCP].dport


def conversation(path, sport, dport, msgs):
    """A TCP conversation with a handshake, `msgs` (direction, bytes) and a close."""
    seq = [1000, 5000]
    pk = []

    def add(d, flags, data=b""):
        src, dst = ("10.1.0.1", "10.1.0.2") if d == 0 else ("10.1.0.2", "10.1.0.1")
        sp, dp = (sport, dport) if d == 0 else (dport, sport)
        ack = seq[1 - d] if flags != "S" else 0
        pk.append(
            Ether(
                src="02:00:00:00:00:01" if d == 0 else "02:00:00:00:00:02",
                dst="02:00:00:00:00:02" if d == 0 else "02:00:00:00:00:01",
            )
            / IP(src=src, dst=dst, ttl=64)
            / TCP(sport=sp, dport=dp, flags=flags, seq=seq[d], ack=ack, window=8192)
            / Raw(data)
        )
        seq[d] += len(data) + (1 if "S" in flags or "F" in flags else 0)

    add(0, "S")
    add(1, "SA")
    add(0, "A")
    for d, b in msgs:
        add(d, "PA", b)
    add(0, "FA")
    add(1, "FA")
    add(0, "A")
    wrpcap(path, pk)


def rec(t, v, body):
    return bytes([t]) + v.to_bytes(2, "big") + len(body).to_bytes(2, "big") + body


def split(msgs, size):
    out = []
    for d, b in msgs:
        out += [(d, b[i : i + size]) for i in range(0, len(b), size)]
    return out


def main():
    os.makedirs(OUT, exist_ok=True)
    os.makedirs(os.path.join(OUT, "..", "tls_reasm"), exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        runs = {
            "tls12_443": (
                443,
                ["-tls1_2", "-alpn", "h2,http/1.1"],
                ["-tls1_2", "-servername", "example.com", "-alpn", "h2"],
            ),
            "tls13_443": (
                443,
                ["-tls1_3", "-alpn", "h2,http/1.1"],
                ["-tls1_3", "-servername", "www.example.org", "-alpn", "http/1.1"],
            ),
            "tls13_9443_nosni": (
                9443,
                ["-tls1_3", "-alpn", "http/1.1"],
                ["-tls1_3", "-noservername", "-alpn", "http/1.1"],
            ),
            "tls12_9443": (9443, ["-tls1_2"], ["-tls1_2", "-servername", "a.example.net"]),
        }
        recorded = {}
        for name, (port, sa, ca) in runs.items():
            path = os.path.join(OUT, f"{name}.pcap")
            capture(path, port, sa, ca, tmp)
            recorded[name] = flights(path)
            print(name, len(recorded[name][0]), "data segments")
    # The same conversations in small segments (records spanning segments).
    for name in ("tls13_443", "tls12_9443"):
        msgs, sport, dport = recorded[name]
        conversation(
            os.path.join(OUT, "..", "tls_reasm", f"{name}_split.pcap"),
            sport,
            dport,
            split(msgs, 200),
        )
    # A ClientHello and a ServerHello alone, then records of every type in both directions, and
    # records that the heuristic must not take.
    msgs, sport, dport = recorded["tls13_9443_nosni"]
    ch, sh = msgs[0][1], msgs[1][1]
    sh_rec = sh[: 5 + int.from_bytes(sh[3:5], "big")]
    extra = []
    for d in (0, 1):
        for t in (20, 21, 22, 23):
            extra.append((d, rec(t, 0x0303, bytes([0x17]) * 20)))
    conversation(
        os.path.join(OUT, "tls_records.pcap"), sport, dport, [(0, ch), (1, sh_rec), *extra]
    )
    conversation(
        os.path.join(OUT, "tls_not_heuristic.pcap"),
        51000,
        9443,
        [
            (0, rec(20, 0x0303, b"\x01")),
            (1, rec(22, 0x0305, b"\x01\x00\x00\x00")),
            (0, rec(23, 0x0304, b"x" * 10)),
            (1, b"hello garbage"),
        ],
    )


if __name__ == "__main__":
    main()
