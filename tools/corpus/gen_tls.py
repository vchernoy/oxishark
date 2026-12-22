#!/usr/bin/env python3
"""Records real TLS handshakes on the loopback interface, one pcap per scenario.

Used for oxilog's ssl.log tests (crates/oxishark-logs/tests/data/tls/). Needs root (or
CAP_NET_RAW) and the `openssl` command; the capture itself is stdlib only: an AF_PACKET socket on
`lo` written as a classic pcap (Ethernet link type, as Linux shows loopback). Only 127.0.0.1 and
the names example.com / other.example are used. Keys and certificates are made fresh on every run,
so certificate fingerprints change between runs.

    sudo python3 tools/corpus/gen_tls.py [OUT_DIR] [SCENARIO ...]
"""

from __future__ import annotations

import contextlib
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = (
    sys.argv[1]
    if len(sys.argv) > 1
    else os.path.join(ROOT, "crates", "oxishark-logs", "tests", "data", "tls")
)
ONLY = set(sys.argv[2:])
LO = "127.0.0.1"
ETH_P_ALL = 3
PACKET_OUTGOING = 4


class Capture:
    """Captures TCP packets on `lo` to or from `port` into a pcap file."""

    def __init__(self, path: str, port: int) -> None:
        self.path, self.port = path, port
        self.sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
        self.sock.bind(("lo", 0))
        self.sock.settimeout(0.2)
        self.stop = threading.Event()
        self.frames: list[tuple[float, bytes]] = []
        self.thread = threading.Thread(target=self.run, daemon=True)

    def wanted(self, frame: bytes) -> bool:
        if len(frame) < 14 + 20 or frame[12:14] != b"\x08\x00" or frame[23] != 6:
            return False
        ihl = (frame[14] & 0x0F) * 4
        ports = frame[14 + ihl : 14 + ihl + 4]
        if len(ports) < 4:
            return False
        sport, dport = struct.unpack("!HH", ports)
        return self.port in (sport, dport)

    def run(self) -> None:
        while not self.stop.is_set():
            try:
                frame, addr = self.sock.recvfrom(65535)
            except TimeoutError:
                continue
            # Loopback packets are seen twice (sent and received); keep the received copy, as
            # libpcap does.
            if addr[2] == PACKET_OUTGOING or not self.wanted(frame):
                continue
            self.frames.append((time.time(), frame))

    def __enter__(self) -> Capture:
        self.thread.start()
        time.sleep(0.2)
        return self

    def __exit__(self, *_exc: object) -> None:
        time.sleep(0.5)
        self.stop.set()
        self.thread.join()
        self.sock.close()
        with open(self.path, "wb") as f:
            f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
            for ts, frame in self.frames:
                sec = int(ts)
                f.write(struct.pack("<IIII", sec, int((ts - sec) * 1e6), len(frame), len(frame)))
                f.write(frame)
        print(f"{os.path.basename(self.path):28} {len(self.frames):4} packets")


def run(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, timeout=20, check=False, **kw)


def make_cert(work: str, name: str, cn: str, kind: str = "ec", san: str | None = None):
    key, crt = os.path.join(work, f"{name}.key"), os.path.join(work, f"{name}.crt")
    newkey = ["-newkey", "rsa:2048"] if kind == "rsa" else ["-newkey", "ec"]
    if kind == "ec":
        newkey += ["-pkeyopt", "ec_paramgen_curve:prime256v1"]
    extra = ["-addext", f"subjectAltName={san}"] if san else []
    run(
        ["openssl", "req", "-x509", *newkey, "-nodes", "-keyout", key, "-out", crt]
        + ["-days", "2", "-subj", f"/CN={cn}", *extra]
    )
    return key, crt


class Server:
    """`openssl s_server` answering with a short status page (`-www`)."""

    def __init__(self, port: int, key: str, crt: str, *args: str) -> None:
        self.proc = subprocess.Popen(
            ["openssl", "s_server", "-accept", f"{LO}:{port}", "-key", key, "-cert", crt]
            + ["-www", *args],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        time.sleep(0.8)

    def __enter__(self) -> Server:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.proc.terminate()
        self.proc.wait()


def client(port: int, *args: str, data: bytes = b"GET / HTTP/1.0\r\n\r\n") -> None:
    eof = ["-ign_eof"] if data else []
    run(["openssl", "s_client", "-connect", f"{LO}:{port}", *eof, *args], input=data)
    time.sleep(0.2)


class Relay:
    """Forwards `port` to `target`, writing at most `chunk` bytes per TCP segment, so that TLS
    records and handshake messages are split across segments."""

    def __init__(self, port: int, target: int, chunk: int = 60) -> None:
        self.srv = socket.socket()
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind((LO, port))
        self.srv.listen(4)
        self.target, self.chunk = target, chunk
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self) -> None:
        while True:
            try:
                a, _ = self.srv.accept()
            except OSError:
                return
            b = socket.create_connection((LO, self.target))
            for s in (a, b):
                s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            threading.Thread(target=self.pump, args=(a, b), daemon=True).start()
            threading.Thread(target=self.pump, args=(b, a), daemon=True).start()

    def pump(self, src: socket.socket, dst: socket.socket) -> None:
        try:
            while data := src.recv(65536):
                for i in range(0, len(data), self.chunk):
                    dst.sendall(data[i : i + self.chunk])
                    time.sleep(0.002)
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    def __enter__(self) -> Relay:
        return self

    def __exit__(self, *_exc: object) -> None:
        with contextlib.suppress(OSError):
            self.srv.shutdown(socket.SHUT_RDWR)
        self.srv.close()
        time.sleep(0.3)


def scenario(name: str, port: int):
    def wrap(fn):
        def go(work: str) -> None:
            if ONLY and name not in ONLY:
                return
            path = os.path.join(OUT, f"{name}.pcap")
            with Capture(path, port):
                fn(work, port)
            if name == "tls_reordered":
                reorder(path)
            if name == "tls12_rsa_certs":
                partial(path, os.path.join(OUT, "tls_partial.pcap"))

        go.__name__ = name
        SCENARIOS.append(go)
        return fn

    return wrap


SCENARIOS = []


@scenario("tls13_sni_alpn", 44301)
def tls13_sni_alpn(work, port):
    key, crt = make_cert(work, "ec", "example.com", san="DNS:example.com")
    with Server(port, key, crt, "-alpn", "http/1.1"):
        client(port, "-tls1_3", "-servername", "example.com", "-alpn", "h2,http/1.1")
        # No SNI, no ALPN.
        client(port, "-tls1_3", "-noservername")


@scenario("tls12_rsa_certs", 44302)
def tls12_rsa_certs(work, port):
    key, crt = make_cert(work, "rsa", "example.com", "rsa", san="DNS:example.com,DNS:*.example.com")
    with Server(port, key, crt):
        # ECDHE with a certificate in clear: cert_chain_fps and sni_matches_cert.
        client(port, "-tls1_2", "-servername", "www.example.com")
        client(port, "-tls1_2", "-servername", "other.example")
        # Plain RSA key exchange: no curve.
        client(port, "-tls1_2", "-servername", "example.com", "-cipher", "AES128-GCM-SHA256")


@scenario("tls12_resumption", 44303)
def tls12_resumption(work, port):
    key, crt = make_cert(work, "ec2", "example.com")
    sess = os.path.join(work, "s12.pem")
    with Server(port, key, crt):
        client(port, "-tls1_2", "-servername", "example.com", "-sess_out", sess)
        client(port, "-tls1_2", "-servername", "example.com", "-sess_in", sess)
    sess2 = os.path.join(work, "s12b.pem")
    with Server(port, key, crt, "-no_ticket"):
        client(port, "-tls1_2", "-servername", "example.com", "-sess_out", sess2)
        client(port, "-tls1_2", "-servername", "example.com", "-sess_in", sess2)


@scenario("tls13_resumption_hrr", 44304)
def tls13_resumption_hrr(work, port):
    key, crt = make_cert(work, "ec3", "example.com")
    sess = os.path.join(work, "s13.pem")
    with Server(port, key, crt, "-groups", "P-256"):
        # The client's first key share is x25519; the server wants P-256: HelloRetryRequest.
        client(port, "-tls1_3", "-groups", "x25519:P-256", "-servername", "example.com")
    with Server(port, key, crt):
        client(port, "-tls1_3", "-servername", "example.com", "-sess_out", sess)
        client(port, "-tls1_3", "-servername", "example.com", "-sess_in", sess)


@scenario("tls_failures", 44305)
def tls_failures(work, port):
    key, crt = make_cert(work, "ec4", "example.com")
    with Server(port, key, crt, "-tls1_3"):
        # Version mismatch: the server answers with a protocol_version alert.
        client(port, "-tls1_2", "-servername", "example.com")
    with Server(port, key, crt, "-tls1_2", "-cipher", "ECDHE-ECDSA-AES256-GCM-SHA384"):
        # No cipher in common: handshake_failure.
        client(port, "-tls1_2", "-cipher", "ECDHE-ECDSA-AES128-GCM-SHA256")
    # A client hello to a server that closes without answering.
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((LO, port))
    srv.listen(1)

    def close_one():
        conn, _ = srv.accept()
        conn.recv(4096)
        conn.close()

    t = threading.Thread(target=close_one)
    t.start()
    client(port, "-tls1_3", "-servername", "example.com")
    t.join()
    srv.close()


@scenario("tls12_client_cert", 44306)
def tls12_client_cert(work, port):
    key, crt = make_cert(work, "srv", "example.com", san="DNS:example.com")
    ckey, ccrt = make_cert(work, "cli", "client.example")
    with Server(port, key, crt, "-Verify", "1", "-CAfile", ccrt):
        client(port, "-tls1_2", "-servername", "example.com", "-cert", ccrt, "-key", ckey)


@scenario("tls_old_versions", 44307)
def tls_old_versions(work, port):
    key, crt = make_cert(work, "old", "example.com", "rsa")
    low = ["-cipher", "DEFAULT@SECLEVEL=0"]
    with Server(port, key, crt, *low, "-legacy_renegotiation"):
        client(port, "-tls1", *low, "-servername", "example.com")
        client(port, "-tls1_1", *low, "-servername", "example.com")


@scenario("tls_edge", 44308)
def tls_edge(work, port):
    key, crt = make_cert(work, "edge", "example.com", "rsa", san="DNS:example.com")
    inner = port + 100
    with Server(inner, key, crt, "-alpn", "http/1.1,h2"), Relay(port, inner):
        # Records and handshake messages split over many small segments.
        client(port, "-tls1_2", "-servername", "example.com", "-alpn", "h2")
        client(port, "-tls1_3", "-servername", "example.com")
    with Server(port, key, crt, "-no_middlebox"):
        # TLS 1.3 without the compatibility change_cipher_spec records.
        client(port, "-tls1_3", "-no_middlebox", "-servername", "example.com")
        # The client closes right after the handshake (close_notify, no data).
        client(port, "-tls1_2", "-servername", "example.com", data=b"")
        client(port, "-tls1_3", "-no_middlebox", "-servername", "example.com", data=b"")
        # The client rejects the self-signed certificate.
        client(port, "-tls1_2", "-servername", "example.com", "-verify_return_error")
        client(port, "-tls1_3", "-servername", "example.com", "-verify_return_error")


@scenario("tls_misc", 443)
def tls_misc(work, port):
    # The common name is not used when the certificate has DNS names.
    key, crt = make_cert(work, "misc", "example.com", san="DNS:www.example.com")
    with Server(port, key, crt):
        client(port, "-tls1_2", "-servername", "example.com")
        client(port, "-tls1_2", "-servername", "WWW.Example.com")
        client(port, "-tls1_2", "-noservername")
    # Plain HTTP on the TLS port.
    http = subprocess.Popen(
        [sys.executable, "-m", "http.server", str(port), "--bind", LO],
        cwd=work,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    time.sleep(1.0)
    try:
        run(["curl", "-s", "-o", "/dev/null", f"http://{LO}:{port}/"])
    finally:
        http.terminate()
        http.wait()


def read_pcap(path: str) -> tuple[bytes, list[bytes]]:
    with open(path, "rb") as f:
        head, rest = f.read(24), f.read()
    packets = []
    while rest:
        incl = struct.unpack("<I", rest[8:12])[0]
        packets.append(rest[: 16 + incl])
        rest = rest[16 + incl :]
    return head, packets


def tcp_flags(p: bytes) -> int:
    frame = p[16:]
    ihl = (frame[14] & 0x0F) * 4
    return frame[14 + ihl + 13]


def partial(src: str, dst: str) -> None:
    """Derives connections whose TCP handshake was partly missed from `src`: the first
    connection loses its SYN-ACK, the second its SYN, the third both."""
    head, packets = read_pcap(src)
    out, conn = [], -1
    for p in packets:
        flags = tcp_flags(p)
        if flags & 0x12 == 0x02:
            conn += 1
        drop_syn = conn in (1, 2) and flags & 0x12 == 0x02
        drop_synack = conn in (0, 2) and flags & 0x12 == 0x12
        if not (drop_syn or drop_synack):
            out.append(p)
    with open(dst, "wb") as f:
        f.write(head + b"".join(out))
    print(f"{os.path.basename(dst):28} {len(out):4} packets")


def reorder(path: str) -> None:
    """Rewrites a capture with data segments out of order and repeated: each pair of
    consecutive data packets in the same direction is swapped, and every fifth one is sent
    twice (a retransmission)."""
    head, packets = read_pcap(path)

    def data_dir(p: bytes):
        frame = p[16:]
        ihl = (frame[14] & 0x0F) * 4
        tcp = frame[14 + ihl :]
        if len(tcp) <= (tcp[12] >> 4) * 4:
            return None
        return tcp[0:2]

    out, i, n = [], 0, 0
    while i < len(packets):
        p, q = packets[i], packets[i + 1] if i + 1 < len(packets) else None
        d = data_dir(p)
        if d is not None and q is not None and data_dir(q) == d:
            # Keep the capture times increasing: swap the bytes, not the stamps.
            out += [p[:8] + q[8:], q[:8] + p[8:]]
            i += 2
        else:
            out.append(p)
            i += 1
        n += 1
        if d is not None and n % 5 == 0:
            out.append(out[-1])
    with open(path, "wb") as f:
        f.write(head + b"".join(out))


@scenario("tls_reordered", 44310)
def tls_reordered(work, port):
    key, crt = make_cert(work, "ro", "example.com", "rsa", san="DNS:example.com")
    inner = port + 100
    with Server(inner, key, crt), Relay(port, inner, chunk=200):
        client(port, "-tls1_2", "-servername", "example.com")
        client(port, "-tls1_3", "-servername", "example.com")


def main() -> int:
    os.makedirs(OUT, exist_ok=True)
    work = tempfile.mkdtemp()
    for go in SCENARIOS:
        go(work)
    return 0


if __name__ == "__main__":
    sys.exit(main())
