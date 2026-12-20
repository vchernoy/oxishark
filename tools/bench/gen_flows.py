#!/usr/bin/env python3
"""Large pcap file of many concurrent TCP conversations, for the memory benchmark (no scapy).

`flows` conversations are interleaved round-robin, so all of them are open at once, which is the
worst case for a conversation table. Each conversation is a handshake followed by data segments
from the client (1000 bytes, PSH) and an ACK from the server after every third one, so every
conversation also keeps unacknowledged segments. Deterministic. Output goes to a git-ignored
directory (default bench-data/).

With a fourth argument `http` the server listens on port 80 and every conversation is one
chunked HTTP message that never ends: the worst case for TCP reassembly, which has to hold the
bytes of every message in the making.

usage: gen_flows.py <out.pcap> <frames> <flows> [http]
"""

import struct
import sys

# Printable on purpose: tshark's HTTP dissector does not hold back data that starts with a byte
# that is not printable ASCII (and neither do we), so zero bytes would not be the worst case.
PAYLOAD = b"x" * 1000
HEAD = b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nffffff\r\n"
FIRST = HEAD + PAYLOAD[len(HEAD) :]
MAC = bytes([2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2])


def frame(c, s, to_server, seq, ack, flags, data):
    """Ethernet + IPv4 + TCP; c and s are (ip bytes, port)."""
    (sip, sport), (dip, dport) = (c, s) if to_server else (s, c)
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 65535, 0, 0) + data
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1, 0x4000, 64, 6, 0, sip, dip)
    return MAC + b"\x08\x00" + ip + tcp


def main():
    out, frames, flows = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
    http = len(sys.argv) > 4 and sys.argv[4] == "http"
    clients = [
        (bytes([10, (i >> 16) & 255, (i >> 8) & 255, i & 255]), 1024 + i % 60000)
        for i in range(flows)
    ]
    server = (bytes([192, 0, 2, 1]), 80 if http else 5001)
    with open(out, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        batch = []
        for n in range(frames):
            i, k = n % flows, n // flows  # k-th frame of conversation i
            c = clients[i]
            if k == 0:
                f = frame(c, server, True, 1000, 0, 0x02, b"")
            elif k == 1:
                f = frame(c, server, False, 5000, 1001, 0x12, b"")
            elif k == 2:
                f = frame(c, server, True, 1001, 5001, 0x10, b"")
            else:
                g, j = divmod(k - 3, 4)  # group of three data segments and one ACK
                if j == 3:
                    f = frame(c, server, False, 5001, 1001 + 3000 * (g + 1), 0x10, b"")
                else:
                    n_data = 3 * g + j
                    body = FIRST if http and n_data == 0 else PAYLOAD
                    f = frame(c, server, True, 1001 + 1000 * n_data, 5001, 0x18, body)
            batch.append(
                struct.pack("<II", 1700000000 + n // 100000, (n % 100000) * 10)
                + struct.pack("<II", len(f), len(f))
                + f
            )
            if len(batch) == 50000:
                fh.write(b"".join(batch))
                batch = []
        fh.write(b"".join(batch))


if __name__ == "__main__":
    main()
