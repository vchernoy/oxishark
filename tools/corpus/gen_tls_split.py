#!/usr/bin/env python3
"""More splits of the corpus/synthetic TLS captures for corpus/tls_reasm (issues #617 and #616).

The conversation is cut into segments of a fixed size. Compared with tshark with and without TCP
reassembly. Sizes 194 and 205 cut the ClientHello (210 bytes) but keep the NewSessionTicket record
(191 bytes) whole; tshark shows that as an encrypted handshake message on a heuristic port.
Deterministic: nothing is recorded again, the bytes come from the tracked capture.

  gen_tls_split.py [OUTDIR]     default corpus/tls_reasm
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gen_tls_dissect import conversation, flights, split  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "corpus", "tls_reasm")


def main():
    os.makedirs(OUT, exist_ok=True)
    msgs, sport, dport = flights(os.path.join(ROOT, "corpus", "synthetic", "tls12_9443.pcap"))
    for size in (194, 205):
        conversation(
            os.path.join(OUT, f"tls12_9443_split{size}.pcap"), sport, dport, split(msgs, size)
        )
        print("tls12_9443_split", size)
    # Segments of a few bytes (issue #616): record headers cut by the end of a segment.
    for name, size in (("tls13_443", 3), ("tls13_443", 5), ("tls12_9443", 7), ("tls12_9443", 13)):
        msgs, sport, dport = flights(os.path.join(ROOT, "corpus", "synthetic", f"{name}.pcap"))
        conversation(os.path.join(OUT, f"{name}_split{size}.pcap"), sport, dport, split(msgs, size))
        print(name, size)


if __name__ == "__main__":
    main()
