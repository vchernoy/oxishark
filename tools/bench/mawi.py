#!/usr/bin/env python3
"""Fetch one pinned capture from the public MAWI archive and cut a benchmark prefix from it.

Nothing is stored in the repository: the download and the prefix go to the git-ignored
bench-data/mawi/ (cached between runs; in CI through actions/cache).

Terms of use (https://mawi.wide.ad.jp/mawi/): "You may use WIDE traffic data for only research
purposes. Actions that trespass upon users' privacy are prohibited." Addresses are scrambled by
tcpdpriv. This script only measures the speed of a packet analyzer on the trace and publishes
nothing derived from packet contents.

usage: mawi.py [prefix_mb]   (prints the path of the prefix pcap)
"""

import gzip
import hashlib
import os
import struct
import sys
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DIR = f"{ROOT}/bench-data/mawi"
# samplepoint-F, 2016-04-01 14:00-14:15 JST: Ethernet, snaplen 96, 63 M packets, 1.4 GB gzip.
URL = "https://mawi.wide.ad.jp/mawi/samplepoint-F/2016/201604011400.pcap.gz"
SHA256 = "f6cec00cb82e2e5061545d0cd1da9072e7af21550c6a70e3ff69546ce4058a5c"
NAME = "201604011400.pcap.gz"


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def download():
    os.makedirs(DIR, exist_ok=True)
    path = f"{DIR}/{NAME}"
    if not os.path.exists(path) or sha256(path) != SHA256:
        print(f"downloading {URL}", file=sys.stderr)
        urllib.request.urlretrieve(URL, path)  # noqa: S310
    got = sha256(path)
    if got != SHA256:
        sys.exit(f"SHA-256 mismatch for {path}: expected {SHA256}, got {got}")
    return path


def prefix(path, mb):
    """First `mb` MB of the decompressed pcap, cut on a record boundary."""
    out = f"{DIR}/mawi_{mb}mb.pcap"
    if os.path.exists(out):
        return out
    limit = mb * 1_000_000
    with gzip.open(path, "rb") as src, open(out, "wb") as dst:
        head = src.read(24)
        magic, _, _, _, _, _, linktype = struct.unpack("<IHHiIII", head)
        if magic != 0xA1B2C3D4 or linktype != 1:
            sys.exit(f"unexpected pcap header (magic {magic:#x}, linktype {linktype})")
        dst.write(head)
        written = 24
        while written < limit:
            rec = src.read(16)
            if len(rec) < 16:
                break
            caplen = struct.unpack("<IIII", rec)[2]
            dst.write(rec + src.read(caplen))
            written += 16 + caplen
    return out


def main():
    mb = int(sys.argv[1]) if len(sys.argv) > 1 else 250
    print(prefix(download(), mb))


if __name__ == "__main__":
    main()
