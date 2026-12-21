#!/usr/bin/env python3
"""The public Tcpreplay sample bigFlows.pcap, verified and cut to whole supported conversations.

usage: bigflows.py [path-to-bigFlows.pcap]   (prints the path of the filtered capture)

Without an argument the file is downloaded on demand into its own new directory
bench-data/bigflows-dl/ (created empty; the script refuses to use a directory that already has
files other than the download) and its SHA-256 is checked BEFORE anything reads it. With a path
the same check applies to that file. The file is untrusted input: it is never executed, never
committed (bench-data/ is in .gitignore), and only parsed here by a small pcap reader.

Filter (two passes, whole conversations only): a conversation is kept when it is
  - ARP, or
  - ICMP (IPv4), by address pair, or
  - TCP or UDP over IPv4 or IPv6 with port 80 (HTTP) or port 53 (DNS) on either side,
    by 5-tuple, and
none of its packets is an IP fragment, has a VLAN tag, or is cut by the snaplen.
Everything else (TLS, other ports, ICMPv6, ...) is dropped. Frame order and timestamps are kept.

Source: https://tcpreplay.appneta.com/wiki/captures.html (public sample captures).
"""

import hashlib
import os
import struct
import sys
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
URL = "https://s3.amazonaws.com/tcpreplay-pcap-files/bigFlows.pcap"
SHA256 = "2b630291cc848c79949e12a54edebe07d20f644747db28899ac4d568c42dc141"
DL_DIR = f"{ROOT}/bench-data/bigflows-dl"
OUT = f"{ROOT}/bench-data/bigflows_http_dns_icmp_arp.pcap"
PORTS = (53, 80)


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def download():
    if os.path.exists(DL_DIR) and any(f != "bigFlows.pcap" for f in os.listdir(DL_DIR)):
        sys.exit(f"{DL_DIR} has other files: remove it, the download needs its own empty directory")
    os.makedirs(DL_DIR, exist_ok=True)
    path = f"{DL_DIR}/bigFlows.pcap"
    if not os.path.exists(path):
        print(f"downloading {URL}", file=sys.stderr)
        urllib.request.urlretrieve(URL, path + ".part")  # noqa: S310
        os.rename(path + ".part", path)
    return path


def records(path):
    """Yields (offset of record header, header bytes, frame bytes). Classic little-endian pcap."""
    with open(path, "rb") as f:
        head = f.read(24)
        magic, _, _, _, _, snap, link = struct.unpack("<IHHiIII", head)
        if magic != 0xA1B2C3D4 or link != 1:
            sys.exit("unexpected pcap header (need little-endian microsecond pcap, Ethernet)")
        yield head
        while True:
            h = f.read(16)
            if len(h) < 16:
                return
            caplen, origlen = struct.unpack("<II", h[8:])
            yield h, f.read(caplen), caplen < origlen


def ports_key(proto, src, dst, sp, dp):
    if sp in PORTS or dp in PORTS:
        return (proto, *sorted(((src, sp), (dst, dp))))
    return None


def classify_ip4(frame, truncated):
    ihl = (frame[14] & 15) * 4
    frag = struct.unpack("!H", frame[20:22])[0] & 0x3FFF
    proto, src, dst = frame[23], frame[26:30], frame[30:34]
    bad = truncated or bool(frag)
    if proto == 1:
        return ("icmp", *sorted((src, dst))), bad
    if proto in (6, 17) and len(frame) >= 14 + ihl + 4:
        sp, dp = struct.unpack("!HH", frame[14 + ihl : 18 + ihl])
        key = ports_key(proto, src, dst, sp, dp)
        if key:
            return key, bad
    return None, True


def classify(frame, truncated):
    """Returns (conversation key or None, droppable). A key marks a candidate conversation."""
    et = struct.unpack("!H", frame[12:14])[0] if len(frame) >= 14 else 0
    if et == 0x0806:
        return ("arp",), truncated
    if et == 0x0800 and len(frame) >= 34:
        return classify_ip4(frame, truncated)
    if et == 0x86DD and len(frame) >= 58 and frame[20] in (6, 17):
        sp, dp = struct.unpack("!HH", frame[54:58])
        key = ports_key(frame[20], frame[22:38], frame[38:54], sp, dp)
        if key:
            return key, truncated
    return None, True


def filter_capture(path, out):
    bad, seen = set(), set()
    it = records(path)
    next(it)
    for _, frame, trunc in it:
        key, drop = classify(frame, trunc)
        if key:
            seen.add(key)
            if drop:
                bad.add(key)
    keep = seen - bad
    n = kept = 0
    it = records(path)
    with open(out, "wb") as f:
        f.write(next(it))
        for h, frame, trunc in it:
            n += 1
            key, _ = classify(frame, trunc)
            if key in keep:
                f.write(h + frame)
                kept += 1
    return n, kept, len(keep)


def prepare(path=None):
    path = path or download()
    got = sha256(path)
    if got != SHA256:
        sys.exit(f"SHA-256 mismatch for {path}: expected {SHA256}, got {got}")
    if not os.path.exists(OUT):
        os.makedirs(os.path.dirname(OUT), exist_ok=True)
        n, kept, convs = filter_capture(path, OUT)
        print(f"bigFlows: kept {kept} of {n} frames, {convs} conversations", file=sys.stderr)
    return OUT


if __name__ == "__main__":
    print(prepare(sys.argv[1] if len(sys.argv) > 1 else None))
