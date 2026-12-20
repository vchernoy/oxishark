#!/usr/bin/env python3
"""Black-box experiment: which cut-short IPv4 headers with options reach the IP statistics tap.

Every frame is a raw IPv4 packet (LINKTYPE_RAW) that carries its own number in the source
address (10.a.b.c), so `-z conv,ip` shows which frames were counted. The matrix: option kind x
claimed option length x header length (IHL) x padding after the option x bytes in front of the
option x capture length (how many bytes of the frame are kept). A frame "taps" if its source
address appears in the conversation table.

  ipopt_tap_matrix.py gen OUT.pcap OUT.json          write the capture and the frame descriptions
  ipopt_tap_matrix.py run LABEL=TSHARK ... --pcap P --json J --out RESULT.json
                                                      run each tshark (reads the capture on stdin)
"""

import argparse
import itertools
import json
import re
import struct
import subprocess
import sys

KINDS = [0, 1, 7, 11, 12, 25, 68, 82, 130, 131, 133, 134, 136, 137, 148, 99]
LENGTHS = [
    None,
    0,
    1,
    2,
    3,
    4,
    7,
    8,
    11,
    12,
    40,
]  # None: the kind byte is the last byte of the area
IHLS = [6, 7, 8, 10, 15]
PADS = ["eol", "nop"]
# bytes in front of the option under test: nothing, a NOP, three NOPs, a valid unknown option
PRES = {"none": b"", "nop1": b"\x01", "nop3": b"\x01\x01\x01", "opt3": bytes([98, 3, 0])}
PAYLOAD = 8  # UDP header bytes after the IP header


def build(kind, length, ihl, pad, ident, pre=b""):
    hl = ihl * 4
    area = bytearray(hl - 20)
    fill = 0 if pad == "eol" else 1
    for i in range(len(area)):
        area[i] = fill
    area[: len(pre)] = pre
    o = len(pre)
    if o < len(area):
        area[o] = kind
    if length is not None and o + 1 < len(area):
        area[o + 1] = length
        if o + 2 < len(area):
            area[o + 2] = 4  # a plausible pointer
    total = hl + PAYLOAD
    ip = struct.pack(
        ">BBHHHBBH4s4s",
        0x40 | ihl,
        0,
        total,
        ident & 0xFFFF,
        0,
        64,
        17,
        0,
        bytes([10, (ident >> 16) & 255, (ident >> 8) & 255, ident & 255]),
        bytes([203, 0, 113, 9]),
    )
    udp = struct.pack(">HHHH", 1000, 2000, PAYLOAD, 0)
    return ip + bytes(area) + udp


def gen(pcap, desc):
    frames = []
    ident = 1
    for kind in KINDS:
        for length in LENGTHS:
            for ihl in IHLS:
                for pad, prename in itertools.product(PADS, PRES):
                    pre = PRES[prename]
                    if len(pre) >= ihl * 4 - 20:
                        continue
                    full = build(kind, length, ihl, pad, ident, pre)
                    hl = ihl * 4
                    # capture lengths: the whole frame, then every cut from `hl` down to 20
                    cuts = sorted({len(full), hl + 4, hl + 1, hl, *range(20, hl)}, reverse=True)
                    for cut in cuts:
                        frames.append(
                            {
                                "id": ident,
                                "kind": kind,
                                "len": length,
                                "ihl": ihl,
                                "pad": pad,
                                "pre": prename,
                                "cap": cut,
                                "hl": hl,
                            }
                        )
                        frames[-1]["data"] = build(kind, length, ihl, pad, ident, pre)[:cut].hex()
                        ident += 1
    with open(pcap, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101))
        for i, fr in enumerate(frames):
            d = bytes.fromhex(fr["data"])
            total = fr["hl"] + PAYLOAD
            f.write(struct.pack("<IIII", i, 0, len(d), total))
            f.write(d)
    for fr in frames:
        del fr["data"]
    with open(desc, "w") as f:
        json.dump(frames, f)
    print(len(frames), "frames")


def run(specs, pcap, desc, out):
    with open(desc) as f:
        frames = json.load(f)
    with open(pcap, "rb") as f:
        data = f.read()
    res = {}
    for spec in specs:
        label, path = spec.split("=", 1)
        cmd = [path, "-r", "-", "-q", "-z", "conv,ip"]
        r = subprocess.run(cmd, input=data, capture_output=True, check=False)
        seen = set()
        for m in re.finditer(rb"\b10\.(\d+)\.(\d+)\.(\d+)\b", r.stdout):
            a, b, c = (int(x) for x in m.groups())
            seen.add((a << 16) | (b << 8) | c)
        res[label] = sorted(seen)
        print(label, len(seen), "of", len(frames), "frames tapped", file=sys.stderr)
    with open(out, "w") as f:
        json.dump(res, f)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["gen", "run"])
    ap.add_argument("args", nargs="*")
    ap.add_argument("--pcap")
    ap.add_argument("--json")
    ap.add_argument("--out")
    a = ap.parse_args()
    if a.cmd == "gen":
        gen(a.args[0], a.args[1])
    else:
        run(a.args, a.pcap, a.json, a.out)
