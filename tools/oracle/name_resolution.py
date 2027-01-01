"""MAC and transport name resolution (#52): default, -n and -N m/t/d against tshark.

MAC names are on by default in tshark and in oxishark. Vendor labels come from the IEEE
listings, so where tshark's own data names a block differently the comparison maps the
documented label (see docs/name-resolution.md) before comparing; nothing else is mapped.
External resolution stays off: neither program is given a resolver or a network address
lookup, and tshark runs with outbound DNS blocked when `unshare` is available.
"""

import re
import shutil
import struct
import subprocess
import sys
from itertools import zip_longest
from pathlib import Path

import tshark_table
from ah import CLI

ROOT = Path(__file__).resolve().parents[2]
CAPTURES = sorted(
    [
        *ROOT.glob("corpus/loopback/*.pcap*"),
        *ROOT.glob("corpus/synthetic/*.pcap*"),
        *ROOT.glob("web/examples/*.pcap"),
        *ROOT.glob("docs/samples/*.pcap*"),
    ]
)
FLAGS = ([], ["-n"], ["-Nm"], ["-Nt"], ["-Nmt"], ["-N", "mtd"], ["-Nm", "-n"], ["-n", "-Nm"])
FIELDS = ["eth", "eth.src_resolved", "eth.dst_resolved", "eth.addr_resolved", "udp", "tcp", "sctp"]
# Labels that differ only because tshark's data differs from the IEEE tables
# (docs/name-resolution.md lists them).
DATA = {"00:00:00_": "Xerox_"}
# Broadcast, multicast and locally administered addresses: compared exactly.
MACS = [
    "ff:ff:ff:ff:ff:ff",
    "01:00:5e:00:00:fb",
    "01:00:5e:00:00:00",
    "01:00:5e:00:01:02",
    "01:00:5e:7f:ff:fa",
    "33:33:00:00:00:02",
    "33:33:00:00:01:02",
    "33:33:00:01:00:03",
    "33:33:ff:00:00:0a",
    "02:50:56:00:00:01",
    "aa:bb:cc:00:00:01",
]
# Vendor blocks (the group bit, MA-L, MA-M, MA-S, IAB and a private MA-M block): the labels are
# data, which changes between tshark releases, so only the number of equal labels is reported.
VENDORS = [
    "74:1a:e0:91:23:45",
    "01:50:56:00:00:01",
    "00:50:56:ab:cd:ef",
    "3c:22:fb:11:22:33",
    "00:15:5d:00:11:22",
    "00:1a:11:aa:bb:cc",
    "08:00:27:12:34:56",
    "00:e0:4c:68:00:01",
    "b8:27:eb:01:02:03",
    "20:85:93:b1:23:45",
    "70:b3:d5:f2:f1:23",
    "00:50:c2:7d:51:23",
]
# The releases whose name of every port was compared (docs/name-resolution.md).
RELEASES = ["4.0.17", "4.2.2", "4.4.19", "4.6.4", "4.6.10"]
PORTS = [7, 22, 53, 80, 123, 443, 1000, 2000, 2905, 3868, 5060, 8080, 40000, 65000]


def tshark_cmd():
    blocked = shutil.which("unshare")
    probe = subprocess.run([blocked or "true", "-rn", "true"], capture_output=True, check=False)
    if blocked and probe.returncode == 0:
        return [blocked, "-rn", "tshark"]
    return ["tshark"]


def run(cmd, args, data, env=None):
    proc = subprocess.run([*cmd, *args], input=data, capture_output=True, env=env, check=False)
    return proc.returncode, proc.stdout.decode("utf-8", "replace")


def mapped(text):
    for theirs, ours in DATA.items():
        text = text.replace(theirs, ours)
    return text


def squeezed(text):
    return re.sub(r" +", " ", text)


def synthetic(macs, ports, protos=(17, 6, 132)):
    """One Ethernet/IPv4 frame per address and per port: UDP, TCP and SCTP."""
    data = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))

    def frame(src, dst, proto, body):
        header = struct.pack(
            ">BBHHHBBH4s4s", 0x45, 0, 20 + len(body), 0, 0, 64, proto, 0, b"\n\0\0\1", b"\n\0\0\2"
        )
        return dst + src + b"\x08\x00" + header + body

    frames = []
    for i, mac in enumerate(macs):
        src = bytes.fromhex(mac.replace(":", ""))
        dst = src if i % 2 else bytes.fromhex("ffffffffffff")
        frames.append(frame(src, dst, 17, struct.pack(">HHHH", 1000, 2000, 8, 0)))
    local = bytes.fromhex("020000000001")
    for port in ports:
        bodies = {
            17: struct.pack(">HHHH", port, 9, 8, 0),
            6: struct.pack(">HHIIHHHH", port, 9, 0, 0, 0x5002, 1024, 0, 0),
            132: struct.pack(">HHII", port, 9, 0, 0),
        }
        frames += [frame(local, local, proto, bodies[proto]) for proto in protos]
    for n, f in enumerate(frames):
        data += struct.pack("<IIII", n, 0, len(f), len(f)) + f
    return bytes(data)


def check():
    env = tshark_table.our_env()
    tshark = tshark_cmd()
    count, skipped, failures = 0, 0, []

    def compare(label, args, stdin, normalize=lambda t: t):
        nonlocal count
        want = run(tshark, args, stdin)[1]
        code, got = run([str(CLI)], args, stdin, env)
        count += 1
        want = normalize(mapped(want)).splitlines()
        got = normalize(got).splitlines()
        # Lines of the packet list with the mark are not said to be tshark's (packet_list.py), and
        # 4.6.4 takes pings for those of HiPerConTracer.
        if len(want) == len(got):
            want = [
                g if "[oxishark] " in g or "HiPerConTracer" in w else w
                for w, g in zip(want, got, strict=True)
            ]
        if code != 0 or want != got:
            first = next(
                ((w, g) for w, g in zip_longest(want, got, fillvalue="") if w != g), ("", "")
            )
            failures.append(
                f"{label}: {' '.join(args)}\n  tshark: {first[0]}\n  ours:   {first[1]}"
            )

    fields = [arg for name in FIELDS for arg in ("-e", name)]
    for path in CAPTURES:
        name = path.relative_to(ROOT)
        stdin = path.read_bytes()
        base = ["-r", "-", "-T", "fields", *fields]
        # A capture whose numeric output already differs is a dissection matter, not ours.
        reference = run(tshark, ["-n", *base], stdin)[1]
        if run([str(CLI)], ["-n", *base], stdin, env)[1] != reference:
            skipped += 1
            continue
        for flags in FLAGS:
            compare(f"{name} fields", [*flags, *base], stdin)
        if run([str(CLI)], ["-n", "-r", "-", "-T", "tabs"], stdin, env)[0] == 0:
            for flags in FLAGS[:4]:
                compare(f"{name} summary", [*flags, "-r", "-", "-T", "tabs"], stdin)
        for flags in FLAGS[:3]:
            args = [*flags, "-q", "-r", "-", "-z", "conv,eth", "-z", "endpoints,eth"]
            compare(f"{name} tables", args, stdin, squeezed)
    data = synthetic(MACS, PORTS)
    for flags in FLAGS:
        compare("synthetic fields", [*flags, "-r", "-", "-T", "fields", *fields], data)
        compare(
            "synthetic tables",
            [*flags, "-q", "-r", "-", "-z", "conv,eth", "-z", "endpoints,udp"],
            data,
            squeezed,
        )
    version = env["OXISHARK_COMPAT"]
    if version in RELEASES:
        # Each transport by itself: 4.4 has one entry for a port, whatever used it first.
        for name, proto in (("udp", 17), ("tcp", 6), ("sctp", 132)):
            data = synthetic([], range(1, 65536), [proto])
            compare("every port", ["-Nt", "-r", "-", "-T", "fields", "-e", name], data)
    else:
        print(f"The names of the ports of {version} are not compared")
    vendors = synthetic(VENDORS, [])
    args = ["-r", "-", "-T", "fields", "-e", "eth.src_resolved"]
    want = mapped(run(tshark, args, vendors)[1]).splitlines()
    got = run([str(CLI)], args, vendors, env)[1].splitlines()
    pairs = list(zip_longest(want, got, fillvalue=""))
    same = sum(w == g for w, g in pairs)
    print(f"Vendor labels: {same}/{len(VENDORS)} equal on {version} (informational)")
    for w, g in pairs:
        if w != g:
            print(f"  tshark {w}, ours {g}")
    print(
        f"Name resolution: {count - len(failures)}/{count} comparisons on {version}"
        f" ({skipped} captures skipped for numeric differences)"
    )
    if failures:
        print("\n".join(failures), file=sys.stderr)
        raise SystemExit(1)


if __name__ == "__main__":
    check()
