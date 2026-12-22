"""Compare Ethernet, VLAN and ARP fields on a synthetic capture and at every header cut."""

import struct
import subprocess
from pathlib import Path

import tshark_table
from ah import CLI

ROOT = Path(__file__).resolve().parents[2]
CAPTURE = ROOT / "corpus/synthetic/link_fields.pcap"
NAMES = [
    "frame.number",
    "eth.dst",
    "eth.src",
    "eth.type",
    "eth.addr",
    "eth.len",
    "eth.invalid_lentype",
    "eth.dst.oui",
    "eth.src.oui",
    "eth.addr.oui",
    "eth.ig",
    "eth.lg",
    "eth.dst.ig",
    "eth.dst.lg",
    "eth.src.ig",
    "eth.src.lg",
    "vlan.id",
    "vlan.priority",
    "vlan.dei",
    "vlan.etype",
    "vlan.len",
    "ieee8021ad.id",
    "ieee8021ad.priority",
    "ieee8021ad.dei",
    "arp.hw.type",
    "arp.proto.type",
    "arp.hw.size",
    "arp.proto.size",
    "arp.opcode",
    "arp.src.hw",
    "arp.src.hw_mac",
    "arp.src.proto",
    "arp.src.proto_ipv4",
    "arp.dst.hw",
    "arp.dst.hw_mac",
    "arp.dst.proto",
    "arp.dst.proto_ipv4",
    "arp.isgratuitous",
    "arp.isprobe",
    "arp.isannouncement",
]
FILTERS = (
    "",
    "eth.ig == 1",
    "eth.lg == 0",
    "eth.dst.ig",
    "eth.src.lg == 1",
    "eth.addr.oui == 11189196",
    "eth.len > 0",
    "eth.invalid_lentype",
    "vlan",
    "vlan.id == 100",
    "vlan.priority > 2",
    "vlan.dei == 1",
    "vlan.etype == 0x0806",
    "ieee8021ad",
    "ieee8021ad.id == 200",
    "arp.isgratuitous",
    "arp.isprobe == 1",
    "arp.isannouncement",
    "arp.hw.type == 6",
    "arp.proto.size == 16",
    "arp.dst.hw_mac == 00:00:00:00:00:00",
)


def records(path):
    raw = path.read_bytes()
    (_, _, _, _, _, _, link) = struct.unpack("<IHHiIII", raw[:24])
    pos, out = 24, []
    while pos < len(raw):
        sec, usec, cap, orig = struct.unpack("<4I", raw[pos : pos + 16])
        out.append((sec, usec, orig, raw[pos + 16 : pos + 16 + cap]))
        pos += 16 + cap
    return link, out


def check():
    env = tshark_table.our_env()
    link, frames = records(CAPTURE)
    data = bytearray(struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, link))
    for sec, usec, orig, body in frames:
        data.extend(struct.pack("<4I", sec, usec, len(body), orig) + body)
        # Every cut through the headers (Ethernet, VLAN tags and ARP together are under 70 bytes).
        if len(body) <= 120:
            for cut in range(min(len(body), 70)):
                data.extend(struct.pack("<4I", sec, usec, cut, orig) + body[:cut])
    for expr in FILTERS:
        args = ["-nr", "-", "-Tfields", *["-e" + name for name in NAMES]]
        if expr:
            args += ["-Y", expr]
        want, got = [
            subprocess.run([cmd, *args], input=data, env=env, capture_output=True, check=False)
            for cmd in ("tshark", CLI)
        ]
        if want.stdout != got.stdout:
            a, b = want.stdout.splitlines(), got.stdout.splitlines()
            for i, (x, y) in enumerate(zip(a, b, strict=False)):
                if x != y:
                    print(f"row {i}\ntshark: {x!r}\n ours : {y!r}")
                    break
            raise SystemExit(f"link-layer fields differ on {env['OXISHARK_COMPAT']} for {expr!r}")
    print(
        f"Link layer: {len(FILTERS)} exact selections of {len(NAMES)} fields on"
        f" {env['OXISHARK_COMPAT']}",
        flush=True,
    )


if __name__ == "__main__":
    check()
