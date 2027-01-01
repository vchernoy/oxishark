"""Compare Ethernet, VLAN and ARP fields on a synthetic capture and at every header cut."""

import struct
import subprocess
from pathlib import Path

import tshark_table
from ah import CLI

ROOT = Path(__file__).resolve().parents[2]
CAPTURE = ROOT / "corpus/synthetic/link_fields.pcap"
RARP = ROOT / "corpus/synthetic/link_rarp.pcap"
TRAILERS = ROOT / "corpus/synthetic/link_trailers.pcap"
TRAILER_NAMES = [
    "frame.number",
    "frame.len",
    "eth.padding",
    "eth.trailer",
    "vlan.trailer",
    "eth.fcs",
    "eth.fcs.status",
]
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
    frames += records(RARP)[1]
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


def block(kind, body):
    body += bytes(-len(body) % 4)
    size = len(body) + 12
    return struct.pack("<II", kind, size) + body + struct.pack("<I", size)


def declared_fcs(frames):
    """The frames as a pcapng capture whose packet flags declare a four byte FCS."""
    out = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    out += block(1, struct.pack("<HHI", 1, 0, 65535))
    for orig, body in frames:
        packet = struct.pack("<IIIII", 0, 0, 0, len(body), orig) + body
        packet += bytes(-len(body) % 4) + struct.pack("<HHI", 2, 4, 4 << 5) + bytes(4)
        out += block(6, packet)
    return out


def check_trailers():
    """Padding, trailer and FCS fields: whole frames, every capture cut, and a declared FCS."""
    env = tshark_table.our_env()
    link, frames = records(TRAILERS)
    whole = [(orig, body) for _, _, orig, body in frames]
    cuts = [(orig, body[:cut]) for orig, body in whole for cut in range(len(body))]

    # With a declared FCS the padding behind a VLAN tag and behind an 802.3 length is not worked
    # out: plain EtherType frames, and below 802.3 frames without padding.
    def simple(body):
        return body[12:14] in (b"\x08\x00", b"\x08\x06", b"\x86\xdd")

    plain = [(orig, body) for orig, body in whole if simple(body)]
    plain_cuts = [(orig, body) for orig, body in cuts if simple(body)]
    for tags in (b"", b"\x81\0\0\5", b"\x88\xa8\0\5", b"\x88\xa8\0\5\x88\xa8\0\6"):
        for size in (46, 80):
            body = bytes(12) + tags + struct.pack(">H", size) + b"\xfe\xfe\3".ljust(size, b"\1")
            body += b"\xaa\xbb\xcc\xdd"
            plain_cuts += [(len(body), body[:cut]) for cut in range(len(body) + 1)]
    pcap = bytearray(struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, link))
    for orig, body in whole + cuts:
        pcap.extend(struct.pack("<4I", 0, 0, len(body), orig) + body)
    args = ["-nr", "-", "-Tfields", *["-e" + name for name in TRAILER_NAMES]]
    runs = [("plain", bytes(pcap)), ("declared FCS", declared_fcs(plain + plain_cuts))]
    skipped = 0
    for label, data in runs:
        # Other protocols claim some trailers (VSS Monitoring, F5, PRP); tshark names them in
        # frame.protocols and those frames are left out of the comparison.
        want, got, names = [
            subprocess.run([cmd, *extra], input=data, env=env, capture_output=True, check=False)
            for cmd, extra in (
                ("tshark", args),
                (CLI, args),
                ("tshark", ["-nr", "-", "-Tfields", "-eframe.protocols"]),
            )
        ]
        a, b, c = (x.stdout.splitlines() for x in (want, got, names))
        if not len(a) == len(b) == len(c):
            raise SystemExit(f"trailer fields: row counts differ on {env['OXISHARK_COMPAT']}")
        for i, (x, y, kind) in enumerate(zip(a, b, c, strict=True)):
            if any(heuristic in kind for heuristic in (b"vssmonitoring", b"prp", b"f5ethtrailer")):
                skipped += 1
            elif x != y:
                print(f"row {i} ({label})\ntshark: {x!r}\n ours : {y!r}")
                raise SystemExit(f"trailer fields differ on {env['OXISHARK_COMPAT']}")
    print(
        f"Link trailers: {len(whole)} frames, {len(cuts)} cuts, plain and declared FCS on"
        f" {env['OXISHARK_COMPAT']} ({skipped} rows with another trailer protocol skipped)",
        flush=True,
    )


if __name__ == "__main__":
    check()
    check_trailers()
