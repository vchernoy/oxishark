"""Compare generated encapsulated IP packets, including every snaplen cut."""

import struct
import subprocess
from ipaddress import ip_address
from pathlib import Path

import tshark_table

CLI = Path(__file__).resolve().parents[2] / "target/release/oxishark"


def ip(family, proto, payload, index):
    src = ip_address(("192.0.2." if family == 4 else "2001:db8::") + str(index)).packed
    dst = ip_address(("198.51.100." if family == 4 else "2001:db8:1::") + str(index)).packed
    if family == 4:
        header = struct.pack("!BBHHHBBH", 69, 0, 20 + len(payload), 1, 0, 64, proto, 0)
    else:
        header = struct.pack("!IHBB", 6 << 28, len(payload), proto, 64)
    return header + src + dst + payload


def frame(layers, gre=None):
    proto = 17
    payload = struct.pack("!HHHH", 10000, 20000, 8, 0)
    for index, family in enumerate(reversed(layers), 1):
        if gre is not None and index == 2:
            kind = 0x0800 if proto == 4 else 0x86DD
            payload = struct.pack("!HH", gre, kind) + bytes(4 * gre.bit_count()) + payload
            proto = 47
        payload = ip(family, proto, payload, index)
        proto = 4 if family == 4 else 41
    return bytes(12) + (b"\x08\0" if proto == 4 else b"\x86\xdd") + payload


def corpus():
    data = bytearray(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    packets = [
        frame(layers)
        for layers in [(4, 4), (4, 6), (6, 4), (6, 6), (4, 6, 4), (6, 4, 6), (4, 4, 4), (6, 6, 6)]
    ]
    packets.extend(
        frame(layers, flags)
        for layers in [(4, 4), (4, 6), (6, 4), (6, 6)]
        for flags in (0, 0x8000, 0x2000, 0x1000, 0xB000)
    )
    for index, packet in enumerate(packets, 1):
        for size in range(14, len(packet) + 1):
            data.extend(struct.pack("<IIII", index, 0, size, len(packet)))
            data.extend(packet[:size])
    return bytes(data)


def check():
    data = corpus()
    names = [
        "frame.number",
        "ip.version",
        "ip.src",
        "ip.dst",
        "ip.proto",
        "ipv6.src",
        "ipv6.dst",
        "ipv6.nxt",
        "udp.srcport",
        "udp.dstport",
    ]
    if not tshark_table.version().startswith(("4.0.", "4.2.")):
        names.extend(f"{name}#{layer}" for name in names[1:8] for layer in (1, 2, 3))
    args = ["-nr", "-", "-T", "fields", *[a for name in names for a in ("-e", name)]]

    def run(tool):
        return subprocess.check_output([tool, *args], input=data, env=tshark_table.our_env())

    want, got = run("tshark"), run(CLI)
    if want != got:
        for a, b in zip(want.splitlines(), got.splitlines(), strict=True):
            if a != b:
                print(
                    [
                        (field, x, y)
                        for field, x, y in zip(names, a.split(b"\t"), b.split(b"\t"), strict=True)
                        if x != y
                    ][:4]
                )
                raise SystemExit(f"tunnel mismatch on frame {a.split()[0]}")
        raise SystemExit("tunnel output formatting differs")
    print(f"tunnels: {len(want.splitlines())} exact rows on {tshark_table.version()}")


if __name__ == "__main__":
    check()
