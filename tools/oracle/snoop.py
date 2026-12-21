"""Compare RFC 1761 Ethernet records with each padding length and a short snapshot."""

import struct
import subprocess

import tshark_table
from ah import CLI, ROOT


def capture():
    data = bytearray(b"snoop\0\0\0" + struct.pack(">II", 2, 4))
    for i, size in enumerate((60, 59, 58, 57, 1, 0)):
        padding = (-size) % 4
        data.extend(
            struct.pack(">6I", 60, size, 24 + size + padding, 2, 1700000000 + i, i * 111111)
        )
        data.extend(bytes(size) + b"X" * padding)
    append_dns(data)
    return data


def append_dns(data):
    # Same actual Ethernet frames as the classic pcap example.
    pcap = (ROOT / "corpus/synthetic/dns_basic.pcap").read_bytes()
    off = 24
    while off < len(pcap):
        sec, micros, cap, wire = struct.unpack_from("<4I", pcap, off)
        off += 16
        padding = (-cap) % 4
        data.extend(struct.pack(">6I", wire, cap, 24 + cap + padding, 0, sec, micros))
        data.extend(pcap[off : off + cap] + bytes(padding))
        off += cap


def check():
    env = tshark_table.our_env()
    fields = ["-Tfields"]
    for field in (
        "frame.number",
        "frame.time_epoch",
        "frame.cap_len",
        "frame.len",
        "eth.src",
        "ip.src",
        "dns.id",
    ):
        fields.extend(["-e", field])
    data = capture()
    choices = [fields, [*fields, "-Y", "dns"], ["-x"]]
    if env["OXISHARK_COMPAT"].startswith("4.6."):
        choices.append(["--hexdump", "time", "-t", "e"])
    for flags in choices:
        args = ["-nr", "-", *flags]
        reference = subprocess.check_output(["tshark", *args], input=data)
        actual = subprocess.check_output([CLI, *args], input=data, env=env)
        if reference != actual:
            raise SystemExit(f"snoop mismatch for {flags}: {reference[:100]!r} vs {actual[:100]!r}")
    print(f"snoop: {len(choices)} exact outputs on {env['OXISHARK_COMPAT']}")


if __name__ == "__main__":
    check()
