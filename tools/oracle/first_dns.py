"""Rebuild and verify the two small downloadable captures for the DNS quick start."""

import json
import os
import struct
import subprocess
from ipaddress import ip_address
from pathlib import Path

import tshark_table

ROOT = Path(__file__).resolve().parents[2]
SAMPLES = ROOT / "docs/samples"
CLI = os.getenv("OXISHARK", ROOT / "target/release/oxishark")
EXPECTED = b"1\talpha.example\n3\tbeta.example\n"


def checksum(data):
    words = struct.iter_unpack(">H", data + bytes(len(data) % 2))
    total = sum(word for (word,) in words)
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return total ^ 65535


def frame(name, v6=False):
    if name:
        query = struct.pack(">6H", 1234, 256, 1, 0, 0, 0)
        payload = query + bytes([len(name)]) + name + b"\x07example\0"
        payload += struct.pack(">HH", 28 if v6 else 1, 1)
    else:
        payload = b"unrelated"
    host = "2001:db8::" if v6 else "192.0.2."
    addresses = ip_address(host + "1").packed + ip_address(host + "2").packed
    size = 8 + len(payload)
    udp = struct.pack(">HHH", 55555, 53 if name else 60001, size)
    pseudo = addresses + struct.pack(">HH", 17, size)
    udp += struct.pack(">H", checksum(pseudo + udp + bytes(2) + payload) or 65535) + payload
    if v6:
        header = struct.pack(">HIHBB", 0x86DD, 6 << 28, size, 17, 64) + addresses
    else:
        ip = struct.pack(">HHHHBB", 0x4500, 20 + size, 0, 0, 64, 17)
        header = b"\x08\0" + ip + struct.pack(">H", checksum(ip + bytes(2) + addresses)) + addresses
    packet = bytes.fromhex("020000000002020000000001") + header + udp
    return packet.ljust(60, b"\0")


def block(code, body):
    size = 12 + len(body)
    return struct.pack("<II", code, size) + body + struct.pack("<I", size)


def captures():
    classic = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    ng = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    ng += block(1, struct.pack("<HHI", 1, 0, 65535))
    for i, packet in enumerate([frame(b"alpha"), frame(None), frame(b"beta", True)]):
        n = len(packet)
        sec = 1700000000 + i
        classic += struct.pack("<4I", sec, 0, n, n) + packet
        hi, lo = divmod(sec * 1000000, 2**32)
        ng += block(6, struct.pack("<5I", 0, hi, lo, n, n) + packet + bytes(-n % 4))
    return {"dns_basic.pcap": classic, "dns_basic.pcapng": ng}


PACKETS = (
    b"1\t73\t0x0800\t192.0.2.1\t\t55555\t53\talpha.example\t1\n"
    b"2\t60\t0x0800\t192.0.2.1\t\t55555\t60001\t\t\n"
    b"3\t92\t0x86dd\t\t2001:db8::1\t55555\t53\tbeta.example\t28\n"
)


def check():
    env = dict(tshark_table.our_env(), TZ="UTC")
    columns = ["-e", "frame.number", "-e", "dns.qry.name"]
    packet = [
        "frame.number",
        "frame.len",
        "eth.type",
        "ip.src",
        "ipv6.src",
        "udp.srcport",
        "udp.dstport",
        "dns.qry.name",
        "dns.qry.type",
    ]
    cases = [
        (["-Y", "dns", "-T", "fields", *columns], EXPECTED),
        (["-n", "-T", "fields", *["-e" + f for f in packet]], PACKETS),
        (["-Y", "not dns", "-T", "fields", *columns], b"2\t\n"),
        (["-Y", "ipv6 && dns.qry.type == 28", "-T", "fields", *columns], b"3\tbeta.example\n"),
    ]
    for name, data in captures().items():
        if (SAMPLES / name).read_bytes() != data:
            raise SystemExit(f"download differs from generated {name}")
        for args, expected in cases:
            for tool in ("tshark", CLI):
                rows = subprocess.check_output([tool, "-r", "-", *args], input=data, env=env)
                if rows != expected:
                    raise SystemExit(f"{tool} on {name} {args}: {rows!r}")
        for fmt in ("json", "ek"):
            args = ["-r", "-", "-Y", "dns", "-T", fmt, *columns]
            want, got = [
                subprocess.check_output([tool, *args], input=data, env=env)
                for tool in ("tshark", CLI)
            ]
            if want != got:
                raise SystemExit(f"{name}: {fmt} differs on {env['OXISHARK_COMPAT']}")
            if fmt == "json":
                rows = [r["_source"]["layers"] for r in json.loads(got)]
            else:
                docs = [json.loads(line) for line in got.splitlines()]
                if len(docs) != 4 or any("index" not in r for r in docs[::2]):
                    raise SystemExit(f"{name}: expected two EK action/document pairs")
                rows = [r["layers"] for r in docs[1::2]]
            number, query = (
                ("frame.number", "dns.qry.name")
                if fmt == "json"
                else ("frame_number", "dns_qry_name")
            )
            pairs = [(r[number], r[query]) for r in rows]
            if pairs != [(["1"], ["alpha.example"]), (["3"], ["beta.example"])]:
                raise SystemExit(f"{name}: unexpected {fmt} values {pairs!r}")
    print(f"DNS quick start: 2 captures x 6 selections on {env['OXISHARK_COMPAT']}")


if __name__ == "__main__":
    check()
