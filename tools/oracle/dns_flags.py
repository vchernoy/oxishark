"""Compare selected DNS header bits and numbers against the installed binary."""

import struct
import subprocess

import tshark_table
from raw_json import CLI

NAMES = [
    "response",
    "opcode",
    "authoritative",
    "truncated",
    "recdesired",
    "recavail",
    "rcode",
    "z",
    "authenticated",
    "checkdisable",
]


def capture():
    data = bytearray(struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for port in [53, 5353, 5355]:
        for flags in [0, 0x100, 0x8183, 0x8780, 0x2800, 0xA805, 0xFFFF]:
            dns = struct.pack(">6H", 123, flags, 1, 0, 0, 0) + b"\x01x\0\0\1\0\1"
            udp = struct.pack(">4H", 50000, port, 8 + len(dns), 0)
            ip = struct.pack(">BBHHHBBH", 69, 0, 28 + len(dns), 0, 0, 64, 17, 0)
            packet = bytes(12) + b"\x08\x00" + ip + bytes([192, 0, 2, 1, 192, 0, 2, 2]) + udp + dns
            for cut in [1, 2, 3, 4, 5, 12, len(dns)]:
                part = packet[: 42 + cut]
                data.extend(struct.pack("<4I", 1700000000, 0, len(part), len(packet)) + part)
    return bytes(data)


def check():
    env = tshark_table.our_env()
    version = env["OXISHARK_COMPAT"]
    data = capture()
    cases = [["-Tfields"], ["-Tjson"], ["-Tek"], ["-Tfields", "-Y", "dns.flags.rcode == 3"]]
    if version.startswith("4.6"):
        cases.extend([["-Tfields", "#1"], ["-Tfields", "#2"]])
        cases.append(["-Tfields", "-d", "udp.port==5355,dns", "#1"])
    for args in cases:
        suffix = args.pop() if args[-1].startswith("#") else ""
        opts = ["-n", "-r", "-", *args, *["-edns.flags." + n + suffix for n in NAMES]]
        expected = subprocess.check_output(["tshark", *opts], input=data, env=env)
        actual = subprocess.check_output([CLI, *opts], input=data, env=env)
        if expected != actual:
            for i, (left, right) in enumerate(
                zip(expected.splitlines(), actual.splitlines(), strict=False), 1
            ):
                if left != right:
                    raise SystemExit(f"DNS flags {version} {opts} line {i}: {left!r} vs {right!r}")
            raise SystemExit(f"DNS flags length differs for {version} {opts}")
    print(f"DNS flags: {len(cases)} exact outputs on {version}")


if __name__ == "__main__":
    check()
