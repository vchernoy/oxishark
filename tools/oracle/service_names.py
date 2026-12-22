"""Offline transport service labels for numeric conversation and endpoint keys."""

import struct
import subprocess

import tshark_table
from ah import CLI, record


def check():
    env = tshark_table.our_env()
    count = 0
    for proto, number, ports in (
        ("tcp", 6, (53, 80, 123, 1900, 5353, 8080, 40000)),
        ("udp", 17, (53, 67, 68, 123, 546, 547, 1900, 4789, 5353, 5355, 8472)),
    ):
        data = bytearray(struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for v6 in (False, True):
            for port in ports:
                for src, dst in ((port, 61000), (60000, port)):
                    body = struct.pack(">HHHH", src, dst, 8, 0)
                    if number == 6:
                        body = struct.pack(">HHIIHHHH", src, dst, 1, 0, 0x5002, 1024, 0, 0)
                    data.extend(record(v6, number, body, len(body)))
        for flags in (["-Nt"], ["-n", "-N", "t"], ["-Nt", "-n"]):
            for selection in ([], ["-Y", f"{proto}.dstport == 53"]):
                args = [
                    "-r-",
                    *flags,
                    "-Tfields",
                    "-e" + proto,
                    f"-e{proto}.srcport",
                    f"-e{proto}.dstport",
                    *selection,
                ]
                want, got = [
                    subprocess.check_output([exe, *args], input=data, env=env)
                    for exe in ("tshark", CLI)
                ]
                if got != want:
                    raise SystemExit(
                        f"Service fields differ on {env['OXISHARK_COMPAT']} for {args}"
                    )
                count += 1
            for suffix in ("", f",{proto}.dstport == 53"):
                args = [
                    "-qr-",
                    *flags,
                    "-z",
                    f"conv,{proto}{suffix}",
                    "-z",
                    f"endpoints,{proto}{suffix}",
                ]
                want, got = [
                    subprocess.check_output([exe, *args], input=data, env=env)
                    for exe in ("tshark", CLI)
                ]
                if got != want:
                    raise SystemExit(f"Service names differ on {env['OXISHARK_COMPAT']} for {args}")
                count += 1
    print(f"Service names: {count} comparisons on {env['OXISHARK_COMPAT']}")


if __name__ == "__main__":
    check()
