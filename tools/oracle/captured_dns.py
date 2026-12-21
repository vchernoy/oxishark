"""Compare address labels learned from earlier UDP DNS responses, without external DNS."""

import struct
import subprocess
import tempfile
from ipaddress import ip_address
from pathlib import Path

import tshark_table
from ntp import CLI, packet


def answer(v6, owner, section, ttl):
    addr = ip_address("2001:db8::1" if v6 else "192.0.2.1").packed
    kind = 28 if v6 else 1
    query = b"\x03ask\x04test\0" + struct.pack(">HH", kind, 1)
    msg = struct.pack(">6H", 12, 0x8180, 1, *section) + query
    msg += owner + struct.pack(">HHIH", kind, 1, ttl, len(addr)) + addr
    return packet(v6, 53, 50000, msg)


def capture():
    data = bytearray(struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for v6 in (False, True):
        payload = packet(v6, 60001, 60002, b"x")
        data.extend(payload)
        for owner, section, ttl in [
            (b"\xc0\x0c", (1, 0, 0), 60),
            (b"\x03one\x04test\0", (1, 0, 0), 4),
            (b"\x03two\x04test\0", (0, 0, 1), 4),
            (b"\x03new\x04test\0", (0, 1, 0), 4),
            (b"\x03zzz\x04test\0", (1, 0, 0), 0),
        ]:
            data.extend(answer(v6, owner, section, ttl))
            data.extend(payload)
    return bytes(data)


def host_reports(env, data):
    args = ["-r-", "-q"]
    checks = [
        ["-n", "-z", "hosts"],
        ["-N", "d", "-z", "hosts"],
        ["-N", "nd", "-z", "hosts", "-Y", "frame.number == 1"],
        ["-N", "dn", "-z", "hosts", "-c", "2"],
        ["-N", "nd", "-z", "hosts,ipv4", "-z", "hosts,ipv6"],
    ]
    for family in ("ip", "ipv4", "ipv6", "ipv6,ipv4", "ipv4,ipv4", "foo", "", "ipv4,x"):
        checks.append(["-N", "nd", "-z", f"hosts,{family}"])
    for flags in ("d", "nd"):
        checks.append(["-N", flags, "-z", "hosts", "-Tfields", "-eip.host", "-eipv6.host"])
    for check in checks:
        ref, got = [
            subprocess.run(
                [cmd, *args, *check], env=env, input=data, capture_output=True, check=False
            )
            for cmd in ("tshark", CLI)
        ]
        if ref.returncode != got.returncode or ref.stdout != got.stdout:
            raise SystemExit(f"host report differs on {env['OXISHARK_COMPAT']} {check}")
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "hosts"
        path.write_text("192.0.2.1 one\\n192.0.2.2 two\\n198.51.100.5 extra\\n2001:db8::1 three\\n")
        for flags in (["-n"], ["-N", "n"]):
            reports = []
            for cmd in ("tshark", CLI):
                text = subprocess.check_output(
                    [cmd, *args, *flags, "-H", str(path), "-z", "hosts"], env=env, input=data
                )
                # TShark varies the order of addresses within a family between runs.
                header, sep, rows = text.partition(b"\\n\\n")
                reports.append((header, sep, sorted(rows.splitlines(keepends=True))))
            if reports[0] != reports[1]:
                raise SystemExit(f"hosts file report differs on {env['OXISHARK_COMPAT']} {flags}")
    print(f"Host lists: {len(checks)} exact comparisons and 2 normalized reports")


def main():
    data = capture()
    env = tshark_table.our_env()
    host_reports(env, data)
    fields = ["-eframe.number", "-eip.host", "-eip.src_host", "-eipv6.host", "-eipv6.src_host"]
    count = 0
    for flags in ("d", "nd", "dn"):
        for fmt in ("fields", "json", "ek"):
            for extra in ([], ["-Y", "udp.srcport == 60001"]):
                # Uppercase N (external resolvers) is never enabled.
                args = ["-r-", "-N", flags, "-T", fmt, *fields, *extra]
                expected = subprocess.check_output(["tshark", *args], input=data, env=env)
                actual = subprocess.check_output([CLI, *args], input=data, env=env)
                if actual != expected:
                    raise SystemExit(f"Captured DNS mismatch on {env['OXISHARK_COMPAT']} {args}")
                count += 1
    print(f"Captured DNS: {count} exact outputs on {env['OXISHARK_COMPAT']}")


if __name__ == "__main__":
    main()
