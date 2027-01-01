"""Compare address labels learned from earlier DNS messages, without external DNS."""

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


def name(text):
    return b"".join(bytes([len(x)]) + x.encode() for x in text.split(".")) + b"\0"


def record(owner, kind, data, cls=1):
    return name(owner) + struct.pack(">HHIH", kind, cls, 60, len(data)) + data


def messages():
    """One message per rule for what gives an address its name; each uses an address of its own."""
    zone = "192.in-addr.arpa"
    six = "1." + "0." * 23 + "8.b.d.0.1.0.0.2.ip6.arpa"
    host = lambda n: bytes([192, 0, 2, n])  # noqa: E731
    long = ".".join(["x" * 60, "y" * 60, "z" * 60])
    cases = [
        (record("query.test", 1, host(1)), {"flags": 0x0100}),
        (record("to-53.test", 1, host(2)), {"ports": (50000, 53)}),
        (record("mdns.test", 1, host(3), 0x8001), {"ports": (5353, 5353)}),
        (record("llmnr.test", 1, host(4)), {"ports": (5355, 50000)}),
        (record("other-port.test", 1, host(5)), {"ports": (9999, 50000)}),
        (record("update.test", 1, host(6)), {"flags": 0xA180}),
        (record("chaos.test", 28, bytes(15) + b"\1", 3), {}),
        (record("flush.test", 1, host(7), 0x8001), {}),
        (record("five-bytes.test", 1, host(8) + b"x"), {}),
        (record(long, 1, host(9)), {}),
        (record(f"10.2.0.{zone}", 12, name("ptr.test")), {}),
        (record(f"11.2.0.{zone}".upper(), 12, name("upper.test")), {}),
        (record(six, 12, name("ptr6.test")), {}),
        (record(f"2.0.{zone}", 12, name("three.test")), {}),
        (record(f"9.12.2.0.{zone}", 12, name("five.test")), {}),
        (record(f"012.2.0.{zone}", 12, name("zero.test")), {}),
        (record(f"1.0/25.2.0.{zone}", 12, name("rfc2317.test")), {}),
        (record(f"13.2.0.{zone}", 12, name("class.test"), 3), {}),
        (record(f"14.2.0.{zone}", 12, name(long)), {}),
        (record("case.test", 1, host(16)), {}),
        (record("CASE.test", 1, host(16)), {}),
        (record("first.test", 1, host(15)) + record(f"15.2.0.{zone}", 12, name("last.test")), {}),
    ]
    data = bytearray(struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for records, how in cases:
        count = 2 if b"last" in records else 1
        msg = struct.pack(">6H", 12, how.get("flags", 0x8180), 0, count, 0, 0) + records
        data.extend(packet(False, *how.get("ports", (53, 50000)), msg))
    return bytes(data)


def host_reports(env, data):
    args = ["-r-", "-q"]
    checks = [
        ["-z", "hosts"],
        ["-z", "hosts", "-Y", "frame.number == 1"],
        ["-z", "hosts", "-z", "io,phs"],
        ["-N", "d", "-z", "hosts", "-z", "endpoints,ip"],
        ["-N", "m", "-z", "hosts"],
        ["-z", "hosts", "-Tfields", "-eip.host", "-eipv6.host"],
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
        path.write_text("192.0.2.1 one\n192.0.2.2 two\n198.51.100.5 extra\n2001:db8::1 three\n")
        files = [[], ["-n"], ["-N", "n"], ["-N", "d"]]
        for flags in files:
            reports = []
            for cmd in ("tshark", CLI):
                text = subprocess.check_output(
                    [cmd, *args, *flags, "-H", str(path), "-z", "hosts"], env=env, input=data
                )
                # TShark varies the order of addresses within a family between runs.
                header, sep, rows = text.partition(b"\n\n")
                reports.append((header, sep, sorted(rows.splitlines(keepends=True))))
            if reports[0] != reports[1]:
                raise SystemExit(f"hosts file report differs on {env['OXISHARK_COMPAT']} {flags}")
    reports = [
        sorted(
            subprocess.check_output([cmd, *args, "-z", "hosts"], env=env, input=messages()).split()
        )
        for cmd in ("tshark", CLI)
    ]
    if reports[0] != reports[1]:
        raise SystemExit(f"names of records differ on {env['OXISHARK_COMPAT']}: {reports}")
    count = len(files) + 1
    print(f"Host lists: {len(checks)} exact comparisons and {count} normalized reports")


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
