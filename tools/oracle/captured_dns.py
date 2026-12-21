"""Compare address labels learned from earlier UDP DNS responses, without external DNS."""

import struct
import subprocess
from ipaddress import ip_address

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


def main():
    data = capture()
    env = tshark_table.our_env()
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
