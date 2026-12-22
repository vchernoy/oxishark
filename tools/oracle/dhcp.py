"""Compare DHCP fields over UDP at each header cut."""

import struct
import subprocess

import tshark_table
from ah import CLI
from ntp import packet


def controls(env, request):
    data = bytearray(struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for v6 in (False, True):
        for src, dst in [
            (68, 67),
            (67, 68),
            (60000, 61000),
            (61000, 60000),
            (67, 60000),
            (60000, 68),
            (60001, 61000),
        ]:
            for cut in (6, None):
                data.extend(packet(v6, src, dst, request, cut))
    disable = ["--disable-protocol", "dhcp"]
    enable = ["--enable-protocol=dhcp"]
    bind = ["-d", "udp.port==60000-60001,dhcp"]
    rules = [
        bind,
        disable,
        [*disable, *bind],
        [*disable, *enable],
        [*enable, *disable],
        ["-d", "udp.port==67,data"],
        [*bind, "-d", "udp.port==60000,data"],
        ["--disable-protocol=dhcp,ntp"],
    ]
    for options in rules:
        for expr in ("", "dhcp", "not dhcp", "dhcp.id == 0x01223344"):
            args = ["-nr", "-", *options, "-Tfields", "-eframe.number", "-edhcp.id", "-edhcp.type"]
            if expr:
                args += ["-Y", expr]
            want = subprocess.check_output(["tshark", *args], input=data, env=env)
            for extra in ([], ["--reference"]):
                got = subprocess.check_output([CLI, *args, *extra], input=data, env=env)
                if want != got:
                    raise SystemExit(
                        f"DHCP control mismatch on {env['OXISHARK_COMPAT']} "
                        f"{options} {expr!r} {extra}: {want[:100]!r} vs {got[:100]!r}"
                    )


def client_identifiers():
    """Option 61 bodies and hardware address shapes (#554)."""
    data = bytearray()
    chaddr = bytes(range(6)) + bytes(10)

    def message(options, hw_type=1, hw_len=6, op=1):
        head = bytes([op, hw_type, hw_len, 0]) + bytes.fromhex("01223344") + bytes(20)
        return head + chaddr + bytes(192) + bytes([99, 130, 83, 99]) + options

    # Every hardware type with the seven-byte body, then other body lengths.
    for kind in range(256):
        body = bytes([61, 7, kind]) + bytes(range(1, 7)) + bytes([255])
        data.extend(packet(False, 68, 67, message(body)))
    for kind in (0, 1, 2, 6, 32, 255):
        for length in range(0, 14):
            body = bytes([61, length]) + bytes([kind] * min(length, 1)) + bytes(range(1, length))
            data.extend(packet(False, 68, 67, message(body + bytes([255]))))
    # Two options, truncated bodies, padding, and options after a message type.
    for options in (
        bytes([53, 1, 1, 61, 7, 1, 0, 1, 2, 3, 4, 5, 61, 7, 1, 0, 1, 2, 3, 4, 6, 255]),
        bytes([61, 7, 1, 0, 1, 2]),
        bytes([61, 7]),
        bytes([61]),
        bytes([0, 0, 61, 7, 6, 9, 9, 9, 9, 9, 9, 0, 255]),
        bytes([61, 7, 1, 0, 1, 2, 3, 4, 5, 12, 5, 65]),
    ):
        data.extend(packet(False, 68, 67, message(options)))
    # The hardware address of the fixed header.
    for kind, length in [(1, 6), (6, 6), (2, 6), (0, 6), (1, 0), (1, 4), (1, 7), (1, 16), (1, 17)]:
        for op in (1, 2):
            payload = message(bytes([53, 1, 1, 255]), kind, length, op)
            for cut in (len(payload), 28, 30, 33, 34, 35, 43, 44, 100, 236, 240):
                data.extend(packet(False, 68, 67, payload, cut))
    return data


def check():
    env = tshark_table.our_env()
    data = bytearray(struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    fixed = bytes.fromhex("0101060101223344000000000a0000010a0000020a0000030a000004") + bytes(208)
    request = fixed + bytes.fromhex("63825363350101ff")
    controls(env, request)
    for v6 in (False, True):
        for src, dst in [
            (68, 67),
            (67, 68),
            (67, 67),
            (68, 68),
            (40000, 67),
            (67, 40000),
            (40000, 68),
            (68, 40000),
            (40000, 40001),
        ]:
            data.extend(packet(v6, src, dst, request))
    data.extend(client_identifiers())
    for body in (request, bytes(244), bytes([2]) + fixed[1:] + bytes(8)):
        for cut in range(len(body) + 1):
            data.extend(packet(False, 68, 67, body, cut))
            data.extend(packet(False, 68, 67, body[:cut]))
    names = [
        "frame.number",
        "dhcp.type",
        "dhcp.hw.type",
        "dhcp.hw.len",
        "dhcp.hops",
        "dhcp.id",
        "dhcp.ip.client",
        "dhcp.ip.your",
        "dhcp.ip.server",
        "dhcp.ip.relay",
        "dhcp.hw.mac_addr",
    ]
    filters = (
        "",
        "dhcp",
        "not dhcp",
        "dhcp.type == 1",
        "dhcp.hw.type == 0x01",
        "dhcp.hw.len == 6",
        "dhcp.hops == 1",
        "dhcp.id == 0x01223344",
        "dhcp.ip.client == 10.0.0.1",
        "dhcp.ip.your == 10.0.0.2",
        "dhcp.ip.server == 10.0.0.3",
        "dhcp.ip.relay == 10.0.0.4",
        "dhcp.hw.mac_addr == 00:01:02:03:04:05",
        "dhcp.hw.mac_addr == 01:02:03:04:05:06",
        "dhcp.hw.type == 0x06",
        "dhcp.hw.type == 0x20",
    )
    for expr in filters:
        args = [
            "-nr",
            "-",
            "-Tfields",
            "-Eoccurrence=a",
            "-Eaggregator=|",
            *["-e" + name for name in names],
        ]
        if expr:
            args += ["-Y", expr]
        want, got = [
            subprocess.check_output([cmd, *args], input=data, env=env) for cmd in ("tshark", CLI)
        ]
        if want != got:
            raise SystemExit(f"DHCP differs on {env['OXISHARK_COMPAT']} for {expr!r}")
    print(f"DHCP: {len(filters)} exact selections on {env['OXISHARK_COMPAT']}", flush=True)


if __name__ == "__main__":
    check()
