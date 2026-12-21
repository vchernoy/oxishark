"""Compare the shared VRRPv2 and VRRPv3 header at every capture boundary."""

import struct
import subprocess
from ipaddress import ip_address

import tshark_table
from ah import CLI, record
from scapy.layers.vrrp import VRRP


def messages():
    data = bytearray(struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for v6 in (False, True):
        address = ip_address("2001:db8::3" if v6 else "192.0.2.3").packed
        samples = [
            bytes(VRRP(vrid=7, priority=111, addrlist=["192.0.2.33"])),
            struct.pack(">4BHH", 0x31, 255, 255, 2, 100, 0) + address * 2,
            bytes([0x31, 1, 0, 0, 0, 1, 0, 0]),
            bytes([0x12, 0, 1, 255, 0, 0, 0, 0]),
            bytes(8),
        ]
        for body in samples:
            for cut in range(len(body) + 1):
                data.extend(record(v6, 112, body, cut))
                data.extend(record(v6, 112, body[:cut], cut))
            data.extend(record(v6, 253, body, len(body)))
    return data


def check():
    data = messages()
    env = tshark_table.our_env()
    fields = [
        "frame.number",
        "vrrp",
        "vrrp.typever",
        "vrrp.version",
        "vrrp.type",
        "vrrp.virt_rtr_id",
        "vrrp.prio",
        "vrrp.addr_count",
    ]
    filters = (
        "",
        "vrrp",
        "not vrrp",
        "vrrp && !vrrp.typever",
        "vrrp.typever == 0x31",
        "vrrp.version == 2",
        "ipv6 && vrrp.version == 3",
        "vrrp.type == 1",
        "vrrp.virt_rtr_id == 7",
        "vrrp.prio == 0",
        "vrrp.prio == 255",
        "vrrp.addr_count > 1",
    )
    for expr in filters:
        args = ["-nr", "-", "-Tfields", *["-e" + name for name in fields]]
        if expr:
            args += ["-Y", expr]
        want, got = [
            subprocess.check_output([cmd, *args], input=data, env=env) for cmd in ("tshark", CLI)
        ]
        if want != got:
            raise SystemExit(f"VRRP differs on {env['OXISHARK_COMPAT']} for {expr!r}")
    print(f"VRRP: {len(filters)} exact selections on {env['OXISHARK_COMPAT']}", flush=True)


if __name__ == "__main__":
    check()
