"""The functions of addresses in display filters, `ip_rfc1918(ip.src)` (4.4 and later, #1397).

Both sides of the ends of every special-purpose block and random addresses, and every function: the
same packets must pass. A capture with the addresses of both families is read for each filter.
"""

import ipaddress
import os
import random
import struct
import subprocess
from concurrent.futures import ThreadPoolExecutor

import tshark_table
from filter_layers import CLI, passing

# Blocks of the IANA registries and of RFC 4291, and some next to them.
BLOCKS = """\
0.0.0.0/32 0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12
192.0.0.0/24 192.0.0.0/29 192.0.0.8/32 192.0.0.9/32 192.0.0.10/32 192.0.0.170/31 192.0.2.0/24
192.31.196.0/24 192.52.193.0/24 192.88.99.0/24 192.168.0.0/16 192.175.48.0/24 198.18.0.0/15
198.51.100.0/24 203.0.113.0/24 224.0.0.0/4 240.0.0.0/4 255.255.255.255/32
::/128 ::1/128 ::ffff:0:0/96 64:ff9b::/96 64:ff9b:1::/48 100::/64 100:0:0:1::/64 2001::/23
2001::/32 2001:1::1/128 2001:1::2/128 2001:1::3/128 2001:2::/48 2001:3::/32 2001:4:112::/48
2001:10::/28 2001:20::/28 2001:30::/28 2001:db8::/32 2002::/16 2620:4f:8000::/48 3fff::/20
5f00::/16 fc00::/7 fd00::/8 fe80::/10 fec0::/10 ff00::/8
"""
TESTS = (
    *(f"ip_{test}({kind}.{end})" for test in ("linklocal", "multicast") for kind in ("ip", "ipv6")
      for end in ("src", "dst", "addr")),
    "ip_rfc1918(ip.src)", "ip_rfc1918(ip.addr) == 0", "ip_rfc1918(ip.addr) != 0",
    "ip_ula(ipv6.dst)", "ip_ula(ipv6.addr) == False", "all ip_ula(ipv6.addr) == True",
    "ip_special_name(ip.src)", "ip_special_name(ipv6.dst)", "ip_special_mask(ipv6.src)",
    'ip_special_name(ip.addr) == ip_special_name(ipv6.addr)',
    "ip_special_name(ip.src) == ip_special_name(ip.dst)", "len(ip_special_name(ip.addr)) > 20",
    *(f"ip_special_mask({kind}.addr) & {1 << bit}" for kind in ("ip", "ipv6") for bit in range(5)),
    *(f"ip_special_mask({kind}.src) == {mask}" for kind in ("ip", "ipv6") for mask in range(32)),
)  # fmt: skip


def addresses(rng):
    found = {4: set(), 6: set()}
    for block in map(ipaddress.ip_network, BLOCKS.split()):
        kind = type(block.network_address)
        last = int(block.broadcast_address)
        for number in (int(block[0]) - 1, int(block[0]), rng.randint(int(block[0]), last), last):
            found[block.version].update(
                kind(n) for n in (number, number + 1) if 0 <= n < 1 << block.max_prefixlen
            )
    return [sorted(found[version]) for version in (4, 6)]


def capture(rng):
    data = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101))
    for family in addresses(rng):
        for source in family:
            target = rng.choice(family)
            both = source.packed + target.packed
            if source.version == 4:
                packet = struct.pack(">BBHHHBBH", 0x45, 0, 20, 1, 0, 64, 59, 0) + both
            else:
                packet = struct.pack(">IHBB", 6 << 28, 0, 59, 64) + both
            data += struct.pack("<4I", 1, 0, len(packet), len(packet)) + packet
    return bytes(data)


def names(data):
    """The name of the block of every source that has one, as a column of the packet list."""
    found = set()
    for field in ("ip.src", "ipv6.src"):
        column = f'gui.column.format:"Name","%Cus:ip_special_name({field})"'
        listed = subprocess.run(
            ["tshark", "-nr", "-", "-o", column], input=data, capture_output=True, check=True
        )
        found.update(listed.stdout.decode().splitlines())
    return sorted(found - {""})


def check():
    version = tshark_table.version()
    data = capture(random.Random(1397))
    if version.startswith(("4.0.", "4.2.")):
        codes = [passing(tool, data, "ip_rfc1918(ip.src)")[0] for tool in ("tshark", CLI)]
        if 0 in codes:
            raise SystemExit(f"tshark {version} has no functions of addresses: {codes}")
        print(f"Functions of addresses: refused as by tshark {version}")
        return
    blocks = [name.replace('"', '\\"') for name in names(data)]
    if len(blocks) < 30:
        raise SystemExit(f"weak comparison: only {len(blocks)} names of blocks")
    texts = list(TESTS)
    for name in blocks:
        texts += [f'ip_special_name({kind}.src) == "{name}"' for kind in ("ip", "ipv6")]
    with ThreadPoolExecutor(os.cpu_count()) as pool:
        pairs = list(
            pool.map(lambda text: [passing(tool, data, text) for tool in ("tshark", CLI)], texts)
        )
    wrong = [text for text, (want, got) in zip(texts, pairs, strict=True) if want != got]
    if wrong or any(want[0] for want, _ in pairs):
        raise SystemExit(f"{len(wrong)} filters on addresses differ: {wrong[:30]}")
    print(f"Functions of addresses: {len(texts)} filters equal, {len(blocks)} names of blocks")


if __name__ == "__main__":
    check()
