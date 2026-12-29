"""Compare IPv4 fragment accounting for UDP conversation and endpoint taps (#100)."""

import os
import struct
import subprocess
from pathlib import Path

import ip_defrag as m
import tshark_table
from ah import record as ip_record

ROOT = Path(__file__).resolve().parents[2]
CLI = os.getenv("OXISHARK", ROOT / "target/release/oxishark")


def cases():
    data = (ROOT / "corpus/synthetic/ipv4_fragments.pcap").read_bytes()
    records = []
    pos = 24
    while pos < len(data):
        end = pos + 16 + struct.unpack_from("<I", data, pos + 8)[0]
        records.append(data[pos:end])
        pos = end
    assert len(records) == 4
    yield "original", data
    for order in ("0", "023", "3120", "3012", "1320", "00123", "01123", "01233", "01230123"):
        yield (
            order,
            data[:24]
            + b"".join(
                struct.pack("<II", 1, 1000 * i) + records[int(c)][8:] for i, c in enumerate(order)
            ),
        )
    first = records[0]
    yield (
        "short",
        (
            data[:24]
            + first[:8]
            + struct.pack("<I", len(first) - 17)
            + first[12:-1]
            + b"".join(records[1:])
        ),
    )


def short_headers():
    """Watch the transition from length to checksum in the UDP hierarchy (#356)."""
    data = bytearray(struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    taps = []
    number = 0
    for v6 in (False, True):
        for length in range(10):
            udp = struct.pack(">HHHH", 61000, 62000, length, 0)
            for reported in range(4, 9):
                for captured in range(4, reported + 1):
                    data.extend(ip_record(v6, 17, udp[:reported], captured))
                    number += 1
                    taps.extend(["-z", f"io,phs,frame.number=={number}"])
    env = tshark_table.our_env()
    fields = ["-Tfields", "-eframe.number", "-eudp.srcport", "-eudp.length", "-eudp.checksum"]
    for flags in (["-q", *taps], fields):
        args = ["-n", "-r", "-", *flags]
        expected = subprocess.check_output(["tshark", *args], input=data)
        actual = subprocess.check_output([CLI, *args], input=data, env=env)
        if not expected or actual != expected:
            raise SystemExit(f"UDP short headers differ for {flags[0]} on {env['OXISHARK_COMPAT']}")
    print(f"UDP short headers: {number} tables and field rows on {env['OXISHARK_COMPAT']}")


def v6_cases():
    """One UDP datagram in four IPv6 fragments, in several orders, repeated or cut (#100)."""
    udp = bytes([0x13, 0x88, 0x17, 0x70, 0x0B, 0xC0, 0, 0]) + b"A" * 3000
    cuts = [(0, 936), (2808, 200), (936, 936), (1872, 936)]
    parts = [
        m.fragment6(udp[at : at + size], at, at + size < len(udp), 777, 17) for at, size in cuts
    ]
    other = m.fragment6(udp[:512], 0, False, 778, 17)
    for order in (
        "0213",
        "3120",
        "1320",
        "0123",
        "00213",
        "02130213",
        "021",
        "13",
        "0213x",
        "x0213",
    ):
        frames = [other if c == "x" else parts[int(c)] for c in order]
        yield f"IPv6 {order}", m.pcap(frames)


def check_v6():
    env = tshark_table.our_env()
    total = 0
    for name, data in v6_cases():
        for pref in (None, "TRUE"):
            args = ["-n", "-q", "-r", "-"]
            if pref:
                args.extend(["-o", f"ipv6.defragment:{pref}"])
            for table in ("conv,udp", "endpoints,udp", "conv,ipv6", "endpoints,ipv6"):
                args.extend(["-z", table])
            expected = subprocess.check_output(["tshark", *args], input=data)
            actual = subprocess.check_output([CLI, *args], input=data, env=env)
            if actual != expected:
                raise SystemExit(f"IPv6 UDP statistics differ for {name}, defragment={pref}")
            total += 1
            # The protocol hierarchy follows the same defragmentation (#659, #800).
            for tree in ("io,phs", "io,phs,udp"):
                args = ["-n", "-q", "-r", "-", "-z", tree]
                if pref:
                    args.extend(["-o", f"ipv6.defragment:{pref}"])
                expected = subprocess.check_output(["tshark", *args], input=data)
                actual = subprocess.check_output([CLI, *args], input=data, env=env)
                if actual != expected:
                    raise SystemExit(f"IPv6 {tree} differs for {name}, defragment={pref}")
                total += 1
    print(f"IPv6 UDP statistics: {total} exact comparisons on {env['OXISHARK_COMPAT']}")


def check_empty_v4():
    """An IPv4 fragment with no captured byte after its header shows nothing under `ip`."""
    env = tshark_table.our_env()
    total = 0
    for offset in (0, 8):
        for more in (True, False):
            frames = [m.fragment(b"A" * 16, offset, more, 0x42, total=36, cut=34)]
            data = m.pcap(frames)
            args = ["-n", "-q", "-r", "-", "-z", "io,phs", "-z", "io,phs,udp"]
            expected = subprocess.check_output(["tshark", *args], input=data)
            actual = subprocess.check_output([CLI, *args], input=data, env=env)
            if actual != expected:
                raise SystemExit(f"IPv4 empty fragment differs: offset {offset}, more {more}")
            total += 1
    print(f"IPv4 empty fragments: {total} exact comparisons on {env['OXISHARK_COMPAT']}")


def check():
    check_v6()
    check_empty_v4()
    short_headers()
    env = tshark_table.our_env()
    total = 0
    for name, data in cases():
        for pref in (None, "TRUE", "FALSE", " TRUE", "TRUE "):
            args = ["-n", "-q", "-r", "-"]
            if pref:
                args.extend(["-o", f"ip.defragment:{pref}"])
            for table in ("conv,udp", "endpoints,udp", "conv,ip", "endpoints,ip"):
                args.extend(["-z", table])
            for table in (
                "conv,udp,udp.srcport == 5000",
                "endpoints,udp,udp.port == 6000 && frame.number == 4",
                "conv,udp,udp.length == 3008 && udp.checksum == 0x4f16",
                "endpoints,udp,frame.number == 1",
                "conv,udp,udp && ip",
                "conv,udp,udp.dstport == 5000",
                "conv,ip,udp.srcport == 5000",
                "endpoints,ip,udp.port == 6000 && frame.number == 4",
                "conv,ip,not udp",
                "endpoints,ip,frame.number == 1",
                "conv,ip,ip.proto == 17",
            ):
                args.extend(["-z", table])
            expected = subprocess.check_output(["tshark", *args], input=data)
            actual = subprocess.check_output([CLI, *args], input=data, env=env)
            if actual != expected:
                raise SystemExit(f"IPv4 UDP statistics differ for {name}, defragment={pref}")
            total += 1
        # The protocol hierarchy shows a fragment as data and the datagram under the frame that
        # completes it (#659).
        for pref in (None, "TRUE", "FALSE"):
            args = ["-n", "-q", "-r", "-", "-z", "io,phs", "-z", "io,phs,udp"]
            if pref:
                args.extend(["-o", f"ip.defragment:{pref}"])
            expected = subprocess.check_output(["tshark", *args], input=data)
            actual = subprocess.check_output([CLI, *args], input=data, env=env)
            if actual != expected:
                raise SystemExit(f"IPv4 protocol hierarchy differs for {name}, defragment={pref}")
            total += 1
        # No UDP table in this request. The IP tap filter alone needs
        # the reconstructed header.
        args = ["-nqr-", "-z", "conv,ip,udp", "-z", "endpoints,ip,not udp.port"]
        expected = subprocess.check_output(["tshark", *args], input=data)
        actual = subprocess.check_output([CLI, *args], input=data, env=env)
        if actual != expected:
            raise SystemExit(f"IP tables with a UDP filter differ for {name}")
        total += 1
    print(f"IPv4 UDP statistics: {total} exact comparisons on {env['OXISHARK_COMPAT']}")


if __name__ == "__main__":
    check()
