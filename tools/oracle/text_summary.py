"""Compare explicit packet summaries and summary plus hex output."""

import re
import struct
import subprocess

import ah
import tshark_table
from raw_json import CLI, ROOT


def times(env):
    data = bytearray((ROOT / "docs/samples/dns_basic.pcap").read_bytes())
    data[:4] = bytes.fromhex("4d3cb2a1")
    offset = 24
    for seconds in (0, 3670, 65):
        struct.pack_into("<II", data, offset, 1700000000 + seconds, 123456789)
        offset += 16 + struct.unpack_from("<I", data, offset + 8)[0]
    cases = [
        ["-t", mode, "-u", "hms"]
        for mode in ["r", "e", "d", "dd", "a", "ad", "adoy", "u", "ud", "udoy"]
    ]
    cases.extend([["-td", "-Ydns"], ["-tdd", "-Ydns"], ["-tr", "-u", "s"]])
    if not env["OXISHARK_COMPAT"].startswith("4.0"):
        cases.extend([["-te.3"], ["-td.0"], ["-tu.6"], ["-tr", "-t.3", "-P", "-x"]])
    for fmt in ("-Ttabs", "-Ttext"):
        for flags in cases:
            args = ["-nr-", fmt, *flags]
            zone = dict(env, TZ="America/New_York")
            want, got = [
                subprocess.check_output([exe, *args], input=data, env=zone)
                for exe in ("tshark", CLI)
            ]
            if want != got:
                raise SystemExit(f"{args}: {want[:160]!r} != {got[:160]!r}")
    print(f"Summary timestamps: {2 * len(cases)} exact outputs on {env['OXISHARK_COMPAT']}")


def psml(env):
    cases = [
        ("docs/samples/dns_basic.pcap", extra)
        for extra in ([], ["-q"], ["-Yipv6", "-td"], ["-Yarp"], ["-P", "-c1"], ["-te"])
    ]
    cases.append(("corpus/synthetic/arp_icmp.pcap", ["-Yarp"]))
    cases.append(("corpus/synthetic/arp_icmp.pcap", []))
    for name, flags in cases:
        data = (ROOT / name).read_bytes()
        args = ["-nr-", "-Tpsml", *flags]
        ref, got = [
            subprocess.check_output([exe, *args], input=data, env=env) for exe in ("tshark", CLI)
        ]

        def normalized(xml):
            return re.sub(rb'creator="(?:wireshark|oxishark)/[^"]+"', b'creator=""', xml, count=1)

        if b'creator="oxishark/' not in got or normalized(ref) != normalized(got):
            raise SystemExit(f"PSML {name} {args} differs")
    print(f"PSML: {len(cases)} comparisons on {env['OXISHARK_COMPAT']}")


def check():
    env = tshark_table.our_env()
    times(env)
    psml(env)
    count = 0
    for ext in ("pcap", "pcapng"):
        data = (ROOT / f"docs/samples/dns_basic.{ext}").read_bytes()
        for fmt in ("-Ttext", "-Ttabs"):
            for extra in (
                [],
                ["-q"],
                ["-Q", "-Y", "dns"],
                ["-c1", "-P"],
                ["-P", "-x"],
                ["-Y", "ipv6"],
                ["-Y", "frame.number > 10"],
                ["-Y", "udp.dstport == 60001"],
            ):
                args = ["-nr-", fmt, *extra]
                ref, got = [
                    subprocess.check_output([exe, *args], input=data, env=env)
                    for exe in ("tshark", CLI)
                ]
                if ref != got:
                    raise SystemExit(f"summary {ext} {args}: {ref[:110]!r} != {got[:110]!r}")
                count += 1
    count += arp(env)
    count += echo(env)
    tcp = (ROOT / "corpus/synthetic/tcp_http.pcap").read_bytes()
    result = subprocess.run(
        [CLI, "-nr-", "-Ttabs"], input=tcp, env=env, check=False, capture_output=True
    )
    if result.returncode != 2 or result.stdout or b"frame 1" not in result.stderr:
        raise SystemExit("unsupported summary must identify its frame")
    print(f"Text summaries: {count} exact outputs on {env['OXISHARK_COMPAT']}")


def echo(env):
    data = bytearray(struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for v6 in [False, True]:
        for i, size in enumerate((0, 1, 8, 48), 1):
            request = (
                struct.pack(">BBHHH", 128 if v6 else 8, 0, 0, 0xABCD, 0x1234 + i) + b"A" * size
            )
            data += ah.record(v6, 58 if v6 else 1, request, len(request))
    count = 0
    for fmt in ("-Ttext", "-Ttabs"):
        for flags in ([], ["-Yicmp"], ["-Yicmpv6"], ["-P", "-x"]):
            args = ["-nr-", fmt, *flags]
            want, got = [
                subprocess.check_output([exe, *args], input=data, env=env)
                for exe in ("tshark", CLI)
            ]
            if want != got:
                raise SystemExit(f"echo {args}: {want[:150]!r} != {got[:150]!r}")
            count += 1
    return count


def arp(env):
    # Two ordinary records followed by variants of the first Ethernet request.
    sample = (ROOT / "corpus/synthetic/arp_icmp.pcap").read_bytes()
    data = bytearray(sample[:140])
    for op, sender, broadcast, padded in (
        (1, 0, False, False),
        (1, 0, True, False),
        (1, 1, False, True),
        (1, 1, True, False),
        (2, 1, True, True),
    ):
        record = bytearray(sample[24:82])
        record[16 + 21] = op
        # Avoid a second sender claiming the IPv4 address of the original reply.
        record[16 + 41] = 9
        record[16 + 28 : 16 + 32] = record[16 + 38 :] if sender else bytes(4)
        if broadcast:
            record[16 + 32 : 16 + 38] = bytes([255]) * 6
        if padded:
            record.extend(bytes(18))
            record[8:16] = (60).to_bytes(4, "little") * 2
        data.extend(record)
    count = 0
    for fmt in ("-Ttabs", "-Ttext"):
        for flags in ([], ["-Yarp"], ["-Y", "arp.opcode == 2"], ["-P", "-x"]):
            args = ["-nr-", fmt, *flags]
            want, got = [
                subprocess.check_output([exe, *args], input=data, env=env)
                for exe in ("tshark", CLI)
            ]
            if want != got:
                raise SystemExit(f"ARP {args}: {want!r} != {got!r}")
            count += 1
    return count


if __name__ == "__main__":
    check()
