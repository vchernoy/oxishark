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


def normalized(xml):
    return re.sub(rb'creator="(?:wireshark|oxishark)/[^"]+"', b'creator=""', xml, count=1)


def conflicts(env):
    sample = (ROOT / "corpus/synthetic/arp_icmp.pcap").read_bytes()
    announcement = bytearray(sample[24:82])
    announcement[44:48] = announcement[54:58]
    data = bytearray(sample[:140] + announcement)
    for i, mac in enumerate([1, 2, 3, 2]):
        record = bytearray(announcement)
        record[27] = record[43] = mac
        struct.pack_into("<II", record, 0, 1700000000 + (i + 1) * 36000, 0)
        data.extend(record)
    # The reply target can also introduce an address or conflict with an existing owner.
    for i, (src, dst) in enumerate([(3, 1), (1, 3), (3, 1), (3, 3)]):
        record = bytearray(sample[82:140])
        record[47] = src
        record[57] = dst
        struct.pack_into("<II", record, 0, 1700200000 + i, 0)
        data.extend(record)
    # Different probes must not claim address zero.
    for mac in (1, 2):
        record = bytearray(sample[24:82])
        record[27] = record[43] = mac
        record[44:48] = bytes(4)
        data.extend(record)
    count = 0
    for fmt in ("-Ttext", "-Ttabs", "-Tpsml"):
        for flags in ([], ["-Yframe.number == 3"], ["-Yarp.opcode == 1"], ["-Yarp.opcode == 2"]):
            args = ["-nr-", fmt, *flags]
            want = subprocess.check_output(["tshark", *args], input=data, env=env)
            for opts in ([], ["--reference"]):
                got = subprocess.check_output([CLI, *args, *opts], input=data, env=env)
                if normalized(want) != normalized(got) or b"duplicate use of" not in want:
                    raise SystemExit(f"ARP conflict {args} {opts} on {env['OXISHARK_COMPAT']}")
            count += 1
    limited = subprocess.run(
        [CLI, "-nr-", "-Ttext", "-Yframe.number == 3"],
        input=data,
        env=dict(env, OXISHARK_MAX_FLOWS="1"),
        capture_output=True,
        check=False,
    )
    if limited.returncode != 2 or limited.stdout or b"too many ARP addresses" not in limited.stderr:
        raise SystemExit("ARP history must enforce its address limit before filtering")
    print(f"ARP conflicts: {count} comparisons on {env['OXISHARK_COMPAT']}")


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

        if b'creator="oxishark/' not in got or normalized(ref) != normalized(got):
            raise SystemExit(f"PSML {name} {args} differs")
    print(f"PSML: {len(cases)} comparisons on {env['OXISHARK_COMPAT']}")


def check():
    env = tshark_table.our_env()
    times(env)
    psml(env)
    conflicts(env)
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
    count += echo(env) + echo_replies(env)
    tcp = (ROOT / "corpus/synthetic/tcp_http.pcap").read_bytes()
    result = subprocess.run(
        [CLI, "-nr-", "-Ttabs"], input=tcp, env=env, check=False, capture_output=True
    )
    if result.returncode != 2 or result.stdout or b"frame 1" not in result.stderr:
        raise SystemExit("unsupported summary must identify its frame")
    print(f"Text summaries: {count} exact outputs on {env['OXISHARK_COMPAT']}")


def echo_replies(env):
    data = bytearray(struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for v6 in (False, True):
        matched = 0x1134 if v6 else 0x1A34
        for reply, seq, cs in [
            (1, 3, 0),
            (0, 4, 0),
            (1, 4, 0),
            (0, 5, 0x1234),
            (1, 5, matched),
            (1, 5, matched),
            (0, 7, 0x1234),
            (0, 7, 0x1234),
            (1, 7, matched),
        ]:
            pkt = struct.pack(">BBHHH", (128 + reply if v6 else 8 - 8 * reply), 0, cs, 0x1234, seq)
            record = bytearray(ah.record(v6, 58 if v6 else 1, pkt, len(pkt)))
            if reply:
                start, n = (38, 16) if v6 else (42, 4)
                record[start : start + 2 * n] = (
                    record[start + n : start + 2 * n] + record[start : start + n]
                )
            data += record

    count = 0
    for fmt in ("-Ttext", "-Ttabs", "-Tpsml"):
        for flags in ([], ["-Yicmp.type == 0"], ["-Yicmpv6.type == 129"], ["-Yframe.number > 4"]):
            args = ["-nr-", fmt, *flags]
            want, got = [
                normalized(subprocess.check_output([exe, *args], input=data, env=env))
                for exe in ("tshark", CLI)
            ]
            if want != got:
                for a, b in zip(want.splitlines(), got.splitlines(), strict=False):
                    if a != b:
                        raise SystemExit(f"echo reply {args}: {a!r} != {b!r}")
                raise SystemExit(f"echo reply length {args}")
            count += 1
    result = subprocess.run(
        [CLI, "-nr-", "-Ttext", "-Yicmp.type == 0"],
        input=data,
        env=dict(env, OXISHARK_MAX_FLOWS="1"),
        capture_output=True,
        check=False,
    )
    if result.returncode != 2 or b"too many pending echo requests" not in result.stderr:
        raise SystemExit("missing pending echo limit")
    return count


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
