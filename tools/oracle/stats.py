#!/usr/bin/env python3
"""Statistics comparison (`-z`): the same arguments -> tshark and oxishark -> byte-for-byte stdout.

What we compare: `-q -z conv,*`, `-z endpoints,*` (and the other `-z` of ROADMAP step 11 as they are
implemented). Every case runs on every file of a corpus subdirectory with tshark's default
preferences (sequence analysis and desegmentation on), so the TCP conversations are the ones of
`tcp.stream`. tshark reads the file through stdin (AppArmor); oxishark alternates between a path
and stdin.

Metrics: a table is *identical* if the stdout is the same byte for byte; lines are counted too, to
see how far off a differing table is. The threshold applies to identical tables.
"""

import concurrent.futures
import glob
import os
import random
import struct
import subprocess
import sys
from pathlib import Path

import ah
import filter_layers
import tshark_table

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OURS = f"{ROOT}/target/release/oxishark"

# One statistic per run, so a failure names its table; the last case asks for several at once to
# check the order they are printed in (tshark prints the last one given first).
CASES = [
    ["-z", z]
    for z in (
        "conv,eth",
        "conv,ip",
        "conv,ipv6",
        "conv,tcp",
        "conv,udp",
        "endpoints,eth",
        "endpoints,ip",
        "endpoints,ipv6",
        "endpoints,tcp",
        "endpoints,udp",
    )
] + [
    ["-z", "conv,tcp,tcp.port == 80 || tcp.port == 8080"],
    ["-z", "conv,ip,ip.addr == 10.0.0.0/8"],
    ["-z", "conv,eth,eth.type == 0x0800"],
    ["-z", "endpoints,eth,eth.type == 0x0806"],
    ["-z", "endpoints,udp,udp.dstport == 53"],
    ["-z", "conv,tcp", "-z", "endpoints,ip", "-z", "conv,udp"],
    # io,stat: whole capture, whole seconds, fractions, filter columns, several statistics at once.
    ["-z", "io,stat,0"],
    ["-z", "io,stat,1"],
    ["-z", "io,stat,0,COUNT(tcp.srcport)tcp.srcport"],
    ["-z", "io,stat,0,SUM(ip.len)udp && (ip.len > 0),MIN(frame.number)ip && frame.number"],
    ["-z", "io,stat,0,SUM(ip.len)ip.len > 20,AVG(udp.length)udp.length"],
    ["-z", "io,stat,0,SUM(ip.id)ip.id,MIN(ip.id)ip.id,MAX(ip.id)ip.id,AVG(ip.id)ip.id"],
    ["-z", "io,stat,0,MIN(frame.cap_len)frame.cap_len,MAX(frame.number)frame.number"],
    ["-z", "io,stat,0.1,udp,COUNT(frame.len)frame.len"],
    [
        "-z",
        "io,stat,0,SUM(frame.len)frame.len,MIN(frame.len)frame.len,"
        "MAX(frame.len)frame.len,AVG(frame.len)frame.len",
    ],
    ["-z", "io,stat,0.1,tcp,udp,frame.len > 100"],
    ["-z", "io,stat,0.0125,ip,,ipv6"],
    ["-z", "io,stat,0.25,tcp.port == 80,icmp"],
    ["-z", "io,stat,0.001"],
    ["-z", "io,stat,0.5", "-z", "io,stat,0,tcp"],
]

# Protocol hierarchy statistics. The chain of every frame has to match tshark's, so these are
# counted apart from the tables above: the mismatches left (each with an issue, listed in
# docs/tshark-behaviour.md) are kept out of the 100% of CASES, and PHS_MIN is what is reached per
# corpus, as the percentage of matching lines (never lowered, only raised as the issues are fixed).
PHS_CASES = [
    ["-z", "io,phs"],
    ["-z", "io,phs,tcp"],
    ["-z", "io,phs,ip.addr == 10.0.0.1 || ipv6"],
    ["-Y", "udp", "-z", "io,phs"],
]
PHS_MIN = {
    "synthetic": 89.0,
    "loopback": 100.0,
    "reasm": 100.0,
    "reasm_edge": 100.0,
    "generated": 51.0,
    "detect": 24.0,
}
# The same with the default `ip.defragment` (floors set when it was added, #659; only raised). This
# comparison is stricter than the one above, which always passed `-o ip.defragment:FALSE` and so
# hid the fragment classes (the 4.6 floors there are 51.0 and 89.0). Measured on the CI build of
# 4.6.4: generated 55.64%, synthetic 90.62% (4.6.10 reaches 65.73 and 92.66, 4.0.17 71.47 and
# 93.85, 4.2.2 77.64 and 94.88). What is left is not about
# fragments: sabp/nsrp heuristics, geneve and TLS/NTP malformed counts, `_ws.short` frames.
PHS_DEFAULT_MIN = {"generated": 55.4, "synthetic": 90.3}
PHS_DEFAULT_MIN_42 = {"generated": 77.0, "synthetic": 94.5}
# What 4.2 reaches (#650, #658, #659).
PHS_MIN_42 = {
    "synthetic": 93.0,
    "loopback": 100.0,
    "reasm": 100.0,
    "reasm_edge": 100.0,
    "generated": 75.0,
    "detect": 27.0,
}


def run(cmd, data):
    r = subprocess.run(
        cmd, input=data, capture_output=True, check=False, env=tshark_table.our_env()
    )
    return r.returncode, r.stdout


def line_score(a, b):
    """(matching lines, total lines) for two outputs."""
    la, lb = a.split(b"\n"), b.split(b"\n")
    return sum(x == y for x, y in zip(la, lb, strict=False)), max(len(la), len(lb))


def first_diff(a, b):
    la, lb = a.split(b"\n"), b.split(b"\n")
    for i in range(max(len(la), len(lb))):
        x = la[i] if i < len(la) else b"<missing>"
        y = lb[i] if i < len(lb) else b"<missing>"
        if x != y:
            return f"line {i + 1}\n      tshark {x[:150]!r}\n      ours   {y[:150]!r}"
    return ""


def header_hierarchy(link, prefix, cases):
    data = bytearray(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, link))
    args = ["-r", "-", "-n", "-q"]
    number = 0
    for header, cuts in cases:
        for size in cuts:
            packet = prefix + header[:size]
            for reported in sorted({len(packet), len(prefix) + len(header)}):
                data.extend(struct.pack("<IIII", 1, 0, len(packet), reported))
                data.extend(packet)
                number += 1
                args.extend(["-z", f"io,phs,frame.number=={number}"])
    rc, expected = run(["tshark", *args], data)
    status, actual = run([OURS, *args], data)
    if rc or status or expected != actual or expected.count(b"Filter:") != number:
        sys.exit(f"IP hierarchy link {link}: {rc}/{status} {first_diff(expected, actual)}")


def ipv6_versions():
    """#267: a bad version can stop before the rest of the IPv6 header is read."""
    cases = [
        (bytes([version << 4]) + bytes(5) + bytes([59]) + bytes(33), (0, 1, 7, 33, 39, 40))
        for version in (0, 4, 5, 6, 15)
    ]
    for link, prefix in ((229, b""), (1, bytes(12) + bytes.fromhex("86dd"))):
        header_hierarchy(link, prefix, cases)


def ipv4_versions():
    """#265: distinguish bogus version, bogus IHL and malformed timestamp option."""
    cases = [(bytes([first]) + bytes(19), (0, 1, 4, 19, 20)) for first in (0, 0x44, 0x45, 0xC9)]
    for length in (2, 4):
        header = bytes([0x46]) + bytes(19) + bytes([68, length, 5, 0])
        cases.append((header, (20, 21, 22, 23, 24)))
    # Both an undersized option and a later cut. A captured EOL allows
    # the second walk to reach the malformed option on newer releases.
    for kind, length in ((68, 2), (131, 2), (148, 3), (82, 8), (25, 4)):
        header = bytes.fromhex("48000028") + bytes(16) + bytes([kind, length]) + bytes(18)
        cases.append((header, (20 + length, 21 + length, 31, 32)))
    for link, prefix in ((228, b""), (1, bytes(12) + bytes.fromhex("0800"))):
        header_hierarchy(link, prefix, cases)


def hop_limits():
    """Tied counts, repeated destinations, and percentages within a limit."""
    data = bytearray(struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for v6 in (False, True):
        for limit, dst in ((1, 1), (2, 1), (10, 2), (64, 2), (10, 2), (10, 3), (10, 9), (111, 2)):
            packet = bytearray(ah.record(v6, 17, bytes.fromhex("0001000200080000"), 8))
            packet[16 + 14 + (7 if v6 else 8)] = limit
            packet[-9] = dst
            data.extend(packet)
    args = ["-nr-", "-q", "-z", "ip_ttl,tree", "-z", "ipv6_hop,tree"]
    ref, got = [run([exe, *args], data) for exe in ("tshark", OURS)]
    if ref[0] or ref != got:
        sys.exit(f"Source TTL or hop limit differs: {first_diff(ref[1], got[1])}")


def tunnel_trees():
    """All address and type trees on random tunnels, whole and cut by the capture (#1541)."""
    rng = random.Random(1541)
    names = ("ptype", "ip_hosts", "ip_srcdst", "dests", "ip_ttl")
    names += ("ipv6_ptype", "ipv6_hosts", "ipv6_srcdst", "ipv6_dests", "ipv6_hop")
    args = ["-nqr", "-", *(word for name in names for word in ("-z", f"{name},tree"))]
    for cut in (False, True, True, True):
        whole = filter_layers.capture(rng)
        data, at = bytearray(whole[:24]), 24
        while at < len(whole):
            *time, size, sent = struct.unpack_from("<4I", whole, at)
            keep = rng.randrange(14, size + 1) if cut else size
            data += struct.pack("<4I", *time, keep, sent) + whole[at + 16 : at + 16 + keep]
            at += 16 + size
        ref, got = [run([exe, *args], data) for exe in ("tshark", OURS)]
        if ref[0] or ref != got:
            sys.exit(f"Trees in tunnels differ (cut: {cut}): {first_diff(ref[1], got[1])}")


def transport_types():
    data = bytearray(struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    header = struct.pack(">HH", 5000, 6000) + bytes([4]) + bytes(11)
    for v6 in (False, True):
        for proto in (33, 132):
            for cut in range(len(header) + 1):
                data.extend(ah.record(v6, proto, header, cut))
    for name in ("ptype", "ipv6_ptype", "dests", "ipv6_dests"):
        args = ["-nr-", "-q", "-z", name + ",tree"]
        ref, got = [run([exe, *args], data) for exe in ("tshark", OURS)]
        if ref[0] or ref != got:
            sys.exit(f"{name} differs for SCTP and DCCP capture cuts")


def io_time_order():
    """`io,stat` on frames that are not in time order, also before the first one (#1282)."""
    filters = [f"udp.srcport == {port}" for port in (1000, 2000)]
    for frames in (
        [(0, 1000), (30, 2000), (10, 1000)],
        [(0, 1000), (35, 2000), (15, 2000), (-10, 1000)],
        [(0, 1000), (35, 2000), (15, 3000), (-10, 1000)],
        [(0, 1000), (15, 2000), (35, 3000), (-10, 1000), (22, 1000), (-20, 2000), (12, 2000)],
        [(0, 1000), (-10, 1000), (25, 2000), (-10, 1000), (15, 1000)],
    ):
        data = bytearray(struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for tenths, port in frames:
            record = ah.record(False, 17, struct.pack(">4H", port, 9, 8, 0), 8)
            data += struct.pack("<II", 100 + tenths // 10, tenths % 10 * 100_000) + record[8:]
        count = "COUNT(udp.srcport)" + filters[0]
        for columns in ([], filters[:1], filters, ["", filters[0]], [count]):
            args = ["-nr", "-", "-q", "-z", ",".join(["io,stat,1", *columns])]
            want, got = [run([exe, *args], data) for exe in ("tshark", OURS)]
            if want[0] or want != got:
                sys.exit(f"{frames} {args[-1]}: {first_diff(want[1], got[1])}")


def dns_tree():
    """Check question types, label depths, empty selections and tap-local filters."""
    data = bytearray(struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for i, n in enumerate([1, 2, 3, 4, 5, 1, 1]):
        q = (
            struct.pack(">6H", i, 256, 1, 0, 0, 0)
            + b"\x01x" * n
            + struct.pack(">BHH", 0, 1 if i % 2 else 28, 1)
        )
        udp = struct.pack(">4H", 45001, 53, len(q) + 8, 0) + q
        data += struct.pack("<II", i + 1, 0) + ah.record(i % 2, 17, udp, len(udp))[8:]
    sample = (Path(ROOT) / "docs/samples/dns_basic.pcap").read_bytes()
    pair = (Path(ROOT) / "corpus/synthetic/dns_basic.pcap").read_bytes()
    for capture, filters in [
        (sample, ["", ",ipv6", ",frame.number == 99"]),
        (pair, [",frame.number == 1"]),
        (data, ["", ",ip", ",ipv6", ",frame.number > 2"]),
    ]:
        for suffix in filters:
            args = ["-nr", "-", "-q", "-z", "dns,tree" + suffix]
            rc, want = run(["tshark", *args], capture)
            status, got = run([OURS, *args], capture)
            if rc or status or want != got or b"DNS:" not in want:
                sys.exit(f"dns,tree{suffix}: {rc}/{status} {first_diff(want, got)}")
    if run([OURS, "-nr", "-", "-q", "-z", "dns,tree"], pair) != (2, b""):
        sys.exit("unexpected partial DNS tree on response")


def main(subdir, minimum):
    if not os.path.exists(OURS):
        sys.exit("no binary: cargo build --release")
    ver = tshark_table.version()
    if subdir == "synthetic":
        dns_tree()
        io_time_order()
        ipv4_versions()
        ipv6_versions()
    files = sorted(
        glob.glob(f"{ROOT}/corpus/{subdir}/*.pcap") + glob.glob(f"{ROOT}/corpus/{subdir}/*.pcapng")
    )
    jobs = [(f, a) for f in files for a in CASES]
    n_plain = len(jobs)
    jobs += [(f, a) for f in files for a in PHS_CASES]
    # The 4.0 reference package does not provide the packet length statistics tap.
    if not ver.startswith("4.0."):
        if subdir == "synthetic":
            transport_types()
            hop_limits()
            tunnel_trees()
        jobs.extend((f, ["-z", "plen,tree"]) for f in files)
        jobs.extend((f, ["-z", "ptype,tree"]) for f in files)
        jobs.extend((f, ["-z", "ipv6_ptype,tree"]) for f in files)
        jobs.extend((f, ["-z", "ip_hosts,tree"]) for f in files)
        jobs.extend((f, ["-z", "ipv6_hosts,tree"]) for f in files)
        for suffix in ("", ",frame.number > 1"):
            jobs.extend(
                (f, ["-z", "dests,tree" + suffix, "-z", "ipv6_dests,tree" + suffix]) for f in files
            )
            jobs.extend(
                (f, ["-z", "ip_ttl,tree" + suffix, "-z", "ipv6_hop,tree" + suffix]) for f in files
            )
            jobs.extend(
                (f, ["-z", "ip_srcdst,tree" + suffix, "-z", "ipv6_srcdst,tree" + suffix])
                for f in files
            )

        jobs.extend(
            (
                f,
                [
                    "-z",
                    "plen,tree,frame.number > 1",
                    "-z",
                    "ip_hosts,tree,frame.number > 1",
                    "-z",
                    "ipv6_hosts,tree,frame.number > 1",
                ],
            )
            for f in files
        )

    DEFAULT_PHS = []

    def work(ix_job):
        ix, (path, args) = ix_job
        data = Path(path).read_bytes()
        # Compare all tables in first-fragment mode. udp_fragments.py also
        # checks completion for the supported IPv4 and UDP table filters.
        base = ["-q", "-n", "-o", "ip.defragment:FALSE", *args]
        exp = run(["tshark", "-r", "-", *base], data)
        got = run([OURS, "-r", "-", *base], data) if ix % 2 else run([OURS, "-r", path, *base], b"")
        if args in PHS_CASES:
            # The hierarchy also with the default defragmentation (#659).
            more = ["-q", "-n", *args]
            expd = run(["tshark", "-r", "-", *more], data)
            gotd = run([OURS, "-r", "-", *more], data)
            DEFAULT_PHS.append((os.path.basename(path), args, expd, gotd))
        return os.path.basename(path), args, exp, got

    with concurrent.futures.ThreadPoolExecutor(max_workers=os.cpu_count() or 4) as ex:
        results = list(ex.map(work, enumerate(jobs)))
    same = lines = lines_total = 0
    failures = []
    phs = [r for r in results if r[1] in PHS_CASES]
    results = [r for r in results if r[1] not in PHS_CASES]
    del n_plain
    for name, args, (erc, eout), (grc, gout) in results:
        s, t = line_score(eout, gout)
        lines += s
        lines_total += t
        if erc == grc and eout == gout:
            same += 1
        else:
            failures.append((name, args, f"rc {erc} vs {grc}" if erc != grc else "", eout, gout))
    counted = len(results)
    pct = 100 * same / max(counted, 1)
    print(f"stats/{subdir}: {counted} runs, tshark {ver}")
    print(
        f"identical tables: {same}/{counted} ({pct:.2f}%), "
        f"matching lines {lines}/{lines_total} ({100 * lines / max(lines_total, 1):.2f}%)"
    )
    for name, args, rc, e, g in failures[: int(os.environ.get("STATS_FAILS", "30"))]:
        print(f"   {name}: {' '.join(args)[:90]} {rc}\n    {first_diff(e, g)}")
    phs_same = sum(1 for _, _, e, g in phs if e == g)
    pl = [line_score(e[1], g[1]) for _, _, e, g in phs]
    phs_pct = 100 * sum(x for x, _ in pl) / max(sum(y for _, y in pl), 1)
    print(f"io,phs: identical tables {phs_same}/{len(phs)}, matching lines {phs_pct:.2f}%")
    for name, args, e, g in [r for r in phs if r[2] != r[3]][:5]:
        print(f"   {name}: {' '.join(args)[:90]}\n    {first_diff(e[1], g[1])}")
    dsame = sum(1 for _, _, e, g in DEFAULT_PHS if e == g)
    dl = [line_score(e[1], g[1]) for _, _, e, g in DEFAULT_PHS]
    dpct = 100 * sum(x for x, _ in dl) / max(sum(y for _, y in dl), 1)
    print(
        f"io,phs with default defragmentation: identical tables {dsame}/{len(DEFAULT_PHS)}, "
        f"matching lines {dpct:.2f}%"
    )
    dmin = (PHS_DEFAULT_MIN_42 if ver.startswith("4.2.") else PHS_DEFAULT_MIN).get(subdir, 0.0)
    if dpct < dmin:
        sys.exit(f"FAIL: stats/{subdir} io,phs (default defragmentation) {dpct:.2f}% < {dmin}%")
    if pct < minimum:
        sys.exit(f"FAIL: stats/{subdir} {pct:.2f}% < threshold {minimum}%")
    floors = PHS_MIN_42 if ver.startswith("4.2.") else PHS_MIN
    phs_min = floors.get(subdir, 100.0)
    if phs_pct < phs_min:
        sys.exit(f"FAIL: stats/{subdir} io,phs {phs_pct:.2f}% < threshold {phs_min}%")


if __name__ == "__main__":
    main(sys.argv[1], float(sys.argv[2]))
