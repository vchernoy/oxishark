#!/usr/bin/env python3
"""Command-line flag comparison: the same arguments -> tshark and oxishark -> byte-for-byte stdout.

What we compare: `-r -T fields -e -E -c -n -q` (steps 1-3 and part of step 4 of the ROADMAP).
Every case runs on every file of a corpus subdirectory. tshark reads the file through stdin
(AppArmor); oxishark alternates between a path and stdin (`-r -`).

Metric: share of matching output lines (if the whole output matches, all its lines match).
We expect 100% on `synthetic` and `loopback`. On `generated`, mismatches are possible only because
of parsing individual fields (counted in `compare`), not because of flags, so the threshold is
slightly lower.

Error cases (garbage arguments, corrupted files) are compared by exit code and stdout.
Cases where tshark versions differ run on both: oxishark imitates the version (Compat).
"""

import concurrent.futures
import glob
import gzip
import itertools
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import tshark_table

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OURS = f"{ROOT}/target/release/oxishark"

F_BASIC = ["frame.number", "frame.len", "eth.src", "ip.src", "tcp.srcport"]
F_TEXT = ["frame.number", "ip.dst", "dns.qry.name", "dns.a", "http.host"]
F_WIDE = [
    "frame.cap_len",
    "frame.time_epoch",
    "eth.type",
    "arp.opcode",
    "ip.ttl",
    "ip.flags",
    "ip.proto",
    "ip.dst",
    "ipv6.src",
    "icmp.type",
    "tcp.flags",
    "tcp.len",
    "udp.length",
    "udp.dstport",
]


# Stage 0 dissection = tshark without reassembly (ip.defragment, TCP desegment): same flags.
STAGE0 = list(
    itertools.chain.from_iterable(
        ("-o", f"{p}:FALSE")
        for p in (
            "tcp.desegment_tcp_streams",
            "ip.defragment",
            "tcp.analyze_sequence_numbers",
            "tcp.relative_sequence_numbers",
        )
    )
)


def fields(names):
    return ["-T", "fields", *itertools.chain.from_iterable(("-e", n) for n in names), *STAGE0]


# Cases where the output must match byte for byte (on any tshark 4.x version).
CASES = [
    fields(["frame.number"]),
    fields(["eth.addr", "ip.addr", "ipv6.addr", "tcp.port", "udp.port"]),
    [
        "-n",
        *fields(
            [
                "eth.dst_resolved",
                "eth.src_resolved",
                "eth.addr_resolved",
                "ip.src_host",
                "ip.dst_host",
                "ip.host",
                "ipv6.src_host",
                "ipv6.dst_host",
                "ipv6.host",
            ]
        ),
    ],
    fields(F_BASIC),
    fields(F_WIDE),
    fields(
        [
            "tcp.flags.fin",
            "tcp.flags.syn",
            "tcp.flags.reset",
            "tcp.flags.push",
            "tcp.flags.ack",
            "tcp.flags.urg",
            "tcp.flags.ece",
            "tcp.flags.cwr",
            "ip.flags.rb",
            "ip.flags.df",
            "ip.flags.mf",
        ]
    ),
    fields(F_WIDE[::-1]),
    [
        "-Tfields",
        "-eframe.number",
        "-eip.src",
        "-Eheader=y",
        "-c2",
        *STAGE0,
    ],  # attached arguments
    fields(F_BASIC) + ["-E", "header=y"],
    fields(F_BASIC) + ["-E", "header=n"],
    fields(F_BASIC) + ["-E", "separator=,"],
    fields(F_BASIC) + ["-E", "separator=/s"],
    fields(F_BASIC) + ["-E", "separator=/t", "-E", "header=y"],
    fields(F_BASIC) + ["-E", "separator=;"],
    fields(F_BASIC) + ["-E", "separator=#"],
    fields(F_BASIC) + ["-E", "quote=d"],
    fields(F_BASIC) + ["-E", "quote=s", "-E", "header=y"],
    fields(F_BASIC) + ["-E", "quote=n"],
    fields(F_WIDE) + ["-E", "quote=d", "-E", "separator=,", "-E", "header=y"],
    fields(F_BASIC) + ["-E", "occurrence=f"],
    fields(F_BASIC) + ["-E", "occurrence=l"],
    fields(F_BASIC) + ["-E", "occurrence=a", "-E", "aggregator=;"],
    fields(F_BASIC) + ["-E", "aggregator=/s", "-E", "quote=d"],
    fields(F_BASIC) + ["-E", "bom=y"],
    fields(F_BASIC) + ["-E", "bom=y", "-E", "header=y", "-E", "quote=d"],
    # Values with commas, backslashes, quotes and repeated fields: 4.6 escapes them, 4.2 does not.
    fields(F_TEXT),
    fields(F_TEXT) + ["-E", "separator=,"],
    fields(F_TEXT) + ["-E", "separator=;", "-E", "aggregator=;"],
    fields(F_TEXT) + ["-E", "separator=/s", "-E", "quote=s"],
    fields(F_TEXT) + ["-E", "quote=d", "-E", "separator=,"],
    fields(F_TEXT) + ["-E", "quote=n", "-E", "occurrence=a", "-E", "aggregator=,"],
    fields(F_BASIC) + ["-c", "1"],
    fields(F_BASIC) + ["-c", "3", "-E", "header=y"],
    fields(F_BASIC) + ["-c", "1000000"],
    fields(F_BASIC) + ["-c", "2", "-c", "4"],  # the last one wins
    fields(F_BASIC) + ["-n"],
    fields(F_BASIC) + ["-nn", "-c", "2"],
    fields(F_BASIC) + ["-c1", "-n"],
    ["-n", *fields(F_BASIC), "-E", "header=y", "-c", "5"],
    ["-q", "-n", *STAGE0],  # without -T: -q is silent
    ["-nq", "-o", "ip.defragment:false"],
    ["-Q", "-n", *STAGE0],
    fields(F_BASIC) + ["-nlQ"],
]

# Quirks where 4.2.2 and 4.6 behave differently: oxishark imitates the selected version
# (OXISHARK_COMPAT, set by the oracle from `tshark -v`), so they are checked on both.
QUIRKS = [
    # field names: 4.6 tolerates spaces, an empty name and `field#N`; 4.2.2 rejects them
    fields(["ip.src "]),
    fields(["ip.src#1"]),
    fields(["ip.src#2"]),
    fields(["ip.src #0"]),
    fields(["frame.number", ""]),
    fields(["ip.src,ip.dst"]),
    fields(["ip.src#"]),
    fields(["ip.src#1#2"]),
    fields(["ip.src#2147483648"]),
    fields(["ip.dst#1", "ip.dst#2", "ip.dst#3"]) + ["-E", "header=y"],
    fields(["ip.src"]) + ["-c", "99999999999999999999"],
    fields(["ip.src"]) + ["-c", "2147483648"],
    fields(F_BASIC)
    + ["-E", "separator=ab"],  # 4.2.2: the first byte is taken; 4.6 escapes the separator in values
    fields(["ip.src", "frame.number", "ip.src"]),  # repeated -e: only the last one is filled
    fields(["frame.number", "frame.number"]) + ["-E", "header=y"],
    fields(F_BASIC) + ["-E", "header=yes"],  # the -E option value is read by its first character
    fields(F_BASIC) + ["-E", "separator=/x"],  # unknown escape -> backslash
    fields(F_BASIC) + ["-E", "separator=/tz"],
    fields(F_BASIC) + ["-E", "aggregator=/t"],
    fields(F_BASIC) + ["-q"],  # -q does not interfere with -T fields output
    ["-q", "-c", "2", *fields(F_BASIC)],
    fields(F_BASIC) + ["-c", "+2"],
    fields(F_BASIC) + ["-c", "02"],
]

# Garbage: what matters is the exit code and an empty stdout (our error messages are our own).
BAD_ARGS = [
    ["-T", "fields"],  # no -e
    ["-e", "ip.src"],  # no -T
    fields(["nosuch.field"]),
    fields(["ip.src", "nosuch.field"]),
    fields(["IP.SRC"]),
    ["-T", "bogus", "-e", "ip.src"],
    ["-T", "Fields", "-e", "ip.src"],
    ["-T"],
    ["-e"],
    fields(["ip.src"]) + ["-E"],
    fields(["ip.src"]) + ["-E", "header=x"],
    fields(["ip.src"]) + ["-E", "header=Y"],
    fields(["ip.src"]) + ["-E", "header="],
    fields(["ip.src"]) + ["-E", "separator="],
    fields(["ip.src"]) + ["-E", "quote=x"],
    fields(["ip.src"]) + ["-E", "occurrence=x"],
    fields(["ip.src"]) + ["-E", "aggregator="],
    fields(["ip.src"]) + ["-E", "bogus=y"],
    fields(["ip.src"]) + ["-E", "noequals"],
    fields(["ip.src"]) + ["-c", "0"],
    fields(["ip.src"]) + ["-c", "-1"],
    fields(["ip.src"]) + ["-c", "abc"],
    fields(["ip.src"]) + ["-c", "1e1"],
    fields(["ip.src"]) + ["-c", "0x2"],
    fields(["ip.src"]) + ["-c"],
    fields(["ip.src"]) + ["-c1q"],
    fields(["ip.src"]) + ["-Z"],
    fields(["ip.src"]) + ["--bogus"],
]


def tshark_version():
    return tshark_table.version()


def run(cmd, data):
    r = subprocess.run(
        cmd, input=data, capture_output=True, check=False, env=tshark_table.our_env()
    )
    return r.returncode, r.stdout


def ref(args, data):
    return run(["tshark", "-r", "-", *args], data)


def ours(args, data, path, via_stdin):
    if via_stdin:
        return run([OURS, "-r", "-", *args], data)
    return run([OURS, "-r", path, *args], b"")


def line_score(a, b):
    """(matching lines, total lines) for two outputs."""
    la, lb = a.split(b"\n"), b.split(b"\n")
    total = max(len(la), len(lb))
    same = sum(x == y for x, y in zip(la, lb, strict=False))
    return same, total


def excerpt(b):
    lines = b.split(b"\n")
    return (
        f"{len(lines) - 1} lines, last {lines[-2][:40]!r}: {b[:80]!r}"
        if len(lines) > 1
        else repr(b[:120])
    )


def truncated_files(src, tmp):
    """Truncations of a real file: tshark exit codes on corrupted data."""
    data = Path(src).read_bytes()
    cuts = [0, 4, 10, 23, 24, 30, 24 + 16, 24 + 16 + 3, len(data) - 5]
    out = []
    for n in cuts:
        if 0 <= n < len(data):
            p = f"{tmp}/cut_{n}.pcap"
            Path(p).write_bytes(data[:n])
            out.append(p)
    return out


def tshark_reads_zstd():
    """True if `tshark -v` lists Zstandard support (the build decides, not the version)."""
    out = subprocess.run(["tshark", "-v"], capture_output=True, text=True, check=False).stdout
    return "zstd" in out.lower() or "zstandard" in out.lower()


def record_boundary(data):
    """The pcap record or pcapng block boundary nearest to the middle of `data`."""
    if data[:4] == b"\x0a\x0d\x0d\x0a":
        order = "<" if data[8:12] == b"\x4d\x3c\x2b\x1a" else ">"
        off, size = 0, lambda o: struct.unpack(order + "I", data[o + 4 : o + 8])[0]
    else:
        order = "<" if data[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
        off, size = 24, lambda o: 16 + struct.unpack(order + "I", data[o + 8 : o + 12])[0]
    bounds = []
    while off + 16 <= len(data):
        off += size(off)
        bounds.append(off)
    return min(bounds, key=lambda b: abs(b - len(data) // 2))


def compressed_files(tmp):
    """Compressed copies of a few synthetic files (issue #55): gzip always, zstd when both the
    `zstd` tool and tshark support it. Each is also written in two members/frames, split in the
    middle (`2.`) or on the record boundary nearest to it (`b2.`), then cut short in its second
    member/frame and with a flipped bit in its last checksum byte. tshark reads them by path."""
    out = []
    zstd_ok = shutil.which("zstd") is not None and tshark_reads_zstd()

    def zst(b):
        return subprocess.run(["zstd", "-q", "-c"], input=b, capture_output=True, check=True).stdout

    def gz(b):
        return gzip.compress(b, mtime=0)

    for name in ("tcp_http.pcap", "edge_seed100.pcap", "rawip_mixed.pcapng"):
        data = Path(f"{ROOT}/corpus/synthetic/{name}").read_bytes()
        variants = {}
        for ext, z in (("gz", gz), ("zst", zst)):
            if ext == "zst" and not zstd_ok:
                continue
            variants[ext] = z(data)
            for split, at in (("2", len(data) // 2), ("b2", record_boundary(data))):
                whole = z(data[:at]) + z(data[at:])
                second = len(z(data[at:]))
                variants[f"{split}.{ext}"] = whole
                variants[f"cut.{split}.{ext}"] = whole[: len(whole) - max(second // 3, 9)]
                flipped = bytearray(whole)
                flipped[-2] ^= 0x10
                variants[f"bad.{split}.{ext}"] = bytes(flipped)
        for ext, b in variants.items():
            p = f"{tmp}/{name}.{ext}"
            Path(p).write_bytes(b)
            out.append(p)
    return out


def main(subdir, minimum):
    if not os.path.exists(OURS):
        sys.exit("no binary: cargo build --release")
    ver = tshark_version()
    files = sorted(
        glob.glob(f"{ROOT}/corpus/{subdir}/*.pcap") + glob.glob(f"{ROOT}/corpus/{subdir}/*.pcapng")
    )
    cases = CASES + QUIRKS
    jobs = []  # (name, args, path, data, kind)
    for f in files:
        data = Path(f).read_bytes()
        jobs += [(os.path.basename(f), a, f, data, "out") for a in cases]
        bad = BAD_ARGS
        jobs += [(os.path.basename(f), a, f, data, "bad") for a in bad]
    by_path = set()  # inputs tshark reads by path rather than through stdin
    with tempfile.TemporaryDirectory() as tmp:
        if subdir == "synthetic":
            src = f"{ROOT}/corpus/synthetic/arp_icmp.pcap"
            for options in (
                ["--temp-dir", tmp],
                ["--temp-dir=."],
                ["--temp-dir="],
                ["--temp-dir", src],
                ["--temp-dir", f"{tmp}/missing"],
                ["--temp-dir", tmp, "--temp-dir=."],
                ["--temp-dir", f"{tmp}/missing", "--temp-dir=."],
            ):
                jobs.append(
                    ("temp-dir", fields(F_BASIC) + options, src, Path(src).read_bytes(), "out")
                )
            # Corrupted and truncated inputs: compare exit code and stdout.
            for p in truncated_files(f"{ROOT}/corpus/synthetic/tcp_http.pcap", tmp):
                d = Path(p).read_bytes()
                for a in (fields(F_BASIC), fields(F_BASIC) + ["-c", "1"]):
                    jobs.append((os.path.basename(p), a, p, d, "out"))
            # Compressed captures: the same output as the uncompressed file, and tshark's exit
            # codes on archives cut short or corrupt.
            for p in compressed_files(tmp):
                d = Path(p).read_bytes()
                for a in (fields(F_BASIC), fields(F_WIDE) + ["-E", "header=y"]):
                    jobs.append((os.path.basename(p), a, p, d, "out"))
                by_path.add(p)
            junk = f"{tmp}/junk.bin"
            Path(junk).write_bytes(bytes(range(256)))
            jobs.append(("junk.bin", fields(["ip.src"]), junk, bytes(range(256)), "out"))
        jobs.append(("(no file)", [*fields(["ip.src"])], "/nonexistent/x.pcap", b"", "out"))

        def work(ix_job):
            ix, (name, args, path, data, kind) = ix_job
            exp = ref(args, data)
            got = ours(args, data, path, via_stdin=bool(ix % 2))
            if (
                path == "/nonexistent/x.pcap"
            ):  # tshark has no file even through stdin: call it by path
                exp = run(["tshark", "-r", path, *args], b"")
                got = run([OURS, "-r", path, *args], b"")
            elif path in by_path:  # `tshark -r f.pcap.gz`, as users run it
                exp = run(["tshark", "-r", path, *args], b"")
            return name, args, kind, exp, got

        with concurrent.futures.ThreadPoolExecutor(max_workers=os.cpu_count() or 4) as ex:
            results = list(ex.map(work, enumerate(jobs)))
    same = total = bad_rc = 0
    failures = []
    for name, args, kind, (erc, eout), (grc, gout) in results:
        if kind == "bad":
            ok = erc == grc and eout == gout == b""
            same += ok
            total += 1
            if not ok:
                failures.append((name, args, f"rc {erc} vs {grc}", excerpt(eout), excerpt(gout)))
            continue
        s, t = line_score(eout, gout)
        if erc != grc:
            bad_rc += 1
            failures.append((name, args, f"rc {erc} vs {grc}", "", ""))
        same += s
        total += t
        if s != t:
            failures.append((name, args, "stdout", excerpt(eout), excerpt(gout)))
    pct = 100 * same / max(total, 1)
    print(f"flags/{subdir}: {len(results)} runs, tshark {ver}")
    print(f"matched lines/cases: {same}/{total} ({pct:.2f}%), exit code mismatches: {bad_rc}")
    for name, args, what, e, g in failures[:30]:
        shown = " ".join(args)[:90]
        print(f"   {name}: {shown}: {what}\n      tshark {e[:100]}\n      ours   {g[:100]}")
    if bad_rc or pct < minimum:
        sys.exit(f"FAIL: flags/{subdir} {pct:.2f}% < threshold {minimum}% or exit codes differ")


if __name__ == "__main__":
    main(sys.argv[1], float(sys.argv[2]))
