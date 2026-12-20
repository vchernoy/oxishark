"""Rotate independent captures and keep exact reproductions outside the tuning corpus."""

import argparse
import json
import random
import re
import secrets
import struct
import subprocess
from itertools import zip_longest
from pathlib import Path

import metrics
import tshark_table
from fields import TSHARK_OPTS_STAGE0
from scapy.all import GRE, IP, UDP, Ether, IPv6, Raw

ROOT = Path(__file__).resolve().parents[2]


def generate(seed):
    """Fresh documentation-range addresses, ports, payloads and snaplen cuts."""
    rng = random.Random(seed)
    for kind in ("ipv6", "ip-tunnels", "gre", "truncation", "loss-reordering"):
        order = list(range(1, 65))
        if kind == "loss-reordering":
            order = rng.sample(order, 48)
        capture = bytearray(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for seq in order:
            eth = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
            v4 = IP(src=f"192.0.2.{rng.randrange(1, 255)}", dst="198.51.100.2", id=seq)
            v6 = IPv6(src=f"2001:db8::{rng.randrange(1, 65536):x}", dst="2001:db8:1::2")
            if kind == "loss-reordering":
                v4.src = "192.0.2.1"
                packet = eth / v4
            elif kind in ("ip-tunnels", "gre"):
                outer, inner = (v4, v6) if rng.getrandbits(1) else (v6, v4)
                packet = eth / outer
                if kind == "gre":
                    packet /= GRE(key_present=1, key=rng.getrandbits(32))
                packet /= inner
            else:
                packet = eth / (v6 if kind == "ipv6" or rng.getrandbits(1) else v4)
            src = 55000 if kind == "loss-reordering" else rng.randrange(49152, 65536)
            data = bytes(
                packet
                / UDP(sport=src, dport=55001)
                / Raw(bytes([seq]) + rng.randbytes(rng.randrange(1, 90)))
            )
            size = rng.randrange(14, len(data)) if kind == "truncation" else len(data)
            capture.extend(struct.pack("<IIII", 1700000000, len(capture), size, len(data)))
            capture.extend(data[:size])
        yield kind, bytes(capture)


def differences(names, expected, actual):
    for i, (left, right) in enumerate(
        zip_longest(expected.splitlines(True), actual.splitlines(True)), 1
    ):
        if left == right:
            continue
        if left is None or right is None:
            yield i, ["row count"]
        else:
            yield (
                i,
                [
                    name
                    for name, a, b in zip(names, left.split(b"\t"), right.split(b"\t"), strict=True)
                    if a != b
                ],
            )


def arguments(names):
    return [
        "-r",
        "-",
        "-n",
        *TSHARK_OPTS_STAGE0,
        "-T",
        "fields",
        *[a for n in names for a in ("-e", n)],
    ]


def replay(cli, path):
    names = json.loads((path / "columns.json").read_text())
    expected = (path / "expected.tsv").read_bytes()
    actual = subprocess.check_output(
        [cli, *arguments(names)],
        input=(path / "input.pcap").read_bytes(),
        env=tshark_table.our_env(),
    )
    print(json.dumps(list(differences(names, expected, actual))))
    return actual != expected


def compare(cli, output, seed, loopback):
    known = tshark_table.known_fields()
    names = [n for n in metrics.FIELDS if n in known]
    args = arguments(names)
    output.mkdir(parents=True, exist_ok=False)
    report = [
        f"# Held-out run with tshark {tshark_table.version()}, seed {seed}",
        "",
        "| Category | Files | Frames | Observed fields supported | Nonempty | Exact rows |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    failures = []
    groups = dict(generate(seed))
    if loopback is not None:
        groups["loopback"] = loopback.read_bytes()
    for kind, data in groups.items():
        xml = subprocess.check_output(
            ["tshark", "-r", "-", "-n", *TSHARK_OPTS_STAGE0, "-T", "pdml"], input=data
        )
        observed = {n.decode() for n in re.findall(rb'<field name="([^"]+)"', xml)} & known
        expected = subprocess.check_output(["tshark", *args], input=data)
        actual = subprocess.check_output([cli, *args], input=data, env=tshark_table.our_env())
        equal, cells, same, rows = metrics.counts(expected, actual, len(names))
        if rows == 0:
            raise ValueError(f"empty capture: {kind}")
        coverage = metrics.ratio(len(observed.intersection(names)), len(observed))
        report.append(
            f"| {kind} | 1 | {rows} | {coverage} | {metrics.ratio(equal, cells)} | "
            f"{metrics.ratio(same, rows)} |"
        )
        if expected != actual:
            failures.append(kind)
            dst = output / kind
            dst.mkdir()
            (dst / "input.pcap").write_bytes(data)
            (dst / "expected.tsv").write_bytes(expected)
            (dst / "actual.tsv").write_bytes(actual)
            (dst / "columns.json").write_text(json.dumps(names))
            (dst / "differences.json").write_text(
                json.dumps(list(differences(names, expected, actual)))
            )
    report.extend(["", "Disagreements: " + (", ".join(failures) or "none")])
    (output / "summary.md").write_text("\n".join(report) + "\n")
    (output / "failures.json").write_text(json.dumps(failures))
    print(*report, sep="\n")
    return failures


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=secrets.randbits(63))
    parser.add_argument("--loopback", type=Path)
    parser.add_argument("--cli", type=Path, default=ROOT / "target/release/oxishark")
    parser.add_argument("--out", type=Path, default=ROOT / "target/heldout")
    parser.add_argument("--replay", type=Path)
    args = parser.parse_args()
    if args.replay:
        raise SystemExit(int(replay(args.cli, args.replay)))
    raise SystemExit(int(bool(compare(args.cli, args.out, args.seed, args.loopback))))


if __name__ == "__main__":
    main()
