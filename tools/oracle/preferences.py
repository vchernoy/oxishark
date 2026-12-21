"""Compare the supported preference reports and the corresponding CLI switches."""

import os
import subprocess
from pathlib import Path

import tshark_table

ROOT = Path(__file__).resolve().parents[2]
CLI = os.getenv("OXISHARK", ROOT / "target/release/oxishark")
NAMES = [
    "tcp.desegment_tcp_streams",
    "tcp.analyze_sequence_numbers",
    "tcp.relative_sequence_numbers",
]
REPORT_NAMES = ["ip.defragment", "ipv6.defragment", *NAMES]


def check_current(env):
    report = ["-G", "currentprefs"]
    off = ["-o", f"{NAMES[1]}:FALSE"]
    cases = [
        report,
        ["-oip.defragment:FALSE", *report],
        report + ["-oip.defragment:FALSE", *off, "-oip.defragment:TRUE"],
        *(
            report + ["-o", f"ip.defragment:{v}"]
            for v in ("FALSE", "tRuE", " TRUE", "TRUE ", "1", "yes", "", "\ttrue")
        ),
        report + ["-oipv6.defragment:FALSE"],
        report + ["-oip.defragment:FALSE", "-oipv6.defragment:FALSE"],
        report + ["-oipv6.defragment:FALSE", *off, "-oipv6.defragment:TRUE"],
        report + off,
        off + report,
        report + off + ["-o", f"{NAMES[1]}:TRUE"],
        report + off + ["-o", f"{NAMES[2]}:FALSE"],
        report + [f"-o{NAMES[0]}:FALSE"],
        ["-Gcurrentprefs"],
        ["-G", "defaultprefs", *off],
    ]
    keys = tuple(f"{name}:".encode() for name in REPORT_NAMES)
    for args in cases:
        ref, got = [
            subprocess.run([exe, *args], env=env, capture_output=True, check=False)
            for exe in ("tshark", CLI)
        ]
        rows = [
            row for row in ref.stdout.splitlines(True) if row.removeprefix(b"#").startswith(keys)
        ]
        if (ref.returncode, b"".join(rows)) != (got.returncode, got.stdout):
            raise SystemExit(f"Preference report differs for {args!r}: {rows} vs {got.stdout!r}")
        if ref.returncode and got.stderr != ref.stderr[ref.stderr.rfind(b"tshark:") :].replace(
            b"tshark:", b"oxishark:"
        ):
            raise SystemExit(f"Preference report diagnostic differs for {args!r}")
    print(f"Preference reports: {len(cases)} exact cases on {env['OXISHARK_COMPAT']}")


def check():
    env = tshark_table.our_env()
    check_current(env)
    expected = subprocess.check_output(["tshark", "-G", "defaultprefs"])
    keys = tuple(f"#{name}:".encode() for name in REPORT_NAMES)
    lines = [row for row in expected.splitlines(keepends=True) if row.startswith(keys)]
    actual = subprocess.check_output([CLI, "-G", "defaultprefs"], env=env)
    if len(lines) != len(REPORT_NAMES) or b"".join(lines) != actual:
        raise SystemExit("defaultprefs differs")
    capture = (ROOT / "corpus/synthetic/tcp_back_fast.pcap").read_bytes()
    tests = [f"{name}:{value}" for name in NAMES for value in ("TRUE", "FALSE")]
    tests.extend(f"{NAMES[1]}:{v}" for v in ("", "tRuE", " TRUE", "TRUE ", "yes", "1"))
    tests.extend(f"ip.defragment:{v}" for v in ("", "yes", "1", "TRUE ", "FALSE"))
    tests.append(NAMES[1])
    for pref in tests:
        args = [
            "-n",
            "-r",
            "-",
            "-o",
            pref,
            "-Tfields",
            "-eframe.number",
            "-etcp.seq",
            "-etcp.analysis.duplicate_ack",
        ]
        ref, got = [
            subprocess.run([exe, *args], env=env, input=capture, capture_output=True, check=False)
            for exe in ("tshark", CLI)
        ]
        if (ref.returncode, ref.stdout) != (got.returncode, got.stdout):
            raise SystemExit(f"Preference differs for {pref!r}")
        if pref == NAMES[1] and (
            ref.returncode != 1
            or got.stderr
            != ref.stderr[ref.stderr.rfind(b"tshark:") :].replace(b"tshark:", b"oxishark:")
        ):
            raise SystemExit(f"Bad preference diagnostic differs for {pref!r}")
    print(
        f"Preferences: {len(lines)} defaults, {len(tests)} CLI checks on {env['OXISHARK_COMPAT']}"
    )


if __name__ == "__main__":
    check()
