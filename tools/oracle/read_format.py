"""Compare the named offline capture readers and fail before opening a mismatched output."""

import gzip
import subprocess
import tempfile
from pathlib import Path

import snoop
import tshark_table
from ah import CLI, ROOT


def check():
    env = tshark_table.our_env()
    samples = ROOT / "docs/samples"
    pcap = "Wireshark/tcpdump/... - pcap"
    ng = "Wireshark/... - pcapng"
    data = {
        pcap: (samples / "dns_basic.pcap").read_bytes(),
        ng: (samples / "dns_basic.pcapng").read_bytes(),
        "Snoop, Shomiti/Finisar Surveyor": snoop.capture(),
    }
    mismatch = 2 if env["OXISHARK_COMPAT"].startswith("4.0") else 3
    count = 0
    for name, capture in data.items():
        cases = [
            (["-X", "read_format:" + fmt], capture, 0 if name == fmt else mismatch) for fmt in data
        ]
        cases += [
            (["-Xread_format:" + name], gzip.compress(capture), 0),
            (
                ["-Xread_format:" + name, "-Xread_format:" + (ng if name == pcap else pcap)],
                capture,
                0,
            ),
            (["-Xread_format:" + name], b"", mismatch),
            (["-Xread_format:pcap"], capture, 1),
        ]
        for option, source, status in cases:
            args = ["-nr-", *option, "-Tfields", "-eframe.number", "-eframe.len"]
            ref, got = [
                subprocess.run(
                    [exe, *args], input=source, env=env, capture_output=True, check=False
                )
                for exe in ("tshark", CLI)
            ]
            if ref.returncode != status or got.returncode != status or ref.stdout != got.stdout:
                raise SystemExit(
                    f"{name} {option} size={len(source)}: expected {status}, "
                    f"tshark={ref.returncode}, CLI={got.returncode}, "
                    f"rows={got.stdout!r} vs {ref.stdout!r}"
                )
            if status and (not got.stderr or got.stdout):
                raise SystemExit("expected only a read format diagnostic")
            count += 1
    with tempfile.TemporaryDirectory() as folder:
        dest = Path(folder) / "mismatch.pcap"
        result = subprocess.run(
            [CLI, "-nr-", "-Xread_format:" + ng, "-w", dest],
            input=data[pcap],
            env=env,
            capture_output=True,
            check=False,
        )
        if result.returncode != mismatch or dest.exists():
            raise SystemExit("mismatched input must not create a destination")
    print(f"Read formats: {count} cases on {env['OXISHARK_COMPAT']}")


if __name__ == "__main__":
    check()
