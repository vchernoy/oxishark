"""Compare saved classic pcap bytes and read the filtered result back with tshark."""

import os
import subprocess
import tempfile
from pathlib import Path

import tshark_table

ROOT = Path(__file__).resolve().parents[2]
CLI = os.getenv("OXISHARK", ROOT / "target/release/oxishark")


def deterministic(data, fmt):
    if fmt != "pcapng":
        return data
    # Application and version metadata in the section header are producer-specific.
    if not data.startswith(b"\x0a\x0d\x0d\x0a"):
        raise ValueError("missing section header")
    return data[int.from_bytes(data[4:8], "little") :]


def check():
    source = ROOT / "web/examples/varied.pcap"
    env = tshark_table.our_env()
    with tempfile.TemporaryDirectory() as tmp:
        for fmt in ["pcap", "nsecpcap", "pcapng"]:
            for expr in ["udp", "frame.number == 0"]:
                args = ["-r", source, "-F", fmt, "-Y", expr, "-w"]
                path = Path(tmp) / f"{fmt}-{expr}.pcap"
                expected = subprocess.check_output(["tshark", *args, "-"])
                subprocess.run([CLI, *args, path], check=True, env=env)
                if deterministic(expected, fmt) != deterministic(path.read_bytes(), fmt):
                    raise SystemExit(f"saved bytes differ for {fmt}, {expr}")
                fields = ["-n", "-T", "fields", "-e", "frame.time_epoch", "-e", "frame.len"]
                before = subprocess.check_output(["tshark", "-r", source, "-Y", expr, *fields])
                after = subprocess.check_output(["tshark", "-r", path, *fields])
                if before != after:
                    raise SystemExit(f"saved timestamps or lengths differ for {fmt}, {expr}")
    print(f"saved pcap, nsecpcap and pcapng match tshark {tshark_table.version()}")


if __name__ == "__main__":
    check()
