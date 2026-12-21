"""Compare explicit packet summaries and summary plus hex output."""

import subprocess

import tshark_table
from raw_json import CLI, ROOT


def check():
    env = tshark_table.our_env()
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
    tcp = (ROOT / "corpus/synthetic/tcp_http.pcap").read_bytes()
    result = subprocess.run(
        [CLI, "-nr-", "-Ttabs"], input=tcp, env=env, check=False, capture_output=True
    )
    if result.returncode != 2 or result.stdout or b"frame 1" not in result.stderr:
        raise SystemExit("unsupported summary must identify its frame")
    print(f"Text summaries: {count} exact outputs on {env['OXISHARK_COMPAT']}")


if __name__ == "__main__":
    check()
