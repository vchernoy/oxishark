"""Compare explicit packet summaries and summary plus hex output."""

import struct
import subprocess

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


def check():
    env = tshark_table.our_env()
    times(env)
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
