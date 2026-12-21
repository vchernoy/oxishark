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
    count += arp(env)
    tcp = (ROOT / "corpus/synthetic/tcp_http.pcap").read_bytes()
    result = subprocess.run(
        [CLI, "-nr-", "-Ttabs"], input=tcp, env=env, check=False, capture_output=True
    )
    if result.returncode != 2 or result.stdout or b"frame 1" not in result.stderr:
        raise SystemExit("unsupported summary must identify its frame")
    print(f"Text summaries: {count} exact outputs on {env['OXISHARK_COMPAT']}")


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
