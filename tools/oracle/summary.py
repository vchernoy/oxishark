"""Check summary v1 totals, TCP stream IDs, and every event reference (#27)."""

import json
import os
import subprocess
from decimal import Decimal
from pathlib import Path

import tshark_table

ROOT = Path(__file__).resolve().parents[2]
CLI = os.getenv("OXISHARK", ROOT / "target/release/oxishark")
FLAGS = [
    "tcp.analysis." + name
    for name in (
        "retransmission",
        "fast_retransmission",
        "spurious_retransmission",
        "out_of_order",
        "lost_segment",
        "duplicate_ack",
        "zero_window",
    )
]


def check(path):
    data = path.read_bytes()
    env = tshark_table.our_env()
    raw = subprocess.check_output([CLI, "summary", "-"], input=data, env=env)
    assert raw == subprocess.check_output([CLI, "summary", path], env=env)
    actual = json.loads(raw)
    names = [
        "frame.number",
        "frame.len",
        "frame.cap_len",
        "frame.time_epoch",
        "tcp.stream",
        "ip.src",
        "tcp.srcport",
        "ip.dst",
        "tcp.dstport",
        *FLAGS,
    ]
    args = ["tshark", "-nr", "-", "-T", "fields", "-o", "ip.defragment:FALSE"]
    for name in names:
        args.extend(["-e", name])
    lines = subprocess.check_output(args, input=data).decode().splitlines()
    times, streams, events = [], {}, []
    wire = captured = 0
    for line in lines:
        num, size, caplen, ts, stream, src, sport, dst, dport, *flags = line.split("\t")
        times.append(int(Decimal(ts) * 10**9))
        wire += int(size)
        captured += int(caplen)
        if not stream:
            continue
        row = streams.setdefault(
            int(stream),
            {
                "stream": int(stream),
                "first_frame": int(num),
                "frames": 0,
                "wire_bytes": 0,
                "src": f"{src}:{sport}",
                "dst": f"{dst}:{dport}",
            },
        )
        row["last_frame"] = int(num)
        row["frames"] += 1
        row["wire_bytes"] += int(size)
        for name, value in zip(FLAGS, flags, strict=True):
            if value:
                events.append({"frame": int(num), "stream": int(stream), "field": name})
    assert actual["capture"] == {
        "frames": len(lines),
        "wire_bytes": wire,
        "captured_bytes": captured,
        "min_epoch_ns": str(min(times)),
        "max_epoch_ns": str(max(times)),
        "duration_ns": str(max(times) - min(times)),
    }, path
    assert actual["schema_version"] == "1" and not actual["truncated"], path
    assert actual["tcp_streams"] == list(streams.values()), path
    assert actual["events"] == events and actual["event_count"] == len(events), path
    return len(events)


if __name__ == "__main__":
    paths = [
        "loopback/http_keepalive.pcap",
        "loopback/http_small.pcapng",
        "synthetic/tcp_back_fast.pcap",
        "synthetic/tcp_back_ooo.pcap",
        "synthetic/dns_basic.pcap",
    ]
    n = sum(check(ROOT / "corpus" / p) for p in paths)
    print(f"Summary v1: {len(paths)} captures, {n} event references on {tshark_table.version()}")
