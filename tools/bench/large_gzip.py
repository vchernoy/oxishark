#!/usr/bin/env python3
"""Compressed-input benchmark of explicit OxiShark and observed TShark.

Only our deterministic synthetic packets are generated. Compare every selected
cell with independently expected output, not just one tool with the other.
A timeout, wrong row, unexpected blank or malformed output fails visibly.
Run on Linux; no external Python dependencies. See tools/bench/large_gzip.md.
"""

import argparse
import gzip
import hashlib
import json
import os
import platform
import random
import shutil
import signal
import socket
import struct
import subprocess
import time
from collections import defaultdict
from contextlib import suppress
from itertools import zip_longest
from pathlib import Path

SEED = 97601
PACKET_BYTES = 1514
RECORD_BYTES = 1530
PCAP_HEADER = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
ETH = bytes.fromhex("0200000000020200000000010800")
DST = socket.inet_aton("198.51.100.2")
SIZES = {
    "smoke": 100_000,
    "regular-smoke": 1_000_000,
    "clipped-smoke": 1_000_000,
    "weekly": 1_000_000_000,
    "1": 1_000_000_000,
    "5": 5_000_000_000,
}
KNOWN_HASHES = {
    "smoke": "f174c6db2eb60b01fb727bff0091ccd55194597f112648d7fde74f321b9e8f76",
    "regular-smoke": "60cbf0198b0cb909b2150fab0c474d42cd9191e680f9ed5ba7a01e4ecbd03b1f",
    "clipped-smoke": "3a6bd088f4f8a1e9e8b190d4cf5b80fc7897301db6c209149897ea012b3d7031",
    "weekly": "7cfb8c3175518f12eeb92914fa6e44bb95249b3fb20de5b6cbb1a63137f8def5",
    "1": "aae774b6b65b98b146d7f152a0c706dc0f6c5b5ca07da0e3f71a51d7af36cbe3",
    "5": "c5662a688a82f6591b5e0fe9fae7ed4b9fb3487bcd88a68ada1b951c3bfaddf5",
}
BASE_FIELDS = ["frame.number", "frame.len", "ip.proto"]
SMOKE_SIZES = ("smoke", "regular-smoke", "clipped-smoke")
LEGACY_RELEASE = "oxishark 0.1.0 (31cc28b2dd50)"
LOST_COUNTERS = (
    "tcp_conversations",
    "pending_pings",
    "pending_dns",
    "udp_conversations",
)


def checksum(data):
    data += b"\0" if len(data) % 2 else b""
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return (~total) & 65535


def templates():
    rng = random.Random(SEED)
    packets = []
    for i in range(128):
        proto = 6 if i % 2 else 17
        src = socket.inet_aton(f"192.0.2.{1 + (i // 2) % 64}")
        sport = 20000 + i // 2
        size = 1460 if proto == 6 else 1472
        pattern = rng.randbytes(128)
        payload = (pattern * ((size + 127) // 128))[:size]
        if proto == 6:
            seg = struct.pack("!HHIIHHHH", sport, 50000, 10000, 20000, 0x5018, 65535, 0, 0)
            seg += payload
            cs = checksum(src + DST + struct.pack("!BBH", 0, 6, len(seg)) + seg)
            seg = seg[:16] + struct.pack("!H", cs) + seg[18:]
        else:
            seg = struct.pack("!HHHH", sport, 50001, 8 + size, 0) + payload
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, len(seg) + 20, i, 0, 64, proto, 0, src, DST)
        ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
        frame = ETH + ip + seg
        assert len(frame) == PACKET_BYTES
        packets.append(frame)
    return packets


def regular_frame(packet, index):
    # Same tuples/payloads but consecutive TCP sequence space, not millions of retransmissions.
    if index % 2 == 0 or index < 128:
        return packet
    seq = struct.pack("!I", 10000 + (index // 128) * 1460)
    total = (~struct.unpack("!H", packet[50:52])[0]) & 65535
    for before, after in zip(
        struct.unpack("!HH", packet[38:42]), struct.unpack("!HH", seq), strict=True
    ):
        total += ((~before) & 65535) + after
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return packet[:38] + seq + packet[42:50] + struct.pack("!H", (~total) & 65535) + packet[52:]


def digest_stream(stream):
    h = hashlib.sha256()
    size = 0
    for data in iter(lambda: stream.read(4 * 1024 * 1024), b""):
        h.update(data)
        size += len(data)
    return h.hexdigest(), size


def generate(path, size):
    count = (SIZES[size] - len(PCAP_HEADER)) // RECORD_BYTES
    count -= count % 2
    packets = templates()
    regular = size in ("regular-smoke", "weekly")
    start = time.monotonic()
    with (
        path.open("wb") as raw,
        gzip.GzipFile(filename="", mode="wb", fileobj=raw, compresslevel=1, mtime=0) as gz,
    ):
        gz.write(PCAP_HEADER)
        for first in range(0, count, 2048):
            buf = bytearray()
            for i in range(first, min(first + 2048, count)):
                buf.extend(
                    struct.pack(
                        "<IIII",
                        1700000000 + i // 100000,
                        (i % 100000) * 10,
                        PACKET_BYTES,
                        PACKET_BYTES,
                    )
                )
                template = packets[i % 128]
                buf.extend(regular_frame(template, i) if regular else template)
            gz.write(buf)
    generation_seconds = time.monotonic() - start
    start = time.monotonic()
    # Record the encoded bytes before validating the decoded bytes. The
    # measurement gate checks this same encoded identity again before use.
    compressed_sha, compressed_bytes, _ = file_snapshot(path, "capture input")
    with gzip.open(path, "rb") as decoded:
        decoded_sha, decoded_bytes = digest_stream(decoded)
    if (
        KNOWN_HASHES[size] != decoded_sha
        or decoded_bytes != len(PCAP_HEADER) + count * RECORD_BYTES
    ):
        raise RuntimeError("decoded fixture does not match known identity")
    return {
        "size": size,
        "seed": SEED,
        "pattern": "consecutive TCP sequences" if regular else "repeated TCP sequences",
        "packets": count,
        "udp": count // 2,
        "tcp": count // 2,
        "decoded_bytes": decoded_bytes,
        "decoded_sha256": decoded_sha,
        "compressed_bytes": compressed_bytes,
        "compressed_sha256": compressed_sha,
        "generation_seconds": generation_seconds,
        "verification_seconds": time.monotonic() - start,
    }


def measure(command, out, err, seconds, memory_mib, time_bin):
    """GNU time measures a native child independently of the Python controller."""
    rss_path = out.with_suffix(".rss")
    rss_path.unlink(missing_ok=True)
    wrapped = [
        time_bin,
        "-f",
        "%M",
        "-o",
        str(rss_path),
        "prlimit",
        f"--as={memory_mib * 1024 * 1024}",
        "--fsize=536870912",
        "--",
        *command,
    ]
    start = time.monotonic()
    timed_out = False
    with out.open("wb") as stdout, err.open("wb") as stderr:
        # Delay CLI cancellation until we own the new session's PID. Do not
        # block SIGTERM in the child, which would inherit the signal mask.
        pending = []
        cli = signal.getsignal(signal.SIGTERM) is terminate
        if cli:
            signal.signal(signal.SIGTERM, lambda signum, frame: pending.append(signum))
        proc = None
        try:
            try:
                proc = subprocess.Popen(
                    wrapped, stdout=stdout, stderr=stderr, start_new_session=True
                )
            finally:
                if cli:
                    signal.signal(signal.SIGTERM, terminate)
                if pending:
                    terminate(pending[0], None)
            proc.wait(timeout=seconds)
        except BaseException as exc:
            # GNU time and its query do not receive the outer timeout's signal.
            if proc is not None:
                with suppress(ProcessLookupError):
                    os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
            if not isinstance(exc, subprocess.TimeoutExpired):
                raise
            timed_out = True
    elapsed = time.monotonic() - start
    rss = None
    if rss_path.exists():
        lines = rss_path.read_text().splitlines()
        if lines and lines[-1].isdigit():
            rss = int(lines[-1]) / 1024
    with out.open("rb") as stream:
        sha, output_bytes = digest_stream(stream)
    with err.open("rb") as stream:
        stderr_excerpt = stream.read(1024).decode(errors="replace")
    return {
        "command": command,
        "exit": proc.returncode,
        "timed_out": timed_out,
        "seconds": elapsed,
        "peak_rss_mib": rss,
        "memory_limit_mib": memory_mib,
        "output_file_limit_bytes": 536870912,
        "sha256": sha,
        "output_bytes": output_bytes,
        "stderr_bytes": err.stat().st_size,
        "stderr_excerpt": stderr_excerpt,
    }


def pin_executables(commands):
    """Resolve PATH once, before querying versions, registry or measurements."""
    paths = {}
    for name, command in commands.items():
        path = shutil.which(command)
        if path is None:
            raise RuntimeError(f"{name}: executable unavailable")
        paths[name] = os.path.abspath(path)
    return paths


def file_snapshot(path, label):
    """Hash the file, checking both its selected entry and target around the read."""

    def identity(info):
        return (
            info.st_dev,
            info.st_ino,
            info.st_mode,
            info.st_size,
            info.st_mtime_ns,
            info.st_ctime_ns,
        )

    def stat_pair(path):
        return identity(os.lstat(path)), identity(os.stat(path))

    try:
        before = stat_pair(path)
        with open(path, "rb") as stream:
            digest, size = digest_stream(stream)
        after = stat_pair(path)
    except OSError as exc:
        raise RuntimeError(f"{label} identity unavailable") from exc
    if before != after:
        raise RuntimeError(f"{label} changed while hashing")
    return digest, size, after


def executable_identities(paths):
    identities = {}
    for name, path in paths.items():
        digest, _, state = file_snapshot(path, f"{name}: executable")
        identities[name] = (digest, state)
    return identities


def capture_identity(path, fixture):
    """Bind each actual input file to the generated encoded or decoded hash."""
    label = f"{path.name}: capture input"
    snapshot = file_snapshot(path, label)
    kind = "compressed" if path.suffix == ".gz" else "decoded"
    if snapshot[:2] != (fixture[f"{kind}_sha256"], fixture[f"{kind}_bytes"]):
        raise RuntimeError(f"{label} identity changed from generated fixture")
    return snapshot


def verify_capture_inputs(inputs, fixture):
    for path, initial in inputs.items():
        if capture_identity(path, fixture) != initial:
            raise RuntimeError(f"{path.name}: capture input identity changed during the benchmark")


def verify_executables(paths, initial):
    current = executable_identities(paths)
    for name in paths:
        if current[name] != initial[name]:
            raise RuntimeError(f"{name}: executable identity changed during the benchmark")


def version(binary):
    out = subprocess.check_output([binary, "--version"], stderr=subprocess.PIPE, timeout=30)
    return out.decode(errors="replace").splitlines()[0]


def registry(binary, env):
    """Count unique published field names; owner comes from -G fields, not a prefix guess."""
    output = subprocess.check_output(
        [binary, "-G", "fields"], env=env, stderr=subprocess.PIPE, timeout=120
    )
    fields = {}
    ambiguous = set()
    for line in output.decode(errors="replace").splitlines():
        parts = line.split("\t")
        if len(parts) >= 5 and parts[0] == "F":
            if parts[2] in fields and fields[parts[2]] != parts[4]:
                ambiguous.add(parts[2])
            fields[parts[2]] = parts[4]
    if not fields:
        raise RuntimeError(f"{binary}: no published -G fields")
    for name in ambiguous:
        fields.pop(name, None)
    return fields, sorted(ambiguous)


def coverage(oxi, reference, fields):
    by_owner = defaultdict(set)
    for name, owner in reference.items():
        by_owner[owner].add(name)
    rows = {}
    for owner, registered in sorted(by_owner.items()):
        common = registered & oxi.keys()
        selected = set(fields) & registered
        rows[owner] = {
            "registered": len(registered),
            "declared_supported": len(common),
            "selected": sorted(selected),
            "selected_count": len(selected),
            "registered_unsupported": len(registered - common),
            "supported_not_selected": len(common - selected),
        }
    return rows


def expected_row(frame, stateful):
    row = [str(frame).encode(), b"1514", b"17" if frame % 2 else b"6"]
    if stateful:
        row.append(b"" if frame % 2 else str(((frame - 1) // 2) % 64).encode())
    return row


def check_rows(oxi_path, ref_path, packet_count, fields):
    """Compare all rows/cells, including missing rows and legitimately blank UDP streams."""
    columns = len(fields)
    stateful = columns == 4
    counts = {
        name: {
            "expected_populated": 0,
            "expected_blank": 0,
            "compared_populated": 0,
            "matched_populated": 0,
            "both_blank": 0,
            "mismatched": 0,
        }
        for name in fields
    }
    rows = {"oxishark": 0, "tshark": 0}
    wrong_rows = {"oxishark": 0, "tshark": 0}
    with oxi_path.open("rb") as oxi, ref_path.open("rb") as ref:
        for i, (a, b, exp) in enumerate(zip_longest(oxi, ref, range(1, packet_count + 1)), 1):
            wanted = expected_row(i, stateful) if exp is not None else None
            actual = []
            for tool, line in (("oxishark", a), ("tshark", b)):
                cells = line.rstrip(b"\n").split(b"\t") if line is not None else None
                rows[tool] += cells is not None
                valid = cells is not None and line.endswith(b"\n") and len(cells) == columns
                if not valid or cells != wanted:
                    wrong_rows[tool] += 1
                actual.append(cells)
            for j, name in enumerate(fields):
                c = counts[name]
                x, y = (r[j] if r is not None and len(r) > j else None for r in actual)
                e = wanted[j] if wanted is not None else None
                c["expected_populated"] += bool(e)
                c["expected_blank"] += e == b""
                c["compared_populated"] += bool(x or y)
                c["matched_populated"] += bool(x) and x == y
                c["both_blank"] += x == y == b""
                c["mismatched"] += x != y or x != e or y != e
    return {
        "expected_rows": packet_count,
        "rows": rows,
        "wrong_rows": wrong_rows,
        "fields": counts,
        "exact_expected_rows": rows["oxishark"] == rows["tshark"] == packet_count
        and not any(wrong_rows.values()),
    }


def is_count(value):
    return type(value) is int and value >= 0


def validate_summary(data, packet_count, require_lost_state):
    """Separate bounded display clipping from input totals, omitted data and lost flow state.

    The v0.1.0 legacy summary reports only TCP evictions; absent modern counters
    are explicitly unavailable. The modern/default path must report every
    required counter, and any extra counters are retained and validated too.
    """
    if not isinstance(data, dict):
        return {"malformed_summary": True}, ["summary is not an object"]
    failures = []
    result = {
        name: data.get(name)
        for name in (
            "schema_version",
            "flow_evictions",
            "omitted_tcp_frames",
            "omitted_udp_datagrams",
            "truncated",
            "capture",
            "event_count",
        )
    }
    if result["schema_version"] != "1":
        failures.append("unknown or missing summary schema")
    for name in ("flow_evictions", "omitted_tcp_frames", "omitted_udp_datagrams"):
        value = result[name]
        if not is_count(value) or value != 0:
            failures.append(f"{name} is missing, invalid or nonzero")
    capture = result["capture"]
    expected_totals = {
        "frames": packet_count,
        "wire_bytes": packet_count * PACKET_BYTES,
        "captured_bytes": packet_count * PACKET_BYTES,
    }
    result["input_totals_match_fixture"] = isinstance(capture, dict) and all(
        is_count(capture.get(key)) and capture[key] == value
        for key, value in expected_totals.items()
    )
    if not result["input_totals_match_fixture"]:
        failures.append("summary input frame/byte totals do not match the fixture")

    lost = data.get("lost_state")
    if "lost_state" not in data and not require_lost_state:
        result["lost_state"] = dict.fromkeys(LOST_COUNTERS)
        result["lost_state"]["tcp_conversations"] = result["flow_evictions"]
        result["lost_state_availability"] = "legacy_tcp_only"
        result["lost_state_unavailable"] = list(LOST_COUNTERS[1:])
    else:
        reported = lost if isinstance(lost, dict) else {}
        missing = [name for name in LOST_COUNTERS if name not in reported]
        result["lost_state"] = {**dict.fromkeys(LOST_COUNTERS), **reported}
        result["lost_state_availability"] = "full" if not missing else "incomplete"
        result["lost_state_unavailable"] = missing
        if not isinstance(lost, dict) or missing:
            failures.append("modern lost_state object/counters missing or invalid")
        for name, value in reported.items():
            if not is_count(value) or value != 0:
                failures.append(f"lost_state.{name} is invalid or nonzero")
        if reported.get("tcp_conversations") != result["flow_evictions"]:
            failures.append("lost_state.tcp_conversations disagrees with flow_evictions")

    event_count = result["event_count"]
    events = data.get("events")
    shown = len(events) if isinstance(events, list) else None
    result["displayed_events"] = shown
    result["clipped_events"] = None
    if not is_count(event_count) or shown is None or event_count < shown:
        failures.append("missing or inconsistent event_count/events")
    else:
        clipped = event_count - shown
        result["clipped_events"] = clipped
        omissions = (result["omitted_tcp_frames"], result["omitted_udp_datagrams"])
        if all(is_count(value) for value in omissions):
            expected_truncated = bool(clipped or any(omissions))
            if result["truncated"] is not expected_truncated:
                failures.append("truncated flag inconsistent with event clipping/data omissions")
    return result, failures


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--oxishark", required=True)
    parser.add_argument("--tshark", default="tshark")
    parser.add_argument(
        "--expected-tshark",
        help="Fail if the reference version changes (weekly baseline)",
    )
    parser.add_argument(
        "--require-lost-state",
        action="store_true",
        help="Require all modern lost-state counters, regardless of release banner",
    )
    parser.add_argument("--binary-source", default="explicit local binary")
    parser.add_argument("--reference-package", default="not supplied")
    parser.add_argument("--sizes", nargs="+", choices=SIZES, default=["smoke"])
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--time-bin", default="/usr/bin/time")
    parser.add_argument("--timeout", type=int, default=1800)
    parser.add_argument("--memory-mib", type=int, default=6144)
    args = parser.parse_args()
    if not 1 <= args.timeout <= 3600 or not 1024 <= args.memory_mib <= 8192:
        parser.error("timeout must be 1..3600 seconds, memory limit 1024..8192 MiB")
    args.out.mkdir(parents=True, exist_ok=True)
    report_path = args.out / "report.json"
    report = {
        "status": "incomplete",
        "workload": (
            "Synthetic Ethernet/IPv4 UDP/TCP, 64 tuples per protocol. "
            "Weekly regular sequence fixture and manual repeated-segment stress; no real traffic."
        ),
        "platform": platform.platform(),
        "machine": platform.machine(),
        "measurement_note": (
            "One sequential run per command; shared-runner cache/load not controlled. "
            "Peak RSS is GNU time %M (KiB); no RSS claimed when unavailable."
        ),
        "cpu_count": os.cpu_count(),
        "versions": {},
        "executables": {},
        "executable_identity_status": "unverified",
        "binary_source": args.binary_source,
        "reference_package": args.reference_package,
        "output_comparison_note": (
            "A matched cell may still differ from independent expectation; "
            "check mismatched and wrong_rows separately."
        ),
        "fixtures": [],
        "measurements": [],
        "failures": [],
    }

    def save():
        temporary = report_path.with_suffix(".tmp")
        temporary.write_text(json.dumps(report, indent=2) + "\n")
        temporary.replace(report_path)
        print(
            json.dumps(report["measurements"][-1:] or report["fixtures"][-1:]),
            flush=True,
        )

    save()
    try:
        report["gnu_time_version"] = (
            subprocess.check_output([args.time_bin, "--version"], timeout=10)
            .decode()
            .splitlines()[0]
        )
        report["host_memory"] = Path("/proc/meminfo").read_text().splitlines()[0]
        paths = pin_executables({"oxishark": args.oxishark, "tshark": args.tshark})
        identities = executable_identities(paths)
        report["executables"] = {
            name: {"path": path, "sha256": identities[name][0]} for name, path in paths.items()
        }
        report["versions"] = {name: version(path) for name, path in paths.items()}
        # Match the reference profile as in the existing oracle. Report the actual observed version.
        series = report["versions"]["tshark"].split()[2].rstrip(".")
        if args.expected_tshark and series != args.expected_tshark:
            raise RuntimeError(
                f"reference version changed: expected {args.expected_tshark}, got {series}"
            )
        os.environ["OXISHARK_COMPAT"] = series
        report["compatibility_profile"] = series
        require_lost_state = (
            args.require_lost_state or report["versions"]["oxishark"] != LEGACY_RELEASE
        )
        report["summary_profile"] = (
            "modern-required" if require_lost_state else "v0.1.0-legacy-allowed"
        )
        oxi, oxi_ambiguous = registry(paths["oxishark"], os.environ)
        ref, ref_ambiguous = registry(paths["tshark"], os.environ)
        report["registry"] = {
            "method": (
                "Unique field abbreviations from matching -G fields; "
                "declaration only, not measured correctness."
            ),
            "ambiguous_ownership": {"oxishark": oxi_ambiguous, "tshark": ref_ambiguous},
            "oxishark_registered": len(oxi),
            "tshark_registered": len(ref),
            "common_registered": len(oxi.keys() & ref.keys()),
            "oxishark_only": len(oxi.keys() - ref.keys()),
            "protocols": coverage(oxi, ref, BASE_FIELDS + ["tcp.stream"]),
        }
        if not set(BASE_FIELDS + ["tcp.stream"]) <= (oxi.keys() & ref.keys()):
            raise RuntimeError("one or more selected fields are not registered by both tools")
        for size in dict.fromkeys([*SMOKE_SIZES, *args.sizes]):
            archive = args.out / f"{size}.pcap.gz"
            fixture = generate(archive, size)
            fixture["input_identity_status"] = "unverified"
            fixture["input_identity_seconds"] = 0.0
            report["fixtures"].append(fixture)
            save()
            inputs = [archive]
            if size in SMOKE_SIZES:
                raw = archive.with_suffix("")
                with gzip.open(archive, "rb") as decoded:
                    raw.write_bytes(decoded.read())
                inputs.insert(0, raw)
            smoke_hashes = {}
            input_identities = {}
            for capture in inputs:
                start = time.monotonic()
                input_identities[capture] = capture_identity(capture, fixture)
                fixture["input_identity_seconds"] += time.monotonic() - start
                for fields in (BASE_FIELDS, BASE_FIELDS + ["tcp.stream"]):
                    entry = {
                        "size": size,
                        "format": capture.suffix,
                        "fields": fields,
                        "runs": {},
                    }
                    report["measurements"].append(entry)
                    for tool, binary in paths.items():
                        command = [binary, "-n", "-r", str(capture), "-T", "fields"]
                        command.extend(x for name in fields for x in ("-e", name))
                        entry["runs"][tool] = measure(
                            command,
                            args.out / f"{tool}.tsv",
                            args.out / f"{tool}.err",
                            args.timeout,
                            args.memory_mib,
                            args.time_bin,
                        )
                        save()
                    entry["comparison"] = check_rows(
                        args.out / "oxishark.tsv",
                        args.out / "tshark.tsv",
                        fixture["packets"],
                        fields,
                    )
                    hashes = [run["sha256"] for run in entry["runs"].values()]
                    entry["byte_identical"] = hashes[0] == hashes[1]
                    compared = entry["comparison"]["fields"]
                    entry["selected_fields"] = len(fields)
                    entry["populated_fields"] = sum(
                        c["compared_populated"] > 0 for c in compared.values()
                    )
                    entry["population_totals"] = {
                        key: sum(c[key] for c in compared.values())
                        for key in next(iter(compared.values()))
                    }
                    entry["protocol_scope"] = {}
                    for owner in sorted({ref[name] for name in fields}):
                        chosen = [name for name in fields if ref[name] == owner]
                        scope = dict(report["registry"]["protocols"][owner])
                        scope["selected"] = chosen
                        scope["selected_count"] = len(chosen)
                        scope["supported_not_selected"] = scope["declared_supported"] - len(chosen)
                        scope["populated_field_count"] = sum(
                            compared[name]["compared_populated"] > 0 for name in chosen
                        )
                        entry["protocol_scope"][owner] = scope
                    entry["passed"] = (
                        entry["byte_identical"]
                        and entry["comparison"]["exact_expected_rows"]
                        and all(
                            run["exit"] == 0
                            and not run["timed_out"]
                            and not run["stderr_bytes"]
                            and run["peak_rss_mib"] is not None
                            for run in entry["runs"].values()
                        )
                    )
                    if size in SMOKE_SIZES and capture.suffix == ".pcap":
                        smoke_hashes[len(fields)] = hashes
                    if size in SMOKE_SIZES and capture.suffix == ".gz":
                        entry["plain_gzip_parity"] = smoke_hashes[len(fields)] == hashes
                        entry["passed"] &= entry["plain_gzip_parity"]
                    for run in entry["runs"].values():
                        # Raw time/RSS are diagnostics until the whole run is attributable.
                        run["decoded_MB_per_second"] = None
                    save()
                    if not entry["passed"]:
                        failure = (
                            f"incomplete or different output: {size}, {capture.suffix}, {fields}"
                        )
                        report["failures"].append(failure)
                        if size in SMOKE_SIZES:
                            raise RuntimeError(failure)
            # Separate summary run: observe state loss, not part of timing comparisons.
            summary_file = args.out / "summary.json"
            summary = measure(
                [paths["oxishark"], "summary", str(archive)],
                summary_file,
                args.out / "summary.err",
                args.timeout,
                args.memory_mib,
                args.time_bin,
            )
            fixture["summary_measurement"] = summary
            if (
                summary["exit"] != 0
                or summary["timed_out"]
                or summary["stderr_bytes"]
                or summary["peak_rss_mib"] is None
                or summary["output_bytes"] > 32 * 1024 * 1024
            ):
                failure = f"{size}: summary incomplete or exceeds 32 MiB JSON validation budget"
                report["failures"].append(failure)
                if size in SMOKE_SIZES:
                    raise RuntimeError(failure)
                continue
            data = json.loads(summary_file.read_text())
            fixture["summary"], summary_failures = validate_summary(
                data, fixture["packets"], require_lost_state
            )
            report["failures"].extend(f"{size}: {failure}" for failure in summary_failures)
            # The archive is also consumed by summary. Verify both the raw
            # smoke input and compressed input after their last consumer.
            start = time.monotonic()
            verify_capture_inputs(input_identities, fixture)
            fixture["input_identity_seconds"] += time.monotonic() - start
            fixture["input_identity_status"] = "verified"
            save()
            if size in SMOKE_SIZES and summary_failures:
                raise RuntimeError(f"incomplete summary for {size}: {summary_failures}")
        if report["failures"]:
            raise RuntimeError("one or more measured workloads incomplete; see failures")
        # Check after the last command, outside all timed intervals. This catches
        # ordinary file drift, not a hostile process which swaps and restores files.
        verify_executables(paths, identities)
        report["executable_identity_status"] = "verified"
        decoded_sizes = {
            fixture["size"]: fixture["decoded_bytes"] for fixture in report["fixtures"]
        }
        for entry in report["measurements"]:
            for run in entry["runs"].values():
                if entry["passed"] and run["seconds"] > 0:
                    run["decoded_MB_per_second"] = (
                        decoded_sizes[entry["size"]] / 1_000_000 / run["seconds"]
                    )
        report["status"] = "complete"
    except Exception as exc:
        report["error"] = str(exc)
        raise
    finally:
        save()


def terminate(signum, _frame):
    # Unwind through measure() and the atomic partial-report save in main().
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    raise SystemExit(128 + signum)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, terminate)
    main()
