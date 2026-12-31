"""Regression tests for exact comparison/fixture semantics (no native binaries required)."""

import gzip
import hashlib
import json
import os
import select
import signal
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import ExitStack, suppress
from pathlib import Path

import large_gzip as bench


class LargeGzipTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def compare(self, a, b, count=2, fields=None):
        actual = self.root / "actual.tsv"
        reference = self.root / "reference.tsv"
        actual.write_bytes(a)
        reference.write_bytes(b)
        return bench.check_rows(
            actual, reference, count, fields or [*bench.BASE_FIELDS, "tcp.stream"]
        )

    def test_legitimate_blank(self):
        rows = b"1\t1514\t17\t\n2\t1514\t6\t0\n"
        result = self.compare(rows, rows)
        self.assertTrue(result["exact_expected_rows"])
        stream = result["fields"]["tcp.stream"]
        self.assertEqual(stream["expected_blank"], 1)
        self.assertEqual(stream["both_blank"], 1)
        self.assertEqual(stream["matched_populated"], 1)

    def test_identical_but_wrong(self):
        rows = b"1\t1514\t17\t\n2\t1514\t6\t1\n"
        result = self.compare(rows, rows)
        self.assertFalse(result["exact_expected_rows"])
        self.assertEqual(result["fields"]["tcp.stream"]["mismatched"], 1)

    def test_missing_extra_and_unexpected_blank(self):
        good = b"1\t1514\t17\t\n2\t1514\t6\t0\n"
        for bad in (
            b"",
            b"1\t1514\t17\t\n",
            good + b"3\t1514\t17\t\n",
            b"1\t1514\t17\t0\n2\t1514\t6\t0\n",
            b"1\t1514\t17\t\n2\t1514\t6\t\n",
            b"1\t1514\t17\t\n2\t1514\t6\t0",
        ):
            with self.subTest(bad=bad):
                self.assertFalse(self.compare(bad, good)["exact_expected_rows"])

    def test_fixtures_and_regular_checksums(self):
        for size, count in (
            ("smoke", 64),
            ("regular-smoke", 652),
            ("clipped-smoke", 652),
        ):
            path = self.root / f"{size}.pcap.gz"
            result = bench.generate(path, size)
            self.assertEqual(result["packets"], count)
            self.assertEqual(result["decoded_sha256"], bench.KNOWN_HASHES[size])
            with gzip.open(path, "rb") as f:
                self.assertEqual(f.read(24), bench.PCAP_HEADER)
                for i in range(count):
                    _, _, caplen, wirelen = struct.unpack("<IIII", f.read(16))
                    self.assertEqual(caplen, wirelen)
                    frame = f.read(caplen)
                    self.assertEqual(bench.checksum(frame[14:34]), 0)
                    if i % 2:
                        seg = frame[34:]
                        pseudo = frame[26:34] + struct.pack("!BBH", 0, 6, len(seg))
                        self.assertEqual(bench.checksum(pseudo + seg), 0)
                        seq = struct.unpack("!I", seg[4:8])[0]
                        expected = 10000 + (i // 128) * 1460 if size == "regular-smoke" else 10000
                        self.assertEqual(seq, expected)
                self.assertEqual(f.read(), b"")

    def summary(self, modern=True, clipped=False):
        data = {
            "schema_version": "1",
            "capture": {"frames": 652, "wire_bytes": 987128, "captured_bytes": 987128},
            "flow_evictions": 0,
            "omitted_tcp_frames": 0,
            "omitted_udp_datagrams": 0,
            "event_count": 262 if clipped else 0,
            "events": [{}] * 100 if clipped else [],
            "truncated": clipped,
        }
        if modern:
            data["lost_state"] = dict.fromkeys(bench.LOST_COUNTERS, 0)
        return data

    def test_legacy_and_modern_expected_event_clipping(self):
        for modern in (True, False):
            for clipped in (True, False):
                with self.subTest(modern=modern, clipped=clipped):
                    report, errors = bench.validate_summary(
                        self.summary(modern, clipped), 652, modern
                    )
                    self.assertEqual(errors, [])
                    self.assertEqual(report["clipped_events"], 162 if clipped else 0)
                    self.assertEqual(report["displayed_events"], 100 if clipped else 0)
                    self.assertTrue(report["input_totals_match_fixture"])
                    self.assertEqual(report["lost_state"]["tcp_conversations"], 0)
                    self.assertEqual(
                        report["lost_state"]["udp_conversations"], 0 if modern else None
                    )
                    self.assertEqual(
                        report["lost_state_availability"],
                        "full" if modern else "legacy_tcp_only",
                    )
                    self.assertEqual(
                        report["lost_state_unavailable"],
                        [] if modern else list(bench.LOST_COUNTERS[1:]),
                    )
        _, errors = bench.validate_summary(self.summary(False), 652, True)
        self.assertTrue(errors, "modern weekly path must not accept legacy omission")

    def test_modern_missing_and_nonzero_state_counters(self):
        for key in bench.LOST_COUNTERS:
            for missing in (True, False):
                data = self.summary(clipped=True)
                if missing:
                    del data["lost_state"][key]
                else:
                    data["lost_state"][key] = 1
                with self.subTest(key=key, missing=missing):
                    report, errors = bench.validate_summary(data, 652, True)
                    self.assertTrue(errors)
                    self.assertEqual(report["lost_state"][key], None if missing else 1)
        for bad in (None, False, 0, [], {"tcp_conversations": 0}):
            data = self.summary()
            data["lost_state"] = bad
            # Even old-release mode rejects a present but malformed modern object.
            self.assertTrue(bench.validate_summary(data, 652, False)[1])
        for value in (False, -1, 0.0, "0"):
            data = self.summary()
            data["lost_state"]["pending_dns"] = value
            self.assertTrue(bench.validate_summary(data, 652, True)[1])
        data = self.summary()
        data["lost_state"]["future_counter"] = 1
        report, errors = bench.validate_summary(data, 652, True)
        self.assertEqual(report["lost_state"]["future_counter"], 1)
        self.assertTrue(errors)

    def test_omissions_input_totals_and_truncation_flag_fail_closed(self):
        for key in ("flow_evictions", "omitted_tcp_frames", "omitted_udp_datagrams"):
            for value in (None, 1, False):
                data = self.summary(clipped=True)
                data[key] = value
                self.assertTrue(bench.validate_summary(data, 652, True)[1])
        for key in ("frames", "wire_bytes", "captured_bytes"):
            data = self.summary(clipped=True)
            data["capture"][key] -= 1
            report, errors = bench.validate_summary(data, 652, True)
            self.assertFalse(report["input_totals_match_fixture"])
            self.assertTrue(errors)
        for mutation in (
            {"event_count": 99},
            {"event_count": None},
            {"events": None},
            {"truncated": False},
            {"truncated": "true"},
        ):
            data = self.summary(clipped=True)
            data.update(mutation)
            self.assertTrue(bench.validate_summary(data, 652, True)[1])
        data = self.summary()
        data["truncated"] = True
        self.assertTrue(bench.validate_summary(data, 652, True)[1], "unexplained flag")

    def executable(self, path, body):
        path.write_text(f"#!{sys.executable}\n" + body)
        path.chmod(0o755)
        return path

    def test_executable_identity_missing_and_retargeted(self):
        original = self.executable(self.root / "original", "# original\n")
        replacement = self.executable(self.root / "replacement", "# replacement\n")
        link = self.root / "selected"
        link.symlink_to(original)
        paths = bench.pin_executables({"oxishark": str(link)})
        initial = bench.executable_identities(paths)
        self.assertEqual(initial["oxishark"][0], hashlib.sha256(original.read_bytes()).hexdigest())
        bench.verify_executables(paths, initial)
        link.unlink()
        link.symlink_to(replacement)
        with self.assertRaisesRegex(RuntimeError, "identity changed"):
            bench.verify_executables(paths, initial)
        replacement.unlink()
        with self.assertRaisesRegex(RuntimeError, "identity unavailable"):
            bench.verify_executables(paths, initial)
        with self.assertRaisesRegex(RuntimeError, "executable unavailable"):
            bench.pin_executables({"oxishark": str(link)})

    def test_capture_input_identity_before_and_after_use(self):
        archive = self.root / "smoke.pcap.gz"
        raw = archive.with_suffix("")
        fixture = bench.generate(archive, "smoke")
        raw.write_bytes(gzip.decompress(archive.read_bytes()))
        initial = {path: bench.capture_identity(path, fixture) for path in (raw, archive)}
        bench.verify_capture_inputs(initial, fixture)

        # An identical replacement still changes the file used during the run.
        replacement = self.root / "replacement.pcap"
        replacement.write_bytes(raw.read_bytes())
        replacement.replace(raw)
        with self.assertRaisesRegex(RuntimeError, "capture input identity changed"):
            bench.verify_capture_inputs(initial, fixture)

        # Changed raw data and a different encoded file are both rejected
        # before any query, even if selected packet fields would be identical.
        raw_data = bytearray(raw.read_bytes())
        raw_data[24 + 16 + 1514 - 1] ^= 1
        raw.write_bytes(raw_data)
        with self.assertRaisesRegex(RuntimeError, "identity changed from generated fixture"):
            bench.capture_identity(raw, fixture)
        archive.write_bytes(gzip.compress(raw_data, mtime=0))
        with self.assertRaisesRegex(RuntimeError, "identity changed from generated fixture"):
            bench.capture_identity(archive, fixture)
        archive.unlink()
        with self.assertRaisesRegex(RuntimeError, "identity unavailable"):
            bench.capture_identity(archive, fixture)

    @unittest.skipUnless(sys.platform == "linux", "Linux gzip harness")
    def test_outer_timeout_reaps_measurement(self):
        # A real timing wrapper and a separate, sleeping query in its new session.
        tool = self.executable(
            self.root / "tool",
            r"""import os, pathlib, subprocess, sys, time
args = sys.argv[1:]
if args == ["--version"]:
    print("TShark (Wireshark) 4.2.2")
elif args == ["-G", "fields"]:
    for field in ("frame.number", "frame.len", "ip.proto", "tcp.stream"):
        print(f"F\tlabel\t{field}\tFT_UINT32\t{field.split('.')[0]}")
elif "--" in args:
    sys.exit(subprocess.call(args[args.index("--") + 1:]))
else:
    root = pathlib.Path(__file__).parent
    (root / "pids").write_text(f"{os.getpgrp()} {os.getpid()}")
    (root / "ready").touch()
    time.sleep(15)
""",
        )
        command = [
            sys.executable,
            bench.__file__,
            "--time-bin",
            tool,
            "--oxishark",
            tool,
            "--tshark",
            tool,
            "--out",
            self.root,
            "--timeout",
            "30",
        ]
        with subprocess.Popen(command, stdout=subprocess.DEVNULL) as proc, ExitStack() as stack:
            cleanup = None
            try:
                deadline = time.monotonic() + 5
                while not (self.root / "ready").exists() and time.monotonic() < deadline:
                    time.sleep(0.02)
                group, child = map(int, (self.root / "pids").read_text().split())
                self.assertEqual(os.getpgid(child), group)
                self.assertNotEqual(group, os.getpgrp())
                cleanup = group
                poll = select.poll()
                for pid in (group, child):
                    fd = os.pidfd_open(pid)
                    stack.callback(os.close, fd)
                    poll.register(fd, select.POLLIN)
                proc.terminate()
                code = proc.wait(timeout=5)
                # Both pidfds must become readable, even if PID 1 delays zombie collection.
                for _ in range(100):
                    if len(poll.poll(0)) == 2:
                        break
                    time.sleep(0.01)
                self.assertEqual(len(poll.poll(0)), 2, "measurement survived cancellation")
                cleanup = None
                self.assertEqual(code, 143)
                report = json.loads((self.root / "report.json").read_text())
                self.assertEqual(report["status"], "incomplete")
                self.assertEqual([f["size"] for f in report["fixtures"]], ["smoke"])
                self.assertEqual(len(report["measurements"]), 1)
                self.assertEqual(report["measurements"][0]["runs"], {})
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()
                if cleanup is not None:
                    with suppress(ProcessLookupError):
                        os.killpg(cleanup, signal.SIGKILL)

    @unittest.skipUnless(sys.platform == "linux", "compressed harness is Linux-only")
    def test_report_identity_with_real_subprocesses(self):
        # Controlled synthetic executables and a measurement stand-in, not
        # OxiShark/TShark results or real GNU time/RSS evidence.
        time_bin = self.executable(
            self.root / "time-stub",
            r"""import pathlib, subprocess, sys
args = sys.argv[1:]
if args == ["--version"]:
    print("time stand-in")
else:
    ret = subprocess.run(args[args.index("--") + 1:])
    pathlib.Path(args[args.index("-o") + 1]).write_text("1024\n")
    sys.exit(ret.returncode)
""",
        )
        tool = r"""import gzip, json, pathlib, sys
args = sys.argv[1:]
def change_payload(path):
    encoded = path.suffix == ".gz"
    data = bytearray(gzip.decompress(path.read_bytes()) if encoded else path.read_bytes())
    data[24 + 16 + 1514 - 1] ^= 1  # first UDP payload, no UDP checksum in fixture
    path.write_bytes(gzip.compress(data, mtime=0) if encoded else data)
if args == ["--version"]:
    print(BANNER)
elif args == ["-G", "fields"]:
    for field in ("frame.number", "frame.len", "ip.proto", "tcp.stream"):
        print(f"F\tlabel\t{field}\tFT_UINT32\t{field.split('.')[0]}")
elif args[0] == "summary":
    path = pathlib.Path(args[1])
    if CHANGE_INPUT == "summary-gzip" and path.name == "smoke.pcap.gz":
        change_payload(path)
    with gzip.open(args[1], "rb") as stream:
        count = (len(stream.read()) - 24) // 1530
    print(json.dumps({
        "schema_version": "1",
        "capture": {"frames": count, "wire_bytes": count * 1514, "captured_bytes": count * 1514},
        "flow_evictions": 0, "omitted_tcp_frames": 0, "omitted_udp_datagrams": 0,
        "event_count": 0, "events": [], "truncated": False,
        "lost_state": dict.fromkeys(
            ("tcp_conversations", "pending_pings", "pending_dns", "udp_conversations"), 0),
    }))
else:
    lines = pathlib.Path(__file__).read_text().splitlines()
    if MUTATE and "# changed after initial hash" not in lines:
        with pathlib.Path(__file__).open("a") as stream:
            stream.write("\n# changed after initial hash\n")
    path = pathlib.Path(args[args.index("-r") + 1])
    if "tcp.stream" not in args and (
        (CHANGE_INPUT == "raw" and path.name == "smoke.pcap") or
        (CHANGE_INPUT == "gzip" and path.name == "smoke.pcap.gz")
    ):
        change_payload(path)
    data = gzip.decompress(path.read_bytes()) if path.suffix == ".gz" else path.read_bytes()
    count = (len(data) - 24) // 1530
    for frame in range(1, count + 1):
        cells = [str(frame), "1514", "17" if frame % 2 else "6"]
        if "tcp.stream" in args:
            cells.append("" if frame % 2 else str(((frame - 1) // 2) % 64))
        print("\t".join(cells))
"""
        for changed in (None, "oxishark", "tshark", "raw", "gzip", "summary-gzip"):
            with self.subTest(changed=changed):
                paths = {}
                for name, banner in (
                    ("oxishark", "oxishark 0.2.0 test"),
                    ("tshark", "TShark (Wireshark) 4.2.2"),
                ):
                    paths[name] = self.executable(
                        self.root / name,
                        f"BANNER = {banner!r}\nMUTATE = {changed == name!r}\n"
                        f"CHANGE_INPUT = {changed if name == 'oxishark' else None!r}\n" + tool,
                    )
                hashes = {
                    name: hashlib.sha256(path.read_bytes()).hexdigest()
                    for name, path in paths.items()
                }
                out = self.root / (f"changed-{changed}" if changed else "stable")
                proc = subprocess.run(
                    [
                        sys.executable,
                        str(Path(bench.__file__).resolve()),
                        "--oxishark",
                        str(paths["oxishark"]),
                        "--tshark",
                        "tshark",
                        "--time-bin",
                        str(time_bin),
                        "--out",
                        str(out),
                        "--expected-tshark",
                        "4.2.2",
                    ],
                    env={
                        **os.environ,
                        "PATH": str(self.root) + os.pathsep + os.environ["PATH"],
                    },
                    capture_output=True,
                    check=False,
                    text=True,
                    timeout=45,
                )
                report = json.loads((out / "report.json").read_text())
                if changed:
                    self.assertNotEqual(proc.returncode, 0, "changed identity was accepted")
                    self.assertEqual(report["status"], "incomplete")
                else:
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    self.assertEqual(report["status"], "complete")
                self.assertEqual(
                    report["executables"],
                    {
                        name: {"path": str(path), "sha256": hashes[name]}
                        for name, path in paths.items()
                    },
                )
                capture_changed = changed in ("raw", "gzip", "summary-gzip")
                self.assertEqual(len(report["measurements"]), 4 if capture_changed else 12)
                self.assertTrue(all(entry["passed"] for entry in report["measurements"]))
                rates = [
                    run["decoded_MB_per_second"]
                    for entry in report["measurements"]
                    for run in entry["runs"].values()
                ]
                if capture_changed:
                    self.assertIn("capture input identity changed", report["error"])
                    self.assertEqual(report["fixtures"][0]["input_identity_status"], "unverified")
                    self.assertEqual(report["executable_identity_status"], "unverified")
                    self.assertEqual(rates, [None] * 8)
                    fixture = report["fixtures"][0]
                    path = out / ("smoke.pcap" if changed == "raw" else "smoke.pcap.gz")
                    data = (
                        path.read_bytes()
                        if changed == "raw"
                        else gzip.decompress(path.read_bytes())
                    )
                    self.assertEqual(len(data), fixture["decoded_bytes"])
                    self.assertNotEqual(hashlib.sha256(data).hexdigest(), fixture["decoded_sha256"])
                elif changed:
                    self.assertTrue(
                        all(
                            fixture["input_identity_status"] == "verified"
                            for fixture in report["fixtures"]
                        )
                    )
                    self.assertIn(f"{changed}: executable identity changed", report["error"])
                    self.assertEqual(report["executable_identity_status"], "unverified")
                    self.assertEqual(rates, [None] * 24)
                    self.assertNotEqual(
                        hashlib.sha256(paths[changed].read_bytes()).hexdigest(),
                        hashes[changed],
                    )
                else:
                    self.assertTrue(
                        all(
                            fixture["input_identity_status"] == "verified"
                            for fixture in report["fixtures"]
                        )
                    )
                    self.assertEqual(report["executable_identity_status"], "verified")
                    self.assertTrue(all(rate > 0 for rate in rates))
                    for entry in report["measurements"]:
                        for name, run in entry["runs"].items():
                            self.assertEqual(run["command"][0], str(paths[name]))

    def test_reference_owner_counts(self):
        ref = {"a": "p", "b": "p", "c": "p", "x": "q"}
        oxi = {"a": "different", "b": "p", "new": "p"}
        rows = bench.coverage(oxi, ref, ["a"])
        self.assertEqual(rows["p"]["registered"], 3)
        self.assertEqual(rows["p"]["declared_supported"], 2)
        self.assertEqual(rows["p"]["selected"], ["a"])
        self.assertEqual(rows["p"]["supported_not_selected"], 1)
        self.assertEqual(rows["q"]["registered_unsupported"], 1)


if __name__ == "__main__":
    unittest.main()
