"""Manual benchmark reporting with controlled output and timing, no native tools."""

import io
import json
import struct
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from decimal import Decimal
from pathlib import Path
from unittest.mock import patch

import live_rules
import repro


class ReproTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def compare(self, reference, candidate, expected=2):
        fields = ["frame.number", "frame.len", "frame.time_epoch", "eth.type"]
        paths = {"tshark": self.root / "ref", "oxishark": self.root / "out"}
        paths["tshark"].write_bytes(reference)
        paths["oxishark"].write_bytes(candidate)
        notes = []
        status, _ = repro.compare_warmups(paths, fields, expected, "test", notes)
        return status["oxishark"], "\n".join(notes)

    def test_summary_counts_input_independently(self):
        with patch.object(repro.subprocess, "run") as run:
            run.return_value.stdout = '{"capture":{"frames":42},"flow_evictions":3}'
            self.assertEqual(repro.capture_summary("build", "input", {}), (42, 3))
            for invalid in ("true", "-1", "1.5", "null"):
                run.return_value.stdout = (
                    '{"capture":{"frames":' + invalid + '},"flow_evictions":0}'
                )
                with self.assertRaisesRegex(SystemExit, "invalid summary frame count"):
                    repro.capture_summary("build", "input", {})

    def test_empty_truncated_and_malformed_are_not_matches(self):
        row = b"1\t80\t10\t\n"
        full = row + b"2\t90\t11\t\n"
        for bad in (
            b"",
            row,
            full + row,
            row + row,
            full[:-1],
            full.replace(b"80", b""),
            full.replace(b"10", b""),
            full.replace(b"\t\n", b"\n"),
            full.replace(b"\t\n", b"\t\textra\n"),
        ):
            with self.subTest(bad=bad):
                for pair in ((bad, bad), (full, bad), (bad, full)):
                    status, notes = self.compare(*pair)
                    self.assertEqual(status, "incomplete")
                    self.assertNotIn("cells match", notes)
        self.assertEqual(self.compare(b"", b"", 0)[0], "incomplete")

    def test_normalization_does_not_grant_byte_equality(self):
        data = b"1\t80\t10\t0x0800\n2\t90\t11\t\n"
        status, notes = self.compare(data, data.replace(b"0x0800", b"0x800"))
        self.assertEqual(status, "NO")
        self.assertIn("5/5 populated cells match, 1 blank on both sides", notes)
        missing = data.replace(b"0x0800", b"")
        for pair in ((data, missing), (missing, data)):
            status, notes = self.compare(*pair)
            self.assertEqual(status, "NO")
            self.assertIn("4/5 populated cells match", notes)
            self.assertIn("eth.type 1", notes)

    def test_separate_observations_and_unobserved_fields(self):
        fields = [
            "frame.number",
            "frame.len",
            "frame.time_epoch",
            "eth.type",
            "ip.src",
            "http.host",
        ]
        paths = {"tshark": self.root / "ref", "oxishark": self.root / "out"}
        paths["tshark"].write_bytes(b"1\t80\t10\t0x0800\t\t\n2\t90\t11\t\t\t\n")
        paths["oxishark"].write_bytes(b"1\t80\t10\t\t192.0.2.1\t\n2\t90\t11\t\t\t\n")
        notes = []
        status, _ = repro.compare_warmups(paths, fields, 2, "test", notes)
        report = "\n".join(notes)
        self.assertEqual(status["oxishark"], "NO")
        self.assertIn("tshark: 2/2 rows; 4/6 selected fields observed", report)
        self.assertIn("4/6 selected fields observed in oxishark", report)
        self.assertIn("`frame.number` 2/2", report)
        self.assertIn("`eth.type` 1/0", report)
        self.assertIn("`ip.src` 0/1", report)
        self.assertIn("`http.host` 0/0", report)
        self.assertIn("0/0 field is unobserved", report)
        # A complete reference does not certify an incomplete candidate.
        paths["oxishark"].write_bytes(b"1\t80\t10\t\t192.0.2.1\t\n")
        notes = []
        status, _ = repro.compare_warmups(paths, fields, 2, "test", notes)
        self.assertEqual(status["oxishark"], "incomplete")
        self.assertNotIn("observed in oxishark", "\n".join(notes))

    def test_machine_reports_full_executable_digests(self):
        paths = {name: self.root / name for name in ["tshark", "oxishark", "released"]}
        for name, path in paths.items():
            path.write_bytes(name.encode())
        with (
            patch.object(repro.shutil, "which", side_effect=lambda name: paths[name]),
            patch.object(repro.cc, "tshark_compat", return_value="4.6.4"),
            patch.object(repro, "output", return_value="1"),
        ):
            report = "\n".join(repro.machine({name: name for name in paths}, "source"))
        for name, path in paths.items():
            self.assertIn(f"{name} executable SHA-256: {repro.sha(path)}", report)

    def report(self, build, released, trimmed=None, timed=None):
        calls = {}

        def run(command, path, out, env):
            name = Path(command[0]).name
            if "--disable-protocol" in command:
                name = "trimmed"
            values = {"tshark": "80", "trimmed": trimmed, "build": build, "release": released}
            key = tuple(command)
            repeat = calls.get(key, 0)
            calls[key] = repeat + 1
            value = (timed or {}).get(name, {}).get(repeat, values[name])
            if value is not None:
                width = command.count("-e")
                out.write(f"1\t{value}\t10".encode() + b"\t" * (width - 3) + b"\n")
            seconds = {"tshark": 6, "trimmed": 4, "build": 2, "release": 1}[name]
            return seconds, seconds * 10

        repeats = "2" if timed else "1"
        argv = ["repro", "--captures", "sample", "--released", "release", "--repeats", repeats]
        if trimmed is None:
            argv.append("--no-trimmed")
        output = io.StringIO()
        with (
            patch.object(sys, "argv", argv),
            patch.object(repro, "build", return_value=("build", "test")),
            patch.object(repro, "machine", return_value=[]),
            patch.object(repro.cc, "tshark_compat", return_value=None),
            patch.object(repro, "make_capture", return_value=__file__),
            patch.object(repro, "capture_summary", return_value=(1, 0)),
            patch.object(repro, "run", run),
            redirect_stdout(output),
            redirect_stderr(io.StringIO()),
        ):
            repro.main()
        return output.getvalue()

    def test_report_contains_capture_identity_and_exact_query(self):
        report = self.report("80", "80", "80")
        self.assertIn(
            f"{Path(__file__).stat().st_size} input bytes, SHA-256 {repro.sha(__file__)}",
            report,
        )
        self.assertIn("sessions-on (38 fields):", report)
        self.assertIn("sessions-off (29 fields):", report)
        self.assertIn("-o tcp.analyze_sequence_numbers:TRUE", report)
        self.assertIn("-o tcp.analyze_sequence_numbers:FALSE", report)
        self.assertIn("-e tcp.segment.count", report)
        self.assertIn("trimmed tshark additional arguments:", report)
        self.assertIn("not registered-field support denominators", report)

    def test_changed_capture_rejects_result(self):
        sha = repro.sha
        capture_hashes = iter(("first", "changed"))

        def changing(path):
            return next(capture_hashes) if path == __file__ else sha(path)

        with (
            patch.object(repro, "sha", side_effect=changing),
            self.assertRaisesRegex(SystemExit, "capture changed during the benchmark"),
        ):
            self.report("80", "80", "80")

    def test_release_and_build_agree_but_both_are_wrong(self):
        report = self.report("90", "90", "80")
        self.assertIn("| n/a | n/a |", report)
        self.assertIn("| 20.0 | n/a | NO | yes |", report)
        self.assertIn("| n/a | 10.0 | NO | yes |", report)
        self.assertNotRegex(report, r"\d+x\b")
        self.assertIn("sessions-on released: 1/1 rows", report)
        self.assertIn("sessions-off released: 1/1 rows", report)

    def test_gate_each_ratio_independently(self):
        report = self.report("80", "90", "90")
        self.assertIn("| 3.0x | n/a |", report)
        self.assertIn("| 20.0 | 3x | yes | NO |", report)
        self.assertIn("| n/a | 10.0 | NO | NO |", report)
        report = self.report("90", "80")
        self.assertIn("| n/a | - |", report)
        self.assertIn("| 6.0x | 10.0 | yes | NO |", report)
        report = self.report("80", "80", "80")
        self.assertIn("| 3.0x | 2.0x |", report)
        self.assertIn("| 6.0x | 10.0 | yes | yes |", report)

    def test_timed_files_are_verified_then_removed(self):
        warmup = self.root / "warmup"
        scratch = self.root / "timed"
        original = b"1\t80\t10\n"
        warmup.write_bytes(original)
        outputs = iter((original, b"", original))

        def run(command, capture, out, env):
            out.write(next(outputs))
            return 2, 4

        with patch.object(repro, "run", run):
            runs, changed = repro.timed_repeats(["tool"], "capture", {}, warmup, scratch, 3)
        self.assertEqual(runs, [(2, 4)] * 3)
        self.assertEqual(changed, [2])
        self.assertFalse(scratch.exists())
        self.assertEqual(warmup.read_bytes(), original)

    def test_unstable_build_repeat_only_invalidates_its_comparisons(self):
        report = self.report("80", "80", "80", timed={"build": {2: "90"}})
        self.assertIn("| n/a | n/a |", report)
        self.assertIn("| 20.0 | n/a | unstable | yes |", report)
        self.assertIn("| 6.0x | 10.0 | yes | unstable |", report)
        self.assertIn("sessions-on oxishark: timed output differs from warm-up in runs 2.", report)
        self.assertIn("sessions-off oxishark: timed output differs from warm-up in runs 2.", report)

    def test_unstable_reference_invalidates_all_reference_ratios(self):
        report = self.report("80", "80", "80", timed={"tshark": {1: "90", 2: None}})
        self.assertNotRegex(report, r"\d+x\b")
        self.assertIn("| 20.0 | n/a | unstable | unstable |", report)
        self.assertIn("| n/a | 10.0 | unstable | yes |", report)
        self.assertIn("tshark: timed output differs from warm-up in runs 1, 2.", report)

    def test_empty_release_repeat_does_not_hide_valid_build(self):
        report = self.report("80", "80", "80", timed={"release": {1: None}})
        self.assertIn("| 3.0x | 2.0x |", report)
        self.assertIn("| n/a | 10.0 | unstable | unstable |", report)

    def test_unstable_trimmed_repeat_does_not_hide_full_reference_comparison(self):
        report = self.report("80", "80", "80", timed={"trimmed": {2: "90"}})
        self.assertIn("| 3.0x | n/a |", report)
        self.assertIn("| 20.0 | 3x | yes | unstable |", report)
        self.assertIn("| 6.0x | 10.0 | yes | yes |", report)


class LiveRulesBenchTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.output = self.root / "out.jsonl"
        self.rows, self.groups, self.threshold = 5, 2, 3

    def write_rows(self, rows):
        self.output.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")

    def connections(self):
        # Independent hand-calculated identities for two ordinary groups,
        # plus a four-connection hot group at the tail.
        addresses = ["198.18.0.0", "198.18.0.1"] * 2 + ["198.18.0.0"] + ["198.19.255.254"] * 4
        ports = [1024, 1024, 1025, 1025, 1026, 1024, 1025, 1026, 1027]
        return [
            {
                "ts": 1700000000 + i / 1_000_000,
                "id.orig_h": addr,
                "id.orig_p": port,
                "id.resp_h": "192.0.2.1",
                "id.resp_p": 5001,
                "proto": "tcp",
                "conn_state": "S0",
                "orig_pkts": 1,
                "resp_pkts": 0,
                "missed_bytes": 0,
            }
            for i, (addr, port) in enumerate(zip(addresses, ports, strict=True))
        ]

    def notices(self):
        return [
            {
                "ts": 1700000000.000008,
                "note": name,
                "src": "198.19.255.254",
                "n": 4,
                "msg": "benchmark threshold 4",
                "actions": ["Notice::ACTION_LOG"],
            }
            for name in ("Bench::Count_000", "Bench::Count_001")
        ]

    def check_connections(self):
        return live_rules.check_connections(self.output, self.rows, self.groups, self.threshold)

    def check_notices(self):
        return live_rules.check_notices(
            self.output, ["Bench::Count_000", "Bench::Count_001"], self.threshold, self.rows
        )

    def test_fixture_exact_small_records_and_checksums(self):
        pcap = self.root / "test.pcap"
        self.assertEqual(live_rules.make_capture(pcap, self.rows, self.groups), self.threshold)
        data = pcap.read_bytes()
        self.assertEqual(struct.unpack_from("<IHHiIII", data), (0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        self.assertEqual(len(data), 24 + 9 * 70)
        for i, row in enumerate(self.connections()):
            offset = 24 + i * 70
            self.assertEqual(struct.unpack_from("<IIII", data, offset), (1700000000, i, 54, 54))
            ip = data[offset + 30 : offset + 50]
            tcp = data[offset + 50 : offset + 70]
            self.assertEqual(tuple(ip[12:16]), tuple(map(int, row["id.orig_h"].split("."))))
            self.assertEqual(struct.unpack_from("!HH", tcp), (row["id.orig_p"], 5001))
            self.assertEqual(tcp[13], 2)
            for block in (ip, ip[12:20] + b"\0\6\0\24" + tcp):
                # A valid one's-complement checksum produces a sum divisible by 65535.
                self.assertEqual(sum(struct.unpack(f"!{len(block) // 2}H", block)) % 65535, 0)
        digest = live_rules.sha(pcap)
        live_rules.make_capture(pcap, self.rows, self.groups)
        self.assertEqual(live_rules.sha(pcap), digest)
        for rows, groups in [(0, 1), (2, 3), (500001, 500), (64001, 1)]:
            with self.assertRaises(ValueError):
                live_rules.make_capture(pcap, rows, groups)

    def test_connection_gate_rejects_missing_duplicate_wrong_scope_and_wrong_time(self):
        rows = self.connections()
        self.write_rows(list(reversed(rows)))
        self.assertEqual(self.check_connections(), 9)
        for bad in (
            [],
            rows[:-1],
            rows + rows[:1],
            [{**rows[0], "conn_state": "SF"}, *rows[1:]],
            [{**rows[0], "id.orig_h": "192.0.2.55"}, *rows[1:]],
            [{**rows[0], "ts": rows[1]["ts"]}, *rows[1:]],
        ):
            with self.subTest(bad=bad):
                self.write_rows(bad)
                with self.assertRaises(ValueError):
                    self.check_connections()

    def test_notice_gate_rejects_missing_duplicate_wrong_count_frame_and_message(self):
        rows = self.notices()
        self.write_rows(list(reversed(rows)))
        self.assertEqual(set(self.check_notices()), {"Bench::Count_000", "Bench::Count_001"})
        for bad in (
            [],
            rows[:1],
            rows + rows[:1],
            [{**rows[0], "n": 3}, rows[1]],
            [{**rows[0], "src": "198.18.0.0"}, rows[1]],
            [{**rows[0], "ts": 1700000000.000007}, rows[1]],
            [{**rows[0], "msg": "wrong"}, rows[1]],
        ):
            with self.subTest(bad=bad):
                self.write_rows(bad)
                with self.assertRaises(ValueError):
                    self.check_notices()
        self.output.write_text('{"note":"a","note":"b"}\n', encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
            self.check_notices()

    def test_epoch_precision_is_bounded_to_less_than_half_microsecond(self):
        self.assertTrue(live_rules.timestamp_matches(Decimal("1700000000.0001931"), 193))
        self.assertFalse(live_rules.timestamp_matches(Decimal("1700000000.0001935"), 193))
        self.assertFalse(live_rules.timestamp_matches(Decimal("1700000000.000194"), 193))

    @unittest.skipUnless(sys.platform in ("linux", "darwin"), "needs POSIX child RSS")
    def test_measure_fails_on_warning_nonzero_exit_and_timeout(self):
        out, metrics = live_rules.measure([sys.executable, "-c", "print('ok')"], self.root, 5)
        self.assertEqual(out.read_text(), "ok\n")
        self.assertGreater(metrics["peak_rss_mib"], 0)
        for code in ("import sys; print('warning', file=sys.stderr)", "raise SystemExit(2)"):
            with self.assertRaisesRegex(RuntimeError, "reported diagnostics"):
                live_rules.measure([sys.executable, "-c", code], self.root, 5)
        with self.assertRaises(live_rules.subprocess.CalledProcessError):
            live_rules.measure(
                [sys.executable, "-c", "import time; time.sleep(1)"], self.root, 0.05
            )

    def test_changed_full_notice_invalidates_result_even_when_positive_control_matches(self):
        call = 0

        def measure(command, directory, timeout):
            nonlocal call
            if "conn" in command:
                self.write_rows(self.connections())
            else:
                call += 1
                notices = self.notices()[:1]
                if call == 3:
                    notices[0]["actions"] = []
                self.write_rows(notices)
            return self.output, {"seconds": 1, "peak_rss_mib": 1}

        with (
            patch.object(live_rules.subprocess, "run") as run,
            patch.object(live_rules, "measure", measure),
        ):
            run.return_value.stdout = "oxiwatch fixture"
            with self.assertRaisesRegex(ValueError, "notice JSON differs"):
                live_rules.benchmark(__file__, self.rows, [self.groups], [1], 1, 1, self.root)
