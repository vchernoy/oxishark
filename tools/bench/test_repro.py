"""Manual benchmark reporting with controlled output and timing, no native tools."""

import io
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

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
