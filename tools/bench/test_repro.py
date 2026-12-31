"""Manual benchmark reporting with controlled output and timing, no native tools."""

import io
import json
import os
import struct
import subprocess
import sys
import tempfile
import time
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
        with patch.object(repro, "bounded_process") as run:
            run.return_value.stdout = '{"capture":{"frames":42},"flow_evictions":3}'
            self.assertEqual(repro.capture_summary("build", "input", {})[:2], (42, 3))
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
            patch.object(repro.cc, "tshark_compat", return_value="4.6.4"),
            patch.object(repro, "output", return_value="1"),
        ):
            identities = repro.executable_identities(paths)
            report = "\n".join(repro.machine(paths, "source", identities))
        for name, path in paths.items():
            self.assertIn(f"{name} executable SHA-256: {repro.sha(path)}", report)

    def report(
        self,
        build,
        released,
        trimmed=None,
        timed=None,
        strict=False,
        summary=None,
        expected=1,
        registry_failures=(),
        release_summary=None,
        release_diagnostics=0,
        release_error=None,
        with_release=True,
    ):
        calls = {}
        self.summary_calls = []

        def run(command, path, out, env, **kwargs):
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

        def capture_summary(binary, path, env, **kwargs):
            name = Path(binary).name
            self.summary_calls.append(name)
            if name == "release":
                if release_error is not None:
                    raise release_error
                data = release_summary if release_summary is not None else self.good_summary()
                diagnostics = release_diagnostics
            else:
                data = summary if summary is not None else self.good_summary()
                diagnostics = 0
            return data["capture"]["frames"], data.get("flow_evictions"), data, diagnostics

        repeats = "2" if timed else "1"
        argv = ["repro", "--captures", "sample", "--repeats", repeats]
        if with_release:
            argv.extend(["--released", "release"])
        if trimmed is None:
            argv.append("--no-trimmed")
        if strict:
            argv.extend(["--require-comparable", "--expected-frames", str(expected)])
        output = io.StringIO()
        with (
            patch.object(sys, "argv", argv),
            patch.object(repro, "build", return_value=("build", "test")),
            patch.object(repro, "machine", return_value=[]),
            patch.object(repro, "pin_executables", side_effect=lambda tools: tools),
            patch.object(
                repro,
                "executable_identities",
                side_effect=lambda tools: dict.fromkeys(tools, ("stable", ())),
            ),
            patch.object(repro.cc, "tshark_compat", return_value="4.2.2" if strict else None),
            patch.object(repro, "make_capture", return_value=__file__),
            patch.object(
                repro,
                "capture_summary",
                side_effect=capture_summary,
            ),
            patch.object(
                repro,
                "registry_report",
                return_value=(
                    registry_failures
                    if isinstance(registry_failures, dict)
                    else {"oxishark": list(registry_failures)}
                ),
            ),
            patch.object(repro, "run", run),
            redirect_stdout(output),
            redirect_stderr(io.StringIO()),
        ):
            try:
                repro.main()
            except SystemExit as exc:
                if not strict:
                    raise
                self.assertEqual(exc.code, 1)
                self.strict_code = 1
            else:
                self.strict_code = 0
        return output.getvalue()

    @staticmethod
    def good_summary():
        return {
            "schema_version": "1",
            "capture": {"frames": 1},
            "flow_evictions": 0,
            "lost_state": dict.fromkeys(repro.large_gzip.LOST_COUNTERS, 0),
            "omitted_tcp_frames": 15,
            "omitted_udp_datagrams": 2,
            "event_count": 2,
            "events": [{}],
            "truncated": True,
        }

    def test_strict_summary_accepts_display_clipping_not_state_loss(self):
        data = self.good_summary()
        notes = []
        self.assertEqual(repro.summary_gate(data, 0, 1, notes), [])
        self.assertIn("bounded summary list omissions (not timed output): TCP frames 15", notes[0])
        for bad in (
            {**data, "lost_state": {}},
            {**data, "lost_state": {**data["lost_state"], "pending_dns": 1}},
            {**data, "lost_state": {**data["lost_state"], "future_counter": False}},
            {**data, "flow_evictions": 1},
            {**data, "event_count": 0},
            {**data, "truncated": False},
            {**data, "omitted_tcp_frames": None},
            {**data, "schema_version": "2"},
        ):
            with self.subTest(bad=bad):
                self.assertTrue(repro.summary_gate(bad, 0, 1, []))
        self.assertTrue(repro.summary_gate(data, 0, 2, []))
        self.assertTrue(repro.summary_gate(data, 9, 1, []))

    def test_strict_registry_counts_declarations_from_actual_profile(self):
        fields = repro.cc.BASE_FIELDS + repro.cc.FLOW_FIELDS
        reference = {f: f.partition(".")[0] for f in fields}
        reference["tcp.extra"] = "tcp"
        candidate = {f: f.partition(".")[0] for f in fields}
        del candidate["dns.a"]
        notes = []
        env = {"OXISHARK_COMPAT": "4.2.2"}
        with patch.object(
            repro.large_gzip,
            "registry",
            side_effect=[(reference, ["tcp.ambiguous"]), (candidate, [])],
        ) as registry:
            failures = repro.registry_report({"tshark": "ref", "oxishark": "build"}, env, notes)
        self.assertEqual(registry.call_args_list[0].args, ("ref", env))
        self.assertEqual(registry.call_args_list[1].args, ("build", env))
        self.assertEqual(len(failures["oxishark"]), 2)
        self.assertIn("dns.a", failures["oxishark"][0])
        self.assertIn("ambiguous ownership excluded (reference 1, candidate 0)", notes[0])
        self.assertTrue(
            any("1 unsupported" in note and "sessions-on tcp:" in note for note in notes)
        )

    def test_strict_gate_requires_all_pairs_and_expected_input(self):
        self.assertIn(
            "Strict comparison status: complete", self.report("80", "80", "80", strict=True)
        )
        self.assertEqual(self.strict_code, 0)
        for kwargs in (
            {"build": "90"},
            {"released": None},
            {"trimmed": "90"},
            {"timed": {"build": {1: "90"}}},
            {"summary": {**self.good_summary(), "flow_evictions": 1}},
            {"expected": 2},
            {"registry_failures": ["missing tcp.seq"]},
        ):
            with self.subTest(kwargs=kwargs):
                report = self.report(
                    **({"build": "80", "released": "80", "trimmed": "80"} | kwargs), strict=True
                )
                self.assertEqual(self.strict_code, 1)
                self.assertIn("Strict comparison status: INCOMPLETE", report)
                if set(kwargs) & {"summary", "registry_failures"}:
                    self.assertNotIn("| 3.0x |", report)
                    self.assertIn("| 6.0x |", report)
                if "expected" in kwargs:
                    self.assertNotRegex(report, r"\d+x\b")

    def test_strict_registry_checks_released_candidate_separately(self):
        fields = repro.cc.BASE_FIELDS + repro.cc.FLOW_FIELDS
        declarations = {f: f.partition(".")[0] for f in fields}
        release = {f: owner for f, owner in declarations.items() if f != "dns.a"}
        tools = {"tshark": "ref", "oxishark": "build", "released": "release"}
        env = {"OXISHARK_COMPAT": "4.2.2"}
        notes = []
        with patch.object(
            repro.large_gzip,
            "registry",
            side_effect=[(declarations, []), (declarations, []), (release, [])],
        ) as registry:
            failures = repro.registry_report(tools, env, notes)
        self.assertEqual(
            [c.args for c in registry.call_args_list],
            [("ref", env), ("build", env), ("release", env)],
        )
        self.assertEqual(failures["oxishark"], [])
        self.assertEqual(len(failures["released"]), 2)
        self.assertTrue(all("dns.a" in failure for failure in failures["released"]))
        self.assertTrue(any("released sessions-on dns:" in note for note in notes))
        with patch.object(
            repro.large_gzip,
            "registry",
            side_effect=[(declarations, []), (declarations, []), RuntimeError("empty")],
        ):
            failures = repro.registry_report(tools, env, [])
        self.assertEqual(
            failures, {"oxishark": [], "released": ["registry unavailable (RuntimeError)"]}
        )

    def test_strict_release_evidence_cannot_be_hidden_by_equal_rows(self):
        good = self.good_summary()
        cases = (
            ({"release_summary": {**good, "lost_state": {}}}, "modern lost-state counters missing"),
            ({"release_summary": {**good, "flow_evictions": 1}}, "nonzero TCP eviction count"),
            ({"release_summary": {**good, "capture": {"frames": 2}}}, "summary input count"),
            (
                {
                    "release_summary": {
                        **good,
                        "lost_state": {**good["lost_state"], "pending_dns": 1},
                    }
                },
                "invalid or nonzero lost-state counter",
            ),
            ({"release_diagnostics": 9}, "summary reported 9 stderr bytes"),
            ({"release_error": ValueError("bad JSON")}, "summary unavailable (ValueError)"),
            (
                {"release_error": SystemExit("invalid summary frame count")},
                "summary unavailable (SystemExit)",
            ),
            (
                {"registry_failures": {"oxishark": [], "released": ["missing dns.a"]}},
                "missing dns.a",
            ),
        )
        for kwargs, message in cases:
            with self.subTest(kwargs=kwargs):
                report = self.report("80", "80", "80", strict=True, **kwargs)
                self.assertEqual(self.strict_code, 1)
                self.assertIn("Strict comparison status: INCOMPLETE", report)
                self.assertIn(message, report)
                self.assertIn("| 3.0x | 2.0x |", report)
                self.assertIn("| n/a | 10.0 | yes | yes |", report)
                self.assertNotIn("| 6.0x |", report)
                self.assertEqual(self.summary_calls, ["build", "release"])

    def test_strict_release_validates_independently_and_source_only_stays_unchanged(self):
        report = self.report("80", "80", strict=True)
        self.assertEqual(self.strict_code, 0)
        self.assertIn("Released summary (separate untimed scan): 1 frames", report)
        self.assertIn("| 6.0x |", report)
        self.assertEqual(self.summary_calls, ["build", "release"])
        # A supplied expected count is authoritative even when the source summary differs.
        report = self.report(
            "80", "80", strict=True, summary={**self.good_summary(), "capture": {"frames": 2}}
        )
        self.assertEqual(self.strict_code, 1)
        self.assertNotIn("| 3.0x |", report)
        self.assertIn("| 6.0x |", report)
        self.assertIn("sample oxishark: summary input count 2 does not match 1", report)
        for strict, with_release in ((False, True), (True, False)):
            report = self.report(
                "80",
                "80",
                strict=strict,
                with_release=with_release,
                release_error=ValueError("not called"),
            )
            self.assertEqual(self.summary_calls, ["build"])
            self.assertNotIn("Released summary", report)
            self.assertEqual(self.strict_code, 0)

    @unittest.skipUnless(sys.platform in ("linux", "darwin"), "needs POSIX child RSS")
    def test_strict_runner_rejects_diagnostics(self):
        path = self.root / "capture"
        path.touch()
        with (self.root / "out").open("wb") as out:
            run = [sys.executable, "-c", "import sys; print('diagnostic', file=sys.stderr)"]
            with self.assertRaisesRegex(SystemExit, "reported 11 stderr bytes"):
                repro.run(run, path, out, os.environ, require_clean=True)
            self.assertGreater(repro.run(run, path, out, os.environ)[1], 0)

    @unittest.skipUnless(sys.platform in ("linux", "darwin"), "needs POSIX process groups")
    def test_query_timeout_kills_native_child_of_timing_helper(self):
        capture = self.root / "capture"
        capture.touch()
        started = self.root / "started"
        leaked = self.root / "leaked"
        code = (
            "import sys,time; from pathlib import Path; "
            "Path(sys.argv[1]).touch(); print('partial row', flush=True); "
            "time.sleep(2); Path(sys.argv[2]).touch()"
        )
        command = [sys.executable, "-c", code, str(started), str(leaked)]
        with (
            (self.root / "out").open("wb") as out,
            self.assertRaisesRegex(repro.AnalysisTimeout, "warm-up.*timed out after 1 s"),
        ):
            repro.run(command, capture, out, os.environ, timeout=1, phase="warm-up")
        self.assertTrue(started.exists(), "native child did not start")
        self.assertEqual((self.root / "out").read_bytes(), b"partial row\n")
        # Killing only the timing interpreter would let the native child
        # create this marker even after the report has already failed.
        time.sleep(2.1)
        self.assertFalse(leaked.exists(), "native child survived the timeout")

    @unittest.skipUnless(sys.platform in ("linux", "darwin"), "needs POSIX subprocess timing")
    def test_timeout_fails_report_for_each_phase_even_with_matching_output(self):
        fields = repro.cc.BASE_FIELDS + repro.cc.FLOW_FIELDS
        registry = "\n".join(
            f"F\tfield\t{field}\tFT_STRING\t{field.partition('.')[0]}" for field in fields
        )
        capture = self.root / "capture"
        capture.write_bytes(b"synthetic test input")
        tools = {name: self.root / name for name in ("source", "reference", "release")}
        command = [
            sys.executable,
            repro.__file__,
            "--captures",
            f"file:{capture}",
            "--oxishark",
            str(tools["source"]),
            "--tshark",
            str(tools["reference"]),
            "--released",
            str(tools["release"]),
            "--no-trimmed",
            "--repeats",
            "1",
            "--timeout",
            "1",
        ]
        cases = (
            (None, None, True, ""),
            ("source", "summary", True, "source (summary"),
            ("release", "summary", True, "release (summary"),
            ("reference", "warm-up", True, "tshark warm-up"),
            ("source", "timed", True, "oxishark timed repeat 1/1"),
            ("reference", "timed", False, "tshark timed repeat 1/1"),
        )
        for stalled, phase, strict, diagnostic in cases:
            with self.subTest(stalled=stalled, phase=phase, strict=strict):
                for name, path in tools.items():
                    count = self.root / f"{name}.count"
                    count.unlink(missing_ok=True)
                    path.write_text(
                        f"#!{sys.executable}\n"
                        "import sys,time\n"
                        "from pathlib import Path\n"
                        "args = sys.argv[1:]\n"
                        f"phase = {phase if name == stalled else None!r}\n"
                        "if '-v' in args or '--version' in args:\n"
                        "    print('TShark (Wireshark) 4.6.4')\n"
                        "elif '-G' in args:\n"
                        f"    print({registry!r})\n"
                        "elif args[0] == 'summary':\n"
                        f"    print({json.dumps(self.good_summary())!r}, flush=True)\n"
                        "    if phase == 'summary': time.sleep(20)\n"
                        "else:\n"
                        "    sys.stdin.buffer.read()\n"
                        f"    count = Path({str(count)!r})\n"
                        "    prior = int(count.read_text()) if count.exists() else 0\n"
                        "    count.write_text(str(prior + 1))\n"
                        "    print('1\t80\t10' + '\t' * (args.count('-e') - 3), flush=True)\n"
                        "    if ((phase == 'warm-up' and prior == 0) "
                        "or (phase == 'timed' and prior == 1)):\n"
                        "        time.sleep(20)\n",
                        encoding="utf-8",
                    )
                    path.chmod(0o700)
                result = subprocess.run(
                    command
                    + (["--require-comparable", "--expected-frames", "1"] if strict else []),
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=15,
                )
                self.assertIn("Analysis timeout: 1 s", result.stdout)
                if stalled is None:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn("Wall time, median s", result.stdout)
                    self.assertIn("Strict comparison status: complete", result.stdout)
                else:
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertIn(diagnostic, result.stderr)
                    self.assertIn("timed out after 1 s; incomplete benchmark", result.stderr)
                    self.assertNotIn("Wall time, median s", result.stdout)
                    self.assertNotIn("Strict comparison status: complete", result.stdout)

    @unittest.skipUnless(sys.platform in ("linux", "darwin"), "needs POSIX process groups")
    def test_outer_sigterm_does_not_leave_detached_query_running(self):
        self.check_external_sigterm(released_summary=False)

    @unittest.skipUnless(sys.platform in ("linux", "darwin"), "needs POSIX process groups")
    def test_outer_sigterm_during_released_summary_stops_benchmark(self):
        self.check_external_sigterm(released_summary=True)

    def check_external_sigterm(self, *, released_summary):
        capture = self.root / "capture"
        capture.touch()
        binary = self.root / "tool"
        release = self.root / "release"
        started = self.root / "started"
        leaked = self.root / "leaked"
        unexpected_query = self.root / "unexpected-query"
        fields = repro.cc.BASE_FIELDS + repro.cc.FLOW_FIELDS
        registry = "\n".join(
            f"F\tfield\t{field}\tFT_STRING\t{field.partition('.')[0]}" for field in fields
        )
        script = (
            f"#!{sys.executable}\n"
            "import sys,time\n"
            "from pathlib import Path\n"
            "args = sys.argv[1:]\n"
            f"released_summary = {released_summary!r}\n"
            "def stall():\n"
            f"    Path({str(started)!r}).touch()\n"
            "    time.sleep(2)\n"
            f"    Path({str(leaked)!r}).touch()\n"
            "if '-v' in args or '--version' in args:\n"
            "    print('TShark (Wireshark) 4.6.4')\n"
            "elif '-G' in args:\n"
            f"    print({registry!r})\n"
            "elif args[0] == 'summary':\n"
            f"    print({json.dumps(self.good_summary())!r}, flush=True)\n"
            "    if released_summary and Path(sys.argv[0]).name == 'release': stall()\n"
            "elif released_summary:\n"
            f"    Path({str(unexpected_query)!r}).touch()\n"
            "    sys.stdin.buffer.read()\n"
            "    print('1\\t80\\t10' + '\\t' * (args.count('-e') - 3), flush=True)\n"
            "else:\n"
            "    stall()\n"
        )
        for path in (binary, release):
            path.write_text(script, encoding="utf-8")
            path.chmod(0o700)
        command = [
            sys.executable,
            repro.__file__,
            "--captures",
            f"file:{capture}",
            "--oxishark",
            str(binary),
            "--tshark",
            str(binary),
            "--no-trimmed",
            "--repeats",
            "1",
            "--timeout",
            "30",
        ]
        if released_summary:
            command += [
                "--released",
                str(release),
                "--require-comparable",
                "--expected-frames",
                "1",
            ]
        # Like the weekly workflow's outer timeout, signal the parent during a
        # native invocation. Its separate process group must be killed.
        with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
            try:
                deadline = time.monotonic() + 5
                while not started.exists() and proc.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertTrue(started.exists())
                proc.terminate()
                out, err = proc.communicate(timeout=5)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()
        time.sleep(2.1)
        # The released summary's optional-error handling must not swallow the
        # cancellation and proceed to warm-up or emit a completed report.
        self.assertFalse(leaked.exists(), "outer timeout left the native child running")
        self.assertFalse(unexpected_query.exists(), "benchmark resumed after cancellation")
        self.assertEqual(proc.returncode, 143, err)
        self.assertNotIn(b"Wall time, median s", out)

    def test_timeout_requires_positive_bounded_cli_value(self):
        for timeout in ("0", "3601", "-1"):
            with self.subTest(timeout=timeout):
                result = subprocess.run(
                    [sys.executable, repro.__file__, "--timeout", timeout],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=10,
                )
                self.assertEqual(result.returncode, 2)
                self.assertIn("--timeout must be 1..3600 seconds", result.stderr)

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

    @unittest.skipUnless(sys.platform in ("linux", "darwin"), "needs POSIX subprocess timing")
    def test_executable_drift_never_emits_ratios(self):
        # These are controllable synthetic process outputs, not a reference oracle.
        # Each process reports complete identical rows and valid summary/registry data;
        # only a comment in the selected executable changes during a timed workload.
        fields = repro.cc.BASE_FIELDS + repro.cc.FLOW_FIELDS
        registry = "\n".join(
            f"F\tfield\t{field}\tFT_STRING\t{field.partition('.')[0]}" for field in fields
        )
        capture = self.root / "capture"
        capture.write_bytes(b"synthetic input for subprocess controls")
        tools = {name: self.root / name for name in ("source", "reference", "release")}
        command = [
            sys.executable,
            repro.__file__,
            "--captures",
            f"file:{capture}",
            "--oxishark",
            str(tools["source"]),
            "--tshark",
            str(tools["reference"]),
            "--released",
            str(tools["release"]),
            "--no-trimmed",
            "--repeats",
            "1",
        ]
        for strict, changed in (
            (True, None),
            (True, "source"),
            (True, "reference"),
            (True, "release"),
            (False, "release"),
        ):
            with self.subTest(strict=strict, changed=changed):
                for name, path in tools.items():
                    path.write_text(
                        f"#!{sys.executable}\n"
                        "import sys\n"
                        "from pathlib import Path\n"
                        "args = sys.argv[1:]\n"
                        "if '-v' in args or '--version' in args:\n"
                        "    print('TShark (Wireshark) 4.6.4')\n"
                        "elif '-G' in args:\n"
                        f"    print({registry!r})\n"
                        "elif args[0] == 'summary':\n"
                        f"    print({json.dumps(self.good_summary())!r})\n"
                        "else:\n"
                        "    sys.stdin.buffer.read()\n"
                        "    print('1\\t80\\t10' + '\\t' * (args.count('-e') - 3))\n"
                        + (
                            "    with Path(__file__).open('a') as f:\n"
                            "        f.write('# changed\\n')\n"
                            if name == changed
                            else ""
                        ),
                        encoding="utf-8",
                    )
                    path.chmod(0o700)
                hashes = {name: repro.sha(path) for name, path in tools.items()}
                run = subprocess.run(
                    command
                    + (["--require-comparable", "--expected-frames", "1"] if strict else []),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if changed is None:
                    self.assertEqual(run.returncode, 0, run.stderr)
                    self.assertIn("Strict comparison status: complete", run.stdout)
                    self.assertIn("Wall time, median s", run.stdout)
                else:
                    self.assertEqual(run.returncode, 1, run.stderr)
                    self.assertIn("executable identity changed during the benchmark", run.stderr)
                    self.assertNotIn("Wall time, median s", run.stdout)
                    self.assertNotIn("Strict comparison status: complete", run.stdout)
                    self.assertNotEqual(repro.sha(tools[changed]), hashes[changed])
                for name, role in (
                    ("source", "oxishark"),
                    ("reference", "tshark"),
                    ("release", "released"),
                ):
                    self.assertIn(f"{role} executable SHA-256: {hashes[name]}", run.stdout)

    def test_executable_identity_detects_unavailable_or_replaced_path(self):
        path = self.root / "candidate"
        path.write_bytes(b"same bytes")
        path.chmod(0o700)
        resolved = repro.pin_executables({"oxishark": str(path)})
        initial = repro.executable_identities(resolved)
        repro.verify_executables(resolved, initial)
        replacement = self.root / "replacement"
        replacement.write_bytes(path.read_bytes())
        replacement.chmod(0o700)
        replacement.replace(path)
        with self.assertRaisesRegex(SystemExit, "identity changed"):
            repro.verify_executables(resolved, initial)
        path.unlink()
        with self.assertRaisesRegex(SystemExit, "identity unavailable"):
            repro.verify_executables(resolved, initial)
        with self.assertRaisesRegex(SystemExit, "executable unavailable"):
            repro.pin_executables({"oxishark": str(path)})

    def test_identity_checks_content_even_if_metadata_is_unchanged(self):
        path = self.root / "candidate"
        path.write_bytes(b"initial")
        tools = {"oxishark": str(path)}
        with patch.object(repro, "file_identity", return_value=("same", "metadata")):
            initial = repro.executable_identities(tools)
            path.write_bytes(b"changed")
            with self.assertRaisesRegex(SystemExit, "identity changed"):
                repro.verify_executables(tools, initial)
        with (
            patch.object(repro, "file_identity", side_effect=[("before",), ("after",)]),
            self.assertRaisesRegex(SystemExit, "changed while hashing"),
        ):
            repro.executable_identities(tools)

    @unittest.skipUnless(sys.platform in ("linux", "darwin"), "needs POSIX executable paths")
    def test_path_resolution_pins_selection_and_detects_symlink_retarget(self):
        first, second = self.root / "first", self.root / "second"
        for directory in (first, second):
            directory.mkdir()
            binary = directory / "candidate"
            binary.write_bytes(b"same bytes")
            binary.chmod(0o700)
        with patch.dict(os.environ, {"PATH": str(first)}):
            resolved = repro.pin_executables({"tshark": "candidate"})
        with patch.dict(os.environ, {"PATH": str(second)}):
            self.assertEqual(resolved, {"tshark": str(first / "candidate")})
            initial = repro.executable_identities(resolved)
            repro.verify_executables(resolved, initial)
        link = self.root / "link"
        link.symlink_to(first / "candidate")
        resolved = repro.pin_executables({"tshark": str(link)})
        initial = repro.executable_identities(resolved)
        link.unlink()
        link.symlink_to(second / "candidate")
        with self.assertRaisesRegex(SystemExit, "identity changed"):
            repro.verify_executables(resolved, initial)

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

        def run(command, capture, out, env, **kwargs):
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
