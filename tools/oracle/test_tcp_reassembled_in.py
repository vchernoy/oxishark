"""Exercise the corpus gate without native tools or external captures."""

import io
import json
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from subprocess import CompletedProcess
from tempfile import TemporaryDirectory
from unittest.mock import patch

import tcp_reassembled_in as oracle


class CorpusExitStatus(unittest.TestCase):
    def compare(self, reference, product, *, fails):
        banner = CompletedProcess([], 0, b"TShark (Wireshark) 4.6.0")
        output = io.StringIO()
        with TemporaryDirectory() as temp:
            corpus = Path(temp) / "corpus" / "synthetic"
            corpus.mkdir(parents=True)
            (corpus / "case.pcap").touch()
            with (
                patch.object(oracle, "ROOT", Path(temp)),
                patch.object(oracle, "MODES", ()),
                patch.object(oracle, "PASSES", (oracle.TWO,)),
                patch.object(oracle, "filter_only_projections") as filter_gate,
                patch.object(oracle.tshark_table, "our_env", return_value={}),
                patch.object(oracle.subprocess, "run", side_effect=[banner, reference, product]),
                patch.object(sys, "argv", ["tcp_reassembled_in.py"]),
                redirect_stdout(output),
            ):
                if fails:
                    with self.assertRaisesRegex(SystemExit, "tcp.reassembled_in differs"):
                        oracle.main()
                else:
                    oracle.main()
                filter_gate.assert_called_once()
        return output.getvalue()

    def test_matching_rows_cannot_hide_product_failure(self):
        for rows in (b"", b"1\t7\n2\t7\n"):
            with self.subTest(rows=rows):
                text = self.compare(
                    CompletedProcess([], 0, rows, b""),
                    CompletedProcess([], 2, rows, b"read error"),
                    fails=True,
                )
                self.assertIn("oxishark failed on case.pcap (exit 2): read error", text)
                self.assertIn("0 corpus captures agree", text)

    def test_matching_rows_cannot_hide_reference_failure(self):
        text = self.compare(
            CompletedProcess([], 1, b"", b"bad capture"),
            CompletedProcess([], 0, b"", b""),
            fails=True,
        )
        self.assertIn("tshark failed on case.pcap (exit 1): bad capture", text)
        self.assertIn("0 corpus captures agree", text)

    def test_successful_commands_still_require_equal_rows(self):
        result = CompletedProcess([], 0, b"1\t7\n", b"")
        self.assertIn("1 corpus captures agree", self.compare(result, result, fails=False))
        text = self.compare(result, CompletedProcess([], 0, b"1\t8\n", b""), fails=True)
        self.assertIn("differs on case.pcap", text)
        self.assertIn("0 corpus captures agree", text)


def projection(fmt, frames):
    if fmt == "fields":
        return b"".join(f"{n}\n".encode() for n in frames)
    if fmt == "json":
        return json.dumps([{"_source": {"layers": {"frame.number": [n]}}} for n in frames]).encode()
    return b"".join(
        b'{"index":{}}\n' + json.dumps({"layers": {"frame_number": [n]}}).encode() + b"\n"
        for n in frames
    )


class FilterOnlyProjections(unittest.TestCase):
    def test_parse_all_formats_and_empty_matches(self):
        for fmt in ("fields", "json", "ek"):
            for frames in (("4", "5"), ()):
                with self.subTest(fmt=fmt, frames=frames):
                    self.assertEqual(oracle.frame_numbers(fmt, projection(fmt, frames)), frames)

    def test_reject_bad_projection(self):
        for fmt, raw in (
            ("fields", b"4"),
            ("fields", b"0\n"),
            ("fields", b"4\t5\n"),
            ("json", b"{}"),
            ("json", b'[{"_source":{"layers":{"frame.number":["4","5"]}}}]'),
            ("json", b'[{"_source":{"layers":{"frame.number":["4"],"tcp.reassembled_in":["7"]}}}]'),
            ("json", b'[{"_source":{"layers":{"frame.number":["4"],"frame.number":["5"]}}}]'),
            ("ek", b'{"index":{}}\n'),
            ("ek", b'{}\n{"layers":{"frame_number":["4"]}}\n'),
        ):
            with self.subTest(fmt=fmt, raw=raw), self.assertRaises(ValueError):
                oracle.frame_numbers(fmt, raw)

    def run_gate(self, mutate=None):
        # The fixture is copied exactly; responses are controlled to exercise success and error
        # paths without a reference executable.
        with TemporaryDirectory() as temp:
            root = Path(temp)
            fixture = root / "corpus/synthetic/http_reassembly.pcap"
            fixture.parent.mkdir(parents=True)
            fixture.write_bytes(b"fixture")
            calls = []

            def run(command, **kwargs):
                calls.append((command, kwargs))
                path = Path(command[command.index("-r") + 1])
                self.assertEqual(path.read_bytes(), b"fixture")
                self.assertEqual(command[command.index("-e") + 1 :], ["frame.number"])
                self.assertIn("-2", command)
                fmt = command[command.index("-T") + 1]
                expr = command[command.index("-Y") + 1]
                output = projection(fmt, dict(oracle.FILTER_CASES)[expr])
                result = CompletedProcess(command, 0, output, b"")
                if mutate:
                    result = mutate(command, fmt, expr, result)
                return result

            with (
                patch.object(oracle, "ROOT", root),
                patch.object(oracle, "TSHARK", "reference"),
                patch.object(oracle, "CLI", "product"),
                patch.object(oracle.subprocess, "run", side_effect=run),
                redirect_stdout(io.StringIO()),
            ):
                oracle.filter_only_projections(root, {"OXISHARK_COMPAT": "4.6.4"})
            return calls

    def test_exact_commands_and_all_evaluators(self):
        calls = self.run_gate()
        self.assertEqual(len(calls), 36)
        for command, kwargs in calls:
            env = kwargs["env"]
            if command[0] == "reference":
                self.assertIsNone(env)
            else:
                self.assertEqual(env, {"OXISHARK_COMPAT": "4.6.4"})
        self.assertEqual(sum("--reference" in command for command, _ in calls), 12)

    def test_equal_partial_output_on_failure_cannot_pass(self):
        def mutate(command, fmt, _expr, result):
            if fmt == "json" and "--reference" in command:
                return CompletedProcess(command, 2, result.stdout, b"read error")
            return result

        with self.assertRaisesRegex(SystemExit, "oxishark --reference, json.*exit 2: read error"):
            self.run_gate(mutate)

    def test_wrong_or_missing_frames_cannot_pass(self):
        def mutate(command, fmt, expr, result):
            if command[0] == "reference" and fmt == "ek" and expr.endswith("== 7"):
                return CompletedProcess(command, 0, projection(fmt, ("4",)), b"")
            return result

        with self.assertRaisesRegex(SystemExit, "tshark, ek.*expected.*got"):
            self.run_gate(mutate)
