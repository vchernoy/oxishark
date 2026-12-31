"""Regression workload contracts without requiring valgrind or a native build."""

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import regress


class ProjectionWorkloads(unittest.TestCase):
    def test_matched_projection_uses_same_capture(self):
        expected = [
            "-n", "-T", "fields",
            "-e", "frame.number", "-e", "frame.len", "-e", "ip.src", "-e", "ip.dst",
            "-e", "ip.proto", "-e", "tcp.srcport", "-e", "tcp.dstport",
        ]  # fmt: skip
        base_kind, base_args = regress.WORKLOADS["fields7"]
        stream_kind, stream_args = regress.WORKLOADS["fields7_tcp_stream"]
        self.assertEqual(base_kind, ["flows", "1000"])
        self.assertEqual(stream_kind, base_kind)
        self.assertEqual(base_args, expected)
        self.assertEqual(stream_args, [*expected, "-e", "tcp.stream"])
        with tempfile.TemporaryDirectory() as tmp, patch.object(regress, "DATA", tmp):
            base = regress.capture("fields7", 2001)
            stream = regress.capture("fields7_tcp_stream", 2001)
            self.assertEqual(base, stream)
            self.assertEqual(base, regress.capture("flows_tcp_analysis", 2001))
            self.assertGreater(Path(base).stat().st_size, 24)

    def test_comparison_gates_each_projection_independently(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "base.json"
            new = Path(tmp) / "new.json"
            common = {"environment": {}, "frames": 20000}
            baseline = {
                "fields7": {"ir": 100_000_000},
                "fields7_tcp_stream": {"ir": 150_000_000},
            }
            base.write_text(json.dumps({**common, "workloads": baseline}))
            args = SimpleNamespace(base=base, new=new, md=None, allow_env_change=False)
            new.write_text(json.dumps({**common, "workloads": baseline}))
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(regress.cmd_compare(args), 0)
            new.write_text(
                json.dumps(
                    {
                        **common,
                        "workloads": {**baseline, "fields7_tcp_stream": {"ir": 160_000_000}},
                    }
                )
            )
            with (
                contextlib.redirect_stdout(io.StringIO()) as report,
                contextlib.redirect_stderr(io.StringIO()),
            ):
                self.assertEqual(regress.cmd_compare(args), 1)
            self.assertIn(
                "| fields7 | ir | 100,000,000 | 100,000,000 | +0.00% | ok |", report.getvalue()
            )
            self.assertIn(
                "| fields7_tcp_stream | ir | 150,000,000 | 160,000,000 |", report.getvalue()
            )
            self.assertEqual(report.getvalue().count("REGRESSION"), 1)


if __name__ == "__main__":
    unittest.main()
