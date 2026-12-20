"""Exercise failure bundles without invoking external binaries or filing issues."""

import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import heldout


class Heldout(unittest.TestCase):
    def test_failure_and_replay(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "artifacts"
            kinds = ["diff", "crash", "malformed", "pass"]
            groups = dict.fromkeys(kinds, b"capture")
            reference = b"1\n"
            results = [
                (0, b"2\n"),
                (-6, b"partial"),
                (0, b"extra\tcolumn\n"),
                (0, reference),
            ]

            def invoke(args, **kwargs):
                kind = kinds.pop(0)
                self.assertEqual((root / kind / "input.pcap").read_bytes(), kwargs["input"])
                code, data = results.pop(0)
                return subprocess.CompletedProcess(args, code, data, b"diagnostic")

            with (
                patch.object(heldout, "generate", return_value=groups),
                patch.object(heldout.tshark_table, "known_fields", return_value={"frame.number"}),
                patch.object(heldout.tshark_table, "version", return_value="4.2.6"),
                patch.object(heldout.metrics, "FIELDS", ["frame.number"]),
                patch.object(
                    subprocess,
                    "check_output",
                    side_effect=[b'<field name="frame.number">', reference] * 4,
                ),
                patch.object(subprocess, "run", side_effect=invoke),
            ):
                failures = heldout.compare("cli", root, 1, None)
            self.assertEqual(failures, ["diff", "crash", "malformed"])
            self.assertEqual(json.loads((root / "failures.json").read_text()), failures)
            self.assertIn("CLI exit -6", (root / "summary.md").read_text())
            self.assertFalse((root / "pass").exists())
            case = root / "crash"
            self.assertEqual((case / "stderr.txt").read_bytes(), b"diagnostic")
            self.assertEqual((case / "actual.tsv").read_bytes(), b"partial")
            self.assertEqual((case / "exit-code.txt").read_text(), "-6\n")
            with (
                patch.object(heldout.tshark_table, "version", side_effect=AssertionError),
                patch.object(subprocess, "run") as run,
            ):
                run.return_value = subprocess.CompletedProcess([], 1, reference, b"failure")
                self.assertTrue(heldout.replay("cli", case))
                self.assertEqual(run.call_args.kwargs["env"]["OXISHARK_COMPAT"], "4.2.6")
                run.return_value = subprocess.CompletedProcess([], 0, reference, b"")
                self.assertFalse(heldout.replay("cli", case))
