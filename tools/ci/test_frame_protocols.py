"""`tools/oracle/frame_protocols.py` fails when its commands fail, instead of counting no frames."""

import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "oracle"))

import frame_protocols


def finished(code, out=b"", err=b""):
    return subprocess.CompletedProcess([], code, out, err)


def compare(results):
    with patch.object(frame_protocols.subprocess, "run", side_effect=results):
        return frame_protocols.compare("corpus/synthetic/a.pcap", lambda: b"x", {})


class FailureTests(unittest.TestCase):
    def test_a_refused_command_with_no_output_is_a_failure(self):
        name, count, marked, wrong = compare(lambda *a, **k: finished(4, b"", b"bad file"))
        self.assertEqual((count, marked), (0, 0))
        self.assertEqual(len(wrong), 1)
        self.assertIn("status 4", wrong[0][1])

    def test_no_frames_is_a_failure_even_when_both_end_alike(self):
        name, count, marked, wrong = compare(lambda *a, **k: finished(0, b""))
        self.assertEqual(len(wrong), 1)
        self.assertIn("no frames", wrong[0][1])

    def test_different_statuses_are_a_failure(self):
        results = iter([finished(0, b"eth\n"), finished(2, b"eth\n")])
        name, count, marked, wrong = compare(lambda *a, **k: next(results))
        self.assertIn("status", wrong[0][1])

    def test_equal_output_passes_and_a_filter_that_fails_does_not(self):
        out = b"eth:ethertype:ip\n"
        name, count, marked, wrong = compare(lambda *a, **k: finished(0, out))
        self.assertEqual((count, wrong), (1, []))
        calls = []

        def fail_on_filters(*args, **kwargs):
            calls.append(args)
            return finished(0, out) if "-Y" not in args[0] else finished(4)

        name, count, marked, wrong = compare(fail_on_filters)
        self.assertEqual(len(wrong), 1)


if __name__ == "__main__":
    unittest.main()
