"""Failures of either program must not disappear from the presence comparison (#43)."""

import subprocess
import unittest
from unittest.mock import patch

import presence


def result(code, stdout="", stderr=""):
    return subprocess.CompletedProcess([], code, stdout, stderr)


class PresenceTest(unittest.TestCase):
    def frames(self, exe, answer):
        with patch.object(presence, "run", return_value=answer):
            return presence.frames(exe, "x.pcap", "http", {})

    def test_selected_frames(self):
        for exe in ("tshark", presence.CLI):
            self.assertEqual(self.frames(exe, result(0, "3\n17\n")), {3, 17})

    def test_a_refused_filter_is_left_out(self):
        self.assertIsNone(self.frames(presence.CLI, result(presence.REFUSED)))
        refused = result(4, stderr='"http" isn\'t a valid display filter')
        self.assertIsNone(self.frames("tshark", refused))

    def test_any_other_failure_stops(self):
        for exe in ("tshark", presence.CLI):
            for code in (1, 2, 101, -11):
                with self.assertRaises(SystemExit):
                    self.frames(exe, result(code, "3\n", "panicked"))

    def test_an_accepted_filter_cannot_be_refused_later(self):
        with (
            patch.object(presence, "run", return_value=result(presence.REFUSED)),
            self.assertRaises(SystemExit),
        ):
            presence.compare(("x.pcap", "http", {}))


if __name__ == "__main__":
    unittest.main()
