"""Regression checks for the frame comparisons in #726, without either binary."""

import unittest
from unittest.mock import patch

import filters


class CaptureExceptions(unittest.TestCase):
    def compare(self, expected, actual, expr="_ws.short", version="4.6.4"):
        def select(cmd, *, input, env):
            frames = [1]
            if input == b"edge_seed100.pcap" and cmd[cmd.index("-Y") + 1] == expr:
                frames = expected if cmd[0] == "tshark" else actual
            return b"".join(b"%d\n" % frame for frame in frames)

        with (
            patch.object(filters, "FAILURES", []) as failures,
            patch.object(filters, "our_env", return_value={"OXISHARK_COMPAT": version}),
            patch.object(filters.Path, "read_bytes", lambda path: path.name.encode()),
            patch.object(filters.subprocess, "check_output", select),
            patch("builtins.print"),
        ):
            filters.capture_exceptions()
            return failures

    def test_known_misses_can_shrink(self):
        self.assertFalse(self.compare([178, 918], [918]))
        self.assertFalse(self.compare([178, 918], [178, 918]))
        self.assertFalse(self.compare([120, 155, 160], [155], "_ws.malformed"))

    def test_same_count_different_frame(self):
        self.assertTrue(self.compare([178, 918], [178]))
        self.assertTrue(self.compare([120, 918], [120], "_ws.malformed"))

    def test_gap_is_specific_to_filter_and_direction(self):
        self.assertTrue(self.compare([178, 918], [918], "_ws.malformed"))
        self.assertTrue(self.compare([918], [178, 918]))

    def test_other_versions_keep_their_controls(self):
        self.assertFalse(self.compare([178, 918], [178], version="4.2.2"))
        self.assertTrue(self.compare([680, 918], [918], version="4.2.2"))
        self.assertTrue(self.compare([79, 918], [918], "_ws.malformed", "4.2.2"))
