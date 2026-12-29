"""Regression checks for the frame comparisons in #726, without either binary."""

import json
import subprocess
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
            patch.object(filters, "edge_expert_evidence") as expert,
            patch("builtins.print"),
        ):
            filters.capture_exceptions()
            if expected != actual:
                expert.assert_called_once_with(
                    b"edge_seed100.pcap",
                    expr,
                    sorted(set(expected) - set(actual)),
                    sorted(set(actual) - set(expected)),
                    {"OXISHARK_COMPAT": version},
                )
            else:
                expert.assert_not_called()
            return failures

    def test_known_misses_can_shrink(self):
        self.assertFalse(self.compare([178, 918], [918]))
        self.assertFalse(self.compare([178, 918], [178, 918]))
        self.assertFalse(self.compare([120, 155], [120], "_ws.malformed"))

    def test_resolved_tcp_wire_header_frame_cannot_regress(self):
        self.assertTrue(self.compare([120, 155], [155], "_ws.malformed"))
        self.assertFalse(self.compare([120, 155], [120], "_ws.malformed"))

    def test_resolved_udp_wire_length_frames_cannot_regress(self):
        for frame in (160, 162, 179, 182):
            with self.subTest(frame=frame):
                self.assertTrue(self.compare([155, frame], [155], "_ws.malformed"))
                self.assertFalse(self.compare([155, frame], [frame], "_ws.malformed"))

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


class EdgeExpertEvidence(unittest.TestCase):
    @staticmethod
    def packet(frame, **fields):
        return {"_source": {"layers": {"frame.number": [str(frame)], **fields}}}

    def test_original_frame_arrays_and_missing_fields(self):
        raw = json.dumps(
            [
                self.packet(
                    120,
                    **{
                        "frame.protocols": ["eth:ip:tcp"],
                        "_ws.expert.message": ["first", "second"],
                    },
                ),
                self.packet(178),
            ]
        )
        rows = filters.edge_expert_rows(raw, [120, 178])
        self.assertEqual(rows[120]["_ws.expert.message"], ["first", "second"])
        self.assertEqual(rows[120]["_ws.expert.group"], [])
        self.assertEqual(rows[178]["frame.protocols"], [])
        self.assertEqual(set(rows), {120, 178})

    def test_rejects_missing_duplicate_extra_and_bad_field_rows(self):
        for packets in (
            [self.packet(120)],
            [self.packet(120), self.packet(120)],
            [self.packet(120), self.packet(179)],
            [self.packet(120, **{"_ws.expert.message": "not an array"}), self.packet(178)],
            [self.packet(120, **{"frame.number": "120"}), self.packet(178)],
            [self.packet(120, **{"frame.number": [120]}), self.packet(178)],
        ):
            with self.subTest(packets=packets), self.assertRaises(ValueError):
                filters.edge_expert_rows(json.dumps(packets), [120, 178])

    def test_bounded_reference_request_and_escaped_output(self):
        # The full capture must be supplied unchanged, even though only selected rows print.
        data = b"synthetic edge capture"
        env = {"OXISHARK_COMPAT": "4.6.4"}
        frames = list(range(1, 17))
        raw = json.dumps(
            [self.packet(n, **{"_ws.expert.message": ["line\ncontrol\x1b"]}) for n in frames]
        ).encode()
        with (
            patch.object(filters.subprocess, "check_output", return_value=raw) as command,
            patch("builtins.print") as printed,
        ):
            filters.edge_expert_evidence(data, "_ws.malformed", list(range(2, 21)), [1], env)
        command.assert_called_once_with(
            [
                "tshark",
                "-nr-",
                "-Y",
                "frame.number in {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}",
                "-T",
                "json",
                *[arg for field in filters.EDGE_EXPERT_FIELDS for arg in ("-e", field)],
            ],
            input=data,
            env=env,
            stderr=subprocess.PIPE,
            timeout=30,
        )
        lines = [call.args[0] for call in printed.call_args_list]
        self.assertIn("16 of 20", lines[0])
        self.assertIn("frame 1 extra", lines[1])
        self.assertIn("frame 2 missing", lines[2])
        self.assertIn(r"line\ncontrol\u001b", lines[1])
        self.assertEqual(len(lines), 17)

    def test_unavailable_diagnostic_does_not_change_verdict(self):
        env = {"OXISHARK_COMPAT": "4.6.4"}
        for kwargs in (
            {"side_effect": subprocess.CalledProcessError(2, ["tshark"])},
            {"side_effect": subprocess.TimeoutExpired(["tshark"], 30)},
            {"return_value": b"not JSON"},
            {"return_value": b"[]"},
        ):
            with (
                self.subTest(kwargs=kwargs),
                patch.object(filters, "FAILURES", []) as failures,
                patch.object(filters.subprocess, "check_output", **kwargs),
                patch("builtins.print") as printed,
            ):
                filters.edge_expert_evidence(b"edge", "_ws.short", [178], [], env)
                self.assertEqual(failures, [])
                self.assertIn("unavailable", printed.call_args.args[0])
