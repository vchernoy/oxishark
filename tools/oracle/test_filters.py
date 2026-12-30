"""Regression checks for the frame comparisons in #726, without either binary."""

import json
import struct
import subprocess
import unittest
from unittest.mock import patch

import filters
import openvpn_evidence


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

    def test_measured_selections_must_match(self):
        self.assertTrue(self.compare([178, 918], [918]))
        self.assertFalse(self.compare([178, 918], [178, 918]))
        self.assertTrue(self.compare([120, 155], [120], "_ws.malformed"))

    def test_resolved_tcp_wire_header_frame_cannot_regress(self):
        self.assertTrue(self.compare([120, 155], [155], "_ws.malformed"))
        self.assertTrue(self.compare([120, 155], [120], "_ws.malformed"))

    def test_resolved_udp_wire_length_frames_cannot_regress(self):
        for frame in (160, 162, 179, 182):
            with self.subTest(frame=frame):
                self.assertTrue(self.compare([155, frame], [155], "_ws.malformed"))
                self.assertTrue(self.compare([155, frame], [frame], "_ws.malformed"))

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


class OpenVpnArrayOverrun(unittest.TestCase):
    def check(self, variant=None, version="4.6.4"):
        data, rows = openvpn_evidence.layout_holdout_capture()
        self.assertEqual(len(rows), 288)
        known = [
            91,
            95,
            107,
            111,
            115,
            119,
            123,
            127,
            155,
            159,
            171,
            175,
            179,
            183,
            187,
            191,
            219,
            223,
            235,
            239,
            243,
            247,
            251,
            255,
        ]

        known += [*range(129, 153), *range(161, 169), *range(193, 217), *range(225, 233)]
        self.assertEqual(len(known), 88)

        def select(cmd, *, input, env):
            self.assertEqual(input, data)
            expr = cmd[cmd.index("-Y") + 1]
            frames = known.copy() if expr == "_ws.malformed" else []
            if cmd[0] == "tshark":
                # Shorter/snapshot boundary cases are still not gated.
                if expr == "_ws.malformed":
                    frames.append(288)
            elif variant == "missing" and expr == "_ws.malformed":
                frames.remove(91)
            elif variant == "missing_plain" and expr == "_ws.malformed":
                frames.remove(129)
            elif variant == "extra" and expr == "_ws.malformed":
                frames.append(1)
            elif variant == "short" and expr == "_ws.short":
                frames.append(91)
            return b"".join(b"%d\n" % frame for frame in sorted(frames))

        with (
            patch.object(filters, "FAILURES", []) as failures,
            patch.object(filters, "our_env", return_value={"OXISHARK_COMPAT": version}),
            patch.object(filters.subprocess, "check_output", side_effect=select) as run,
            patch("builtins.print"),
        ):
            filters.openvpn_array_overrun()
            return failures, run.call_count

    def test_measured_complete_cases_only(self):
        self.assertEqual(self.check(), ([], 6))
        self.assertEqual(self.check(version="4.2.2"), ([], 0))

    def test_missed_and_extra_frames_fail_both_evaluators(self):
        for condition, message in (
            ("missing", "missing [91]"),
            ("missing_plain", "missing [129]"),
            ("extra", "extra [1]"),
            ("short", "extra [91]"),
        ):
            with self.subTest(condition=condition):
                failures, calls = self.check(variant=condition)
                self.assertEqual(calls, 6)
                self.assertEqual(len(failures), 2)
                self.assertTrue(all(message in failure for failure in failures))


class OpenVpnSnapshotBoundary(unittest.TestCase):
    def test_exact_measured_scope(self):
        cases = list(openvpn_evidence.snapshot_cases())
        self.assertEqual(
            [(name, count, len(scope), malformed) for name, _, count, scope, malformed in cases],
            [
                ("artificial", 80, 13, set()),
                ("control layout", 127, 47, {65, 76, 87}),
                ("layout selector", 104, 16, set()),
                ("layout holdout", 288, 16, set()),
            ],
        )
        for _, _, _, scope, malformed in cases:
            self.assertLessEqual(malformed, scope)

    def check(self, variant=None, version="4.6.4"):
        by_data = {
            data: (name, scope, malformed)
            for name, data, _, scope, malformed in openvpn_evidence.snapshot_cases()
        }

        def select(cmd, *, input, env):
            name, scope, malformed = by_data[input]
            expr = cmd[cmd.index("-Y") + 1]
            frames = set(malformed if expr == "_ws.malformed" else scope - malformed)
            if name == "control layout":
                if cmd[0] == "tshark" and variant == "reference" and expr == "_ws.malformed":
                    frames.remove(65)
                if cmd[0] != "tshark":
                    if variant == "missing" and expr == "_ws.malformed":
                        frames.remove(65)
                    elif variant == "wrong_class" and expr == "_ws.short":
                        frames.add(65)
                # This complete-wire case is outside the snapshot gate.
                frames.add(1)
            return b"".join(b"%d\n" % frame for frame in sorted(frames))

        with (
            patch.object(filters, "FAILURES", []) as failures,
            patch.object(filters, "our_env", return_value={"OXISHARK_COMPAT": version}),
            patch.object(filters.subprocess, "check_output", side_effect=select) as run,
            patch("builtins.print"),
        ):
            filters.openvpn_snapshot_boundary()
            return failures, run.call_count

    def test_exact_snapshot_gate(self):
        self.assertEqual(self.check(), ([], 24))
        self.assertEqual(self.check(version="4.2.2"), ([], 0))

    def test_snapshot_wrong_class_or_missing_frame_fails(self):
        for condition, message, nfail in (
            ("missing", "missing [65]", 2),
            ("wrong_class", "extra [65]", 2),
            ("reference", "missing [65]", 1),
        ):
            with self.subTest(condition=condition):
                failures, calls = self.check(variant=condition)
                self.assertEqual(calls, 24)
                self.assertEqual(len(failures), nfail)
                self.assertTrue(all(message in failure for failure in failures))


class OpenVpnShortCompleteBoundary(unittest.TestCase):
    def test_exact_measured_scope(self):
        cases = list(openvpn_evidence.short_complete_cases())
        self.assertEqual(
            [(name, count, len(scope), malformed) for name, _, count, scope, malformed in cases],
            [
                ("artificial", 80, 10, set(range(19, 38, 2))),
                ("control layout", 127, 14, set()),
                ("layout selector", 104, 16, {79, 81, 88, 90, 99, 103}),
                ("layout holdout", 288, 8, {273, 281}),
            ],
        )
        for _, _, _, scope, malformed in cases:
            self.assertLessEqual(malformed, scope)

    def check(self, variant=None, version="4.6.4"):
        by_data = {
            data: (name, scope, malformed)
            for name, data, _, scope, malformed in openvpn_evidence.short_complete_cases()
        }

        def select(cmd, *, input, env):
            name, scope, malformed = by_data[input]
            expr = cmd[cmd.index("-Y") + 1]
            frames = set(malformed if expr == "_ws.malformed" else ())
            if name == "layout holdout":
                if cmd[0] == "tshark" and variant == "reference" and expr == "_ws.malformed":
                    frames.remove(273)
                if cmd[0] != "tshark":
                    if variant == "missing" and expr == "_ws.malformed":
                        frames.remove(281)
                    elif variant == "wrong_class" and expr == "_ws.short":
                        frames.add(281)
                    elif variant == "extra" and expr == "_ws.malformed":
                        frames.add(275)
                # A full-length case is outside this gate.
                frames.add(91)
            return b"".join(b"%d\n" % frame for frame in sorted(frames))

        with (
            patch.object(filters, "FAILURES", []) as failures,
            patch.object(filters, "our_env", return_value={"OXISHARK_COMPAT": version}),
            patch.object(filters.subprocess, "check_output", side_effect=select) as run,
            patch("builtins.print"),
        ):
            filters.openvpn_short_complete_boundary()
            return failures, run.call_count

    def test_exact_short_complete_gate(self):
        self.assertEqual(self.check(), ([], 24))
        self.assertEqual(self.check(version="4.2.2"), ([], 0))

    def test_missing_false_positive_or_wrong_class_fails(self):
        for condition, message, nfail in (
            ("missing", "missing [281]", 2),
            ("wrong_class", "extra [281]", 2),
            ("extra", "extra [275]", 2),
            ("reference", "missing [273]", 1),
        ):
            with self.subTest(condition=condition):
                failures, calls = self.check(variant=condition)
                self.assertEqual(calls, 24)
                self.assertEqual(len(failures), nfail)
                self.assertTrue(all(message in failure for failure in failures))


class OpenVpnSessionBoundary(unittest.TestCase):
    def check(self, missing=False, version="4.6.4"):
        data, rows = openvpn_evidence.boundary_capture()

        def select(cmd, *, input, env):
            self.assertEqual(input, data)
            expr = cmd[cmd.index("-Y") + 1]
            frames = [
                n
                for n, (_, cap, wire) in enumerate(rows, 1)
                if (0 < cap == wire if expr == "_ws.malformed" else cap < wire)
            ]
            if missing and cmd[0] != "tshark" and expr == "_ws.short":
                frames.remove(2)
            return b"".join(b"%d\n" % n for n in frames)

        with (
            patch.object(filters, "FAILURES", []) as failures,
            patch.object(filters, "our_env", return_value={"OXISHARK_COMPAT": version}),
            patch.object(filters.subprocess, "check_output", side_effect=select) as run,
            patch("builtins.print"),
        ):
            filters.openvpn_session_boundary()
            return failures, run.call_count

    def test_measured_boundary_only(self):
        self.assertEqual(self.check(), ([], 6))

    def test_missing_initial_short_fails_both_evaluators(self):
        failures, calls = self.check(missing=True)
        self.assertEqual(calls, 6)
        self.assertEqual(len(failures), 2)
        self.assertTrue(all("missing [2]" in failure for failure in failures))

    def test_other_versions_are_not_claimed(self):
        self.assertEqual(self.check(version="4.2.2"), ([], 0))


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


class OpenVpnReferenceEvidence(unittest.TestCase):
    def test_boundary_capture_rows_match_wire_and_snapshot_lengths(self):
        data, rows = openvpn_evidence.boundary_capture()
        self.assertEqual(data[:4], b"\xd4\xc3\xb2\xa1")
        self.assertEqual([len(p) for p in openvpn_evidence.TEMPLATES], [76, 30])
        self.assertEqual(len(rows), len(set(rows)))
        offset = 24
        for i, (template, captured, reported) in enumerate(rows):
            with self.subTest(frame=i + 1):
                cap, wire = struct.unpack_from("<II", data, offset + 8)
                self.assertEqual((cap, wire), (62 + captured, 62 + reported))
                frame = data[offset + 16 : offset + 16 + cap]
                self.assertEqual(frame[12:14], b"\x86\xdd")
                self.assertEqual(struct.unpack_from(">H", frame, 18)[0], 8 + reported)
                self.assertEqual(
                    struct.unpack_from(">HHH", frame, 54), (30000 + i, 1194, 8 + reported)
                )
                payload = next(p for p in openvpn_evidence.TEMPLATES if p[0] == template)
                self.assertEqual(frame[62:], payload[:captured])
                offset += 16 + cap
        self.assertEqual(offset, len(data))
        self.assertIn((0x3F, 76, 76), rows)
        self.assertIn((0x83, 7, 30), rows)
        self.assertIn((0x83, 7, 7), rows)

    def test_selected_frame_validation(self):
        self.assertEqual(openvpn_evidence.selected_frames(b"", 3), set())
        self.assertEqual(openvpn_evidence.selected_frames(b"1\n3\n", 3), {1, 3})
        for raw in (b"1\n1\n", b"2\n1\n", b"0\n", b"4\n", b"abc\n"):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                openvpn_evidence.selected_frames(raw, 3)

    def test_original_queries_retain_context_and_bound_logged_bytes(self):
        data = b"the complete synthetic input"
        env = {"LC_ALL": "C", "TZ": "UTC", "OXISHARK_COMPAT": "4.6.4"}
        result = subprocess.CompletedProcess([], 0, b"x" * (openvpn_evidence.OUTPUT_LIMIT + 1), b"")
        with (
            patch.object(openvpn_evidence.subprocess, "run", return_value=result) as run,
            patch("builtins.print") as printed,
        ):
            openvpn_evidence.original_trees(data, env)
        self.assertEqual(run.call_count, 4)
        for call, frame, flags in zip(
            run.call_args_list,
            (155, 155, 178, 178),
            ("-V", "-z", "-V", "-z"),
            strict=True,
        ):
            cmd = call.args[0]
            self.assertEqual(cmd[:3], ["tshark", "-nr", "-"])
            self.assertIn(flags, cmd)
            self.assertIn(str(frame), " ".join(cmd))
            self.assertEqual(call.kwargs["input"], data)
            self.assertEqual(call.kwargs["env"], env)
            self.assertEqual(call.kwargs["timeout"], 15)
        lines = [call.args[0] for call in printed.call_args_list]
        self.assertEqual(sum("truncated=True" in line for line in lines), 4)
        self.assertFalse(any("x" * (openvpn_evidence.OUTPUT_LIMIT + 1) in line for line in lines))

    def test_matrix_keeps_each_selection_independent(self):
        env = {"OXISHARK_COMPAT": "4.6.4"}
        with (
            patch.object(
                openvpn_evidence, "reference_output", side_effect=[b"1\n2\n", b"2\n", b"3\n"]
            ) as command,
            patch("builtins.print") as printed,
        ):
            openvpn_evidence.boundary_evidence(env)
        self.assertEqual(command.call_count, 3)
        for call, expr in zip(
            command.call_args_list, ("openvpn", "_ws.malformed", "_ws.short"), strict=True
        ):
            self.assertEqual(call.args[2], ["-Y", expr, "-Tfields", "-eframe.number"])
        lines = [call.args[0] for call in printed.call_args_list]
        self.assertTrue(lines[2].endswith("1 0 0"))
        self.assertTrue(lines[3].endswith("1 1 0"))
        self.assertTrue(lines[4].endswith("0 0 1"))

    def test_unavailable_matrix_is_not_a_zero_selection(self):
        env = {"OXISHARK_COMPAT": "4.6.4"}
        for values in ((None,), (b"invalid",), (b"", None)):
            with (
                self.subTest(values=values),
                patch.object(openvpn_evidence, "reference_output", side_effect=values),
                patch("builtins.print") as printed,
            ):
                openvpn_evidence.boundary_evidence(env)
            self.assertFalse(any("artificial matrix:" in c.args[0] for c in printed.call_args_list))

    def test_control_layout_capture_preserves_case_bytes_and_lengths(self):
        data, rows = openvpn_evidence.control_layout_capture()
        self.assertEqual(len(rows), 127)
        self.assertEqual(len(set(rows)), len(rows))
        self.assertLess(len(data), 24 * 1024)
        self.assertEqual(data[:4], b"\xd4\xc3\xb2\xa1")
        original = openvpn_evidence.TEMPLATES[0]
        offset = 24
        whole = {}
        for i, (name, captured, reported) in enumerate(rows):
            with self.subTest(frame=i + 1, case=name):
                cap, wire = struct.unpack_from("<II", data, offset + 8)
                self.assertEqual((cap, wire), (62 + captured, 62 + reported))
                frame = data[offset + 16 : offset + 16 + cap]
                self.assertEqual(frame[12:14], b"\x86\xdd")
                self.assertEqual(struct.unpack_from(">H", frame, 18)[0], 8 + reported)
                self.assertEqual(
                    struct.unpack_from(">HHH", frame, 54), (31000 + i, 1194, 8 + reported)
                )
                count = int(name.split("=")[-1])
                if name.startswith("edge-"):
                    expected = bytearray(original)
                    expected[37] = count
                    if name.startswith("edge-byte9="):
                        expected[9] = int(name.split("=")[1].split("-")[0])
                else:
                    expected = bytearray(original[:9])
                    if name.startswith("auth-"):
                        expected.extend(bytes(range(20)) + b"\x00\x00\x00\x01\x65\x53\xf1\x00")
                    expected.append(count)
                    for n in range(1, count + 1):
                        expected.extend(n.to_bytes(4, "big"))
                    if count:
                        expected.extend(bytes(range(1, 9)))
                    expected.extend(b"\x00\x00\x00\x03")
                self.assertEqual(frame[62:], expected[:captured])
                self.assertIn(reported, (captured, len(expected)))
                whole[name] = len(expected)
                offset += cap + 16
        self.assertEqual(offset, len(data))
        self.assertEqual(len(whole), 27)
        for name, length in whole.items():
            self.assertIn((name, length, length), rows)
        self.assertIn(("edge-count37=60", 37, 76), rows)
        self.assertIn(("edge-count37=60", 37, 37), rows)
        self.assertIn(("edge-count37=255", 74, 76), rows)
        self.assertIn(("plain-shape-count=1", 26, 26), rows)
        self.assertIn(("auth-shape-count=1", 54, 54), rows)

    def test_layout_selector_capture_is_a_bounded_independent_mutation_matrix(self):
        data, rows = openvpn_evidence.layout_selector_capture()
        self.assertEqual(len(rows), 104)
        self.assertEqual(len(set(rows)), 104)
        self.assertLess(len(data), 20 * 1024)
        self.assertEqual(data[:4], b"\xd4\xc3\xb2\xa1")
        original = openvpn_evidence.TEMPLATES[0]
        offset = 24
        edge_parameters = set()
        length_parameters = set()
        plain_parameters = set()
        for i, (name, captured, reported) in enumerate(rows):
            with self.subTest(frame=i + 1, case=name):
                cap, wire = struct.unpack_from("<II", data, offset + 8)
                self.assertEqual((cap, wire), (62 + captured, 62 + reported))
                frame = data[offset + 16 : offset + 16 + cap]
                self.assertEqual(frame[12:14], b"\x86\xdd")
                self.assertEqual(struct.unpack_from(">H", frame, 18)[0], 8 + reported)
                self.assertEqual(
                    struct.unpack_from(">HHH", frame, 54), (32000 + i, 1194, 8 + reported)
                )
                parts = name.split("-")
                count9 = int(parts[1].split("=")[1])
                first_id = int(parts[2].split("=")[1], 16)
                if parts[0] in ("edge", "length"):
                    count37 = int(parts[3].split("=")[1])
                    expected = bytearray(original)
                    expected[9] = count9
                    expected[10:14] = first_id.to_bytes(4, "big")
                    expected[37] = count37
                    if parts[0] == "edge":
                        self.assertEqual((captured, reported, count37), (76, 76, 60))
                        edge_parameters.add((count9, first_id))
                    else:
                        self.assertEqual(count9, 1)
                        length_parameters.add((first_id, count37, captured, reported))
                        self.assertIn(reported, (captured, 76))
                else:
                    self.assertEqual(parts[0], "plain")
                    expected = bytearray(original[:9])
                    expected.append(count9)
                    expected.extend(first_id.to_bytes(4, "big"))
                    if count9 == 2:
                        expected.extend(b"\0\0\0\2")
                    expected.extend(bytes(range(1, 9)))
                    expected.extend(b"\0\0\0\3")
                    padded = len(parts) == 5
                    if padded:
                        expected.extend(bytes(76 - len(expected)))
                        expected[37] = 60
                    self.assertEqual(captured, len(expected))
                    self.assertEqual(reported, captured)
                    plain_parameters.add((count9, first_id, padded))
                self.assertEqual(frame[62:], expected[:captured])
                offset += cap + 16
        self.assertEqual(offset, len(data))
        self.assertEqual(
            edge_parameters,
            {
                (count, first_id)
                for count in (0, 1, 2, 10, 60, 255)
                for first_id in (
                    0,
                    1,
                    255,
                    256,
                    65535,
                    65536,
                    114700,
                    16777215,
                    16777216,
                    4294967295,
                )
            },
        )
        self.assertEqual(
            length_parameters,
            {
                (first_id, count37, cap, wire)
                for first_id in (1, 114700)
                for count37 in (0, 60)
                for cap in (14, 26, 37, 38, 76)
                for wire in (cap, 76)
            },
        )
        self.assertEqual(
            plain_parameters,
            {
                (count, first_id, padded)
                for count in (1, 2)
                for first_id in (1, 114700)
                for padded in (False, True)
            },
        )

    @staticmethod
    def layout_output(count):
        return b"".join(b"%d\t0102\t1\t2\t\t4\n" % frame for frame in range(1, count + 1))

    def test_layout_rows_require_all_ordered_cells(self):
        raw = self.layout_output(3)
        self.assertEqual(
            openvpn_evidence.layout_rows(raw, 3), [[b"0102", b"1", b"2", b"", b"4"]] * 3
        )
        for bad in (
            raw.replace(b"\n2\t", b"\n1\t", 1),
            raw.replace(b"1\t", b"2\t", 1),
            self.layout_output(2),
            self.layout_output(4),
            b"1\t\t\t\t\n",
            b"1\t" + b"a" * openvpn_evidence.OUTPUT_LIMIT + b"\t\t\t\t\n",
        ):
            with self.subTest(bad=bad[:100]), self.assertRaises(ValueError):
                openvpn_evidence.layout_rows(bad, 3 if len(bad.splitlines()) != 1 else 1)

    def test_layout_evidence_joins_explicit_field_and_exception_queries(self):
        data, cases = openvpn_evidence.control_layout_capture()
        env = {"OXISHARK_COMPAT": "4.6.4", "LC_ALL": "C", "TZ": "UTC"}
        with (
            patch.object(
                openvpn_evidence,
                "reference_output",
                side_effect=[self.layout_output(len(cases)), b"2\n", b"3\n"],
            ) as command,
            patch("builtins.print") as printed,
        ):
            openvpn_evidence.control_layout_evidence(env)
        self.assertEqual(command.call_count, 3)
        self.assertEqual(
            command.call_args_list[0].args[2],
            [
                "-Tfields",
                "-E",
                "occurrence=a",
                *[arg for field in openvpn_evidence.LAYOUT_FIELDS for arg in ("-e", field)],
            ],
        )
        self.assertEqual(
            command.call_args_list[1].args[2], ["-Y", "_ws.malformed", "-Tfields", "-eframe.number"]
        )
        self.assertEqual(
            command.call_args_list[2].args[2], ["-Y", "_ws.short", "-Tfields", "-eframe.number"]
        )
        for call in command.call_args_list:
            self.assertEqual(call.args[:2], (data, env))
        lines = [call.args[0] for call in printed.call_args_list]
        self.assertEqual(len(lines), 2 + len(cases))
        self.assertTrue(lines[2].endswith("0 0 b'0102' b'1' b'2' b'' b'4'"))
        self.assertTrue(lines[3].endswith("1 0 b'0102' b'1' b'2' b'' b'4'"))
        self.assertTrue(lines[4].endswith("0 1 b'0102' b'1' b'2' b'' b'4'"))

    def test_layout_unavailable_does_not_invent_reference_rows(self):
        env = {"OXISHARK_COMPAT": "4.6.4"}
        raw = self.layout_output(127)
        for values in ((None,), (b"invalid",), (raw, None), (raw, b"", None), (raw, b"128\n")):
            with (
                self.subTest(values=tuple(None if v is None else len(v) for v in values)),
                patch.object(openvpn_evidence, "reference_output", side_effect=values),
                patch("builtins.print") as printed,
            ):
                openvpn_evidence.control_layout_evidence(env)
            self.assertFalse(
                any("control layout matrix:" in c.args[0] for c in printed.call_args_list)
            )

    def test_selector_evidence_retains_independent_field_and_exception_cells(self):
        data, cases = openvpn_evidence.layout_selector_capture()
        env = {"OXISHARK_COMPAT": "4.6.4"}
        raw = self.layout_output(len(cases))
        # No HMAC, count 0 and no array are evidence, not missing rows.
        raw = raw.replace(b"1\t0102\t1\t2\t\t4\n", b"1\t\t0\t\t\t4\n", 1)
        for malformed, short in ((b"2\n", b"3\n"), (b"", None)):
            with (
                self.subTest(short=short),
                patch.object(
                    openvpn_evidence, "reference_output", side_effect=[raw, malformed, short]
                ) as command,
                patch("builtins.print") as printed,
            ):
                openvpn_evidence.layout_selector_evidence(env)
            self.assertEqual(command.call_count, 3)
            self.assertTrue(all(c.args[:2] == (data, env) for c in command.call_args_list))
            lines = [c.args[0] for c in printed.call_args_list]
            if short is None:
                self.assertFalse(any("layout selector matrix:" in line for line in lines))
            else:
                self.assertEqual(len(lines), 2 + len(cases))
                self.assertTrue(lines[2].endswith("0 0 b'' b'0' b'' b'' b'4'"))
                self.assertTrue(lines[3].endswith("1 0 b'0102' b'1' b'2' b'' b'4'"))
                self.assertTrue(lines[4].endswith("0 1 b'0102' b'1' b'2' b'' b'4'"))

    def test_first_id_patterns_cover_positions_magnitudes_and_tail(self):
        data, cases = openvpn_evidence.id_pattern_capture()
        self.assertEqual(len(cases), 295)
        self.assertEqual(len(set(cases)), len(cases))
        self.assertLess(len(data), 48 * 1024)
        self.assertEqual(data[:4], b"\xd4\xc3\xb2\xa1")
        masks = set()
        edge_ids = set()
        plain_ids = set()
        offset = 24
        original = openvpn_evidence.TEMPLATES[0]
        for i, (name, captured, reported) in enumerate(cases):
            with self.subTest(case=name):
                cap, wire = struct.unpack_from("<II", data, offset + 8)
                self.assertEqual((cap, wire, captured, reported), (138, 138, 76, 76))
                frame = data[offset + 16 : offset + 16 + cap]
                self.assertEqual(frame[12:14], b"\x86\xdd")
                self.assertEqual(struct.unpack_from(">H", frame, 18)[0], 84)
                self.assertEqual(struct.unpack_from(">HHH", frame, 54), (33000 + i, 1194, 84))
                tail, count, identity = name.split("-")
                count = int(count.split("=")[1])
                first_id = bytes.fromhex(identity.split("=")[1])
                expected = bytearray(original)
                expected[9] = count
                expected[10:14] = first_id
                expected[37] = 60
                if tail == "plain":
                    self.assertEqual(count, 1)
                    expected[14:26] = bytes.fromhex("010203040506070800000003")
                    expected[26:37] = bytes(11)
                    expected[38:] = bytes(38)
                    plain_ids.add(first_id)
                else:
                    self.assertEqual(tail, "edge")
                    edge_ids.add((count, first_id))
                    masks.add((count, tuple(byte != 0 for byte in first_id)))
                self.assertEqual(frame[62:], expected)
                offset += cap + 16
        self.assertEqual(offset, len(data))
        self.assertEqual(len(masks), 4 * 16)
        for count in (0, 1, 2, 60):
            for value in (1, 127, 128, 255):
                for mask in range(16):
                    identity = bytes(value if mask & (1 << i) else 0 for i in range(4))
                    self.assertIn((count, identity), edge_ids)
        self.assertEqual(len(plain_ids), 16)
        for identity in plain_ids:
            self.assertIn((1, identity), edge_ids)

    def test_id_pattern_comparison_reports_counterexamples_and_indeterminate_rows(self):
        # The candidate does not determine the observed fields. In particular,
        # the deliberately different third row must be a counterexample.
        cases = [
            ("edge-count9=0-id=ffffffff", 76, 76),
            ("edge-count9=1-id=01020300", 76, 76),
            ("plain-count9=1-id=01020300", 76, 76),
            ("edge-count9=2-id=00000001", 76, 76),
        ]
        rows = [
            [b"", b"0", b"", b"", b"0"],
            [b"abcd", b"60", b"1", b"", b""],
            [b"", b"1", b"1", b"1", b"3"],
            [b"", b"", b"", b"", b""],
        ]
        with patch("builtins.print") as printed:
            openvpn_evidence.compare_id_pattern(cases, rows)
        lines = [call.args[0] for call in printed.call_args_list]
        self.assertEqual(len(lines), 3)
        self.assertIn("counterexample frame 3", lines[0])
        self.assertIn("predicted_hmac=1 observed_hmac=0", lines[0])
        self.assertIn("indeterminate frame 4", lines[1])
        self.assertIn("2 matches, 1 counterexamples, 1 indeterminate of 4", lines[2])

    def test_id_pattern_summary_requires_complete_reference_queries(self):
        data, cases = openvpn_evidence.id_pattern_capture()
        raw = self.layout_output(len(cases))
        for short in (b"3\n", None):
            with (
                self.subTest(short=short),
                patch.object(
                    openvpn_evidence, "reference_output", side_effect=[raw, b"2\n", short]
                ) as command,
                patch.object(openvpn_evidence, "compare_id_pattern") as compare,
                patch("builtins.print"),
            ):
                openvpn_evidence.id_pattern_evidence({"OXISHARK_COMPAT": "4.6.4"})
            self.assertEqual(command.call_count, 3)
            self.assertTrue(all(call.args[0] == data for call in command.call_args_list))
            if short is None:
                compare.assert_not_called()
            else:
                compare.assert_called_once_with(
                    cases, openvpn_evidence.layout_rows(raw, len(cases))
                )

    def test_layout_holdout_has_independent_full_and_boundary_inputs(self):
        data, cases = openvpn_evidence.layout_holdout_capture()
        self.assertEqual(len(cases), 288)
        self.assertEqual(len(set(cases)), len(cases))
        self.assertLess(len(data), 48 * 1024)
        self.assertEqual(data[:4], b"\xd4\xc3\xb2\xa1")
        full = set()
        boundaries = {}
        offset = 24
        for i, (name, captured, reported) in enumerate(cases):
            cap, wire = struct.unpack_from("<II", data, offset + 8)
            self.assertEqual((cap, wire), (62 + captured, 62 + reported))
            frame = data[offset + 16 : offset + 16 + cap]
            self.assertEqual(frame[12:14], b"\x86\xdd")
            self.assertEqual(struct.unpack_from(">H", frame, 18)[0], reported + 8)
            self.assertEqual(struct.unpack_from(">HHH", frame, 54), (34000 + i, 1194, reported + 8))
            payload = frame[62:]
            self.assertEqual(payload[:9], bytes.fromhex("3da9f1276bde845310"))
            kind, count, identity, alternate = name.split("-")
            count = int(count.split("=")[1])
            first_id = bytes.fromhex(identity.split("=")[1])
            alternate = int(alternate.split("=")[1])
            self.assertEqual(payload[9:14], bytes([count]) + first_id)
            if captured >= 38:
                self.assertEqual(payload[37], alternate)
            if kind == "full":
                self.assertEqual(captured, reported)
                full.add((count, first_id, alternate, reported))
            else:
                self.assertEqual(kind, "boundary")
                boundaries.setdefault((name, captured), {})[reported] = payload
            offset += cap + 16
        self.assertEqual(offset, len(data))
        self.assertEqual(len(full), 256)
        for count in (0, 3, 128, 254):
            for mask in range(8):
                for last in (0, 0x5A):
                    first_id = bytes(
                        value if mask & (1 << i) else 0
                        for i, value in enumerate((0x23, 0xB6, 0x49))
                    ) + bytes([last])
                    for alternate in (0, 7):
                        for length in (43, 83):
                            self.assertIn((count, first_id, alternate, length), full)
        self.assertEqual(len(boundaries), 16)
        for (_, captured), pair in boundaries.items():
            self.assertEqual(set(pair), {captured, 83})
            self.assertEqual(pair[captured], pair[83])

    def test_layout_holdout_scores_only_complete_count_verified_rows(self):
        cases = [
            ("full-count9=3-id=23004900-count37=7", 43, 43),
            ("full-count9=3-id=2300495a-count37=0", 83, 83),
            ("full-count9=3-id=0000495a-count37=7", 43, 43),
            ("full-count9=0-id=2300495a-count37=7", 43, 43),
            ("full-count9=3-id=2300495a-count37=7", 43, 43),
            ("boundary-count9=3-id=2300495a-count37=7", 14, 83),
        ]
        rows = [
            [b"hmac", b"7", b"", b"", b""],
            [b"hmac", b"0", b"", b"", b""],
            [b"hmac", b"7", b"", b"", b""],
            [b"", b"0", b"", b"", b""],
            [b"hmac", b"3", b"", b"", b""],
            [b"", b"", b"", b"", b""],
        ]
        with patch("builtins.print") as printed:
            openvpn_evidence.compare_layout_holdout(cases, rows)
        lines = [call.args[0] for call in printed.call_args_list]
        self.assertEqual(len(lines), 3)
        self.assertIn("counterexample frame 3", lines[0])
        self.assertIn("indeterminate frame 5", lines[1])
        self.assertIn("3 matches, 1 counterexamples, 1 indeterminate of 5", lines[2])
        self.assertIn("1 boundary rows excluded", lines[2])

    def test_layout_holdout_requires_complete_reference_queries(self):
        data, cases = openvpn_evidence.layout_holdout_capture()
        raw = self.layout_output(len(cases))
        for short in (b"3\n", None):
            with (
                self.subTest(short=short),
                patch.object(
                    openvpn_evidence, "reference_output", side_effect=[raw, b"2\n", short]
                ) as command,
                patch.object(openvpn_evidence, "compare_layout_holdout") as compare,
                patch("builtins.print"),
            ):
                openvpn_evidence.layout_holdout_evidence({"OXISHARK_COMPAT": "4.6.4"})
            self.assertEqual(command.call_count, 3)
            self.assertTrue(all(call.args[0] == data for call in command.call_args_list))
            if short is None:
                compare.assert_not_called()
            else:
                compare.assert_called_once_with(
                    cases, openvpn_evidence.layout_rows(raw, len(cases))
                )
