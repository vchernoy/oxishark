"""Offline compatibility report checks. No native tools or captures required."""

import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from matrix import (
    REFUSED,
    SEP,
    Release,
    compare_fields,
    compare_json,
    compare_protocols,
    inputs,
    protocol_totals,
)
from matrix_page import LOSSY, coverage_notice, render, warning_section


class Measurement(unittest.TestCase):
    def test_required_corpus_directories(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tracked = root / "corpus" / "synthetic" / "one.pcap"
            generated = root / "corpus" / "generated" / "two.pcapng"
            for path in (tracked, generated):
                path.parent.mkdir(parents=True)
                path.touch()
            with (
                patch("matrix.ROOT", root),
                patch("matrix.metrics.tracked", return_value=[tracked]),
            ):
                self.assertEqual(inputs(["synthetic", "generated"]), [tracked, generated])
                for names in (["missing", "synthetic"], ["synthetic", "missing"]):
                    with (
                        self.subTest(names=names),
                        self.assertRaisesRegex(SystemExit, "corpus/missing is empty"),
                    ):
                        inputs(names)

    def release(self, ref_code, got_code, output):
        release = Release.__new__(Release)
        release.name = "4.6.4"
        release.env = {}
        release.fields = ["frame.number"]
        release.version = Mock()
        release.version.run.return_value = (ref_code, output, b"reference diagnostic")
        release.failures = []
        got = SimpleNamespace(returncode=got_code, stdout=output, stderr=b"candidate diagnostic")
        return release, got

    def test_equal_nonzero_reads_are_never_counted(self):
        for ref_code, got_code in ((2, 2), (0, 2), (2, 0)):
            for output in (b"", b"1\n"):
                with self.subTest(ref_code=ref_code, got_code=got_code, output=output):
                    release, got = self.release(ref_code, got_code, output)
                    with patch("matrix.subprocess.run", return_value=got):
                        result = release.each(
                            map_pool(),
                            lambda r, p: compare_fields(r, p, []),
                            [Path(__file__)],
                        )
                    self.assertEqual(result, [])
                    self.assertEqual(len(release.failures), 1)
                    self.assertIn("reference diagnostic", release.failures[0])
                    self.assertIn("candidate diagnostic", release.failures[0])

    def test_successful_equal_field_output_still_counts(self):
        for output, rows in ((b"", 0), (b"1\n", 1)):
            release, got = self.release(0, 0, output)
            with patch("matrix.subprocess.run", return_value=got):
                result = compare_fields(release, Path(__file__), [])
            self.assertEqual((result["rows"], result["same"]), (rows, rows))

    def test_nonzero_valid_json_and_ek_are_excluded(self):
        for fmt, output in (
            ("json", b'[{"_source":{"layers":{"frame.number":["1"]}}}]'),
            ("ek", b'{}\n{"layers":{"frame_number":["1"]}}\n'),
        ):
            with self.subTest(fmt=fmt):
                release, got = self.release(2, 2, output)
                with patch("matrix.subprocess.run", return_value=got):
                    result = release.each(
                        map_pool(),
                        lambda r, p, f=fmt: compare_json(r, p, f),
                        [Path(__file__)],
                    )
                self.assertEqual(result, [])
                self.assertEqual(len(release.failures), 1)

    def test_partial_measurement_is_visible(self):
        self.assertEqual(coverage_notice({"4.2.2": {"failures": []}}), "")
        notice = coverage_notice({"4.2.2": {"failures": ["a", "b"]}, "4.6.4": {"failures": ["c"]}})
        self.assertIn("Partial measurement", notice)
        self.assertIn("tshark 4.2.2: 2; tshark 4.6.4: 1", notice)
        self.assertIn("excluded", notice)

    def test_render_places_partial_notice_before_ratios(self):
        counts = {
            "files": 1,
            "rows": 1,
            "seen": {"frame.number": 1},
            "cells": {"frame.number": 1},
            "wrong": {},
        }
        packets = {"exact": 1, "files": 1, "packets": 1, "same": 1, "present": {}, "wrong": {}}
        release = {
            "fields": {"Default preferences": counts},
            "reassembly": {LOSSY: counts},
            "json": {"json": packets, "ek": packets},
            "protocols": {
                "frames": 1,
                "either": {},
                "wrong": {},
                "seen": {},
                "others": {},
                "refused": {},
            },
            "filters": {},
            "unregistered": [],
            "failures": ["synthetic/bad.pcap: both commands exited unsuccessfully"],
        }
        data = {
            "releases": {"4.6.4": release},
            "revision": "a" * 40,
            "inputs": {"files": 2, "sha256": "b" * 64},
            "registry": ["frame.number"],
            "unfiltered": [],
            "filter_expressions": 0,
            "protocols": [],
            "date": "2026-12-30",
        }
        page = render(data)
        self.assertLess(page.index("**Partial measurement.**"), page.index("## Parsing"))
        self.assertLess(page.index("**Partial measurement.**"), page.index("100%"))
        self.assertIn("capture not compared: synthetic/bad.pcap", page)
        release["failures"] = []
        self.assertNotIn("**Partial measurement.**", render(data))


def map_pool():
    return SimpleNamespace(map=map)


class Warnings(unittest.TestCase):
    def compare(self, short=b"2\n3\n", malformed=b"1\n", status=0, marker="yes"):
        # The short count agrees, but not the frames. Frame 2 has both reference
        # markers, one of them visible only as a field, not in the chain.
        rows = [
            ("eth:ip:udp:dns:_ws.short", marker, "", ""),
            ("eth:ip:tcp:data:_ws.malformed", marker, "yes", "yes"),
            ("eth:ipv6:tcp", "", "", "yes"),
        ]
        out = "".join(SEP.join(row) + "\n" for row in rows).encode()
        release = Mock(protocols=["_ws.short", "_ws.malformed", "tcp"], env={})
        release.version.run.return_value = (0, out, b"")
        results = [
            SimpleNamespace(stdout=short, returncode=status),
            SimpleNamespace(stdout=malformed, returncode=0),
            SimpleNamespace(stdout=b"2\n3\n", returncode=0),
        ]
        with (
            patch("matrix.registry", return_value=["tcp", "udp", "dns"]) as registry,
            patch("matrix.subprocess.run", side_effect=results),
        ):
            result = compare_protocols(release, Path(__file__))
        registry.assert_called_once_with("P")
        return result

    def test_equal_counts_different_frames_and_multiple_captures(self):
        part = self.compare()
        counts = json.loads(json.dumps(protocol_totals([part, part])))
        self.assertEqual(counts["frames"], 6)
        self.assertEqual(counts["wrong"], {"_ws.short": 4, "_ws.malformed": 4})
        self.assertEqual(counts["either"], {"_ws.short": 6, "_ws.malformed": 4, "tcp": 4})
        self.assertEqual(
            counts["warnings"],
            {
                "_ws.short": {"dns": {"missed": 2}, "tcp": {"both": 2, "extra": 2}},
                "_ws.malformed": {"dns": {"extra": 2}, "tcp": {"missed": 2}},
            },
        )
        page = warning_section({"4.6.4": {"protocols": counts}})
        self.assertIn("| 4.6.4 | `_ws.short` | `tcp` | 2 | 0 | 2 |", page)
        self.assertIn("| 4.6.4 | `_ws.malformed` | `tcp` | 0 | 2 | 0 |", page)

    def test_no_reference_row_does_not_borrow_another_protocol(self):
        counts = protocol_totals([self.compare(short=b"1\n2\n4\n")])
        self.assertEqual(counts["warnings"]["_ws.short"]["no reference row"], {"extra": 1})

    def test_old_reports_and_refused_filters_are_not_zeroes(self):
        old = {"4.2.2": {"protocols": {}}}
        self.assertEqual(warning_section(old), "")
        partial = protocol_totals([self.compare(short=b"", status=REFUSED)])
        agreed = protocol_totals([self.compare(short=b"1\n2\n", malformed=b"2\n")])
        page = warning_section(
            old | {"4.4.7": {"protocols": partial}, "4.6.4": {"protocols": agreed}}
        )
        self.assertIn("4.2.2: no breakdown", page)
        self.assertIn("4.4.7: `_ws.short` refused", page)
        self.assertNotIn("| 4.4.7 | `_ws.short`", page)
        self.assertIn("| 4.6.4 | `_ws.short` | All | 2 | 0 | 0 |", page)

    def test_missing_data_and_empty_selection(self):
        empty = protocol_totals([])
        rows = self.compare(short=b"", marker="")
        page = warning_section(
            {
                "4.2.2": {"protocols": empty},
                "4.6.4": {"protocols": protocol_totals([rows])},
            }
        )
        self.assertIn("4.2.2: `_ws.short` not measured", page)
        self.assertIn("4.6.4: `_ws.short` had no examples", page)
