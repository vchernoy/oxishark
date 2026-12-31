"""Offline compatibility report checks. No native tools or captures required."""

import hashlib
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
    fingerprint,
    inputs,
    layers,
    main,
    protocol_totals,
)
from matrix_page import LOSSY, coverage_notice, render, warning_section


class CorpusIdentity(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.synthetic = self.capture("synthetic/one.pcap", b"a")
        self.loopback = self.capture("loopback/two.pcap", b"bc")
        self.generated = self.capture("generated/three.pcapng", b"d")
        self.paths = [self.synthetic, self.loopback, self.generated]
        for name, value in (
            ("matrix.ROOT", self.root),
            ("matrix.filters.ROOT", self.root),
            ("matrix.metrics.tracked", self.paths[:2]),
            ("matrix.ALL_INPUTS", ["synthetic", "loopback", "generated"]),
        ):
            fixture = (
                patch(name, return_value=value) if name.endswith(".tracked") else patch(name, value)
            )
            fixture.start()
            self.addCleanup(fixture.stop)
        self.manifest = self.root / "manifest.json"
        self.report = self.root / "matrix.json"
        self.page = self.root / "compatibility.md"
        self.write_manifest()

    def capture(self, name, data):
        path = self.root / "corpus" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def write_manifest(self):
        self.hashes = {
            p.relative_to(self.root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in self.paths
        }
        self.manifest.write_text(
            json.dumps({"schema": 1, "count": len(self.hashes), "sha256": self.hashes})
        )

    def test_manifest_binds_names_and_hashes(self):
        result = fingerprint(self.manifest)
        self.assertEqual(result["files"], 3)
        self.assertEqual(
            result["manifest_sha256"], hashlib.sha256(self.manifest.read_bytes()).hexdigest()
        )
        self.assertEqual(
            result["paths_sha256"],
            hashlib.sha256(
                json.dumps(self.hashes, sort_keys=True, separators=(",", ":")).encode()
            ).hexdigest(),
        )
        self.synthetic.write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "changed=.*synthetic/one.pcap"):
            fingerprint(self.manifest)
        self.synthetic.write_bytes(b"a")
        self.generated.rename(self.generated.with_name("renamed.pcapng"))
        with self.assertRaisesRegex(ValueError, "missing=.*three.pcapng.*extra=.*renamed.pcapng"):
            fingerprint(self.manifest)

    def test_same_concatenated_bytes_different_paths(self):
        old = fingerprint()
        # Ordered files are generated, loopback and synthetic. Move a byte
        # across the latter two boundaries, preserving the old concatenated digest.
        self.loopback.write_bytes(b"b")
        self.synthetic.write_bytes(b"ca")
        new = fingerprint()
        self.assertEqual(old["sha256"], new["sha256"])
        self.assertNotEqual(old["paths_sha256"], new["paths_sha256"])

    def test_untracked_filter_capture_is_rejected(self):
        self.capture("synthetic/local.pcap", b"untracked")
        with self.assertRaisesRegex(ValueError, "Filter inputs outside.*synthetic/local.pcap"):
            fingerprint(self.manifest)

    def test_invalid_manifest(self):
        for data in (
            [],
            {"schema": 0, "count": 3, "sha256": self.hashes},
            {"schema": 1, "count": 2, "sha256": self.hashes},
            {"schema": 1, "count": 0, "sha256": []},
        ):
            with self.subTest(data=data):
                self.manifest.write_text(json.dumps(data))
                with self.assertRaisesRegex(ValueError, "Invalid matrix corpus manifest"):
                    fingerprint(self.manifest)

    def measure(self, action):
        args = [
            "matrix.py",
            "--corpus-manifest",
            str(self.manifest),
            "--json",
            str(self.report),
            "--md",
            str(self.page),
        ]
        with (
            patch("sys.argv", args),
            patch("matrix.discover", return_value={"4.6.4": Mock()}),
            patch("matrix.subprocess.check_output", side_effect=[b"", "a" * 40]),
            patch("matrix.registry", return_value=[]),
            patch("matrix.Release"),
            patch("matrix.make_shim"),
            patch("matrix.measure", side_effect=action),
            patch("matrix.render", return_value="report"),
        ):
            main()

    def test_changed_input_before_measurement_never_runs_reference(self):
        self.synthetic.write_bytes(b"changed")
        action = Mock()
        with self.assertRaisesRegex(SystemExit, "Cannot identify matrix corpus.*changed="):
            self.measure(action)
        action.assert_not_called()
        self.assertFalse(self.report.exists())
        self.assertFalse(self.page.exists())

    def test_changed_input_during_measurement_does_not_publish(self):
        def change(*_):
            self.synthetic.write_bytes(b"changed")
            return {}

        with self.assertRaisesRegex(SystemExit, "Cannot identify matrix corpus.*changed="):
            self.measure(change)
        self.assertFalse(self.report.exists())
        self.assertFalse(self.page.exists())

    def test_changed_manifest_during_measurement_does_not_publish(self):
        def change(*_):
            self.manifest.write_text(self.manifest.read_text() + "\n")
            return {}

        with self.assertRaisesRegex(SystemExit, "Matrix inputs changed during measurement"):
            self.measure(change)
        self.assertFalse(self.report.exists())
        self.assertFalse(self.page.exists())

    def test_successful_run_records_identity(self):
        expected = fingerprint(self.manifest)
        self.measure(lambda *_: {})
        self.assertEqual(json.loads(self.report.read_text())["inputs"], expected)
        self.assertEqual(self.page.read_text(), "report")

    def test_combine_legacy_or_identical_manifest_results_only(self):
        first = self.root / "first.json"
        second = self.root / "second.json"
        args = ["matrix.py", "--from-json", str(first), str(second), "--md", str(self.page)]

        def record(path, identity, ver):
            path.write_text(
                json.dumps({"inputs": identity, "revision": "a" * 40, "releases": {ver: {}}})
            )

        exact = fingerprint(self.manifest)
        legacy = {key: exact[key] for key in ("files", "sha256")}
        for identity in (legacy, exact):
            with self.subTest(identity=identity):
                record(first, identity, "4.2.2")
                record(second, identity, "4.6.4")
                with patch("sys.argv", args), patch("matrix.render", return_value="page") as render:
                    main()
                self.assertEqual(set(render.call_args.args[0]["releases"]), {"4.2.2", "4.6.4"})

        record(first, exact, "4.2.2")
        record(second, exact | {"manifest_sha256": "e" * 64}, "4.6.4")
        with patch("sys.argv", args), self.assertRaisesRegex(SystemExit, "other inputs"):
            main()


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

    def test_text_that_is_no_utf8_is_compared(self):
        # tshark 4.0 writes the bytes of a certificate's name as they are.
        raw, escaped = b'{"layers":{"x":["\xf4"]}}', b'{"layers":{"x":["\\ufffd"]}}'
        for fmt, wrap in (("json", b'[{"_source":%s}]'), ("ek", b"{}\n%s\n")):
            reference = layers(fmt, wrap % raw)
            self.assertEqual(reference, layers(fmt, wrap % raw))
            self.assertNotEqual(reference, layers(fmt, wrap % escaped))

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
            "computed_expressions": 0,
            "protocols": [],
            "date": "2026-12-30",
        }
        page = render(data)
        self.assertLess(page.index("**Partial measurement.**"), page.index("## Parsing"))
        self.assertLess(page.index("**Partial measurement.**"), page.index("100%"))
        self.assertIn("capture not compared: synthetic/bad.pcap", page)
        release["failures"] = []
        self.assertNotIn("**Partial measurement.**", render(data))
        self.assertNotIn("manifest SHA-256", render(data))
        data["inputs"].update(paths_sha256="c" * 64, manifest_sha256="d" * 64)
        page = render(data)
        self.assertIn("canonical path-to-hash map: `" + "c" * 64, page)
        self.assertIn("Prepared corpus manifest SHA-256: `" + "d" * 64, page)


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
