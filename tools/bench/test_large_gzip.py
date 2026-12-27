"""Regression tests for exact comparison/fixture semantics (no native binaries required)."""

import gzip
import struct
import tempfile
import unittest
from pathlib import Path

import large_gzip as bench


class LargeGzipTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def compare(self, a, b, count=2, fields=None):
        actual = self.root / "actual.tsv"
        reference = self.root / "reference.tsv"
        actual.write_bytes(a)
        reference.write_bytes(b)
        return bench.check_rows(
            actual, reference, count, fields or [*bench.BASE_FIELDS, "tcp.stream"]
        )

    def test_legitimate_blank(self):
        rows = b"1\t1514\t17\t\n2\t1514\t6\t0\n"
        result = self.compare(rows, rows)
        self.assertTrue(result["exact_expected_rows"])
        stream = result["fields"]["tcp.stream"]
        self.assertEqual(stream["expected_blank"], 1)
        self.assertEqual(stream["both_blank"], 1)
        self.assertEqual(stream["matched_populated"], 1)

    def test_identical_but_wrong(self):
        rows = b"1\t1514\t17\t\n2\t1514\t6\t1\n"
        result = self.compare(rows, rows)
        self.assertFalse(result["exact_expected_rows"])
        self.assertEqual(result["fields"]["tcp.stream"]["mismatched"], 1)

    def test_missing_extra_and_unexpected_blank(self):
        good = b"1\t1514\t17\t\n2\t1514\t6\t0\n"
        for bad in (
            b"",
            b"1\t1514\t17\t\n",
            good + b"3\t1514\t17\t\n",
            b"1\t1514\t17\t0\n2\t1514\t6\t0\n",
            b"1\t1514\t17\t\n2\t1514\t6\t\n",
            b"1\t1514\t17\t\n2\t1514\t6\t0",
        ):
            with self.subTest(bad=bad):
                self.assertFalse(self.compare(bad, good)["exact_expected_rows"])

    def test_fixtures_and_regular_checksums(self):
        for size, count in (("smoke", 64), ("regular-smoke", 652), ("clipped-smoke", 652)):
            path = self.root / f"{size}.pcap.gz"
            result = bench.generate(path, size)
            self.assertEqual(result["packets"], count)
            self.assertEqual(result["decoded_sha256"], bench.KNOWN_HASHES[size])
            with gzip.open(path, "rb") as f:
                self.assertEqual(f.read(24), bench.PCAP_HEADER)
                for i in range(count):
                    _, _, caplen, wirelen = struct.unpack("<IIII", f.read(16))
                    self.assertEqual(caplen, wirelen)
                    frame = f.read(caplen)
                    self.assertEqual(bench.checksum(frame[14:34]), 0)
                    if i % 2:
                        seg = frame[34:]
                        pseudo = frame[26:34] + struct.pack("!BBH", 0, 6, len(seg))
                        self.assertEqual(bench.checksum(pseudo + seg), 0)
                        seq = struct.unpack("!I", seg[4:8])[0]
                        expected = 10000 + (i // 128) * 1460 if size == "regular-smoke" else 10000
                        self.assertEqual(seq, expected)
                self.assertEqual(f.read(), b"")

    def summary(self, modern=True, clipped=False):
        data = {
            "schema_version": "1",
            "capture": {"frames": 652, "wire_bytes": 987128, "captured_bytes": 987128},
            "flow_evictions": 0,
            "omitted_tcp_frames": 0,
            "omitted_udp_datagrams": 0,
            "event_count": 262 if clipped else 0,
            "events": [{}] * 100 if clipped else [],
            "truncated": clipped,
        }
        if modern:
            data["lost_state"] = dict.fromkeys(bench.LOST_COUNTERS, 0)
        return data

    def test_legacy_and_modern_expected_event_clipping(self):
        for modern in (True, False):
            for clipped in (True, False):
                with self.subTest(modern=modern, clipped=clipped):
                    report, errors = bench.validate_summary(
                        self.summary(modern, clipped), 652, modern
                    )
                    self.assertEqual(errors, [])
                    self.assertEqual(report["clipped_events"], 162 if clipped else 0)
                    self.assertEqual(report["displayed_events"], 100 if clipped else 0)
                    self.assertTrue(report["input_totals_match_fixture"])
                    self.assertEqual(report["lost_state"]["tcp_conversations"], 0)
                    self.assertEqual(
                        report["lost_state"]["udp_conversations"], 0 if modern else None
                    )
                    self.assertEqual(
                        report["lost_state_availability"], "full" if modern else "legacy_tcp_only"
                    )
                    self.assertEqual(
                        report["lost_state_unavailable"],
                        [] if modern else list(bench.LOST_COUNTERS[1:]),
                    )
        _, errors = bench.validate_summary(self.summary(False), 652, True)
        self.assertTrue(errors, "modern weekly path must not accept legacy omission")

    def test_modern_missing_and_nonzero_state_counters(self):
        for key in bench.LOST_COUNTERS:
            for missing in (True, False):
                data = self.summary(clipped=True)
                if missing:
                    del data["lost_state"][key]
                else:
                    data["lost_state"][key] = 1
                with self.subTest(key=key, missing=missing):
                    report, errors = bench.validate_summary(data, 652, True)
                    self.assertTrue(errors)
                    self.assertEqual(report["lost_state"][key], None if missing else 1)
        for bad in (None, False, 0, [], {"tcp_conversations": 0}):
            data = self.summary()
            data["lost_state"] = bad
            # Even old-release mode rejects a present but malformed modern object.
            self.assertTrue(bench.validate_summary(data, 652, False)[1])
        for value in (False, -1, 0.0, "0"):
            data = self.summary()
            data["lost_state"]["pending_dns"] = value
            self.assertTrue(bench.validate_summary(data, 652, True)[1])
        data = self.summary()
        data["lost_state"]["future_counter"] = 1
        report, errors = bench.validate_summary(data, 652, True)
        self.assertEqual(report["lost_state"]["future_counter"], 1)
        self.assertTrue(errors)

    def test_omissions_input_totals_and_truncation_flag_fail_closed(self):
        for key in ("flow_evictions", "omitted_tcp_frames", "omitted_udp_datagrams"):
            for value in (None, 1, False):
                data = self.summary(clipped=True)
                data[key] = value
                self.assertTrue(bench.validate_summary(data, 652, True)[1])
        for key in ("frames", "wire_bytes", "captured_bytes"):
            data = self.summary(clipped=True)
            data["capture"][key] -= 1
            report, errors = bench.validate_summary(data, 652, True)
            self.assertFalse(report["input_totals_match_fixture"])
            self.assertTrue(errors)
        for mutation in (
            {"event_count": 99},
            {"event_count": None},
            {"events": None},
            {"truncated": False},
            {"truncated": "true"},
        ):
            data = self.summary(clipped=True)
            data.update(mutation)
            self.assertTrue(bench.validate_summary(data, 652, True)[1])
        data = self.summary()
        data["truncated"] = True
        self.assertTrue(bench.validate_summary(data, 652, True)[1], "unexplained flag")

    def test_reference_owner_counts(self):
        ref = {"a": "p", "b": "p", "c": "p", "x": "q"}
        oxi = {"a": "different", "b": "p", "new": "p"}
        rows = bench.coverage(oxi, ref, ["a"])
        self.assertEqual(rows["p"]["registered"], 3)
        self.assertEqual(rows["p"]["declared_supported"], 2)
        self.assertEqual(rows["p"]["selected"], ["a"])
        self.assertEqual(rows["p"]["supported_not_selected"], 1)
        self.assertEqual(rows["q"]["registered_unsupported"], 1)


if __name__ == "__main__":
    unittest.main()
