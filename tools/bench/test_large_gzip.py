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
        for size, count in (("smoke", 64), ("regular-smoke", 652)):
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
