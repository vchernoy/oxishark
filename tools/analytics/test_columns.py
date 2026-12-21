"""Compare the Python and file readers with raw CLI cells on a small capture."""

import io
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

import pyarrow as pa
import pyarrow.parquet as pq
from columns import batches, read_batches
from export import export

ROOT = Path(__file__).resolve().parents[2]
CLI = os.getenv("OXISHARK", ROOT / "target/release/oxishark")
CAPTURE = ROOT / "web/examples/varied.pcap"
FIELDS = ["frame.number", "ip.src", "ip.dst", "udp.srcport", "dns.qry.name"]


class Columns(unittest.TestCase):
    def test_csv_escapes(self):
        data = io.StringIO('"a""b\t\nc\\\\d"\t\n')
        self.assertEqual(
            list(read_batches(data, ["a", "b"], 1)), [{"a": ['a"b\t\nc\\d'], "b": [""]}]
        )

    def test_one_field(self):
        source = io.StringIO('\n"one"\n\n\n')
        self.assertEqual(
            list(read_batches(source, ["a"], 2)), [{"a": ["", "one"]}, {"a": ["", ""]}]
        )
        with self.assertRaises(ValueError):
            list(read_batches(io.StringIO("\n"), ["a", "b"], 1))
        self.check_rows(["dns.qry.name"])

    def test_rows(self):
        self.check_rows(FIELDS)

    def check_rows(self, fields):
        reference = subprocess.check_output(
            [CLI, "-n", "-r", CAPTURE, "-T", "fields", *[a for f in fields for a in ("-e", f)]],
            env=dict(os.environ, OXISHARK_COMPAT="4.6.10"),
            text=True,
        )
        expected = [
            dict(zip(fields, row.split("\t"), strict=True)) for row in reference.splitlines()
        ]
        with batches(CAPTURE, fields, size=17, cli=CLI) as source:
            actual = [row for batch in source for row in pa.table(batch).to_pylist()]
        self.assertEqual(actual, expected)
        with tempfile.TemporaryDirectory() as tmp:
            for suffix, reader in [(".arrow", pa.ipc.open_stream), (".parquet", pq.ParquetFile)]:
                path = Path(tmp) / ("rows" + suffix)
                export(CAPTURE, fields, path, cli=CLI, size=17)
                with reader(str(path)) as stream:
                    result = stream.read_all() if suffix == ".arrow" else stream.read()
                    self.assertEqual(result.to_pylist(), expected)
                with self.assertRaises(FileExistsError):
                    export(CAPTURE, fields, path, cli=CLI)

    def test_failed_child(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.arrow"
            with self.assertRaises(subprocess.CalledProcessError):
                export(CAPTURE, ["invalid.name"], path, cli=CLI)
            self.assertFalse(path.exists())


if __name__ == "__main__":
    unittest.main()
