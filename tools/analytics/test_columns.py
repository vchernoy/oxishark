"""Compare the Python and file readers with raw CLI cells on a small capture."""

import io
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import pyarrow as pa
import pyarrow.parquet as pq
from columns import (
    arrow_schema,
    batches,
    read_batches,
    read_record_batches,
    record_batches,
)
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
        with record_batches(CAPTURE, fields, size=17, cli=CLI) as source:
            actual = [row for batch in source for row in batch.to_pylist()]
        self.assertEqual(actual, expected)
        with tempfile.TemporaryDirectory() as tmp:
            for suffix, reader in [(".arrow", pa.ipc.open_stream), (".parquet", pq.ParquetFile)]:
                for arrow_reader in (False, True):
                    path = Path(tmp) / (f"rows-{arrow_reader}" + suffix)
                    export(CAPTURE, fields, path, cli=CLI, size=17, arrow_reader=arrow_reader)
                    with reader(str(path)) as stream:
                        result = stream.read_all() if suffix == ".arrow" else stream.read()
                        self.assertEqual(result.to_pylist(), expected)
                    with self.assertRaises(FileExistsError):
                        export(CAPTURE, fields, path, cli=CLI, arrow_reader=arrow_reader)
                    self.assertTrue(path.exists())

    def test_failed_child(self):
        with tempfile.TemporaryDirectory() as tmp:
            for arrow_reader in (False, True):
                path = Path(tmp) / "bad.arrow"
                with self.assertRaises(subprocess.CalledProcessError):
                    export(CAPTURE, ["invalid.name"], path, cli=CLI, arrow_reader=arrow_reader)
                self.assertFalse(path.exists())

    def test_typed_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            for suffix, reader in [(".arrow", pa.ipc.open_stream), (".parquet", pq.ParquetFile)]:
                path = Path(tmp) / ("typed" + suffix)
                types = {"frame.number": "uint64", "udp.srcport": "uint16"}
                export(CAPTURE, FIELDS, path, cli=CLI, arrow_reader=True, types=types, size=17)
                with reader(str(path)) as stream:
                    result = stream.read_all() if suffix == ".arrow" else stream.read()
                self.assertEqual(result.schema, arrow_schema(FIELDS, types))
                with batches(CAPTURE, FIELDS, cli=CLI) as source:
                    expected = [row for batch in source for row in pa.table(batch).to_pylist()]
                for row in expected:
                    row["frame.number"] = int(row["frame.number"])
                    row["udp.srcport"] = int(row["udp.srcport"]) if row["udp.srcport"] else None
                self.assertEqual(result.to_pylist(), expected)


class ArrowBatches(unittest.TestCase):
    @staticmethod
    def rows(data, fields, types=None, size=2):
        stream = io.BufferedReader(io.BytesIO(data))
        return list(read_record_batches(stream, arrow_schema(fields, types), size))

    def test_quoted_cells_and_row_limits(self):
        data = b'"a""b\t\nc\\\\d"\t\n"NULL"\t"1,2"\n""\t""\n'
        result = self.rows(data, ["x", "y"], size=1)
        self.assertEqual([b.num_rows for b in result], [1, 1, 1])
        self.assertEqual(
            [row for batch in result for row in batch.to_pylist()],
            [{"x": 'a"b\t\nc\\d', "y": ""}, {"x": "NULL", "y": "1,2"}, {"x": "", "y": ""}],
        )

    def test_block_boundaries_preserve_quoted_records_in_order(self):
        data = b"".join(f'{i}\t"line\nwith tab\tvalue"\n'.encode() for i in range(50000))
        self.assertGreater(len(data), 1024 * 1024)
        batches = self.rows(data, ["n", "text"], {"n": "uint64"}, size=257)
        self.assertTrue(all(0 < batch.num_rows <= 257 for batch in batches))
        rows = [row for batch in batches for row in batch.to_pylist()]
        self.assertEqual([row["n"] for row in rows], list(range(50000)))
        self.assertTrue(all(row["text"] == "line\nwith tab\tvalue" for row in rows))

    def test_blank_and_empty_streams(self):
        result = self.rows(b'\n"one"\n\n\n', ["a"])
        self.assertEqual([b.num_rows for b in result], [2, 2])
        self.assertEqual([b.column(0).to_pylist() for b in result], [["", "one"], ["", ""]])
        self.assertEqual(self.rows(b"", ["a", "b"]), [])

    def test_scalar_types_are_explicit_and_safe(self):
        result = self.rows(
            b"18446744073709551615\t001\n\t1,2\n",
            ["n", "text"],
            {"n": "uint64"},
        )
        self.assertEqual(
            result[0].to_pylist(),
            [{"n": 18446744073709551615, "text": "001"}, {"n": None, "text": "1,2"}],
        )
        for data in (b"1,2\n", b"-1\n", b"18446744073709551616\n"):
            with self.subTest(data=data), self.assertRaises(pa.ArrowInvalid):
                self.rows(data, ["n"], {"n": "uint64"})

    def test_reject_invalid_input_and_options(self):
        for data in (b"x\ty\n", b"\xff\n"):
            with self.subTest(data=data), self.assertRaises(pa.ArrowInvalid):
                self.rows(data, ["a"])
        for fields, types in (
            ([], {}),
            (["a", "a"], {}),
            (["a"], {"b": "int64"}),
            (["a"], {"a": "binary"}),
        ):
            with self.subTest(fields=fields, types=types), self.assertRaises(ValueError):
                arrow_schema(fields, types)
        with self.assertRaises(ValueError):
            self.rows(b"x\n", ["a"], size=0)

    def test_empty_child_and_nonzero_exit(self):
        for code in (0, 3):
            with (
                patch(
                    "columns.command",
                    return_value=[sys.executable, "-c", f"raise SystemExit({code})"],
                ),
                record_batches("unused", ["x"]) as source,
            ):
                if code:
                    with self.assertRaises(subprocess.CalledProcessError):
                        list(source)
                else:
                    self.assertEqual(list(source), [])

    def test_early_exit_reaps_child(self):
        children = []
        popen = subprocess.Popen

        def start(*args, **kwargs):
            child = popen(*args, **kwargs)
            children.append(child)
            return child

        script = (
            "import sys,time; sys.stdout.buffer.write(b'1\\n'*2000000); "
            "sys.stdout.flush(); time.sleep(30)"
        )
        with (
            patch("columns.command", return_value=[sys.executable, "-c", script]),
            patch("columns.subprocess.Popen", side_effect=start),
            record_batches("unused", ["x"], size=7) as source,
        ):
            self.assertEqual(next(source).column(0).to_pylist(), ["1"] * 7)
        self.assertEqual(len(children), 1)
        self.assertIsNotNone(children[0].poll())

    def test_conversion_failure_stops_child(self):
        script = (
            "import sys,time; sys.stdout.buffer.write(b'1,2\\n'*1000000); "
            "sys.stdout.flush(); time.sleep(30)"
        )
        with (
            patch("columns.command", return_value=[sys.executable, "-c", script]),
            record_batches("unused", ["x"], types={"x": "uint64"}) as source,
            self.assertRaises(pa.ArrowInvalid),
        ):
            next(source)

    def test_failed_export_removes_only_new_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "rows.arrow"
            # Child emits valid data but fails after the reader consumes it.
            with (
                patch(
                    "columns.command",
                    return_value=[sys.executable, "-c", "print(1); raise SystemExit(3)"],
                ),
                self.assertRaises(subprocess.CalledProcessError),
            ):
                export("unused", ["n"], path, arrow_reader=True, types={"n": "uint64"})
            self.assertFalse(path.exists())
            # A conversion failure also removes the partial destination.
            with (
                patch("columns.command", return_value=[sys.executable, "-c", "print('1,2')"]),
                self.assertRaises(pa.ArrowInvalid),
            ):
                export("unused", ["n"], path, arrow_reader=True, types={"n": "uint64"})
            self.assertFalse(path.exists())
            path.write_bytes(b"keep")
            with self.assertRaises(FileExistsError):
                export("unused", ["n"], path, arrow_reader=True)
            self.assertEqual(path.read_bytes(), b"keep")


if __name__ == "__main__":
    unittest.main()
