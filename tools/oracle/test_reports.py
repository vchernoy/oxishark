import tempfile
import unittest
from pathlib import Path

from reports import registry


class Registry(unittest.TestCase):
    def test_distinct_names_and_registered_parents(self):
        rows = [
            b"P\tProtocol\tp",
            b"F\tFirst\tother.a\tFT_UINT8\tp\t",
            b"F\tAlias\tother.a\tFT_UINT8\tp\t",
            b"F\tSecond\tp.b\tFT_UINT8\tp\t",
            b"F\tShared\tother.a\tFT_UINT8\tq\t",
            b"F\tAbsent\tz.a\tFT_UINT8\tz\t",
        ]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fields, parents, protocols = registry(rows, {b"p", b"other.a", b"new"}, root)
            self.assertEqual(protocols, {b"p"})
            self.assertEqual((root / "protocol-selectors.txt").read_bytes(), b"p\n")
            self.assertEqual(fields, {b"other.a", b"p.b", b"z.a"})
            self.assertEqual(parents, {b"p", b"q"})
            self.assertEqual((root / "missing-fields.txt").read_bytes(), b"p.b\nz.a\n")
            self.assertEqual((root / "unregistered-fields.txt").read_bytes(), b"new\n")
            self.assertEqual(
                (root / "registry.tsv").read_bytes(),
                b"protocol\tsupported\tregistered\tcoverage\n"
                b"p\t1\t2\t50.000%\nq\t1\t1\t100.000%\nz\t0\t1\t0.000%\n",
            )
