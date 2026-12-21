import unittest

from metrics import counts, field_details, ratio


class Counts(unittest.TestCase):
    def test_empty_repeated_and_missing(self):
        left = b"1\t\t1,2\n2\tA\t\n3\tX\t\n"
        right = b"1\t\t1,2\n2\t\tB\n"
        self.assertEqual(counts(left, right, 3), (3, 7, 1, 3))
        self.assertEqual(counts(right, left, 3), (3, 7, 1, 3))

    def test_raw_bytes(self):
        self.assertEqual(counts(b"1\t0xab\n", b"1\t0xAB\n", 2), (1, 2, 0, 1))
        self.assertEqual(counts(b"1\n", b"1", 1), (1, 1, 0, 1))
        self.assertEqual(ratio(0, 0), "0/0 (n/a)")
        self.assertNotIn("100.00%", ratio(22587, 22588))
        with self.assertRaises(ValueError):
            counts(b"1\t2\n", b"1\n", 2)

    def test_fields_across_files(self):

        columns = [[0, 0] for _ in range(3)]
        counts(b"1\tA,A\t\n2\tB\t\n", b"1\tA\tX\n", 3, columns)
        counts(b"", b"3\t\t\n", 3, columns)
        self.assertEqual(columns, [[2, 2], [2, 2], [0, 1]])
        detail = field_details("tracked", "4.0", ["frame.number", "eth.src", "eth.dst"], columns)
        self.assertIn("**Populated by tshark** `frame.number`, `eth.src`\n", detail)
        self.assertIn("**Selected without a tshark value** `eth.dst`\n", detail)
        self.assertIn("**Unregistered in this release and skipped** `frame.len`", detail)
        self.assertIn("`eth.src` (2), `eth.dst` (1)", detail)
