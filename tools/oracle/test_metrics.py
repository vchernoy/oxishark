import unittest

from metrics import counts, ratio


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
