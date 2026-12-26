import unittest

from protocol_coverage import agreement, pct, protocols, render


class Agreement(unittest.TestCase):
    def test_empty_sample_is_not_perfect(self):
        self.assertEqual(agreement(0, 0), "0/0 (no sample)")
        self.assertNotIn("100", agreement(0, 0))

    def test_exact_agreement(self):
        self.assertEqual(agreement(1262, 1262), "1262/1262 (100%, 0 differ)")

    def test_near_perfect_is_a_bound_with_mismatch_count(self):
        text = agreement(144822, 144824)
        self.assertEqual(text, "144822/144824 (>99.99%, 2 differ)")
        self.assertNotIn("100", text)

    def test_recorded_total(self):
        text = agreement(1679264, 1679318)
        self.assertEqual(text, "1679264/1679318 (>99.99%, 54 differ)")

    def test_ordinary_ratio_keeps_two_decimals(self):
        self.assertEqual(agreement(976, 1020), "976/1020 (95.69%, 44 differ)")

    def test_field_share_never_rounds_up_to_100(self):
        self.assertEqual(pct(1999, 2000), ">99.9%")
        self.assertEqual(pct(2, 2), "100.0%")
        self.assertEqual(pct(0, 0), "–")


class Protocols(unittest.TestCase):
    def test_each_protocol_once_per_version(self):
        for version in ("4.0.17", "4.2.2", "4.4.19", "4.6.10"):
            filters = [f for f, _ in protocols(version)]
            self.assertEqual(len(filters), len(set(filters)), version)

    def test_pkix1implicit_is_one_row(self):
        self.assertEqual([f for f, _ in protocols("4.2.2")].count("pkix1implicit"), 1)


class Render(unittest.TestCase):
    def test_table_separates_denominators_and_provenance(self):
        row = {
            "proto": "p",
            "name": "P",
            "reg": 98,
            "impl": 8,
            "seen": 39,
            "seen_impl": 8,
            "eq": 1262,
            "cells": 1262,
            "untested": 0,
        }
        lines = render("4.2.2", ["a"], [row], row, [], [], "TShark (Wireshark) 4.2.2")
        page = "\n".join(lines)
        self.assertIn("| registered | supported |", page)
        self.assertIn("untested", page)
        self.assertIn("Measured with TShark (Wireshark) 4.2.2", page)
        self.assertIn("1262/1262 (100%, 0 differ)", page)
        header = next(x for x in lines if x.startswith("| Protocol"))
        divider = lines[lines.index(header) + 1]
        self.assertEqual(header.count("|"), divider.count("|"))


if __name__ == "__main__":
    unittest.main()
