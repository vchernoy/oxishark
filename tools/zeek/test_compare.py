"""Unit tests for tools/zeek/compare.py: matching, the two numbers and the thresholds."""

from __future__ import annotations

import collections
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import compare  # noqa: E402

HEADER = (
    "#separator \\x09\n#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tx\n"
)


def log(*rows: str) -> list[dict[str, str]]:
    return compare.parse(HEADER + "".join(r + "\n" for r in rows))


class Measure(unittest.TestCase):
    def setUp(self):
        compare.set_key("conn", None)

    def test_rows_and_cells(self):
        ours = log(
            "1.0\tCa\t10.0.0.1\t1\t10.0.0.2\t80\ttcp\ta",
            "2.0\tCb\t10.0.0.1\t2\t10.0.0.2\t80\ttcp\tb",
            "9.0\tCc\t10.0.0.1\t9\t10.0.0.2\t80\ttcp\tz",
        )
        zeek = log(
            "1.0\tZa\t10.0.0.1\t1\t10.0.0.2\t80\ttcp\ta",
            "2.0\tZb\t10.0.0.1\t2\t10.0.0.2\t80\ttcp\tc",
            "3.0\tZc\t10.0.0.1\t3\t10.0.0.2\t80\ttcp\tc",
        )
        stats: collections.Counter[str] = collections.Counter()
        compare.compare(ours, zeek, "t", stats, False)
        self.assertEqual(stats["matched rows"], 2)
        self.assertEqual(stats["missing rows"], 1)
        self.assertEqual(stats["extra rows"], 1)
        # uid is never compared: 7 columns per matched row, one differs.
        self.assertEqual(stats["cells"], 14)
        self.assertEqual(stats["equal"], 13)
        got = compare.measure(stats)
        self.assertAlmostEqual(got["cells"], 100 * 13 / 14)
        self.assertAlmostEqual(got["rows"], 50.0)

    def test_nothing_to_count(self):
        self.assertEqual(compare.measure(collections.Counter()), {"cells": None, "rows": None})

    def test_sets_in_any_order(self):
        compare.set_key("conn", "ts")
        stats: collections.Counter[str] = collections.Counter()
        compare.compare(
            [{"ts": "1", "tunnel_parents": "a,b"}],
            [{"ts": "1", "tunnel_parents": "b,a"}],
            "t",
            stats,
            False,
        )
        self.assertEqual(stats["equal"], stats["cells"])


class Thresholds(unittest.TestCase):
    T = {
        "logs": ["conn", "dns"],
        "captures": {
            "a.pcap": {"conn": {"cells": 99.5, "rows": 98.0}, "dns": {"cells": 100.0}},
            "gone.pcap": {"conn": {"rows": 100.0}},
        },
    }
    PRESENT = {"a.pcap", "b.pcap"}

    def test_floor(self):
        self.assertEqual(compare.floor2(99.8287), 99.82)
        self.assertEqual(compare.floor2(100.0), 100.0)

    def test_check(self):
        ok = {"a.pcap": {"conn": {"cells": 99.5, "rows": 99.0}, "dns": {"cells": 100.0}}}
        failures, notes = compare.check(ok, self.T, self.PRESENT)
        self.assertEqual(failures, [])
        self.assertEqual(len(notes), 1)
        self.assertIn("gone.pcap", notes[0])
        low = {"a.pcap": {"conn": {"cells": 99.49, "rows": 99.0}}, "b.pcap": {"conn": {}}}
        failures, notes = compare.check(low, self.T, self.PRESENT)
        # dns.log of a.pcap: nothing on either side now counts as agreement for rows, and its
        # cells cannot be measured; only the conn cells fail.
        self.assertEqual(failures, ["a.pcap: conn.log cells 99.49% < threshold 99.5%"])
        self.assertIn("b.pcap: conn.log has no threshold yet (--update adds it)", notes)

    def test_rows_dropped_to_nothing(self):
        t = {"logs": ["conn"], "captures": {"a.pcap": {"conn": {"rows": 50.0}}}}
        failures, _ = compare.check({"a.pcap": {"conn": {"rows": 0.0}}}, t, {"a.pcap"})
        self.assertEqual(failures, ["a.pcap: conn.log rows 0.00% < threshold 50.0%"])

    def test_raise_never_lowers(self):
        got = {
            "a.pcap": {"conn": {"cells": 99.91, "rows": 97.0}, "dns": {"cells": 100.0}},
            "b.pcap": {"conn": {"rows": 50.0}},
        }
        new = compare.raised(got, self.T, self.PRESENT)
        self.assertEqual(
            new["captures"],
            {
                "a.pcap": {"conn": {"cells": 99.91, "rows": 98.0}, "dns": {"cells": 100.0}},
                "b.pcap": {"conn": {"rows": 50.0}},
            },
        )
        self.assertIn("gone.pcap", self.T["captures"])  # the input is not changed

    def test_lowered(self):
        self.assertEqual(compare.lowered(self.T, self.T, self.PRESENT), [])
        new = {
            "logs": ["conn"],
            "captures": {"a.pcap": {"conn": {"cells": 99.4, "rows": 98.0}}},
        }
        self.assertEqual(
            compare.lowered(new, self.T, self.PRESENT),
            [
                "dns.log is no longer compared",
                "a.pcap: conn.log cells threshold lowered from 99.5",
                "a.pcap: dns.log cells threshold removed",
            ],
        )

    def test_dump_one_line_per_capture(self):
        text = compare.dump_thresholds(self.T)
        self.assertEqual(compare.json.loads(text), self.T)
        self.assertIn('    "a.pcap": {"conn": {"cells": 99.5, "rows": 98.0}', text)


class Captures(unittest.TestCase):
    def test_find_and_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "a/b").mkdir(parents=True)
            for name in ("a/x.pcap", "a/b/y.pcapng", "a/b/z.pcap.gz", "a/b/w.pcap.zst", "a/n.log"):
                (root / name).write_bytes(b"")
            found = compare.find_captures([root / "a"])
            names = [compare.case_name(p, root) for p in found]
            self.assertEqual(names, ["a_b_y.pcapng", "a_b_z.pcap.gz", "a_x.pcap"])


class Markdown(unittest.TestCase):
    def test_near_perfect_is_not_rounded_to_100(self):
        stats = collections.Counter({"matched rows": 99999, "equal": 99999, "cells": 100000})
        text = compare.markdown({"conn": stats}, [])
        self.assertIn("99999/99999 (100.00%)", text)
        self.assertIn("99999/100000 (>99.99%)", text)
        self.assertNotIn("99999/100000 (100.00%)", text)


if __name__ == "__main__":
    unittest.main()
