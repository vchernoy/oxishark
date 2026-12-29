"""Offline compatibility report checks. No native tools or captures required."""

import json
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from matrix import REFUSED, SEP, compare_protocols, protocol_totals
from matrix_page import warning_section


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
