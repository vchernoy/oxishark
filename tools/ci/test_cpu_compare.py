"""cpu_compare.py --summary with a cell that has no accepted runs."""

import contextlib
import importlib.util
import io
import json
import tempfile
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location(
    "cpu_compare", Path(__file__).resolve().parents[1] / "bench" / "cpu_compare.py"
)
cpu_compare = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(cpu_compare)


def run(cap, mode, tool, cpu, wall, **extra):
    return {"cap": cap, "mode": mode, "tool": tool, "cpu": cpu, "wall": wall, "load0": 0.5, **extra}


class SummaryTest(unittest.TestCase):
    def summarize(self, rows):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "runs.jsonl"
            path.write_text("".join(json.dumps(r) + "\n" for r in rows))
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                cpu_compare.summary(str(path))
            return out.getvalue()

    def test_normal_cell(self):
        rows = [
            run("a", "m", t, cpu, cpu + 1)
            for t, base in (("tshark", 4.0), ("oxishark", 1.0))
            for cpu in (base, base + 1, base + 2)
        ]
        out = self.summarize(rows)
        self.assertIn("cpu median (min): oxishark 2.00 (1.00), tshark 5.00 (4.00)", out)
        self.assertIn("tshark/oxishark 2.5", out)
        self.assertNotIn("n/a", out)

    def test_cell_without_accepted_runs(self):
        rows = [run("a", "m", "tshark", 4.0, 5.0), run("a", "m", "oxishark", 1.0, 2.0)]
        rows += [run("b", "m", "tshark", 4.0, 5.0)]
        rows += [dict(run("b", "m", "oxishark", 1.0, 2.0), discarded=True)]
        rows += [dict(run("c", "m", "tshark", 4.0, 5.0), discarded=True)]
        out = self.summarize(rows)
        self.assertIn("b m\n  oxishark: n/a (no accepted runs)", out)
        self.assertIn("a m\n  cpu median (min): oxishark 1.00 (1.00), tshark 4.00 (4.00)", out)
        self.assertNotIn("c m", out)


if __name__ == "__main__":
    unittest.main()
