"""Tests for tools/compare_capture.py: --summary-only must not leak anything from the capture."""

import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import compare_capture  # noqa: E402

ROOT = os.path.dirname(HERE)
SCRIPT = os.path.join(HERE, "compare_capture.py")

# A fake tool: prints `TShark (Wireshark) 4.2.2` for -v, `fake 1` for --version, else the rows of
# the environment variable ROWS (frame.number, frame.len, frame.time_epoch, eth.src per line).
FAKE = """#!{python}
import os, sys
if "-v" in sys.argv:
    print("TShark (Wireshark) 4.2.2 (fake)")
elif "--version" in sys.argv:
    print("fake 1")
else:
    sys.stdin.buffer.read()
    for line in os.environ[sys.argv[0].rsplit("/", 1)[1].upper() + "_ROWS"].split(";"):
        print(line.replace(",", "\\t"))
"""

SECRET_NAME = "private_customer_capture.pcap"
SECRET_VALUE = "aa:bb:cc:SECRETVALUE"


class SummaryOnly(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        for name in ("tshark", "oxishark"):
            path = os.path.join(self.tmp, name)
            with open(path, "w") as f:
                f.write(FAKE.format(python=sys.executable))
            os.chmod(path, 0o755)
        self.cap = os.path.join(self.tmp, SECRET_NAME)
        with open(self.cap, "wb") as f:
            f.write(b"not a real capture; the fake tools ignore it")

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def run_tool(self, *extra):
        env = dict(
            os.environ,
            TSHARK_ROWS=f"4242,60,1.5,{SECRET_VALUE};4243,61,2.5,02:00:00:00:00:01",
            OXISHARK_ROWS="4242,60,1.5,02:00:00:00:00:99;4243,61,2.5,02:00:00:00:00:01",
        )
        env.pop("OXISHARK_COMPAT", None)
        return subprocess.run(
            [
                sys.executable,
                SCRIPT,
                self.cap,
                "--tshark",
                os.path.join(self.tmp, "tshark"),
                "--oxishark",
                os.path.join(self.tmp, "oxishark"),
                *extra,
            ],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )

    def test_summary_has_no_values_names_or_frame_numbers(self):
        r = self.run_tool("--summary-only")
        self.assertEqual(r.returncode, 1, r.stderr)
        out = r.stdout + r.stderr
        for secret in (SECRET_NAME, self.tmp, SECRET_VALUE, "02:00:00:00:00:99", "4242", "4243"):
            self.assertNotIn(secret, out)
        self.assertNotRegex(out, r"frame \d")
        self.assertIn("eth.src", out)  # field names are not data
        self.assertIn("OVERALL: ", out)
        # whitelist: every line is a known aggregate line
        ok = re.compile(
            r"^(tshark .*|nothing is uploaded.*|mode [a-z-]+|  (frames .*: \d+|exact rows: .*"
            r"|field +cells +match|[a-z0-9_.]+ +\d+ +[\d.]+%|fields with no populated.*: \d+"
            r"|OVERALL: \d+/\d+ cells \(.*\))|)$"
        )
        for line in out.splitlines():
            self.assertRegex(line, ok)

    def test_full_output_shows_the_differing_cell(self):
        r = self.run_tool()
        self.assertEqual(r.returncode, 1)
        self.assertIn(SECRET_VALUE, r.stdout)
        self.assertIn("frame 4242", r.stdout)

    def test_percentage_rounds_down(self):
        self.assertEqual(compare_capture.pct(9999, 10000), "99.99%")
        self.assertEqual(compare_capture.pct(99999, 100000), "99.99%")
        self.assertEqual(compare_capture.pct(1, 1), "100.00%")


@unittest.skipUnless(
    shutil.which("tshark") and os.path.exists(f"{ROOT}/target/release/oxishark"),
    "needs tshark and a release build",
)
class Real(unittest.TestCase):
    def test_runs_on_the_corpus(self):
        r = subprocess.run(
            [f"{HERE}/compare.sh", f"{ROOT}/corpus/loopback/http_small.pcapng", "--summary-only"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertIn(r.returncode, (0, 1), r.stderr)
        self.assertEqual(r.stdout.count("OVERALL:"), 2)
        self.assertNotIn("http_small", r.stdout)


if __name__ == "__main__":
    unittest.main()
