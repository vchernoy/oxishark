"""The private holdout output must stay aggregate-only (no names, numbers or values)."""

import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import private_holdout as ph

SECRET_VALUE = b"SECRETVALUE"


def tshark_rows(n, value=SECRET_VALUE):
    return b"".join(b"%d\t02:00:00:00:00:01\t%s\n" % (i + 1, value) for i in range(n))


class PrivateHoldout(unittest.TestCase):
    def run_main(self, count, wrong=False, minimum=3):
        with tempfile.TemporaryDirectory() as tmp:
            for i in range(count):
                (Path(tmp) / f"private_name_{i}.pcap").write_bytes(b"x")

            def invoke(command, data, env=None):
                if command[0] == "tshark" or not wrong:
                    return 0, tshark_rows(40)
                return 0, tshark_rows(40, b"OTHERVALUE")

            known = {"eth.src", "ip.src", "frame.number"}
            out, err = io.StringIO(), io.StringIO()
            with (
                patch.object(ph, "invoke", invoke),
                patch.object(ph.tshark_table, "version", return_value="4.2.2"),
                patch.object(ph.tshark_table, "known_fields", return_value=known),
                patch.object(ph, "PROTOCOLS", {"eth": ["eth.src"], "ip": ["ip.src"]}),
                contextlib.redirect_stdout(out),
                contextlib.redirect_stderr(err),
            ):
                ph.main(["--dir", tmp, "--min", str(minimum)])
            return out.getvalue(), err.getvalue(), tmp

    def test_too_few_prints_only_marker(self):
        out, err, _ = self.run_main(2)
        self.assertEqual(out, "too few captures\n")
        self.assertEqual(err, "")

    def test_no_identifying_output(self):
        for wrong in (False, True):
            out, err, tmp = self.run_main(4, wrong)
            text = out + err
            for forbidden in (
                "private_name",
                "SECRETVALUE",
                "OTHERVALUE",
                tmp,
                ".pcap",
                "02:00:00",
                "frame.number",
            ):
                self.assertNotIn(forbidden, text)
            for line in out.splitlines():
                label, _, value = line.partition(": ")
                self.assertRegex(value, r"^\d+\.\d%$")
                self.assertIn(label.split()[0], {"frames", "fields", "eth", "ip"})
        out, _, _ = self.run_main(4, True)
        self.assertIn("frames matching: 0.0%", out)

    def test_percent_never_rounds_up_to_perfect(self):
        self.assertEqual(ph.percent(9999, 10000), "99.9%")
        self.assertEqual(ph.percent(1, 1), "100.0%")

    def test_rare_protocol_hidden(self):
        lines = ph.report((10, 10, {"eth": [5, 5, 4], "rare": [1, 1, 1]}), 3)
        self.assertEqual(lines[2:], ["eth: 100.0%"])

    def test_child_stderr_discarded(self):
        with patch.object(ph.subprocess, "run") as run:
            run.return_value.returncode = 0
            run.return_value.stdout = b""
            ph.invoke(["x"], b"")
            self.assertIs(run.call_args.kwargs["stderr"], ph.subprocess.DEVNULL)


if __name__ == "__main__":
    unittest.main()
