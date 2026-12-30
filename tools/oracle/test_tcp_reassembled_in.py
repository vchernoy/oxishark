"""Exercise the two-pass corpus gate without native tools or external captures."""

import io
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from subprocess import CompletedProcess
from tempfile import TemporaryDirectory
from unittest.mock import patch

import tcp_reassembled_in as oracle


class CorpusExitStatus(unittest.TestCase):
    def compare(self, reference, product, *, fails):
        banner = CompletedProcess([], 0, b"TShark (Wireshark) 4.6.0")
        output = io.StringIO()
        with TemporaryDirectory() as root:
            corpus = Path(root) / "corpus" / "synthetic"
            corpus.mkdir(parents=True)
            (corpus / "case.pcap").touch()
            with (
                patch.object(oracle, "ROOT", Path(root)),
                patch.object(oracle, "MODES", ()),
                patch.object(oracle.tshark_table, "our_env", return_value={}),
                patch.object(oracle.subprocess, "run", side_effect=[banner, reference, product]),
                patch.object(sys, "argv", ["tcp_reassembled_in.py"]),
                redirect_stdout(output),
            ):
                if fails:
                    with self.assertRaisesRegex(SystemExit, "tcp.reassembled_in differs"):
                        oracle.main()
                else:
                    oracle.main()
        return output.getvalue()

    def test_matching_rows_cannot_hide_product_failure(self):
        for rows in (b"", b"1\t7\n2\t7\n"):
            with self.subTest(rows=rows):
                text = self.compare(
                    CompletedProcess([], 0, rows, b""),
                    CompletedProcess([], 2, rows, b"read error"),
                    fails=True,
                )
                self.assertIn("oxishark failed on case.pcap (exit 2): read error", text)
                self.assertIn("0 corpus captures agree", text)

    def test_matching_rows_cannot_hide_reference_failure(self):
        text = self.compare(
            CompletedProcess([], 1, b"", b"bad capture"),
            CompletedProcess([], 0, b"", b""),
            fails=True,
        )
        self.assertIn("tshark failed on case.pcap (exit 1): bad capture", text)
        self.assertIn("0 corpus captures agree", text)

    def test_successful_commands_still_require_equal_rows(self):
        result = CompletedProcess([], 0, b"1\t7\n", b"")
        self.assertIn("1 corpus captures agree", self.compare(result, result, fails=False))
        text = self.compare(result, CompletedProcess([], 0, b"1\t8\n", b""), fails=True)
        self.assertIn("differs on case.pcap", text)
        self.assertIn("0 corpus captures agree", text)
