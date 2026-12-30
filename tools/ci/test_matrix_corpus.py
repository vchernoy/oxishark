"""Regression tests for the standalone matrix corpus recipe, without reference executables."""

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "corpus"))
import prepare_matrix as matrix


def fixtures(_root, stage):
    for directory, names in matrix.expected().items():
        for name in names:
            path = stage / directory / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(name.encode())


class MatrixCorpusTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.manifest = self.root / "target/matrix-corpus.json"
        subprocess.run(["git", "init", "-q", self.root], check=True)
        for name in matrix.TRACKED:
            path = self.root / "corpus" / name / "tracked.pcap"
            path.parent.mkdir(parents=True)
            path.write_bytes(name.encode())
        subprocess.run(["git", "add", "corpus"], cwd=self.root, check=True)
        self.addCleanup(patch.stopall)
        patch.object(matrix.importlib.metadata, "version", return_value="test").start()

    def test_clean_preparation(self):
        matrix.prepare(self.root, self.manifest, runner=fixtures)
        report = json.loads(self.manifest.read_text())
        self.assertEqual(sum(report["generated_counts"].values()), 40)
        self.assertEqual(report["count"], 43)
        self.assertEqual(report["seeds"], [1, 2])
        for path, digest in report["sha256"].items():
            self.assertEqual(hashlib.sha256((self.root / path).read_bytes()).hexdigest(), digest)
        # A repeat with the same inputs produces the same content manifest.
        previous = self.manifest.read_bytes()
        matrix.prepare(self.root, self.manifest, runner=fixtures)
        self.assertEqual(self.manifest.read_bytes(), previous)

    def test_extra_capture_refused(self):
        extra = self.root / "corpus/detect/stale.pcap"
        extra.parent.mkdir()
        extra.write_bytes(b"stale")
        with self.assertRaisesRegex(ValueError, "unexpected=.*stale.pcap"):
            matrix.prepare(self.root, self.manifest, runner=fixtures)
        self.assertFalse(self.manifest.exists())
        self.assertEqual(extra.read_bytes(), b"stale")

    def test_failed_or_missing_staged_capture_preserves_previous_inputs(self):
        existing = self.root / "corpus/detect/detect_seed1.pcap"
        existing.parent.mkdir()
        existing.write_bytes(b"original")

        def incomplete(root, stage):
            fixtures(root, stage)
            (stage / "reasm/reasm_seed2.pcap").unlink()

        with self.assertRaisesRegex(ValueError, "missing=.*reasm_seed2.pcap"):
            matrix.prepare(self.root, self.manifest, runner=incomplete)
        self.assertFalse(self.manifest.exists())
        self.assertEqual(existing.read_bytes(), b"original")

    def test_actual_generator_commands_and_profiles(self):
        with (
            patch.object(matrix.subprocess, "run") as run,
            patch.dict(matrix.os.environ, {"REASM_CHAOS": "0.9", "REASM_PIPELINE": "99"}),
        ):
            matrix.generate(self.root, self.root / "temp")
        self.assertEqual(len(run.call_args_list), 3)
        for call, seed in zip(run.call_args_list[:2], matrix.SEEDS, strict=True):
            self.assertEqual(call.args[0][-1], str(seed))
            self.assertEqual(call.kwargs["env"]["REASM_PIPELINE"], "1,1,1,2")
            self.assertNotIn("REASM_CHAOS", call.kwargs["env"])
        self.assertEqual(run.call_args_list[-1].args[0][-2].name, "gen_tcp_cases.py")


if __name__ == "__main__":
    unittest.main()
