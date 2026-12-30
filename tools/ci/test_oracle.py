"""`make oracle` in parts: every command runs once, and nothing that fails or is missing passes."""

import contextlib
import io
import itertools
import subprocess
import tempfile
import unittest
from collections import Counter
from pathlib import Path
from unittest.mock import patch

import yaml

import oracle

ROOT = Path(__file__).resolve().parents[2]


def recipe():
    """The commands of `make oracle`, read from the Makefile without make."""
    text = (ROOT / "Makefile").read_text(encoding="utf-8").split("\noracle:\n")[1]
    lines = itertools.takewhile(lambda line: line[:1] in ("", "\t", "#"), text.split("\n"))
    found = [line.strip().removeprefix("@") for line in lines]
    return [c.replace("$(MAKE)", "make") for c in found if c and not c.startswith("#")]


def run(makefile, *args):
    """What the script does with another Makefile: its exit code and what it prints."""
    out = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")
    with tempfile.TemporaryDirectory() as folder:
        Path(folder, "Makefile").write_text("oracle:\n" + makefile)
        with (
            patch.multiple(oracle, ROOT=Path(folder), BUILD="echo build >> ran"),
            contextlib.redirect_stdout(out),
        ):
            code = oracle.main(args)
        ran = Path(folder, "ran").read_text().split()
    out.seek(0)
    return code, out.read(), ran


class Commands(unittest.TestCase):
    def test_the_list_is_the_whole_recipe(self):
        self.assertEqual([oracle.BUILD, *oracle.commands()], recipe())

    def test_every_command_is_in_one_part(self):
        every = oracle.commands()
        for count in range(1, 6):
            parts = [oracle.part(every, i, count) for i in range(count)]
            self.assertEqual(Counter(sum(parts, [])), Counter(every))
            for part in parts:
                alone, others = oracle.order(part)
                self.assertEqual(Counter(alone + others), Counter(part))
                self.assertFalse({oracle.name(c) for c in others} & set(oracle.ALONE))

    def test_the_tables_name_commands_that_exist(self):
        listed = [*oracle.SINGLE, *oracle.THREADED, *oracle.ALONE]
        self.assertEqual(len(listed), len(set(listed)))
        self.assertLessEqual(set(listed), set(map(oracle.name, oracle.commands())))

    def test_a_failure_does_not_stop_the_others(self):
        makefile = "\techo build >> ran\n\t@# text\n\techo a >> ran; echo said; false\n"
        makefile += "\t@if true; then echo b >> ran; fi\n\t$(MAKE) none\n\techo c >> ran\n"
        code, out, ran = run(makefile)
        self.assertTrue(code)
        self.assertEqual((ran[0], sorted(ran)), ("build", ["a", "b", "build", "c"]))
        self.assertIn("s] echo a >> ran; echo said; false\nsaid\n", out)
        self.assertRegex(out, r"\n4 commands in \d+ s, 2 failed\n")
        self.assertEqual(run("\techo build >> ran\n\techo a >> ran\n")[0], False)

    def test_recipes_that_it_cannot_run(self):
        for makefile in ("\techo a\n", "\techo build >> ran\n\techo \\\n\t  a\n"):
            with self.assertRaises(SystemExit):
                run(makefile)
        with self.assertRaises(subprocess.CalledProcessError):
            run("\techo build >> ran\n\t$(error wrong)\n")


class Workflow(unittest.TestCase):
    def setUp(self):
        text = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        self.jobs = yaml.load(text, Loader=yaml.BaseLoader)["jobs"]

    def test_the_parts(self):
        job = self.jobs["oracle-part"]
        self.assertEqual(job["if"], "needs.changes.outputs.oracle == 'true'")
        self.assertEqual(job["strategy"]["fail-fast"], "false")
        self.assertNotIn("continue-on-error", job)
        for step in job["steps"]:
            self.assertNotIn("continue-on-error", step)
        runs = {step["run"]: step.get("if") for step in job["steps"] if "run" in step}
        script = "python3 tools/ci/oracle.py ${{ strategy.job-index }} ${{ strategy.job-total }}"
        self.assertIsNone(runs.pop(script))
        live = "cargo test --release -p oxishark -p oxiwatch --test live loopback -- --nocapture"
        self.assertEqual(runs.pop(live), "strategy.job-index == 0")
        self.assertEqual(set(runs.values()), {None})

    def test_the_check_fails_unless_every_part_passed(self):
        job = self.jobs["oracle"]
        self.assertEqual(
            (job["name"], job["needs"], job["if"]),
            ("tshark comparison", ["changes", "oracle-part"], "always()"),
        )
        (step,) = job["steps"]
        results = ("success", "failure", "cancelled", "skipped", "")
        good = {("success", "true", "success"), ("success", "false", "skipped")}
        for case in itertools.product(results, ("true", "false", ""), results):
            text = step["env"]["RESULTS"]
            names = ("changes.result", "changes.outputs.oracle", "oracle-part.result")
            for key, value in zip(names, case, strict=True):
                text = text.replace(f"${{{{ needs.{key} }}}}", value)
            self.assertNotIn("$", text)
            done = subprocess.run(
                ["bash", "-e", "-c", step["run"]],
                env={"RESULTS": text},
                capture_output=True,
                check=False,
            )
            self.assertEqual(done.returncode == 0, case in good, case)


if __name__ == "__main__":
    unittest.main()
