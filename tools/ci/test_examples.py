"""The Web sample inventory agrees everywhere it is listed (#966)."""

import contextlib
import io
import json
import unittest

import check_examples


class Inventory(unittest.TestCase):
    def test_files_buttons_guide_and_browser_tests_agree(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            status = check_examples.main()
        self.assertEqual(status, 0, out.getvalue())

    def test_a_missing_name_is_reported(self):
        names = check_examples.inventory()
        self.assertGreaterEqual(len(names), 16)
        original = check_examples.inventory
        check_examples.inventory = lambda: names | {"extra"}
        try:
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                status = check_examples.main()
        finally:
            check_examples.inventory = original
        self.assertEqual(status, 1)
        self.assertIn("web/index.html buttons: missing extra", out.getvalue())

    def test_exercise_catalog_rejects_unknown_id_and_wrong_answer(self):
        names = check_examples.inventory()
        _, html, wasm, _ = check_examples.sources()
        catalog = json.loads(check_examples.read("web/exercises.json"))
        catalog["https://example.com/capture"] = catalog["nxdomain"]
        catalog["nxdomain"]["selections"][0]["frames"] = [0, 17]
        catalog["reassembly"]["title"] = "Wrong title"
        del catalog["retransmission"]
        issues = check_examples.exercise_catalog_problems(names, html, wasm, catalog)
        self.assertIn(
            "web/exercises.json https://example.com/capture: unknown built-in example", issues
        )
        self.assertIn("web/exercises.json nxdomain: invalid answer frames", issues)
        self.assertIn(
            "web/exercises.json reassembly: title differs from the example button", issues
        )
        self.assertIn("web/exercises.json: missing retransmission", issues)


if __name__ == "__main__":
    unittest.main()
