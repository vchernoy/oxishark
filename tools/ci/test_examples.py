"""The Web sample inventory agrees everywhere it is listed (#966)."""

import contextlib
import io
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


if __name__ == "__main__":
    unittest.main()
