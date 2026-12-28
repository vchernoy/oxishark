"""Keep automatic main CI supersession separate from deliberate exact-SHA reruns."""

import unittest
from pathlib import Path

import yaml

WORKFLOWS = Path(__file__).resolve().parents[2] / ".github" / "workflows"
CANCEL = (
    "github.event_name == 'pull_request' || "
    "(github.event_name == 'push' && github.run_attempt == '1')"
)


def workflow(name):
    return yaml.load((WORKFLOWS / name).read_text(encoding="utf-8"), Loader=yaml.BaseLoader)


class MainCIConcurrency(unittest.TestCase):
    def test_scope_and_rerun_isolation(self):
        ci = workflow("ci.yml")
        self.assertEqual(ci["on"], {"push": {"branches": ["main"]}, "pull_request": ""})
        self.assertEqual(
            ci["concurrency"],
            {
                "group": "ci-${{ (" + CANCEL + ") && github.ref || github.sha }}",
                "cancel-in-progress": "${{ " + CANCEL + " }}",
            },
        )

    def test_release_still_requires_the_exact_push_artifact(self):
        job = workflow("release.yml")["jobs"]["ci-green"]
        self.assertEqual(job["if"], "needs.version.outputs.official == 'true'")
        wait = next(step for step in job["steps"] if step.get("id") == "ci")
        self.assertEqual(wait["env"]["SHA"], "${{ github.sha }}")
        self.assertIn("runs?head_sha=$SHA&per_page=20", wait["run"])
        self.assertIn('select(.event == "push" and .head_branch == "main")', wait["run"])
        self.assertIn('"completed success "*', wait["run"])
        self.assertIn("completed*)", wait["run"])  # canceled runs fail too
        artifact = next(
            step["with"]
            for step in job["steps"]
            if step.get("uses", "").startswith("actions/download-artifact@")
        )
        self.assertEqual(artifact["run-id"], "${{ steps.ci.outputs.run_id }}")
        self.assertEqual(artifact["name"], "oxishark-standalone")
        self.assertIn(
            "bash tools/release/check-standalone.sh standalone",
            [step.get("run") for step in job["steps"]],
        )


if __name__ == "__main__":
    unittest.main()
