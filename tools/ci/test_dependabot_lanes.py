"""Check the repository-wide Dependabot PR runner lane inventory (#1127)."""

import unittest
from collections import Counter
from pathlib import Path

import yaml

WORKFLOWS = Path(__file__).resolve().parents[2] / ".github" / "workflows"
BOT = (
    "github.event_name == 'pull_request' && "
    "github.event.pull_request.user.login == 'dependabot[bot]'"
)

# These jobs cannot run on a release PR's dry-run plan. If release planning
# changes, reassess them before excluding them from the lane inventory.
RELEASE_ONLY = {
    "ci-green": "needs.version.outputs.official == 'true'",
    "heldout": "needs.version.outputs.official == 'true'",
    "publish": (
        "!cancelled() && needs.version.outputs.publish == 'true' && "
        "needs.installers.result == 'success' && "
        "(needs.version.outputs.official != 'true' || (needs.ci-green.result == 'success' && "
        "needs.tests.result == 'success' && needs.heldout.result == 'success'))"
    ),
    "crates-io": (
        "${{ !cancelled() && needs.publish.result == 'success' && "
        "needs.version.outputs.official == 'true' }}"
    ),
    "verify": "${{ !cancelled() && needs.publish.result == 'success' }}",
}


def load_workflows():
    return {
        path.stem: yaml.load(path.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)
        for path in WORKFLOWS.iterdir()
        if path.suffix in {".yml", ".yaml"}
    }


class DependabotLanes(unittest.TestCase):
    def test_pr_runner_inventory(self):
        slots = Counter()
        workflows = load_workflows()
        self.assertEqual(
            {name for name, workflow in workflows.items() if "pull_request" in workflow["on"]},
            {"ci", "packages", "zeek", "large-gzip", "release", "candidate-bench"},
        )
        for name, workflow in workflows.items():
            if "pull_request" not in workflow["on"]:
                continue
            for job_id, job in workflow["jobs"].items():
                if name == "candidate-bench" and job_id == "compare":
                    self.assertEqual(job["if"], "github.event_name == 'workflow_dispatch'")
                    self.assertNotIn("concurrency", job)
                    continue
                if name == "release" and job_id in RELEASE_ONLY:
                    self.assertEqual(" ".join(job["if"].split()), RELEASE_ONLY[job_id])
                    self.assertNotIn("concurrency", job)
                    continue
                with self.subTest(workflow=name, job=job_id):
                    self.assertIn("runs-on", job)
                    group = job["concurrency"]["group"]
                    self.assertEqual(set(job["concurrency"]), {"group", "queue"})
                    self.assertEqual(job["concurrency"]["queue"], "max")
                    prefix = "${{ " + BOT + " && "
                    matrix = job.get("strategy", {}).get("matrix")
                    fallback = (
                        f"format('unlimited-{name}-{job_id}-{{0}}-{{1}}', "
                        "github.run_id, github.run_attempt)"
                    )
                    if matrix is None:
                        self.assertTrue(group.startswith(prefix + "'dependabot-runner-"))
                        lane = group.removeprefix(prefix + "'dependabot-runner-").split("'")[0]
                        self.assertIn(lane, {"0", "1", "2", "3"})
                        self.assertEqual(
                            group, prefix + f"'dependabot-runner-{lane}' || " + fallback + " }}"
                        )
                        slots[lane] += 1
                    else:
                        self.assertEqual(set(matrix), {"include"})
                        fallback = (
                            f"format('unlimited-{name}-{job_id}-{{0}}-{{1}}-{{2}}', "
                            "github.run_id, github.run_attempt, strategy.job-index)"
                        )
                        self.assertEqual(
                            group,
                            prefix
                            + "format('dependabot-runner-{0}', matrix.dependabot_lane) || "
                            + fallback
                            + " }}",
                        )
                        for variant in matrix["include"]:
                            lane = variant["dependabot_lane"]
                            self.assertIn(lane, {"0", "1", "2", "3"})
                            slots[lane] += 1
        # All 43 potential runner jobs remain covered, including matrix variants.
        self.assertEqual(slots, {"0": 11, "1": 11, "2": 11, "3": 10})
        self.assertLessEqual(max(slots.values()) * 6, 100)


if __name__ == "__main__":
    unittest.main()
