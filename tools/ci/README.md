# CI runner lanes for Dependabot pull requests

All runner jobs reachable in a Dependabot pull request share four repository-wide
job concurrency groups, `dependabot-runner-0` through `dependabot-runner-3`.
At most one runner job can execute in each lane. The workflows currently covered
are CI, Zeek comparison, CLI packages, Release dry-run and Compressed capture
benchmark. Matrices assign lanes explicitly without changing their targets,
runner platforms or check names. The PR author, not the user who reruns its
checks, determines whether to use a lane.

Each lane uses GitHub's documented `queue: max`: a new job does not replace an
older waiting job, and up to 100 pending jobs can wait in each lane. Jobs beyond
this limit are canceled by GitHub. GitHub's ordering is by time waiting, not a
guarantee of exact dispatch order or security-fix priority. Inspect any canceled
or stalled check and rerun only as appropriate. The existing workflow-level
concurrency groups still supersede obsolete commits of the *same* PR. These
groups never use the runner lane names.

For jobs using these lane declarations, other PRs, main pushes, schedules,
manual and official release runs have unique job concurrency keys (workflow, job ID, run ID, attempt, and matrix index when
applicable). No check is skipped just because Dependabot authored the PR.
Release PRs run the same dry-run jobs as before and cannot publish. Official
release exact-commit CI requirements are unchanged.

The cap is for jobs from the five repository workflows, not for GitHub's
internally managed Dependabot update jobs, other repositories, or previously
started workflows using an older configuration. It does not reserve account-wide
runner capacity. Security-related PRs remain subject to all checks and the same
four lanes; review security updates promptly rather than bypass the lanes.

Run the inventory regression test locally:

```sh
python3 -m pip install -r tools/ci/requirements.txt
python3 -m unittest discover -s tools/ci -p test_dependabot_lanes.py
```

The normal developer dependency setup (`pip install -r tools/requirements.txt`)
includes this requirement, and `make ci` runs the check via `make ci-checks`.
The check also runs in the existing CI change-detection job and inventories all
PR-triggered workflows. Whenever a runner job or matrix variant is added,
assign it to a lane and update the expected inventory deliberately. If the
Release planner changes, reassess the release-only exclusions. The current
34 possible jobs per PR map to lanes as 9, 8, 9, and 8; six PRs touching all five
workflows yield at most 54 jobs in any lane even before accounting for dependencies.

After rollout, use the Actions job list to verify that multiple Dependabot PRs
run at most four covered jobs concurrently, queued checks eventually finish on
their current commits, and normal PR checks stay parallel. Check overflow and
security update waiting times before increasing concurrency.

References:
- [GitHub workflow/job concurrency](https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/control-workflow-concurrency)
- [GitHub Actions limits](https://docs.github.com/en/actions/reference/limits)
- [GitHub Actions strategy context](https://docs.github.com/en/actions/reference/workflows-and-actions/contexts#strategy-context)

## Automatic main CI supersession

The CI workflow groups first-attempt pushes to main by its branch ref,
`ci-refs/heads/main`. A later admitted run replaces a pending older run and
cancels a running one. Every main push is still configured to run every test
group; a canceled commit is not green. GitHub does not guarantee dispatch order, so verify that the
current main SHA's CI is green, rather than assuming the last surviving run is
for the latest commit.

PR runs still share their own PR-ref group, including PR reruns. A deliberate
rerun of a push to main instead uses `ci-<commit SHA>`, as main CI did before:
it may run alongside automatic main CI and does not cancel it. Rerun all jobs
on the exact original push run only when needed (for example, to recover
an official release's standalone artifact). See [Releasing](../../docs/releasing.md).
Pages, Release and Zeek comparison use separate, unchanged workflow groups.
Non-main branch pushes do not trigger CI; a pull request does.
