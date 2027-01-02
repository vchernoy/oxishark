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
42 possible jobs per PR map to lanes as 11, 10, 11, and 10; six PRs touching all five
workflows yield at most 66 jobs in any lane even before accounting for dependencies.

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


## Browser CI lanes (#1201)

The `wasm` job builds the site once and, for browser-enabled runs, the native
release binaries once. It records the exact merge checkout, tree, run ID,
producer attempt, Cargo.lock hash, Rust and wasm-bindgen versions, Node version,
platform/libc and build flags. A compressed artifact preserves executable modes
and carries the individual file manifest. Download only its upload ID from this
workflow, verify the archive digest and manifest, and restore only the expected
web tree and binaries. A failed-only rerun may reuse a successful producer from
the same workflow run with its original attempt recorded in the job outputs;
missing, expired, wrong-SHA or incompatible artifacts fail the check. Rerun all
jobs if the intermediate artifact has expired. No cross-run cache supplies the
executables. The exact local checkout and all per-file hashes must match before
tests run. The browser lanes use the same Playwright version resolved once in
preparation.

Node, Chromium and WebKit run the original 26 Node commands, each once.
The WebKit lane installs both engines because its existing `bytes.mjs` invocation
and imported `checkLayouts()` helper each launch both browsers. Chromium installs
only Chromium; Node requires neither engine. The original serial job already
had both engines available when it reached the cross-browser checks. The
`wasm-check` job retains the original required check name and explicitly
requires each expected child to succeed; disabled lanes must be skipped and a
failed detector or missing result fails. Site-only changes build and verify the
standalone, while browser-disabled changes do not build native release binaries.
The final original `oxishark-standalone` (checksum included) and `web` artifacts
keep their names/layout: the latter joins the verified built tree with Chromium's
screenshots. Stable artifact names are replaced only within the same exact-run
rerun. Intermediate artifacts expire after three days. Release continues to
locate the standalone in a successful push-to-main CI for its exact commit.

The Ubuntu packages that the browsers need (140 MB for WebKit) are kept in a
cache, because the mirror is slow at times: four installations of 30 December
2026 took 14 to 40 minutes. The WebKit lane saves them right after the
installation, under the runner image and the Playwright version; both lanes
restore them. `apt-get` still reads the lists of the mirror and downloads what is
new there, so an old cache only means more to download. The restored files go to
`archives/partial`, because `apt-get` compares the hash of a file only there.

The four Dependabot concurrency groups remain repository-wide, including these jobs;
no new runner class or quota.

## The comparison with tshark in parts (#1201)

`oracle.py` runs the commands of `make oracle` four at a time, which is one per core.
CI has three jobs (`oracle-part`) that each run a third of them; the job `oracle` keeps
the check name `tshark comparison` and passes only if all parts passed, or if the change
needs none. Locally, `python3 tools/ci/oracle.py` runs all of them on one machine.

- **Nothing is left out.** The list is what `make -n oracle` prints, so a command added to
  the Makefile needs nothing else. A job gets its part from `strategy.job-index` and
  `strategy.job-total`: the parts are always as many as the jobs. `test_oracle.py` checks
  that the parts together are the whole recipe, each command once.
- **The commands do not depend on each other.** Their temporary files have names of their
  own, and no command reads what another one writes. Only `live.py` (captures on loopback)
  and `tools/replay/check.py` (measures how soon alerts come) get the machine for
  themselves, before the others.
- **The times** in `oracle.py` only decide the order and the part. The output has the time
  of every command: when the parts drift apart, copy the new times.
- After a failure the other commands still run; the end of the output lists what failed.

For more or fewer parts change the matrix, and the lanes in `test_dependabot_lanes.py`.


## Description metadata only (#1560)

On pull requests targeting main, the regular change detector can omit product checks for a
literal description-value change in `crates/oxiwatch/Cargo.toml` or
`packaging/homebrew/oxishark.rb.tmpl`. It compares raw bytes on both the PR diff and the actual
merge checkout, requires an ordinary non-executable file, and permits only a single safe
one-line literal with every other byte unchanged. The manifest is parsed as TOML; the formula
literal cannot contain Ruby escapes, interpolation, or release-template substitution markers.
Unfamiliar syntax, missing commits, a different merge checkout, mode changes, added, removed
or renamed files, and detector failures never qualify. Changes to the detector and its tests
run full checks, including release and Zeek dry runs. No product code may consume these metadata
strings; the CI tests check that Rust does not reference `CARGO_PKG_DESCRIPTION`.

The regular CI, release and Zeek PR workflows all require the whole diff to pass this proof.
They omit expensive work only when all changed paths are proven description edits or existing,
ordinarily modified prose files
from #1543: README.md, THIRD-PARTY-NOTICES.md, and docs/live-input.md. They still run their
regular site and TShark checks. A new, renamed, deleted, mode-changed or unlisted companion
file leaves those workflows' original classification in place (including full regular CI for
an accompanying manifest/formula edit).
Their existing path filters and check names remain; the detector and its tests additionally
trigger both workflows on a PR. No main push, manual run, tag, pre-release or official release
uses the description shortcut; the normal formula audit continues to run before publication.
