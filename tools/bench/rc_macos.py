"""Validate this test branch and fetch packages for a separate frozen source checkout."""

import json
import os
import platform
import runpy
import subprocess
from pathlib import Path

SHA = "1db28f6115b61b3bb334ee1866a6ecc0bd3f8441"
RUN = 52997726537
BRANCH = "dot/rc-1db28f61-macos-bench"
TEST = Path(__file__).resolve().parents[2]
SOURCE = Path.cwd()
TOOLS = runpy.run_path("tools/bench/release_candidate.py")
require = TOOLS["require"]
api = TOOLS["api"]
digest = TOOLS["digest"]


def git(root, *args):
    return subprocess.check_output(["git", "-C", root, *args], text=True).strip()


def validate():
    require(
        os.environ["GITHUB_REPOSITORY"] == TOOLS["REPO"]
        and os.environ["GITHUB_EVENT_NAME"] == "push"
        and os.environ["GITHUB_REF"] == f"refs/heads/{BRANCH}"
        and git(TEST, "rev-parse", "HEAD") == os.environ["GITHUB_SHA"]
        and git(SOURCE, "rev-parse", "HEAD") == SHA
        and not git(SOURCE, "status", "--porcelain")
        and api("branches/main")["commit"]["sha"] == SHA,
        "unexpected checkout or main",
    )
    git(TEST, "merge-base", "--is-ancestor", SHA, "HEAD")
    paths = git(TEST, "diff", "--no-renames", "--name-only", SHA, "HEAD", "--")
    require(
        paths.splitlines() == [".github/workflows/rc-macos.yml", "tools/bench/rc_macos.py"],
        "unexpected test branch delta",
    )
    return release_metadata()


def release_metadata():
    path = f"actions/runs/{RUN}"
    run = api(path)
    require(
        run["workflow_id"] == api("actions/workflows/release.yml")["id"]
        and run["repository"]["id"] == run["head_repository"]["id"] == 1503908845,
        "unexpected Release workflow",
    )
    # check_run calls the frozen check_jobs, including the skipped publication jobs.
    TOOLS["check_run"](run, RUN, SHA, api(path + "/jobs?per_page=100")["jobs"])
    if run.get("inputs"):
        require(run["inputs"].get("kind") == "dry-run", "not dry-run")
    art = TOOLS["check_artifact"](api(path + "/artifacts?per_page=100")["artifacts"], RUN, SHA)
    require(
        art["id"] == 18343527303
        and art["size_in_bytes"] == 32825679
        and art["digest"] == "sha256:d3368e9f67efcd453d3a014bd6908de802fd2d5298e282717e5b784fd84bf2c7",
        "unexpected dry-run artifact",
    )
    return art


def main():
    require((platform.system(), platform.machine()) == ("Darwin", "arm64"), "wrong host")
    target, old_id, old_hash = TOOLS["TARGETS"]["Darwin", "arm64"]
    art = validate()
    TOOLS["check_previous"](
        api("git/ref/tags/v0.2.0")["object"], api("releases/tags/v0.2.0"), target, old_id, old_hash
    )
    data = api(f"actions/artifacts/{art['id']}/zip", True)
    archive = TOOLS["candidate"](data, art, f"oxishark-{target}.tar.gz")
    current = TOOLS["binary"](archive)
    require(
        digest(current) == "965d3f089d9bea215070bf00a97a47d7d879aa5e7b7ff6b258a6700d2d114499",
        "public RC CLI mismatch",
    )
    previous = TOOLS["binary"](api(f"releases/assets/{old_id}", True), old_hash)
    require(validate()["digest"] == art["digest"], "artifact changed")
    binaries = {}
    for name, contents in [("candidate", current), ("previous", previous)]:
        binaries[name] = digest(contents)
        with open(name, "xb") as stream:
            stream.write(contents)
        Path(name).chmod(0o500)
    evidence = {
        "sha": SHA,
        "test_commit": os.environ["GITHUB_SHA"],
        "binaries": binaries,
        "run": str(RUN),
        "target": target,
        "artifact": art["id"],
        "digest": art["digest"],
        "archive": digest(archive),
        "previous": TOOLS["PREVIOUS"],
        "previous_asset": old_id,
        "previous_archive": old_hash,
    }
    Path("evidence").mkdir()
    Path("evidence/provenance.json").write_text(json.dumps(evidence))


if __name__ == "__main__":
    main()
