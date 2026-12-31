"""Read-only package benchmark. Fetch with Actions read access, execute in a separate step."""

import hashlib
import io
import json
import math
import os
import platform
import re
import runpy
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

import tomllib

REPO = "vchernoy/oxishark"
PREVIOUS = "666af150440389f616e7306f5f32f0f2864a364a"
# Official v0.2.0 release 499846739, pinned asset IDs and digests observed before the run.
TARGETS = {
    ("Linux", "x86_64"): (
        "x86_64-unknown-linux-musl",
        953654412,
        "8f70a261fafd552b94a174c741ee122986062163ec06c060d5863f45fb8ad603",
    ),
    ("Darwin", "arm64"): (
        "aarch64-apple-darwin",
        953654334,
        "e1bc172d17b610118f89f8144f9e140433d294794a8fce4a6eaa641a27ee3c95",
    ),
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def check_run(run, run_id, sha, jobs):
    require(
        run["id"] == run_id
        and run["run_attempt"] == 1
        and run["repository"]["full_name"] == run["head_repository"]["full_name"] == REPO
        and run["event"] == "workflow_dispatch"
        and run["head_branch"] == "main"
        and run["path"] == ".github/workflows/release.yml"
        and run["name"] == "Release"
        and run["head_sha"] == sha
        and run["status"] == "completed"
        and run["conclusion"] == "success",
        "wrong Release run",
    )
    check_jobs(jobs)


def check_jobs(jobs):
    # Observed dry run 52136333921: skipped matrices are not expanded.
    success = {"Read the version", "Assemble release assets"}
    for arch in ("aarch64", "x86_64"):
        for suffix in ("unknown-linux-musl", "apple-darwin", "pc-windows-msvc"):
            target = f"{arch}-{suffix}"
            success.update((f"Build {target}", f"Full test suite on {target}"))
    for os_name in (
        "ubuntu-24.04",
        "ubuntu-24.04-arm",
        "macos-15",
        "windows-2022",
        "windows-11-arm",
    ):
        success.add(f"Installer test ({os_name})")
    skipped = {
        "Publish the GitHub Release",
        "Publish the crates to crates.io (official releases only)",
        "Official only: CI passed on this commit",
        "Official only: held-out comparison",
        "Install from the published release (${{ matrix.os }})",
    }
    expected = dict.fromkeys(success, "success") | dict.fromkeys(skipped, "skipped")
    require(
        len(jobs) == len(expected) and {j["name"]: j["conclusion"] for j in jobs} == expected,
        "unexpected dry-run jobs or conclusions",
    )


def check_previous(tag, release, target, old_id, old_hash):
    require(
        tag["type"] == "commit"
        and tag["sha"] == PREVIOUS
        and release["id"] == 499846739
        and release["tag_name"] == "v0.2.0"
        and release["draft"] is False
        and release["prerelease"] is False
        and [
            (a["id"], a["digest"], a["state"])
            for a in release["assets"]
            if a["name"] == f"oxishark-{target}.tar.gz"
        ]
        == [(old_id, "sha256:" + old_hash, "uploaded")],
        "unexpected v0.2.0 release or asset",
    )


def check_artifact(items, run_id, sha):
    assets = [a for a in items if a["name"] == "release-assets"]
    require(len(assets) == 1, "missing or ambiguous release-assets")
    a = assets[0]
    owner = a["workflow_run"]
    require(
        a["expired"] is False
        and owner["repository_id"] == owner["head_repository_id"] == 1503908845
        and owner["head_branch"] == "main"
        and owner["id"] == run_id
        and owner["head_sha"] == sha
        and type(a["id"]) is int
        and a["id"] > 0
        and 0 < a["size_in_bytes"] <= 512 << 20
        and re.fullmatch("sha256:[0-9a-f]{64}", a["digest"]),
        "invalid artifact",
    )
    return a


def digest(data):
    return hashlib.sha256(data).hexdigest()


def candidate(data, artifact, name):
    require(
        len(data) == artifact["size_in_bytes"] and "sha256:" + digest(data) == artifact["digest"],
        "artifact digest mismatch",
    )
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        # Read just these two exact names into memory. Never extract archive paths.
        for key, limit in [("SHA256SUMS", 4096), (name, 128 << 20)]:
            require(z.namelist().count(key) == 1 and z.getinfo(key).file_size <= limit, key)
        package = z.read(name)
        sums = z.read("SHA256SUMS").decode("ascii").splitlines()
        require(
            [s for s in sums if s.endswith(name)] == [digest(package) + "  " + name],
            "candidate checksum mismatch",
        )
        return package


def binary(data, previous_hash=None):
    if previous_hash is not None:
        require(digest(data) == previous_hash, "previous archive checksum mismatch")
    names = {"oxishark", "oxiwatch", "LICENSE-APACHE", "LICENSE-MIT", "README.md"}
    if previous_hash is None:
        names.add("oxishark-mcp")
    result = None
    with tarfile.open(fileobj=io.BytesIO(data), mode="r|gz") as tar:
        for member in tar:
            require(
                member.name in names
                and member.isreg()
                and not member.issparse()
                and 0 < member.size <= 96 << 20,
                "invalid member",
            )
            names.remove(member.name)
            if member.name == "oxishark":
                result = tar.extractfile(member).read()
    require(not names and result, "incomplete package")
    return result


def api(path, raw=False):
    headers = (
        ["-H", "Accept: application/octet-stream"] if path.startswith("releases/assets/") else []
    )
    data = subprocess.check_output(["gh", "api", f"repos/{REPO}/{path}", *headers], timeout=180)
    return data if raw else json.loads(data)


def fetch(env):
    sha = env["FROZEN"]
    number = env["RELEASE_RUN"]
    require(
        re.fullmatch("[1-9][0-9]{0,18}", number)
        and re.fullmatch("[0-9a-f]{40}", sha)
        and env["GITHUB_REPOSITORY"] == REPO
        and env["GITHUB_REF"] == "refs/heads/main"
        and sha
        == env["GITHUB_SHA"]
        == subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip(),
        "expected exact frozen main and numeric run",
    )
    target, old_id, old_hash = TARGETS[platform.system(), platform.machine()]
    path = f"actions/runs/{number}"
    run = api(path)
    require(run["workflow_id"] == api("actions/workflows/release.yml")["id"], "workflow ID")
    check_run(run, int(number), sha, api(path + "/jobs?per_page=100")["jobs"])
    if run.get("inputs"):
        require(run["inputs"].get("kind") == "dry-run", "not a dry run")
    art = check_artifact(api(path + "/artifacts?per_page=100")["artifacts"], int(number), sha)
    data = api(f"actions/artifacts/{art['id']}/zip", True)
    archive = candidate(data, art, f"oxishark-{target}.tar.gz")
    check_previous(
        api("git/ref/tags/v0.2.0")["object"], api("releases/tags/v0.2.0"), target, old_id, old_hash
    )
    old = api(f"releases/assets/{old_id}", True)
    require(api(path)["run_attempt"] == 1, "run changed while fetching")
    binaries = {}
    for name, contents in [
        ("candidate", binary(archive)),
        ("previous", binary(old, old_hash)),
    ]:
        binaries[name] = digest(contents)
        with open(name, "xb") as stream:
            stream.write(contents)
        Path(name).chmod(0o500)
    print(
        json.dumps(
            {
                "sha": sha,
                "binaries": binaries,
                "run": number,
                "target": target,
                "artifact": art["id"],
                "digest": art["digest"],
                "archive": digest(archive),
                "previous": PREVIOUS,
                "previous_asset": old_id,
                "previous_archive": old_hash,
            }
        )
    )


def versions():
    version = tomllib.loads(Path("Cargo.toml").read_text())["workspace"]["package"]["version"]
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    provenance = json.loads(Path("evidence/provenance.json").read_text())
    require(provenance["sha"] == head and provenance["previous"] == PREVIOUS, "source mismatch")
    for exe, v, sha in [
        ("./candidate", version, head),
        ("./previous", "0.2.0", PREVIOUS),
        ("target/release/oxishark", version, head),
    ]:
        if exe.startswith("./"):
            require(
                digest(Path(exe).read_bytes()) == provenance["binaries"][exe[2:]], "binary changed"
            )
        banner = subprocess.check_output([exe, "--version"], text=True, timeout=15).strip()
        require(banner == f"oxishark {v} ({sha[:12]})", f"version mismatch: {exe}")
        print(exe, banner, digest(Path(exe).read_bytes()))


# Use the frozen generator's canonical hashes even under python -I.
BENCH = runpy.run_path(str(Path(__file__).with_name("large_gzip.py")))
FIELDS = ("frame.number", "frame.len", "ip.proto")
SMOKE = ("smoke", "regular-smoke", "clipped-smoke")
SIZES = (*SMOKE, "1", "5")


def check_metric(run):
    require(
        run["exit"] == run["stderr_bytes"] == 0
        and run["timed_out"] is False
        and run["memory_limit_mib"] == 6144
        and run["output_bytes"] > 0
        and re.fullmatch("[a-f0-9]{64}", run["sha256"])
        and all(
            type(v) in (float, int) and math.isfinite(v) and v > 0
            for v in (run["seconds"], run["peak_rss_mib"])
        ),
        "failed or incomplete measurement",
    )
    return run["sha256"], run["output_bytes"]


def check_gzip(report, sha, banner, binary_hash, reference):
    require(
        report["status"] == "complete"
        and report["failures"] == []
        and report["executable_identity_status"] == "verified"
        and report["binary_source"] == sha
        and report["versions"]["oxishark"] == banner
        and report["executables"]["oxishark"]["sha256"] == binary_hash
        and report["summary_profile"] == "modern-required"
        and report["compatibility_profile"] == "4.2.2"
        and (
            report["versions"]["tshark"],
            report["executables"]["tshark"]["sha256"],
            report["reference_package"],
        )
        == reference,
        "incomplete or misattributed gzip report",
    )
    fixtures = {}
    for f in report["fixtures"]:
        size = f["size"]
        require(size in SIZES and size not in fixtures, "unexpected fixture")
        packets = (BENCH["SIZES"][size] - 24) // 1530 // 2 * 2
        summary = f["summary"]
        check_metric(f["summary_measurement"])
        require(
            f["input_identity_status"] == "verified"
            and f["packets"] == packets
            and f["decoded_bytes"] == 24 + 1530 * packets
            and f["decoded_sha256"] == BENCH["KNOWN_HASHES"][size]
            and f["compressed_bytes"] > 0
            and re.fullmatch("[0-9a-f]{64}", f["compressed_sha256"])
            and summary["input_totals_match_fixture"] is True
            and summary["lost_state_availability"] == "full"
            and summary["lost_state_unavailable"] == []
            and all(summary["lost_state"].get(k) == 0 for k in BENCH["LOST_COUNTERS"])
            and all(
                summary[k] == 0
                for k in ("flow_evictions", "omitted_tcp_frames", "omitted_udp_datagrams")
            ),
            "fixture or state mismatch",
        )
        fixtures[size] = (
            f["decoded_bytes"],
            f["decoded_sha256"],
            f["compressed_bytes"],
            f["compressed_sha256"],
        )
    require(set(fixtures) == set(SIZES), "missing fixture")
    pending = {
        (s, fmt, fields)
        for s in SIZES
        for fmt in ((".pcap", ".gz") if s in SMOKE else (".gz",))
        for fields in (FIELDS, (*FIELDS, "tcp.stream"))
    }
    outputs = {}
    for row in report["measurements"]:
        size, fmt, fields = row["size"], row["format"], tuple(row["fields"])
        key = (size, fmt, fields)
        require(key in pending, "duplicate or unexpected query")
        pending.remove(key)
        comparison = row["comparison"]
        count = (fixtures[size][0] - 24) // 1530
        tools = ("oxishark", "tshark")
        require(
            row["passed"] is True
            and row["byte_identical"] is True
            and (size not in SMOKE or fmt != ".gz" or row["plain_gzip_parity"] is True)
            and comparison["exact_expected_rows"] is True
            and comparison["expected_rows"] == count
            and comparison["rows"] == dict.fromkeys(tools, count)
            and comparison["wrong_rows"] == dict.fromkeys(tools, 0)
            and set(comparison["fields"]) == set(fields)
            and all(c["mismatched"] == 0 for c in comparison["fields"].values())
            and set(row["runs"]) == set(tools),
            "incomplete or unequal output",
        )
        for run in row["runs"].values():
            value = check_metric(run)
            require(outputs.setdefault((size, fields), value) == value, "output hash mismatch")
            require(
                run["decoded_MB_per_second"] == fixtures[size][0] / 1_000_000 / run["seconds"],
                "invalid throughput",
            )
    require(not pending, "missing query")
    return fixtures, outputs


def compare(reports, provenance, version, reference):
    candidate = provenance["sha"]
    results = []
    for package, sha, v in [("candidate", candidate, version), ("previous", PREVIOUS, "0.2.0")]:
        results.append(
            check_gzip(
                reports[package],
                sha,
                f"oxishark {v} ({sha[:12]})",
                provenance["binaries"][package],
                reference,
            )
        )
    require(results[0] == results[1], "different inputs or outputs across packages")


if __name__ == "__main__":
    if sys.argv[1:] == ["fetch"]:
        fetch(os.environ)
    elif len(sys.argv) == 5 and sys.argv[1] == "gzip":
        root, ref, package_version = sys.argv[2:]
        reports = {
            name: json.loads((Path(root) / f"gzip-{name}" / "report.json").read_text())
            for name in ("candidate", "previous")
        }
        compare(
            reports,
            json.loads(Path("evidence/provenance.json").read_text()),
            tomllib.loads(Path("Cargo.toml").read_text())["workspace"]["package"]["version"],
            (BENCH["version"](ref), digest(Path(ref).read_bytes()), package_version),
        )
    elif sys.argv[1:] == ["versions"]:
        versions()
    else:
        sys.exit("expected fetch, versions or gzip ROOT REFERENCE PACKAGE_VERSION")
