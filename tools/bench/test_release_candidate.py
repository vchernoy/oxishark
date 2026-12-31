"""No network, real zip/tar parser, no downloaded programs."""

import copy
import io
import json
import os
import subprocess
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

import release_candidate as rc

SHA = "a" * 40
NAME = "oxishark-x86_64-unknown-linux-musl.tar.gz"


def package(extra=None, previous=False):
    names = ["oxishark", "oxiwatch", "README.md", "LICENSE-APACHE", "LICENSE-MIT"]
    if not previous:
        names.append("oxishark-mcp")
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w:gz") as tar:
        for name in names:
            item = tarfile.TarInfo(name)
            item.size = 3
            tar.addfile(item, io.BytesIO(b"bin"))
        if extra:
            tar.addfile(extra)
    return data.getvalue()


def fixture(sums=None):
    pkg = package()
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as z:
        z.writestr(NAME, pkg)
        z.writestr("SHA256SUMS", sums if sums is not None else rc.digest(pkg) + "  " + NAME + "\n")
    blob = data.getvalue()
    return blob, {
        "name": "release-assets",
        "id": 7,
        "expired": False,
        "size_in_bytes": len(blob),
        "digest": "sha256:" + rc.digest(blob),
        "workflow_run": {
            "id": 9,
            "head_sha": SHA,
            "head_branch": "main",
            "repository_id": 1503908845,
            "head_repository_id": 1503908845,
        },
    }


class ReferenceBanner(unittest.TestCase):
    def test_workflow_accepts_only_the_pinned_reference(self):
        # Run the guard used by both the macOS smoke and the benchmark.
        workflow = Path(__file__).resolve().parents[2] / ".github/workflows/candidate-bench.yml"
        text = workflow.read_text()
        self.assertEqual(text.count("bash tools/bench/check-tshark.sh"), 2)
        self.assertIn("compare:\n    if: github.event_name == 'workflow_dispatch'", text)
        guard = Path(__file__).with_name("check-tshark.sh")
        with tempfile.TemporaryDirectory() as tmp:
            self.check_banners(guard, Path(tmp))

    def check_banners(self, guard, root):
        bindir = root / "oxishark-reference/Wireshark.app/Contents/MacOS"
        bindir.mkdir(parents=True)
        stub = bindir / "tshark"
        stub.write_text('#!/bin/sh\necho "$BANNER"\nexit "$BANNER_STATUS"\n')
        stub.chmod(0o700)
        for banner, expected, status, ok in [
            ("TShark (Wireshark) 4.6.10.", "4.6.10", "0", True),
            ("TShark (Wireshark) 4.2.2 (Git v4.2.2)", "4.2.2", "0", True),
            ("TShark (Wireshark) 4.6.10.\nsecond line", "4.6.10", "0", True),
            ("TShark (Wireshark) 5.0.0.", "4.6.10", "0", False),
            ("Wrong program 4.6.10.", "4.6.10", "0", False),
            ("TShark (Wireshark) 4.6.11.", "4.6.10", "0", False),
            ("TShark (Wireshark) 4.6.10-rc0.", "4.6.10", "0", False),
            ("", "4.6.10", "0", False),
            ("TShark (Wireshark) 4.6.10.", "4.6.10", "1", False),
            ("TShark (Wireshark) 4.2.2", "4.2.2", "1", False),
        ]:
            with self.subTest(banner=banner, status=status):
                result = subprocess.run(
                    ["bash", str(guard)],
                    env={
                        **os.environ,
                        "PATH": str(bindir) + os.pathsep + os.environ["PATH"],
                        "RUNNER_OS": "macOS" if expected == "4.6.10" else "Linux",
                        "RUNNER_TEMP": str(root),
                        "BANNER": banner,
                        "BANNER_STATUS": status,
                        "REFERENCE": expected,
                    },
                    capture_output=True,
                    timeout=5,
                    check=False,
                )
                self.assertEqual(result.returncode == 0, ok, result.stderr.decode())
                if "5.0.0" in banner:
                    self.assertIn(b"Expected TShark 4.6.10, got 5.0.0", result.stderr)

        # An unrelated executable of the right version must not replace the signed one.
        result = subprocess.run(
            ["bash", str(guard)],
            env={
                **os.environ,
                "PATH": str(bindir) + os.pathsep + os.environ["PATH"],
                "RUNNER_OS": "macOS",
                "RUNNER_TEMP": str(root / "different"),
                "BANNER": "TShark (Wireshark) 4.6.10.",
                "BANNER_STATUS": "0",
                "REFERENCE": "4.6.10",
            },
            capture_output=True,
            timeout=5,
            check=False,
        )
        self.assertNotEqual(result.returncode, 0)


class Provenance(unittest.TestCase):
    def test_dry_run(self):
        run = {
            "id": 9,
            "run_attempt": 1,
            "head_sha": SHA,
            "head_branch": "main",
            "name": "Release",
            "path": ".github/workflows/release.yml",
            "event": "workflow_dispatch",
            "status": "completed",
            "conclusion": "success",
            "repository": {"full_name": rc.REPO},
            "head_repository": {"full_name": rc.REPO},
        }
        names = ["Read the version", "Assemble release assets"]
        for target in (
            "aarch64-apple-darwin",
            "x86_64-apple-darwin",
            "x86_64-unknown-linux-musl",
            "aarch64-unknown-linux-musl",
            "x86_64-pc-windows-msvc",
            "aarch64-pc-windows-msvc",
        ):
            names.extend([f"Build {target}", f"Full test suite on {target}"])
        names.extend(
            f"Installer test ({runner})"
            for runner in (
                "ubuntu-24.04",
                "ubuntu-24.04-arm",
                "macos-15",
                "windows-2022",
                "windows-11-arm",
            )
        )
        jobs = [{"name": name, "conclusion": "success"} for name in names]
        jobs.extend(
            {"name": name, "conclusion": "skipped"}
            for name in [
                "Publish the GitHub Release",
                "Official only: CI passed on this commit",
                "Publish the crates to crates.io (official releases only)",
                "Official only: held-out comparison",
                "Install from the published release (${{ matrix.os }})",
            ]
        )
        for i, job in enumerate(jobs):
            for bad in ([], [job, job], [{**job, "conclusion": "failure"}], [jobs[i - 1]]):
                with self.subTest(job=job, bad=bad), self.assertRaises(ValueError):
                    rc.check_run(run, 9, SHA, jobs[:i] + bad + jobs[i + 1 :])
        rc.check_run(run, 9, SHA, jobs)
        for k, v in {
            "id": 8,
            "head_sha": "b" * 40,
            "head_branch": "other",
            "run_attempt": 2,
            "path": "other.yml",
            "event": "pull_request",
            "head_repository": {"full_name": "fork"},
            "conclusion": "failure",
            "status": "running",
        }.items():
            with self.subTest(k=k), self.assertRaises(ValueError):
                rc.check_run({**run, k: v}, 9, SHA, jobs)
        for changed in [jobs[1:], jobs + jobs, [{**j, "conclusion": "success"} for j in jobs]]:
            with self.assertRaises(ValueError):
                rc.check_run(run, 9, SHA, changed)

    def test_bad_input_before_api(self):
        for value in ["1;id", "-1", "1/2", "001"]:
            with patch.object(rc, "api") as api, self.assertRaises(ValueError):
                rc.fetch({"RELEASE_RUN": value, "FROZEN": SHA})
            api.assert_not_called()

    def test_identity(self):
        data, a = fixture()
        self.assertEqual(
            rc.binary(rc.candidate(data, rc.check_artifact([a], 9, SHA), NAME)), b"bin"
        )
        for items in [
            [],
            [a, a],
            [{**a, "expired": True}],
            [{**a, "workflow_run": {**a["workflow_run"], "id": 8}}],
        ]:
            with self.assertRaises(ValueError):
                rc.check_artifact(items, 9, SHA)
        with self.assertRaises(ValueError):
            rc.candidate(data[:-1] + b"X", a, NAME)

    def test_checksums(self):
        line = rc.digest(package()) + "  " + NAME + "\n"
        for sums in ["", "0" * 64 + "  " + NAME, line + line, line.replace(NAME, "../" + NAME)]:
            with self.assertRaises(ValueError):
                rc.candidate(*fixture(sums), NAME)
        old = package(previous=True)
        self.assertEqual(rc.binary(old, rc.digest(old)), b"bin")
        with self.assertRaises(ValueError):
            rc.binary(old, "0" * 64)
        with self.assertRaises(ValueError):
            rc.binary(old)

    def test_unsafe_or_duplicate_member(self):
        for name in ["../escape", "/absolute", "oxishark", "other"]:
            with self.assertRaises(ValueError):
                rc.binary(package(tarfile.TarInfo(name)))
        for kind in [tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.FIFOTYPE]:
            item = tarfile.TarInfo("oxishark-mcp")
            item.type = kind
            with self.assertRaises(ValueError):
                rc.binary(package(item, previous=True))

    def test_previous(self):
        for target, asset_id, digest in rc.TARGETS.values():
            tag = {"type": "commit", "sha": rc.PREVIOUS}
            asset = {
                "id": asset_id,
                "name": f"oxishark-{target}.tar.gz",
                "digest": "sha256:" + digest,
                "state": "uploaded",
            }
            release = {
                "id": 499846739,
                "tag_name": "v0.2.0",
                "draft": False,
                "prerelease": False,
                "assets": [asset],
            }
            rc.check_previous(tag, release, target, asset_id, digest)
            for changed in (
                [{**asset, "id": 7}],
                [{**asset, "digest": "sha256:" + "0" * 64}],
                [],
                [asset, asset],
            ):
                with self.assertRaises(ValueError):
                    rc.check_previous(tag, {**release, "assets": changed}, target, asset_id, digest)
            with self.assertRaises(ValueError):
                rc.check_previous({**tag, "sha": SHA}, release, target, asset_id, digest)

    def test_version(self):
        provenance = {
            "sha": SHA,
            "previous": rc.PREVIOUS,
            "binaries": {"candidate": rc.digest(b"bin")},
        }
        for contents, calls in [(b"bin", 2), (b"substitute", 1)]:
            with (
                patch.object(
                    rc.Path,
                    "read_text",
                    side_effect=['[workspace.package]\nversion="0.3.0"', json.dumps(provenance)],
                ),
                patch.object(rc.Path, "read_bytes", return_value=contents),
                patch.object(
                    rc.subprocess, "check_output", side_effect=[SHA, "oxishark 0.2.0 (wrong)"]
                ) as query,
                self.assertRaises(ValueError),
            ):
                rc.versions()
            self.assertEqual(query.call_count, calls)


class Gzip(unittest.TestCase):
    def setUp(self):
        self.provenance = {"sha": SHA, "binaries": {"candidate": "b" * 64, "previous": "c" * 64}}
        self.reference = ("TShark (Wireshark) 4.2.2", "d" * 64, "4.2.2-ubuntu")
        self.reports = {}
        for name, sha, version in [("candidate", SHA, "0.3.0"), ("previous", rc.PREVIOUS, "0.2.0")]:
            fixtures = []
            rows = []
            tools = ("oxishark", "tshark")
            for size in ("smoke", "regular-smoke", "clipped-smoke", "1", "5"):
                packets = (rc.BENCH["SIZES"][size] - 24) // 3060 * 2
                decoded = 24 + 1530 * packets
                metric = {
                    "exit": 0,
                    "timed_out": False,
                    "seconds": 1,
                    "peak_rss_mib": 12,
                    "stderr_bytes": 0,
                    "memory_limit_mib": 6144,
                    "output_bytes": 123,
                    "sha256": "e" * 64,
                    "decoded_MB_per_second": decoded / 1e6,
                }
                fixtures.append(
                    {
                        "size": size,
                        "packets": packets,
                        "input_identity_status": "verified",
                        "decoded_bytes": decoded,
                        "decoded_sha256": rc.BENCH["KNOWN_HASHES"][size],
                        "compressed_bytes": 234,
                        "compressed_sha256": "f" * 64,
                        "summary_measurement": metric.copy(),
                        "summary": {
                            "input_totals_match_fixture": True,
                            "lost_state_availability": "full",
                            "lost_state_unavailable": [],
                            "lost_state": dict.fromkeys(rc.BENCH["LOST_COUNTERS"], 0),
                            "flow_evictions": 0,
                            "omitted_tcp_frames": 0,
                            "omitted_udp_datagrams": 0,
                        },
                    }
                )
                for fmt in (".gz",) if size.isdigit() else (".pcap", ".gz"):
                    for width in (3, 4):
                        fields = ["frame.number", "frame.len", "ip.proto", "tcp.stream"][:width]
                        comparison = {
                            "exact_expected_rows": True,
                            "expected_rows": packets,
                            "rows": dict.fromkeys(tools, packets),
                            "wrong_rows": dict.fromkeys(tools, 0),
                            "fields": {k: {"mismatched": 0} for k in fields},
                        }
                        rows.append(
                            {
                                "size": size,
                                "format": fmt,
                                "fields": fields,
                                "passed": True,
                                "byte_identical": True,
                                "plain_gzip_parity": True,
                                "comparison": comparison,
                                "runs": {k: metric.copy() for k in tools},
                            }
                        )
            self.reports[name] = {
                "status": "complete",
                "failures": [],
                "binary_source": sha,
                "executable_identity_status": "verified",
                "versions": {
                    "oxishark": f"oxishark {version} ({sha[:12]})",
                    "tshark": self.reference[0],
                },
                "executables": {
                    "oxishark": {"sha256": self.provenance["binaries"][name]},
                    "tshark": {"sha256": self.reference[1]},
                },
                "reference_package": self.reference[2],
                "compatibility_profile": "4.2.2",
                "summary_profile": "modern-required",
                "fixtures": fixtures,
                "measurements": rows,
            }

    def compare(self, reports):
        rc.compare(reports, self.provenance, "0.3.0", self.reference)

    def test_pair(self):
        self.compare(json.loads(json.dumps(self.reports)))
        for name in self.reports:
            for path, value in [
                (("status",), "incomplete"),
                (("failures",), ["timeout"]),
                (("binary_source",), "1" * 40),
                (("versions", "oxishark"), "wrong"),
                (("executables", "oxishark", "sha256"), "a" * 64),
                (("executables", "tshark", "sha256"), "b" * 64),
                (("fixtures", -1, "compressed_bytes"), 235),
                (("fixtures", -1, "compressed_sha256"), "0" * 64),
                (("fixtures", -1, "decoded_bytes"), 234),
                (("fixtures", -1, "decoded_sha256"), "0" * 64),
                (("fixtures", 0, "input_identity_status"), "unverified"),
                (("fixtures", 0, "summary", "lost_state"), {}),
                (("fixtures", 0, "summary_measurement", "exit"), 1),
                (("measurements", -1, "fields", 3), "tcp.port"),
                (("measurements", -1, "passed"), False),
                (("measurements", -1, "comparison", "rows", "tshark"), 1),
                (("measurements", -1, "runs", "oxishark", "timed_out"), True),
                (("measurements", -1, "runs", "oxishark", "sha256"), "a" * 64),
                (("measurements", -1, "runs", "oxishark", "seconds"), float("nan")),
            ]:
                reports = copy.deepcopy(self.reports)
                obj = reports[name]
                for key in path[:-1]:
                    obj = obj[key]
                obj[path[-1]] = value
                with self.subTest(name=name, path=path), self.assertRaises(ValueError):
                    self.compare(reports)

    def test_incomplete_or_unequal(self):
        for name in self.reports:
            for section in ("fixtures", "measurements"):
                for duplicate in (False, True):
                    reports = copy.deepcopy(self.reports)
                    items = reports[name][section]
                    items.pop()
                    if duplicate:
                        items.append(items[0])
                    with self.assertRaises(ValueError):
                        self.compare(reports)
            reports = copy.deepcopy(self.reports)
            for metric in reports[name]["measurements"][-1]["runs"].values():
                metric["sha256"] = "0" * 64
            with self.assertRaises(ValueError):
                self.compare(reports)
