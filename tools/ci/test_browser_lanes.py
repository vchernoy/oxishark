"""Regression tests for CI phase 1: exact coverage, fail-closed joins and artifacts."""

import copy
import itertools
import os
import re
import shlex
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import browser_artifacts as artifacts
import yaml

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github/workflows/ci.yml"
DUAL = (
    "stats",
    "more-stats",
    "problems",
    "connections",
    "alerts",
    "follow",
    "objects",
    "names",
)
NODE = [
    "OXISHARK_PACKET_COMMAND_CLI=1 node --test tools/wasm/packet-command.test.mjs",
    "node tools/wasm/check.mjs",
    "node tools/wasm/check.mjs web/examples",
    "node tools/wasm/hostile.mjs",
]
CHROMIUM = [
    "node tools/wasm/browser.mjs corpus/synthetic/tcp_http.pcap web-screenshot.png",
    "node tools/wasm/browser.mjs --examples web-examples-shots",
    "node tools/wasm/upgrade.mjs chromium",
]
WEBKIT = [
    "node tools/wasm/webkit.mjs",
    "node tools/wasm/upgrade.mjs webkit",
    "node tools/wasm/bytes.mjs",
]
EXPECTED = {
    "wasm-node": NODE,
    "wasm-chromium": CHROMIUM + [f"node tools/wasm/{s}.mjs chromium" for s in DUAL],
    "wasm-webkit": WEBKIT + [f"node tools/wasm/{s}.mjs webkit" for s in DUAL],
}


def browser_sources(entry):
    """Follow repository static imports and literal web dynamic imports used by these tests."""
    pending = [entry]
    seen = set()
    # Generated wasm-bindgen glue is not checked in and does not launch Playwright.
    while pending:
        path = pending.pop().resolve()
        if path in seen or path == ROOT / "web/pkg/oxishark_wasm.js":
            continue
        seen.add(path)
        source = path.read_text(encoding="utf-8")
        yield path, source
        for relative in re.findall(
            r"^\s*import\s+(?:[^;\n]*?\s+from\s+)?[\"'](\.[^\"']+)[\"']",
            source,
            re.MULTILINE,
        ):
            pending.append(path.parent / relative)
        for relative in re.findall(r'join\(root, "(web/[^"]+\.mjs)"\)', source):
            pending.append(ROOT / relative)


def required_engines(command):
    """Derive engine requirements from the actual launch sites, not the lane name."""
    args = shlex.split(command)
    index = next(i for i, arg in enumerate(args) if arg.startswith("tools/wasm/"))
    engines = set()
    for path, source in browser_sources(ROOT / args[index]):
        launches = re.findall(r"(\b[\w]+(?:\[\w+\])?)\.launch\(", source)
        for launch in launches:
            if launch in {"chromium", "webkit"}:
                engines.add(launch)
            elif launch == "engine" and "for (const engine of [chromium, webkit])" in source:
                engines.update(("chromium", "webkit"))
            elif launch in {"playwright[browserName]", "playwright[engine]"}:
                # All existing parameterized commands pass the explicit engine.
                if len(args) != index + 2 or args[index + 1] not in {"chromium", "webkit"}:
                    raise AssertionError(f"missing explicit engine in {command}")
                engines.add(args[index + 1])
            else:
                raise AssertionError(f"unclassified browser launch in {path}: {launch}")
        if re.search(r'["\']playwright["\']', source) and not launches:
            raise AssertionError(f"unclassified Playwright dependency in {path}")
    return engines


class UniqueLoader(yaml.BaseLoader):
    def construct_mapping(self, node, deep=False):
        result = super().construct_mapping(node, deep=deep)
        if len(result) != len(node.value):
            raise ValueError("duplicate workflow YAML key")
        return result


class WorkflowContract(unittest.TestCase):
    def setUp(self):
        self.workflow = yaml.load(WORKFLOW.read_text(encoding="utf-8"), Loader=UniqueLoader)

    def check_inventory(self, workflow):
        jobs = workflow["jobs"]
        for job, expected in EXPECTED.items():
            config = jobs[job]
            self.assertEqual(config["needs"], ["changes", "wasm"])
            self.assertEqual(config["if"], "needs.changes.outputs.browser == 'true'")
            self.assertEqual(config["runs-on"], "ubuntu-latest")
            actual = []
            for step in config["steps"]:
                lines = step.get("run", "").splitlines()
                commands = [
                    line.strip() for line in lines if "node " in line and "tools/wasm/" in line
                ]
                if commands:
                    self.assertNotIn("if", step)
                    self.assertNotIn("continue-on-error", step)
                    actual += commands
            self.assertEqual(actual, expected)
        all_commands = [
            line.strip()
            for job in jobs.values()
            for step in job.get("steps", [])
            for line in step.get("run", "").splitlines()
            if "node " in line and "tools/wasm/" in line
        ]
        self.assertCountEqual(all_commands, sum(EXPECTED.values(), []))
        self.assertEqual(len(all_commands), 26)
        self.assertEqual(jobs["wasm"]["if"], "needs.changes.outputs.site == 'true'")
        for command, group in (
            ("tools/wasm/build.sh", "site"),
            ("cargo build --release", "browser"),
        ):
            steps = [
                (job, s)
                for job, cfg in jobs.items()
                for s in cfg["steps"]
                if s.get("run") == command and job != "oracle"
            ]
            self.assertEqual(len(steps), 1)
            self.assertEqual(steps[0][0], "wasm")
            self.assertEqual(steps[0][1]["if"], f"needs.changes.outputs.{group} == 'true'")
        join = jobs["wasm-check"]
        self.assertEqual(join["name"], "wasm32 build, Node and browser check")
        self.assertEqual(join["if"], "${{ always() }}")
        self.assertEqual(join["needs"], ["changes", "wasm", *EXPECTED])
        self.assertEqual(
            [s["run"] for s in join["steps"] if s.get("run", "").endswith(" gate")],
            ["python3 tools/ci/browser_artifacts.py gate"],
        )

    def test_inventory_and_join(self):
        self.check_inventory(self.workflow)

    def test_negative_inventory(self):
        for change in (
            "drop",
            "duplicate",
            "wrong-engine",
            "flag",
            "skip",
            "weaken",
            "gate",
        ):
            with self.subTest(change=change):
                bad = copy.deepcopy(self.workflow)
                jobs = bad["jobs"]
                step = next(
                    s for s in jobs["wasm-node"]["steps"] if "check.mjs" in s.get("run", "")
                )
                if change == "drop":
                    step["run"] = step["run"].replace("node tools/wasm/hostile.mjs", "")
                elif change == "duplicate":
                    step["run"] += "\nnode tools/wasm/hostile.mjs"
                elif change == "wrong-engine":
                    s = next(
                        s
                        for s in jobs["wasm-webkit"]["steps"]
                        if "stats.mjs webkit" in s.get("run", "")
                    )
                    s["run"] = s["run"].replace("stats.mjs webkit", "stats.mjs chromium")
                elif change == "flag":
                    step["run"] = step["run"].replace("OXISHARK_PACKET_COMMAND_CLI=1 ", "")
                elif change == "skip":
                    step["if"] = "false"
                elif change == "weaken":
                    step["continue-on-error"] = "true"
                else:
                    jobs["wasm-check"]["needs"].remove("wasm-webkit")
                with self.assertRaises(AssertionError):
                    self.check_inventory(bad)

    def check_engine_dependencies(self, workflow):
        jobs = workflow["jobs"]
        for job, expected in EXPECTED.items():
            required = set().union(*(required_engines(command) for command in expected))
            installed = set()
            for step in jobs[job]["steps"]:
                node_path = False
                for raw_line in step.get("run", "").splitlines():
                    line = raw_line.strip()
                    if line.startswith("npx playwright install "):
                        self.assertNotIn("if", step)
                        self.assertNotIn("continue-on-error", step)
                        self.assertEqual(
                            step["env"]["PLAYWRIGHT_VERSION"],
                            "${{ needs.wasm.outputs.playwright_version }}",
                        )
                        self.assertIn('npm install "playwright@$PLAYWRIGHT_VERSION"', step["run"])
                        self.assertIn(
                            """test "$(node -p 'require("playwright/package.json").version')" = """
                            '"$PLAYWRIGHT_VERSION"',
                            step["run"],
                        )
                        install = shlex.split(line)
                        self.assertEqual(
                            install[:4], ["npx", "playwright", "install", "--with-deps"]
                        )
                        installed.update(install[4:])
                    elif line == "export NODE_PATH=/tmp/pw/node_modules":
                        node_path = True
                    elif "node " in line and "tools/wasm/" in line:
                        engines = required_engines(line)
                        self.assertLessEqual(engines, installed, line)
                        if engines:
                            self.assertTrue(node_path, line)
            self.assertEqual(installed, required, job)

    def test_playwright_engine_dependencies(self):
        self.assertEqual(required_engines("node tools/wasm/bytes.mjs"), {"chromium", "webkit"})
        self.assertIn(
            ROOT / "tools/wasm/layouts.mjs",
            {path for path, _ in browser_sources(ROOT / "tools/wasm/bytes.mjs")},
        )
        self.assertEqual(required_engines(NODE[0]), set())
        self.check_engine_dependencies(self.workflow)

    def test_negative_engine_dependencies(self):
        for change in (
            "missing-cross-engine",
            "missing-webkit",
            "conditional",
            "late",
            "wrong-version",
            "node-path",
        ):
            with self.subTest(change=change):
                bad = copy.deepcopy(self.workflow)
                steps = bad["jobs"]["wasm-webkit"]["steps"]
                install = next(s for s in steps if "npx playwright install " in s.get("run", ""))
                if change == "missing-cross-engine":
                    install["run"] = install["run"].replace("chromium webkit", "webkit")
                elif change == "missing-webkit":
                    install["run"] = install["run"].replace("chromium webkit", "chromium")
                elif change == "conditional":
                    install["if"] = "false"
                elif change == "late":
                    steps.remove(install)
                    steps.append(install)
                elif change == "wrong-version":
                    install["env"]["PLAYWRIGHT_VERSION"] = "latest"
                else:
                    first = next(s for s in steps if "webkit.mjs" in s.get("run", ""))
                    first["run"] = first["run"].replace("export NODE_PATH=/tmp/pw/node_modules", "")
                with self.assertRaises(AssertionError):
                    self.check_engine_dependencies(bad)

    def test_kept_system_packages(self):
        """Both lanes restore, before they install, what WebKit saves after its installation."""

        def index(steps, text):
            return next(i for i, s in enumerate(steps) if text in s.get("run", s.get("uses", "")))

        restored = []
        for job in ("wasm-chromium", "wasm-webkit"):
            steps = self.workflow["jobs"][job]["steps"]
            at = index(steps, "actions/cache/restore@")
            install = index(steps, "npx playwright install ")
            # (in archives/ apt compares only the size)
            self.assertIn("/var/cache/apt/archives/partial", steps[at + 1]["run"], job)
            self.assertEqual(at + 2, install, job)
            restored.append(steps[at]["with"])
        self.assertEqual(*restored)
        saved = index(steps, "actions/cache/save@")
        self.assertEqual(saved, install + 1)
        self.assertEqual(steps[saved]["with"]["path"], restored[1]["path"])
        self.assertNotIn(
            "actions/cache/save@", str(self.workflow["jobs"]["wasm-chromium"]["steps"])
        )

    def test_artifact_identity_and_original_outputs(self):
        jobs = self.workflow["jobs"]
        prep = jobs["wasm"]
        self.assertEqual(prep["outputs"]["artifact_id"], "${{ steps.upload.outputs.artifact-id }}")
        self.assertEqual(prep["outputs"]["sha256"], "${{ steps.pack.outputs.sha256 }}")
        self.assertEqual(prep["outputs"]["attempt"], "${{ steps.pack.outputs.attempt }}")
        for job in (*EXPECTED, "wasm-check"):
            steps = jobs[job]["steps"]
            download = next(
                s["with"] for s in steps if s.get("uses") == "actions/download-artifact@v8"
            )
            self.assertEqual(download["artifact-ids"], "${{ needs.wasm.outputs.artifact_id }}")
            self.assertEqual(download["digest-mismatch"], "error")
            self.assertNotIn("name", download)
            self.assertNotIn("run-id", download)
            self.assertNotIn("github-token", download)
            restore = next(s for s in steps if "browser_artifacts.py unpack" in s.get("run", ""))
            self.assertEqual(restore["env"]["BUILD_SHA"], "${{ needs.wasm.outputs.sha256 }}")
            self.assertEqual(restore["env"]["BUILD_ATTEMPT"], "${{ needs.wasm.outputs.attempt }}")
        join = jobs["wasm-check"]["steps"]
        checks = next(
            s["run"] for s in join if s.get("name", "").startswith("Verify the standalone")
        )
        self.assertIn("(cd standalone && sha256sum --strict --check oxishark.html.sha256)", checks)
        self.assertIn("(cd web && sha256sum --strict --check pkg/SHA256SUMS)", checks)
        uploads = {
            s["with"]["name"]: s for s in join if s.get("uses") == "actions/upload-artifact@v7"
        }
        self.assertEqual(set(uploads), {"web", "oxishark-standalone"})
        self.assertEqual(uploads["oxishark-standalone"]["with"]["path"], "standalone/")
        self.assertEqual(
            uploads["oxishark-standalone"]["if"], "needs.changes.outputs.site == 'true'"
        )
        self.assertEqual(
            uploads["web"]["with"]["path"].splitlines(),
            ["web", "web-screenshot.png", "web-examples-shots"],
        )
        self.assertEqual(uploads["web"]["if"], "needs.changes.outputs.browser == 'true'")
        screenshot = [s["with"] for s in join if s.get("uses") == "actions/download-artifact@v8"][1]
        self.assertEqual(
            screenshot["artifact-ids"],
            "${{ needs.wasm-chromium.outputs.screenshots_id }}",
        )
        self.assertEqual(screenshot["digest-mismatch"], "error")
        self.assertNotIn("run-id", screenshot)


class GateContract(unittest.TestCase):
    def test_gate_all_child_outcomes(self):
        states = ("success", "skipped", "cancelled", "failure", "")
        for site, browser, changes in itertools.product(
            ("true", "false", ""), ("true", "false", ""), states
        ):
            for values in itertools.product(states, repeat=4):
                env = {"CHANGES": changes, "SITE": site, "BROWSER": browser}
                env.update(zip(("PREPARE", "NODE", "CHROMIUM", "WEBKIT"), values, strict=True))
                expected = (
                    changes == "success"
                    and site != ""
                    and browser != ""
                    and not (browser == "true" and site == "false")
                    and values
                    == (("success" if site == "true" else "skipped"),)
                    + (("success" if browser == "true" else "skipped"),) * 3
                )
                try:
                    artifacts.gate(env)
                except ValueError:
                    self.assertFalse(expected, env)
                else:
                    self.assertTrue(expected, env)


class ArtifactContract(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "build"
        self.receiver = Path(self.temp.name) / "receive"
        self.receiver.mkdir()
        self.archive = Path(self.temp.name) / "build.tar.gz"
        self.metadata = {"commit": "testsha", "run_id": "7", "attempt": "1"}
        for name in artifacts.SITE | artifacts.NATIVE | {"web/index.html"}:
            file = self.root / name
            file.parent.mkdir(parents=True, exist_ok=True)
            if name in artifacts.NATIVE:
                file.write_bytes(name.encode())
                file.chmod(0o755)
            else:
                file.write_text(name, encoding="utf-8")

    def pack(self, browser=True):
        return artifacts.pack(self.root, self.archive, self.metadata, browser, {"rustc": "test"})

    def test_browser_build_roundtrip(self):
        digest = self.pack()
        artifacts.unpack(self.receiver, self.archive, self.metadata, True, digest)
        for name in artifacts.SITE | artifacts.NATIVE | {"web/index.html"}:
            self.assertEqual((self.root / name).read_bytes(), (self.receiver / name).read_bytes())
        for name in artifacts.NATIVE:
            self.assertTrue(os.access(self.receiver / name, os.X_OK))

    def test_site_only_excludes_native(self):
        digest = self.pack(False)
        artifacts.unpack(self.receiver, self.archive, self.metadata, False, digest)
        self.assertFalse((self.receiver / "target").exists())

    def test_wrong_identity_digest_and_scope_rejected(self):
        digest = self.pack()
        for metadata, scope, sha in (
            ({**self.metadata, "run_id": "8"}, True, digest),
            ({**self.metadata, "attempt": "2"}, True, digest),
            ({**self.metadata, "commit": "other"}, True, digest),
            (self.metadata, True, "0" * 64),
            (self.metadata, False, digest),
        ):
            with self.assertRaises(ValueError):
                artifacts.unpack(self.receiver, self.archive, metadata, scope, sha)

    def test_missing_executable_rejected(self):
        (self.root / sorted(artifacts.NATIVE)[0]).unlink()
        with self.assertRaises(ValueError):
            self.pack()

    def test_nonexecutable_binary_rejected(self):
        (self.root / sorted(artifacts.NATIVE)[0]).chmod(0o644)
        with self.assertRaises(ValueError):
            self.pack()

    def test_symlink_and_missing_site_rejected(self):
        source = self.root / sorted(artifacts.SITE)[0]
        source.unlink()
        with self.assertRaises(ValueError):
            self.pack()
        source.symlink_to("/bin/true")
        with self.assertRaises(ValueError):
            self.pack()

    def test_bad_path_or_duplicate_rejected_even_with_valid_archive_digest(self):
        self.pack()
        for name in ("../outside", "/tmp/outside", "web/index.html"):
            with self.subTest(name=name):
                bad = self.archive.with_name("bad.tar.gz")
                with (
                    tarfile.open(self.archive) as original,
                    tarfile.open(bad, "w:gz") as tar,
                ):
                    for info in original.getmembers():
                        with original.extractfile(info) as source:
                            tar.addfile(info, source)
                    tar.addfile(tarfile.TarInfo(name))
                with self.assertRaises(ValueError):
                    artifacts.unpack(self.receiver, bad, self.metadata, True, artifacts.digest(bad))

    def test_destination_and_missing_tree_files_fail_closed(self):
        sha = self.pack()
        (self.receiver / "web").mkdir()
        (self.receiver / "web/index.html").symlink_to("/bin/true")
        with self.assertRaises(ValueError):
            artifacts.unpack(self.receiver, self.archive, self.metadata, True, sha)
        (self.receiver / "web/index.html").unlink()
        (self.receiver / "web/extra").write_text("stale", encoding="utf-8")
        with self.assertRaises(ValueError):
            artifacts.unpack(self.receiver, self.archive, self.metadata, True, sha)

    def test_identity_checks_commit_run_and_attempt(self):
        env = {"GITHUB_SHA": "abc", "GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "2"}
        (self.root / "Cargo.lock").write_text("test lock", encoding="utf-8")
        with patch.object(artifacts, "command", side_effect=["abc", "tree", "v24"]):
            identity = artifacts.identity(self.root, env, "1")
        self.assertEqual(identity["attempt"], "1")
        for metadata, attempt, commit in ((env, "3", "abc"), (env, "1", "other")):
            with (
                patch.object(artifacts, "command", return_value=commit),
                self.assertRaises(ValueError),
            ):
                artifacts.identity(self.root, metadata, attempt)


if __name__ == "__main__":
    unittest.main()
