"""Examples for changes.py: python3 -m unittest discover -s tools/ci

`python3 tools/ci/test_changes.py --table` prints them as a table.
"""

import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import changes
import yaml
from changes import ALL, FORMULA, GROUPS, WATCH_MANIFEST, groups, select

ROOT = Path(__file__).resolve().parents[2]

WEB = {"site", "browser"}
EXAMPLES = {
    # Documentation.
    "CLAUDE.md": set(),
    "tools/oracle/README.md": set(),
    "crates/new-crate/README.md": {"rust"},
    "docs/guide-nxdomain.md": WEB,
    "docs/guide-tls-sni.md": WEB,
    "docs/guide-json.md": WEB,
    "docs/oxiwatch.md": {"site"},
    "docs/agents.md": {"site", "oracle"},
    "docs/research/plugins.md": {"site"},
    "docs/release-notes/0.2.0.md": set(),
    "docs/images/fields.svg": {"site"},
    "docs/tshark-versions.md": {"site", "oracle"},
    "README.md": {"site", "oracle"},
    # The page.
    "web/social-preview.png": {"site"},
    "web/index.html": WEB,
    "web/style.css": WEB,
    "web/worker.js": WEB,
    "web/icon.svg": WEB,
    "web/legend.mjs": WEB | {"oracle"},
    "web/examples/varied.pcap": ALL,
    "tools/wasm/mobile.mjs": WEB | {"python"},
    "tools/wasm/package-lock.json": ALL,
    "tools/wasm/build.sh": ALL,
    # Programs.
    "crates/oxiwatch/src/conn.rs": ALL,
    "crates/oxiwatch/tests/data/holes.pcap.gz": ALL,
    "crates/oxiwatch/Cargo.toml": ALL,
    "crates/oxiwatch/build.rs": ALL,
    "crates/oxishark-wasm/src/session.rs": WEB | {"rust"},
    "crates/oxishark-mcp/src/rpc.rs": {"rust", "oracle"},
    "crates/oxishark-mcp/Cargo.toml": ALL,
    "crates/oxishark-core/src/dissect.rs": ALL,
    "crates/oxishark-cli/src/main.rs": ALL,
    "crates/oxishark-cli/tests/cli_usage.rs": ALL,
    "crates/oxishark-cli/tests/live.rs": ALL,
    "crates/oxishark-cli/completions/oxishark.bash": ALL,
    "crates/oxishark-filter/src/lib.rs": ALL,
    "crates/oxishark-input/src/lib.rs": ALL,
    "crates/oxishark-input/src/live.rs": ALL,
    # Tools and test data.
    "tools/zeek/compare.py": {"python"},
    "tools/replay/check.py": {"python", "oracle"},
    "tools/bench/gen.py": {"python"},
    "tools/oracle/dhcp.py": WEB | {"python", "oracle"},
    "tools/oracle/live.py": WEB | {"python", "oracle"},
    "tools/agents/questions.json": {"python", "oracle"},
    "tools/agents/evidence-cases.json": WEB | {"python", "oracle"},
    "tools/agents/evidence.test.mjs": ALL,
    "tools/corpus/gen_random.py": {"python", "oracle"},
    "corpus/synthetic/dns_basic.pcap": ALL,
    "docs/samples/dns_basic.pcap": ALL,
    # Shared or unknown: everything.
    ".github/workflows/ci.yml": ALL,
    ".github/workflows/zeek.yml": ALL,
    "Cargo.lock": ALL,
    "Cargo.toml": ALL,
    "rust-toolchain.toml": ALL,
    "Makefile": ALL,
    "deny.toml": ALL,
    "tools/requirements.txt": ALL,
    "tools/pyproject.toml": ALL,
    "tools/check_conflict_markers.sh": ALL,
    "tools/ci/changes.py": ALL,
    "tools/ci/test_changes.py": ALL,
    "packaging/install.sh": ALL,
    "fuzz/Cargo.lock": ALL,
    "crates/new-crate/src/lib.rs": ALL,
    "tools/new-directory/x.py": ALL,
    "new-file": ALL,
}

HEAD = '<head>\n<title>t</title>\n<link rel="stylesheet" href="style.css">\n</head>\n'
TAGS = (
    '<meta name="description" content="Open captures.">\n'
    '<meta property="og:image:width" content="1200">\n'
    '<meta name="twitter:card" content="summary_large_image">\n'
)
WITH_TAGS = HEAD.replace("<link", TAGS + "<link")
MANIFEST = b'[package]\nname = "oxiwatch"\ndescription = "Network logs"\nversion.workspace = true\n'
FORMULA_TEXT = b'# Formula\nclass Oxishark < Formula\n  desc "Packet analyzer"\n  homepage "https://oxishark.org/"\nend\n'
MANIFEST_NEW = MANIFEST.replace(b"Network logs", b"Network connection logs")
FORMULA_NEW = FORMULA_TEXT.replace(b"Packet analyzer", b"Packet and connection analyzer")


class Classify(unittest.TestCase):
    def test_examples(self):
        for path, want in EXAMPLES.items():
            with self.subTest(path):
                self.assertEqual(groups(path), want)

    def test_mixed_changes_run_what_any_path_needs(self):
        self.assertEqual(select(["docs/wasm.md", "tools/zeek/compare.py"]), {"site", "python"})
        self.assertEqual(select(["CLAUDE.md", "new-file"]), ALL)
        self.assertEqual(select(["web/style.css", "crates/oxishark-core/src/lib.rs"]), ALL)

    def test_rules(self):
        for pattern, found in changes.RULES:
            with self.subTest(pattern):
                self.assertLessEqual(found, ALL)
                self.assertTrue("site" in found or "browser" not in found)  # it needs the bundle

    def test_no_paths_run_everything(self):
        self.assertEqual(select([]), ALL)

    def test_preview_tags(self):
        """#807: only link-preview tags and the picture changed."""
        paths = ["web/index.html", "web/social-preview.png"]
        self.assertEqual(select(paths, [HEAD, WITH_TAGS]), {"site"})
        for page in (
            WITH_TAGS.replace("<title>t", "<title>u"),
            WITH_TAGS + "<script>x()</script>\n",
            WITH_TAGS.replace("captures.", 'captures."><script src="x.js"></script><meta name="'),
            WITH_TAGS.replace('name="description"', 'http-equiv="refresh"'),
            WITH_TAGS.replace('name="description"', 'name="viewport"'),
        ):
            with self.subTest(page):
                self.assertEqual(select(paths, [HEAD, page]), WEB)
        self.assertEqual(select([*paths, "web/app.js"], [HEAD, WITH_TAGS]), WEB)


class Description(unittest.TestCase):
    def test_strict_literal_changes(self):
        for path, old, new in (
            (WATCH_MANIFEST, MANIFEST, MANIFEST_NEW),
            (FORMULA, FORMULA_TEXT, FORMULA_NEW),
        ):
            with self.subTest(path):
                self.assertTrue(changes.only_description(path, old, new))
                self.assertFalse(changes.only_description(path, old, old))
                self.assertFalse(changes.only_description(path, old, new + b"# added comment\n"))
                self.assertFalse(changes.only_description(path, old, new.replace(b"\n", b"\r\n")))
                self.assertFalse(
                    changes.only_description(path, old, new.replace(b'"\n', b'" #comment\n'))
                )

    def test_manifest_ambiguity_or_real_change(self):
        for new in (
            MANIFEST_NEW.replace(b"version.workspace = true", b'version = "1.0.0"'),
            MANIFEST_NEW + b'[dependencies]\nnew = "1"\n',
            MANIFEST_NEW.replace(b"Network connection logs", b'""Network connection logs""'),
            MANIFEST_NEW.replace(b"Network connection logs", b"Network\nconnection logs"),
            MANIFEST_NEW.replace(b"Network connection logs", b"Network\\tlogs"),
            MANIFEST_NEW.replace(b"Network connection logs", b"Network\tlogs"),
            MANIFEST_NEW.replace(b"Network connection logs", b""),
            MANIFEST_NEW.replace(b"Network connection logs", b"Network\xfflogs"),
            MANIFEST_NEW.replace(b"name =", b"name  ="),
            MANIFEST_NEW.replace(b'name = "oxiwatch"\n', b"") + b'name = "oxiwatch"\n',
            MANIFEST_NEW + b'description = "duplicate"\n',
            MANIFEST_NEW.replace(b"description =", b"description  ="),
        ):
            with self.subTest(new):
                self.assertFalse(changes.only_description(WATCH_MANIFEST, MANIFEST, new))

    def test_formula_ambiguity_or_real_change(self):
        for new in (
            FORMULA_NEW.replace(b"https://oxishark.org/", b"https://example.org/"),
            FORMULA_NEW.replace(b"Packet and connection analyzer", b'Packet"; system("x") #'),
            FORMULA_NEW.replace(b"Packet and connection analyzer", b"#{system('x')}"),
            FORMULA_NEW.replace(b"Packet and connection analyzer", b"#@variable"),
            FORMULA_NEW.replace(b"Packet and connection analyzer", b"#$variable"),
            FORMULA_NEW.replace(b"Packet and connection analyzer", b"{{VERSION}}"),
            FORMULA_NEW.replace(b"Packet and connection analyzer", b"Packet\\n analyzer"),
            FORMULA_NEW.replace(b"Packet and connection analyzer", b"Packet\n analyzer"),
            FORMULA_NEW.replace(b"Packet and connection analyzer", b"Packet\x00analyzer"),
            FORMULA_NEW.replace(b"Packet and connection analyzer", b" A packet analyzer"),
            FORMULA_NEW.replace(b"Packet and connection analyzer", b"A packet analyzer"),
            FORMULA_NEW.replace(b"Packet and connection analyzer", b"packet analyzer"),
            FORMULA_NEW.replace(b"Packet and connection analyzer", b"Packet analyzer."),
            FORMULA_NEW.replace(b"Packet and connection analyzer", b"x" * 81),
            FORMULA_NEW.replace(b"Packet and connection analyzer", b"Oxishark packet analyzer"),
            FORMULA_NEW.replace(b"  desc", b"    desc"),
        ):
            with self.subTest(new):
                self.assertFalse(changes.only_description(FORMULA, FORMULA_TEXT, new))

    def test_gate_only_accepts_metadata_and_optional_readme(self):
        self.assertFalse(changes.metadata_only(["README.md"], set()))
        self.assertFalse(changes.metadata_only([], {FORMULA}))
        self.assertTrue(
            changes.metadata_only([WATCH_MANIFEST, "README.md"], {WATCH_MANIFEST}, {"README.md"})
        )
        self.assertFalse(changes.metadata_only([FORMULA, "docs/wasm.md"], {FORMULA}))
        self.assertFalse(changes.metadata_only([WATCH_MANIFEST, FORMULA], {FORMULA}))


class Preview(unittest.TestCase):
    """No other check reads the picture that link previews show."""

    def test_pictures_exist(self):
        page = (ROOT / changes.PAGE).read_text(encoding="utf-8")
        found = re.findall(r'(?:og|twitter):image" content="https://oxishark\.org/([^"]*)"', page)
        self.assertEqual(len(found), 2)
        for name in found:
            self.assertTrue((ROOT / "web" / name).is_file(), name)


class SkippedCode(unittest.TestCase):
    """The checks that a rule skips do not read the paths of that rule."""

    def strings(self, pattern, skip=()):
        """(file, line) of the code that is not a comment."""
        for path in sorted(ROOT.glob(pattern)):
            if path.name in skip:
                continue
            for line in path.read_text(encoding="utf-8").splitlines():
                if not line.lstrip().startswith(("//", "#")):
                    yield path.relative_to(ROOT).as_posix(), line

    def assert_only(self, found, allowed, lines):
        """Every match of `found` in the lines is one of the `allowed` ones."""
        for path, line in lines:
            for match in re.findall(found, line):
                self.assertRegex(match, allowed, f"{path} reads {match}: see RULES in changes.py")

    def test_rust_tests(self):
        rust = list(self.strings("crates/**/*.rs"))
        self.assertGreater(len(rust), 10_000)
        self.assert_only(r"\bweb/[\w./-]*", r"^web/examples", rust)
        # `tools/list` and `tools/call` are methods of the Model Context Protocol.
        self.assert_only(r'(?:"|\.\./)tools/[\w./-]*', r'^"tools/(list|call)$', rust)
        self.assert_only(
            r"[\w./-]+\.md\b",
            r"^(?:(//github\.com/.*/)?docs/(oxiwatch|summary)\.md|//github\.com/vchernoy/oxishark/blob/main/docs/cli-reference\.md)$",
            rust,
        )  # static --help URLs; not filesystem reads

    def test_oracle(self):
        oracle = [*self.strings("tools/oracle/*.py"), *self.strings("tools/*.py")]
        self.assertGreater(len(oracle), 5_000)
        self.assert_only(r"\bweb/[\w./*-]*", r"^web/(examples|legend\.mjs)", oracle)
        self.assert_only(r"crates/oxishark-wasm\S*", r"^$", oracle)
        self.assert_only(r"tools/(?!oracle|corpus)[a-z]+/", r"^tools/wasm/$", oracle)

    def test_description_is_not_used_by_rust(self):
        rust = list(self.strings("crates/**/*.rs"))
        self.assertGreater(len(rust), 10_000)
        self.assert_only(r"CARGO_PKG_DESCRIPTION", r"^$", rust)

    def test_native_and_browser_checks(self):
        code = [*self.strings("tools/wasm/*.mjs"), *self.strings("tools/wasm/*.py")]
        self.assert_only(r"(?<=[\"'`])tools/[a-z]+/", r"^tools/(oracle|wasm)/$", code)


class Git(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.git("init", "-q")
        self.git("config", "core.autocrlf", "false")
        self.write(WATCH_MANIFEST, MANIFEST)
        self.write(FORMULA, FORMULA_TEXT)
        for path in changes.DESCRIPTION_COMPANIONS:
            self.write(path, "original prose")
        self.write("web/index.html", HEAD)
        self.write("new-file", "some text that git recognizes after a rename\n" * 9)
        self.base = self.commit()

    def git(self, *args):
        name = ["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"]
        cmd = ["git", "-C", self.root, *name, *args]
        return subprocess.run(cmd, check=True, capture_output=True, text=True).stdout.strip()

    def write(self, path, text):
        (self.root / path).parent.mkdir(parents=True, exist_ok=True)
        (self.root / path).write_bytes(text if isinstance(text, bytes) else text.encode("utf-8"))

    def commit(self):
        self.git("add", "-A")
        self.git("commit", "-qm", "x")
        return self.git("rev-parse", "HEAD")

    def output(self, *args):
        out = subprocess.run(
            [sys.executable, changes.__file__, *args],
            cwd=self.root,
            check=True,
            capture_output=True,
            text=True,
        ).stdout
        return {line.partition("=")[0] for line in out.splitlines() if line.endswith("=true")}

    def merge(self, base=None):
        head = self.commit()
        base = base or self.base
        self.git("checkout", "-q", "--detach", base)
        self.git("merge", "-q", "--no-ff", "--no-edit", head)
        return base, head, self.git("rev-parse", "HEAD")

    def assert_gate(self, args, groups_want, metadata_want=False):
        self.assertEqual(self.output(*args), groups_want)
        self.assertEqual(
            self.output("--metadata-only", *args), {"metadata_only"} if metadata_want else set()
        )

    def test_push(self):
        self.assert_gate([], ALL)

    def test_both_descriptions_and_readme(self):
        self.write(WATCH_MANIFEST, MANIFEST_NEW)
        self.write(FORMULA, FORMULA_NEW)
        self.write("README.md", "changed text")
        self.assert_gate(self.merge(), {"site", "oracle"}, True)

    def test_exact_launch_honesty_paths(self):
        self.write(WATCH_MANIFEST, MANIFEST_NEW)
        self.write(FORMULA, FORMULA_NEW)
        for path in changes.DESCRIPTION_COMPANIONS:
            self.write(path, "updated prose")
        self.assert_gate(self.merge(), {"site", "oracle"}, True)

    def test_other_markdown_does_not_qualify_release_gate(self):
        self.write(WATCH_MANIFEST, MANIFEST_NEW)
        self.write("docs/wasm.md", "other docs")
        self.assert_gate(self.merge(), ALL)

    def test_added_companion_is_not_proven(self):
        (self.root / "THIRD-PARTY-NOTICES.md").unlink()
        self.base = self.commit()
        self.write(FORMULA, FORMULA_NEW)
        self.write("THIRD-PARTY-NOTICES.md", "new notices")
        self.assert_gate(self.merge(), ALL)

    @unittest.skipUnless(os.name == "posix", "requires a filesystem with Unix file modes")
    def test_mode_changed_companion_is_not_proven(self):
        self.write(WATCH_MANIFEST, MANIFEST_NEW)
        self.write("README.md", "updated prose")
        (self.root / "README.md").chmod(0o755)
        self.assert_gate(self.merge(), ALL)

    def test_deleted_or_renamed_companions_do_not_qualify(self):
        for path in changes.DESCRIPTION_COMPANIONS:
            for operation in ("deleted", "renamed"):
                with self.subTest(path=path, operation=operation):
                    self.git("checkout", "-q", "--detach", self.base)
                    self.write(FORMULA, FORMULA_NEW)
                    if operation == "deleted":
                        (self.root / path).unlink()
                    else:
                        self.git("mv", path, "moved.md")
                    self.assert_gate(self.merge(), ALL)

    @unittest.skipUnless(os.name == "posix", "requires a filesystem with Unix symlinks")
    def test_symlinked_companions_do_not_qualify(self):
        for path in changes.DESCRIPTION_COMPANIONS:
            with self.subTest(path):
                self.git("checkout", "-q", "--detach", self.base)
                self.write(FORMULA, FORMULA_NEW)
                (self.root / path).unlink()
                (self.root / path).symlink_to("elsewhere")
                self.assert_gate(self.merge(), ALL)

    def test_manifest_description_only(self):
        self.write(WATCH_MANIFEST, MANIFEST_NEW)
        self.assert_gate(self.merge(), set(), True)

    def test_formula_description_only(self):
        self.write(FORMULA, FORMULA_NEW)
        self.assert_gate(self.merge(), set(), True)

    def test_dependencies_with_description(self):
        self.write(WATCH_MANIFEST, MANIFEST_NEW + b'[dependencies]\nnew = "1"\n')
        self.write(FORMULA, FORMULA_NEW)
        self.assert_gate(self.merge(), ALL)

    def test_formula_code_with_description(self):
        self.write(FORMULA, FORMULA_NEW.replace(b"https://oxishark.org/", b"https://example.org/"))
        self.assert_gate(self.merge(), ALL)

    def test_detector_code_changes_force_full_gate(self):
        self.write(FORMULA, FORMULA_NEW)
        self.write("tools/ci/changes.py", "# change")
        self.assert_gate(self.merge(), ALL)

    def test_workflow_changes_force_full_gate(self):
        self.write(WATCH_MANIFEST, MANIFEST_NEW)
        self.write(".github/workflows/zeek.yml", "# change")
        self.assert_gate(self.merge(), ALL)

    def test_mixed_recognized_paths_do_not_skip_any_gate(self):
        self.write(WATCH_MANIFEST, MANIFEST_NEW)
        self.write("web/style.css", "changed CSS")
        self.assert_gate(self.merge(), ALL)

    @unittest.skipUnless(os.name == "posix", "requires a filesystem with Unix file modes")
    def test_mode_change_is_not_description(self):
        self.write(WATCH_MANIFEST, MANIFEST_NEW)
        (self.root / WATCH_MANIFEST).chmod(0o755)
        self.assert_gate(self.merge(), ALL)

    @unittest.skipUnless(os.name == "posix", "requires a filesystem with Unix symlinks")
    def test_symlink_is_not_description(self):
        (self.root / FORMULA).unlink()
        (self.root / FORMULA).symlink_to("elsewhere")
        self.assert_gate(self.merge(), ALL)

    def test_deleted_description_file(self):
        (self.root / FORMULA).unlink()
        self.assert_gate(self.merge(), ALL)

    def test_renamed_description_file(self):
        self.git("mv", FORMULA, "notes.md")
        self.assert_gate(self.merge(), ALL)

    def test_added_description_file(self):
        (self.root / WATCH_MANIFEST).unlink()
        self.base = self.commit()
        self.write(WATCH_MANIFEST, MANIFEST_NEW)
        self.assert_gate(self.merge(), ALL)

    def test_missing_wrong_or_stale_merge_never_skips(self):
        self.write(WATCH_MANIFEST, MANIFEST_NEW)
        base, head, merge = self.merge()
        for args in (
            (base, head),
            (base, head, head),
            (base, head, ""),
            ("", head, merge),
            (base, "f" * 40, merge),
        ):
            with self.subTest(args):
                self.assert_gate(args, ALL)
        self.git("checkout", "-q", "--detach", base)
        self.write("new-main-file", "unrelated new main")
        new_base = self.commit()
        self.assert_gate((new_base, head, merge), ALL)
        self.git("merge", "-q", "--no-ff", "--no-edit", head)
        self.assert_gate((new_base, head, self.git("rev-parse", "HEAD")), set(), True)

    def test_merge_checkout_bytes_must_also_be_description_only(self):
        self.write(WATCH_MANIFEST, MANIFEST_NEW)
        base, head, _ = self.merge()
        self.write(WATCH_MANIFEST, MANIFEST_NEW + b'[dependencies]\nnew = "1"\n')
        self.git("add", "-A")
        tree = self.git("write-tree")
        merge = self.git("commit-tree", tree, "-p", base, "-p", head, "-m", "artificial merge")
        self.assert_gate((base, head, merge), ALL)

    def test_preview_tags(self):
        self.write("web/index.html", WITH_TAGS)
        self.assertEqual(self.output(self.base, self.commit()), {"site"})

    def test_deleted_page(self):
        (self.root / "web/index.html").unlink()
        self.assertEqual(self.output(self.base, self.commit()), WEB)

    def test_rename_counts_both_names(self):
        self.git("mv", "new-file", "notes.md")
        self.assertEqual(self.output(self.base, self.commit()), ALL)

    def test_changes_of_the_base_do_not_count(self):
        """The base moved on after the branch: only the branch's own changes count."""
        self.write("notes.md", "text")
        head = self.commit()
        self.git("checkout", "-q", self.base)
        self.write("new-file", "changed on main")
        self.assertEqual(self.output(self.commit(), head), set())

    def test_odd_names(self):
        self.write('web/ü "b".css', "")
        self.assertEqual(self.output(self.base, self.commit()), WEB)


class Workflow(unittest.TestCase):
    def test_groups_are_the_outputs_that_the_jobs_use(self):
        text = (ROOT / ".github/workflows/ci.yml").read_text()
        declared = re.findall(r"^ {6}(\w+): \$\{\{ steps\.detect\.outputs\.(\w+) \}\}", text, re.M)
        self.assertEqual(declared, [(g, g) for g in GROUPS])
        used = set(re.findall(r"needs\.changes\.outputs\.(\w+)", text))
        self.assertEqual(used, set(GROUPS))
        self.assertNotRegex(text, r"changes\.py[^\n]*\|")  # a pipe hides its failure

    def test_metadata_workflow_contract(self):
        def workflow(name):
            return yaml.load(
                (ROOT / f".github/workflows/{name}.yml").read_text(), Loader=yaml.BaseLoader
            )

        main = workflow("ci")["jobs"]["changes"]["steps"][-1]
        self.assertIn('set -- "$BASE" "$HEAD" "$(git rev-parse HEAD)"', main["run"])
        for name, job in (("release", "version"), ("zeek", "zeek")):
            flow = workflow(name)
            paths = flow["on"]["pull_request"]["paths"]
            self.assertIn("tools/ci/changes.py", paths)
            self.assertIn("tools/ci/test_changes.py", paths)
            self.assertNotIn("paths-ignore", flow["on"]["pull_request"])
            steps = flow["jobs"][job]["steps"]
            detect = next(step for step in steps if step.get("id") == "detect")
            self.assertEqual(
                detect["if"],
                "github.event_name == 'pull_request' && "
                "github.event.pull_request.base.ref == 'main'",
            )
            self.assertIn("--metadata-only", detect["run"])
            self.assertIn('"$BASE" "$HEAD" "$(git rev-parse HEAD)"', detect["run"])
            self.assertIn("'0'", steps[0]["with"]["fetch-depth"])
            if name == "release":
                self.assertEqual(
                    steps[-1]["env"]["DESCRIPTION_ONLY"],
                    "${{ steps.detect.outputs.metadata_only }}",
                )
                self.assertEqual(
                    flow["jobs"]["build"]["if"], "needs.version.outputs.build == 'true'"
                )
            else:
                self.assertEqual(flow["jobs"][job]["name"], "Zeek comparison (oxiwatch logs)")
                for step in steps[2:]:
                    self.assertIn("steps.detect.outputs.metadata_only != 'true'", step["if"])


class ReleasePlan(unittest.TestCase):
    git = Git.git
    write = Git.write
    commit = Git.commit

    def setUp(self):
        # A local Git remote with no tags: test the actual planner without contacting GitHub.
        Git.setUp(self)
        self.write("Cargo.toml", '[workspace.package]\nversion = "9.9.9"\n')
        self.write("docs/release-notes/9.9.9.md", "test notes")
        self.commit()

    def plan(self, event, description, **extra):
        out = self.root / "output.txt"
        out.unlink(missing_ok=True)
        env = {
            **os.environ,
            "EVENT": event,
            "REF": "refs/heads/main",
            "REF_TYPE": "branch",
            "REF_NAME": "main",
            "KIND": "dry-run",
            "REQUESTED": "9.9.9",
            "DESCRIPTION_ONLY": description,
            "REMOTE": str(self.root),
            "GITHUB_OUTPUT": str(out),
            **extra,
        }
        subprocess.run(
            ["bash", ROOT / "tools/release/plan.sh"],
            cwd=self.root,
            env=env,
            check=True,
            capture_output=True,
        )
        return dict(line.split("=", 1) for line in out.read_text().splitlines())

    def test_release_event_plan(self):
        for description in ("", "false", "TRUE", "unexpected"):
            plan = self.plan("pull_request", description)
            self.assertEqual((plan["build"], plan["publish"]), ("true", "false"))
        plan = self.plan("pull_request", "true")
        self.assertEqual((plan["build"], plan["publish"]), ("false", "false"))
        for kind in ("dry-run", "prerelease", "official"):
            self.assertEqual(
                self.plan("workflow_dispatch", "true", KIND=kind),
                self.plan("workflow_dispatch", "false", KIND=kind),
            )
        self.assertEqual(self.plan("push", "true"), self.plan("push", "false"))
        self.assertEqual(
            self.plan("push", "true", REF_TYPE="tag", REF_NAME="v9.9.9"),
            self.plan("push", "false", REF_TYPE="tag", REF_NAME="v9.9.9"),
        )
        self.git("tag", "v9.9.9-rc.1")
        self.assertEqual(self.plan("push", "true"), self.plan("push", "false"))
        self.assertEqual(self.plan("push", "true")["build"], "false")


def table():
    print("| Changed path | " + " | ".join(GROUPS) + " |")
    print("|---" * (len(GROUPS) + 1) + "|")
    for path, found in EXAMPLES.items():
        print(f"| `{path}` | " + " | ".join("yes" if g in found else "" for g in GROUPS) + " |")


if __name__ == "__main__":
    if sys.argv[1:] == ["--table"]:
        table()
    else:
        unittest.main()
