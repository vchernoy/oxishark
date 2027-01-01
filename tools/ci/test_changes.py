"""Examples for changes.py: python3 -m unittest discover -s tools/ci

`python3 tools/ci/test_changes.py --table` prints them as a table.
"""

import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import changes
from changes import ALL, GROUPS, groups, select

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

    def test_native_and_browser_checks(self):
        code = [*self.strings("tools/wasm/*.mjs"), *self.strings("tools/wasm/*.py")]
        self.assert_only(r"(?<=[\"'`])tools/[a-z]+/", r"^tools/(oracle|wasm)/$", code)


class Git(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.git("init", "-q")
        self.write("web/index.html", HEAD)
        self.write("new-file", "some text that git recognizes after a rename\n" * 9)
        self.base = self.commit()

    def git(self, *args):
        name = ["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"]
        cmd = ["git", "-C", self.root, *name, *args]
        return subprocess.run(cmd, check=True, capture_output=True, text=True).stdout.strip()

    def write(self, path, text):
        (self.root / path).parent.mkdir(exist_ok=True)
        (self.root / path).write_text(text)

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

    def test_push(self):
        self.assertEqual(self.output(), ALL)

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
