"""Check the isolated wasm-bindgen install against stale or missing cached binaries."""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "tools/wasm/install-cli.sh"
WORKFLOWS = ROOT / ".github/workflows"
PIN = "0.2.131"


def executable(path, source):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(source, encoding="utf-8")
    path.chmod(0o755)


def bindgen(path, version):
    executable(path, f"#!/bin/bash\necho 'wasm-bindgen {version}'\n")


class BindgenInstall(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.temp = Path(scratch.name)
        self.root = self.temp / "oxishark-wasm-bindgen-cli"
        self.global_bin = self.temp / "cargo-home/bin/wasm-bindgen"
        self.bin = self.root / "bin/wasm-bindgen"
        self.path_file = self.temp / "github-path"
        self.log = self.temp / "install.log"
        bindgen(self.global_bin, "0.2.130")
        stubs = self.temp / "stubs"
        executable(
            stubs / "cargo",
            """#!/bin/bash
set -eu
printf '%s\\n' "$@" > "$INSTALL_LOG"
while [[ "$1" != --root ]]; do shift; done
root="$2"
mkdir -p "$root/bin"
printf '#!/bin/bash\\necho "wasm-bindgen %s"\\n' "$INSTALL_VERSION" > "$root/bin/wasm-bindgen"
chmod +x "$root/bin/wasm-bindgen"
""",
        )
        self.env = dict(
            os.environ,
            RUNNER_TEMP=str(self.temp),
            GITHUB_PATH=str(self.path_file),
            WASM_BINDGEN_VERSION=PIN,
            CARGO_HOME=str(self.global_bin.parent.parent),
            INSTALL_LOG=str(self.log),
            INSTALL_VERSION=PIN,
            PATH=os.pathsep.join((str(stubs), str(self.global_bin.parent), os.environ["PATH"])),
        )

    def run_script(self, success=True):
        result = subprocess.run(
            ["bash", SCRIPT], env=self.env, capture_output=True, text=True, check=False
        )
        self.assertEqual(result.returncode == 0, success, result.stderr)
        self.assertEqual(
            self.global_bin.read_text(encoding="utf-8"),
            "#!/bin/bash\necho 'wasm-bindgen 0.2.130'\n",
        )
        if success:
            self.assertEqual(result.stdout.splitlines()[-1], f"wasm-bindgen {PIN}")
            self.assertEqual(self.path_file.read_text(encoding="utf-8"), f"{self.root}/bin\n")
        else:
            self.assertFalse(self.path_file.exists())

    def expected_command(self, force=False):
        args = [
            "install",
            "wasm-bindgen-cli",
            "--root",
            str(self.root),
            "--version",
            f"={PIN}",
            "--locked",
        ]
        return args + (["--force"] if force else [])

    def test_global_cache_miss_installs_in_separate_root(self):
        self.run_script()
        self.assertEqual(self.log.read_text(encoding="utf-8").splitlines(), self.expected_command())

    def test_exact_cache_hit_is_verified_without_reinstall(self):
        bindgen(self.bin, PIN)
        self.run_script()
        self.assertFalse(self.log.exists())

    def test_stale_dedicated_cache_is_replaced(self):
        bindgen(self.bin, "0.2.130")
        self.run_script()
        self.assertEqual(
            self.log.read_text(encoding="utf-8").splitlines(), self.expected_command(force=True)
        )

    def test_stale_secondary_install_also_uses_dedicated_force(self):
        bindgen(self.root / "bin/wasm-bindgen-test-runner", "0.2.130")
        self.run_script()
        self.assertEqual(
            self.log.read_text(encoding="utf-8").splitlines(), self.expected_command(force=True)
        )

    def test_wrong_installed_version_fails_without_exporting_path(self):
        self.env["INSTALL_VERSION"] = "0.2.130"
        self.run_script(success=False)

    def test_all_workflows_verify_even_if_cache_hits(self):
        for filename, job in (("ci.yml", "wasm"), ("pages.yml", "build"), ("perf.yml", "perf")):
            with self.subTest(filename=filename):
                workflow = yaml.load(
                    (WORKFLOWS / filename).read_text(encoding="utf-8"), Loader=yaml.BaseLoader
                )
                steps = workflow["jobs"][job]["steps"]
                cache = next(
                    s
                    for s in steps
                    if s.get("with", {}).get("path")
                    == "${{ runner.temp }}/oxishark-wasm-bindgen-cli"
                )
                self.assertEqual(
                    cache["with"]["key"],
                    "wasm-bindgen-cli-isolated-${{ runner.os }}-${{ runner.arch }}-"
                    "${{ env.WASM_BINDGEN_VERSION }}",
                )
                install = next(s for s in steps if s.get("run") == "tools/wasm/install-cli.sh")
                self.assertLess(steps.index(cache), steps.index(install))
                self.assertNotIn("cache-hit", install.get("if", ""))
                if filename == "ci.yml":
                    self.assertEqual(install["if"], "needs.changes.outputs.site == 'true'")
                else:
                    self.assertNotIn("if", install)


if __name__ == "__main__":
    unittest.main()
