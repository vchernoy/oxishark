"""The Rust compiler is pinned to one version everywhere (#1586).

rust-toolchain.toml, every dtolnay/rust-toolchain step, every RUSTUP_TOOLCHAIN and
`toolchain:` value of the workflows and CONTRIBUTING.md must name the same version.
Only the MSRV job (the rust-version of Cargo.toml) and the nightly fuzz workflow differ.
"""

import re
import unittest
from pathlib import Path

import tomllib
import yaml

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
EXACT = re.compile(r"\d+\.\d+\.\d+")


def pinned():
    return tomllib.loads((ROOT / "rust-toolchain.toml").read_text(encoding="utf-8"))["toolchain"][
        "channel"
    ]


def msrv():
    return tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))["workspace"]["package"][
        "rust-version"
    ]


def values(pattern):
    """(file name, value) for every match of `pattern` in the workflows."""
    for path in WORKFLOWS:
        for match in re.finditer(pattern, path.read_text(encoding="utf-8"), re.M):
            yield path.name, match.group(1).strip("\"'")


class ToolchainPin(unittest.TestCase):
    def test_channel_is_an_exact_release(self):
        self.assertRegex(
            pinned(), EXACT, "rust-toolchain.toml must name one release, not a channel"
        )
        self.assertGreaterEqual(
            tuple(map(int, pinned().split("."))), tuple(map(int, msrv().split("."))) + (0,)
        )

    def test_components_stay(self):
        data = tomllib.loads((ROOT / "rust-toolchain.toml").read_text(encoding="utf-8"))
        self.assertLessEqual({"rustfmt", "clippy"}, set(data["toolchain"]["components"]))

    def test_every_action_step_uses_the_pin(self):
        steps = list(values(r"uses:\s*dtolnay/rust-toolchain@(\S+)"))
        self.assertTrue(steps)
        for name, ref in steps:
            if (name, ref) == ("fuzz.yml", "nightly"):
                continue
            if name == "ci.yml" and ref == msrv():
                continue
            self.assertEqual(ref, pinned(), f"{name}: dtolnay/rust-toolchain@{ref}")

    def test_msrv_job_keeps_the_msrv(self):
        ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertIn(f"dtolnay/rust-toolchain@{msrv()}\n", ci)
        self.assertIn(f'RUSTUP_TOOLCHAIN: "{msrv()}"', ci)

    def test_explicit_toolchain_values_agree(self):
        for name, value in values(r"^\s*(?:toolchain|RUSTUP_TOOLCHAIN):\s*(\S+)"):
            if (name, value) == ("fuzz.yml", "nightly") or (name == "ci.yml" and value == msrv()):
                continue
            self.assertEqual(value, pinned(), f"{name}: {value}")
        for name, value in values(r"RUSTUP_TOOLCHAIN=(\S+)"):
            self.assertEqual(value, pinned(), f"{name}: {value}")

    def test_every_pinned_step_installs_the_components(self):
        """rustup adds the components of rust-toolchain.toml on first use; in parallel that races
        (cargo zigbuild failed with a file conflict), so the action installs them up front."""
        want = set(
            tomllib.loads((ROOT / "rust-toolchain.toml").read_text())["toolchain"]["components"]
        )
        seen = 0
        for path in WORKFLOWS:
            jobs = yaml.safe_load(path.read_text(encoding="utf-8"))["jobs"]
            for job in jobs.values():
                for step in job.get("steps", []):
                    if step.get("uses") != f"dtolnay/rust-toolchain@{pinned()}":
                        continue
                    seen += 1
                    have = set(re.split(r"[,\s]+", step.get("with", {}).get("components", "")))
                    self.assertLessEqual(want, have, f"{path.name}: {step}")
        self.assertGreater(seen, 10)

    def test_no_floating_channel(self):
        for name, ref in values(r"dtolnay/rust-toolchain@(\S+)"):
            self.assertNotIn(ref, {"stable", "beta"}, name)

    def test_contributing_names_the_pin(self):
        text = (ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")
        self.assertIn(f"rustc {pinned()}", text)
        self.assertIn(f"dtolnay/rust-toolchain@{pinned()}", text)


if __name__ == "__main__":
    unittest.main()
