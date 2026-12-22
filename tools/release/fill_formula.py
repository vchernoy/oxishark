"""Fill the Homebrew formula template from a release version and its SHA256SUMS file."""

from __future__ import annotations

import argparse
import re
from pathlib import Path

# A template line ending with this comment is kept only when the version is a pre-release.
MARKER = "# PRERELEASE-ONLY"

PLACEHOLDERS = {
    "SHA256_MACOS_ARM64": "oxishark-aarch64-apple-darwin.tar.gz",
    "SHA256_MACOS_X86_64": "oxishark-x86_64-apple-darwin.tar.gz",
    "SHA256_LINUX_ARM64": "oxishark-aarch64-unknown-linux-musl.tar.gz",
    "SHA256_LINUX_X86_64": "oxishark-x86_64-unknown-linux-musl.tar.gz",
}


def read_sums(path: Path) -> dict[str, str]:
    sums = {}
    for line in path.read_text(encoding="ascii").splitlines():
        digest, name = line.split(maxsplit=1)
        if not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise SystemExit(f"error: malformed checksum line: {line!r}")
        sums[name.lstrip("*")] = digest
    return sums


def fill(template: str, version: str, sums: dict[str, str]) -> str:
    if not re.fullmatch(r"\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?", version):
        raise SystemExit(f"error: {version!r} is not a release version")
    values = {"VERSION": version}
    for key, archive in PLACEHOLDERS.items():
        if archive not in sums:
            raise SystemExit(f"error: SHA256SUMS has no entry for {archive}")
        values[key] = sums[archive]
    lines = []
    for line in template.splitlines(keepends=True):
        kept = line
        if line.rstrip().endswith(MARKER):
            if "-" not in version:
                continue
            kept = line.rstrip()[: -len(MARKER)].rstrip() + "\n"
        lines.append(kept)
    template = "".join(lines)
    result = re.sub(r"\{\{(\w+)\}\}", lambda m: values.get(m.group(1), m.group(0)), template)
    left = sorted(set(re.findall(r"\{\{\w*\}\}", result)))
    if left:
        raise SystemExit(f"error: placeholders left in the formula: {', '.join(left)}")
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--template", type=Path, required=True)
    parser.add_argument("--version", required=True, help="release version, without the 'v'")
    parser.add_argument("--sums", type=Path, required=True, help="the release SHA256SUMS")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    formula = fill(args.template.read_text(encoding="utf-8"), args.version, read_sums(args.sums))
    args.out.write_text(formula, encoding="utf-8", newline="\n")
    print(f"wrote {args.out}")


if __name__ == "__main__":
    main()
