#!/usr/bin/env python3
"""Generate the offline cache manifest and hashes.

stamp.py SITE [COMMIT [BUILD]]: on Pages, also stamp the asset URLs with the commit, and put the
version, the build number (the run number of the Pages workflow) and the commit on the page and in
the offline HTML. Without COMMIT both keep saying "Development build".
"""

import hashlib
import json
import os
import pathlib
import sys

REPO = pathlib.Path(__file__).resolve().parents[2]
UNSTAMPED = '<span class="build">Development build</span>'


def build_line(commit: str, build: str) -> str:
    """What the page shows, for example: OxiShark 0.0.3, build 426, commit 7004405f839a."""
    import tomllib  # noqa: PLC0415 - Python 3.11; local builds run on older versions too

    cargo = tomllib.loads((REPO / "Cargo.toml").read_text(encoding="utf-8"))
    version = cargo["workspace"]["package"]["version"]
    number = f", build {int(build)}" if build else ""
    if not commit.isalnum():
        sys.exit(f"not a commit: {commit!r}")
    url = f"https://github.com/vchernoy/oxishark/commit/{commit}"
    return (
        f'<span class="build" data-version="{version}" data-revision="{commit}">'
        f"OxiShark {version}{number}, "
        f'commit <a href="{url}">{commit[:12]}</a></span>'
    )


def main() -> None:
    root = pathlib.Path(sys.argv[1])
    query = f"?v={sys.argv[2][:12]}" if len(sys.argv) > 2 else ""
    build = sys.argv[3] if len(sys.argv) > 3 else ""
    page = root / "index.html"
    html = page.read_text(encoding="utf-8")
    assets = ["index.html"]
    for path in ("style.css", "pkg/app.js", "manifest.webmanifest", "icon.svg"):
        quoted = f'"{path}"'
        if html.count(quoted) != 1:
            sys.exit(f"{page}: expected one occurrence of {quoted}")
        assets.append(path + query)
        html = html.replace(quoted, f'"{path}{query}"')
    if query:
        line = build_line(sys.argv[2], build)
        offline = root / "pkg/oxishark.html"
        single = offline.read_text(encoding="utf-8")
        for name, text in ((page, html), (offline, single)):
            if text.count(UNSTAMPED) != 2:
                sys.exit(f"{name}: expected two occurrences of {UNSTAMPED}")
        html = html.replace(UNSTAMPED, line)
        offline.write_text(single.replace(UNSTAMPED, line), encoding="utf-8")
        page.write_text(html, encoding="utf-8")
        for doc in (root / "docs").glob("*.html"):
            text = doc.read_text(encoding="utf-8")
            text = text.replace('"../docs.css"', f'"../docs.css{query}"')
            text = text.replace('"../docs-search.js"', f'"../docs-search.js{query}"')
            doc.write_text(text, encoding="utf-8")

    def sums(paths: list[str]) -> str:
        return "".join(
            f"{hashlib.sha256((root / p).read_bytes()).hexdigest()}  {p}\n" for p in paths
        )

    template = pathlib.Path(__file__).with_name("sw.js").read_text(encoding="utf-8")
    # Keep offline navigation in sync with the questions bundled in the app.
    catalog = json.loads((REPO / "web/exercises.json").read_text(encoding="utf-8"))
    template = f"const exerciseIds = {json.dumps(sorted(catalog))};\n" + template
    paths = [path.split("?")[0] for path in assets]
    version = hashlib.sha256((sums(paths) + template).encode()).hexdigest()
    header = f'const version = "{version}", assets = {json.dumps(assets)};\n'
    (root / "sw.js").write_text(header + template, encoding="utf-8")
    paths.extend(["sw.js", "pkg/oxishark_wasm_bg.wasm", "pkg/oxishark.html"])
    # Release downloads sit side by side, without the site directory prefix.
    standalone = sums(["pkg/oxishark.html"]).replace("  pkg/", "  ")
    (root / "pkg/oxishark.html.sha256").write_text(standalone, encoding="ascii")
    revision = sys.argv[2] if query else os.environ.get("GITHUB_SHA", "local")
    metadata = (
        f"# Revision: {revision}\n"
        + (f"# Build: {build}\n" if build else "")
        + (root / "pkg/build.txt").read_text(encoding="utf-8")
    )
    (root / "pkg/SHA256SUMS").write_text(metadata + sums(paths), encoding="utf-8")


if __name__ == "__main__":
    main()
