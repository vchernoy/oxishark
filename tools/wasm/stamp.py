#!/usr/bin/env python3
"""Generate the offline cache manifest and hashes. On Pages, stamp asset URLs too."""

import hashlib
import json
import os
import pathlib
import sys


def main() -> None:
    root = pathlib.Path(sys.argv[1])
    query = f"?v={sys.argv[2][:12]}" if len(sys.argv) > 2 else ""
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
        page.write_text(html, encoding="utf-8")
        for doc in (root / "docs").glob("*.html"):
            text = doc.read_text(encoding="utf-8")
            text = text.replace('"../docs.css"', f'"../docs.css{query}"')
            doc.write_text(text, encoding="utf-8")

    def sums(paths: list[str]) -> str:
        return "".join(
            f"{hashlib.sha256((root / p).read_bytes()).hexdigest()}  {p}\n" for p in paths
        )

    template = pathlib.Path(__file__).with_name("sw.js").read_text(encoding="utf-8")
    paths = [path.split("?")[0] for path in assets]
    version = hashlib.sha256((sums(paths) + template).encode()).hexdigest()
    header = f'const version = "{version}", assets = {json.dumps(assets)};\n'
    (root / "sw.js").write_text(header + template, encoding="utf-8")
    paths.extend(["sw.js", "pkg/oxishark_wasm_bg.wasm", "pkg/oxishark.html"])
    # Release downloads sit side by side, without the site directory prefix.
    standalone = sums(["pkg/oxishark.html"]).replace("  pkg/", "  ")
    (root / "pkg/oxishark.html.sha256").write_text(standalone, encoding="ascii")
    revision = sys.argv[2] if query else os.environ.get("GITHUB_SHA", "local")
    metadata = f"# Revision: {revision}\n" + (root / "pkg/build.txt").read_text(encoding="utf-8")
    (root / "pkg/SHA256SUMS").write_text(metadata + sums(paths), encoding="utf-8")


if __name__ == "__main__":
    main()
