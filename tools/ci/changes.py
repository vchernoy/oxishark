#!/usr/bin/env python3
"""Which groups of CI checks a pull request can affect (the `changes` job of ci.yml, #811).

Usage: changes.py BASE HEAD    prints one `group=true|false` line per group, for $GITHUB_OUTPUT
       changes.py              every group: pushes to main

The groups, and the jobs or steps of ci.yml they switch:

rust     fmt, clippy, test, doc; MSRV; shell completion on macOS; cargo-deny
python   ruff
site     the wasm job up to the web bundle: wasm build, HTML documentation, link check, checksums
browser  the rest of the wasm job: Node, Chromium and WebKit against the native programs
oracle   the comparison with tshark

A path runs every group unless a rule below says which groups can see it. So new directories,
workflows, lockfiles, manifests, the corpus, the shared crates and this file run everything. The
conflict-marker and compatibility-report checks always run. `test_changes.py` holds the examples,
and checks that the code of the skipped groups does not read the paths concerned.
"""

import re
import subprocess
import sys

GROUPS = ("rust", "python", "site", "browser", "oracle")
ALL = frozenset(GROUPS)

# The first match decides; `.*` crosses directories.
RULES = [
    # Read by the CLI and oxiwatch tests, the oracle and the browser checks.
    (r"web/examples/.*", ALL),
    # The oracle runs the legend's filters through tshark.
    (r"web/legend\.mjs", {"site", "browser", "oracle"}),
    # The preview picture of links to the page; the page itself does not load it.
    (r"web/social-preview\.png", {"site"}),
    (r"web/.*", {"site", "browser"}),
    # The README's queries are compared with tshark; it is also a page of the documentation.
    (r"README\.md", {"site", "oracle"}),
    # `make oracle` compares the counts on this page with the tshark it has.
    (r"docs/tshark-versions\.md", {"site", "oracle"}),
    # `make oracle` runs the commands on this page (tools/agents/check.py).
    (r"docs/agents\.md", {"site", "oracle"}),
    # The browser checks the rendered task commands against the native programs.
    (r"docs/guide-.*\.md", {"site", "browser"}),
    # Text of the GitHub release pages; not a page of the documentation.
    (r"docs/release-notes/.*\.md", set()),
    # The HTML documentation. docs.mjs escapes raw HTML, so a page can break links, not layout.
    (r"docs/.*\.md|docs/images/.*\.(png|svg)", {"site"}),
    # A directory here without a manifest breaks every cargo command, whatever file made it.
    (r"crates/.*\.md", {"rust"}),
    (r".*\.md", set()),
    # `oxishark --ox-log` and the page use oxiwatch, so that crate runs everything, like the shared
    # ones. Manifests and build scripts do too.
    (r"crates/oxishark-wasm/(src|tests)/.*", {"rust", "site", "browser"}),
    # The server is a program of its own; `make oracle` asks it the questions of tools/agents.
    (r"crates/oxishark-mcp/(src|tests)/.*", {"rust", "oracle"}),
    (r"tools/wasm/.*\.(mjs|js|py)", {"python", "site", "browser"}),
    # tools/wasm/check.mjs takes filters and captures from the oracle's modules.
    (r"tools/oracle/.*\.py", {"python", "site", "browser", "oracle"}),
    # The Node fixture scorer reads this answer key; no model is involved.
    (r"tools/agents/evidence-cases\.json", {"python", "site", "browser", "oracle"}),
    (r"tools/(agents|corpus)/.*\.(py|json)", {"python", "oracle"}),
    # Used by other workflows or by hand.
    (r"tools/(analytics|bench|names|release|zeek)/.*\.(py|json)", {"python"}),
    # Known traffic played into oxiwatch (#875); `make oracle` runs it.
    (r"tools/replay/.*\.py", {"python", "oracle"}),
]

PAGE = "web/index.html"
# A whole line with one tag for search engines and link previews; its text holds no other tag.
PREVIEW_TAG = re.compile(
    r'<meta (property="og:[a-z:_]+"|name="(description|twitter:[a-z:]+)") content="[^"<>]*">\n?'
)


def groups(path):
    """The groups of checks that a change of `path` can affect."""
    for pattern, found in RULES:
        if re.fullmatch(pattern, path):
            return set(found)
    return set(ALL)


def only_preview_tags(old, new):
    """Whether two versions of the page differ only in tags that the page itself does not use."""

    def rest(text):
        return [x for x in text.splitlines(keepends=True) if not PREVIEW_TAG.fullmatch(x)]

    return rest(old) == rest(new)


def select(paths, page=None):
    """The groups for a change of `paths`; `page` is index.html before and after, if both exist."""
    if not paths:
        return set(ALL)  # nothing changed, or something went wrong: do not guess
    found = set()
    for path in paths:
        if path == PAGE and page and only_preview_tags(*page):
            found.add("site")
        else:
            found |= groups(path)
    return found


def git(*args):
    return subprocess.run(["git", *args], check=True, capture_output=True, text=True).stdout


def changed(base, head):
    """The changed paths, both names of a renamed file, and the two versions of the page."""
    base = git("merge-base", base, head).strip()
    out = git("diff", "--no-renames", "--name-status", "-z", base, head).split("\0")[:-1]
    status = dict(zip(out[1::2], out[::2], strict=True))
    page = None
    if status.get(PAGE) == "M":
        page = [git("show", f"{commit}:{PAGE}") for commit in (base, head)]
    return list(status), page


def main(args):
    found = set(ALL)
    if args:
        base, head = args
        paths, page = changed(base, head)
        found = select(paths, page)
        for path in paths:
            print(f"{path}: {' '.join(sorted(select([path], page))) or '-'}", file=sys.stderr)
    for group in GROUPS:
        print(f"{group}={'true' if group in found else 'false'}")


if __name__ == "__main__":
    main(sys.argv[1:])
