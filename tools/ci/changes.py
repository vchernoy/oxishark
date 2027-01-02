#!/usr/bin/env python3
"""Which groups of CI checks a pull request can affect (the `changes` job of ci.yml, #811).

Usage: changes.py BASE HEAD    prints one `group=true|false` line per group, for $GITHUB_OUTPUT
       changes.py BASE HEAD MERGE    also checks narrow metadata changes in the tested merge
       changes.py --metadata-only BASE HEAD MERGE    release/Zeek PR gate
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

import tomllib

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
WATCH_MANIFEST = "crates/oxiwatch/Cargo.toml"
FORMULA = "packaging/homebrew/oxishark.rb.tmpl"
DESCRIPTION_FILES = {WATCH_MANIFEST, FORMULA}
# Prose accompanying the exact #1543 edit. Their own path rules still select regular CI groups.
# None triggers release/Zeek alone; no program, release build, or Zeek comparison executes them.
DESCRIPTION_COMPANIONS = {"README.md", "THIRD-PARTY-NOTICES.md", "docs/live-input.md"}
# Only ordinary, literal, single-line strings; no escapes, interpolation or template markers.
DESCRIPTION = {
    WATCH_MANIFEST: re.compile(rb'^description = "([ -~]+)"\n', re.M),
    FORMULA: re.compile(rb'^  desc "([ -~]+)"\n', re.M),
}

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


def valid_formula_description(content, match, value):
    # The existing top-level description of this one formula, not a statement in Ruby code.
    # Reject Ruby interpolation and release-template replacement. Conservative description style
    # (including Brew's max length); unfamiliar syntax still runs the full audit.
    return (
        content[: match.start()].endswith(b"\nclass Oxishark < Formula\n")
        and not any(char in value for char in (b"#", b"{", b"}"))
        and len(value) <= 80
        and not value.endswith(b".")
        and value[:1].isupper()
        and not value.lower().startswith((b"a ", b"an ", b"the "))
        and b"oxishark" not in value.lower()
    )


def only_description(path, old, new):
    """True only for a safe value replacement, leaving every other byte identical."""

    def parts(content):
        matches = list(DESCRIPTION[path].finditer(content))
        if len(matches) != 1:
            return None
        match = matches[0]
        value = match[1]
        if value != value.strip() or b'"' in value or b"\\" in value:
            return None
        if path == WATCH_MANIFEST:
            package = tomllib.loads(content.decode("utf-8"))["package"]
            if package["name"] != "oxiwatch" or package["description"] != value.decode("ascii"):
                return None
        elif not valid_formula_description(content, match, value):
            return None
        start, end = match.span(1)
        return content[:start], content[end:], value

    try:
        before, after = parts(old), parts(new)
    except (KeyError, TypeError, ValueError):
        return False
    return bool(before and after and before[:2] == after[:2] and before[2] != after[2])


def select(paths, page=None, descriptions=()):
    """The groups for a change of `paths`; `page` is index.html before and after, if both exist."""
    if not paths:
        return set(ALL)  # nothing changed, or something went wrong: do not guess
    found = set()
    for path in paths:
        if path in descriptions:
            continue  # validated metadata; no product check consumes this value
        if path == PAGE and page and only_preview_tags(*page):
            found.add("site")
        else:
            found |= groups(path)
    return found


def git(*args):
    return subprocess.run(["git", *args], check=True, capture_output=True, text=True).stdout


def status(base, head):
    out = git("diff", "--no-renames", "--name-status", "-z", base, head).split("\0")[:-1]
    return dict(zip(out[1::2], out[::2], strict=True))


def ordinary_file(commit, path):
    return git("ls-tree", "-z", commit, "--", path).startswith("100644 blob ")


def git_blob(commit, path):
    # Do not decode or normalize line endings. A mode change, symlink or non-file is not a
    # description edit, even if the bytes at the path appear to hold the right line.
    if not ordinary_file(commit, path):
        raise ValueError(f"{commit}:{path} is not a regular non-executable file")
    return subprocess.run(
        ["git", "show", f"{commit}:{path}"], check=True, capture_output=True
    ).stdout


def safe_metadata(base, head, ancestor, paths, merge):
    """Proof on the PR diff and the actual checked-out merge, not just filename or patch text."""
    if not merge or not DESCRIPTION_FILES.intersection(paths):
        return set(), set()
    if not all(re.fullmatch(r"[0-9a-f]{40}", sha) for sha in (base, head, merge)):
        return set(), set()
    # If the base moved, or this is not the event's actual test merge, do not optimize.
    if git("rev-list", "--parents", "-n", "1", merge).split() != [merge, base, head]:
        return set(), set()
    merged_paths = status(base, merge)
    if paths != merged_paths:
        return set(), set()
    result = set()
    for path in DESCRIPTION_FILES.intersection(paths):
        if paths[path] != "M":
            continue
        try:
            pr = [git_blob(commit, path) for commit in (ancestor, head)]
            tested = [git_blob(commit, path) for commit in (base, merge)]
            if only_description(path, *pr) and only_description(path, *tested):
                result.add(path)
        except (OSError, subprocess.CalledProcessError, ValueError) as exc:
            print(f"{path}: cannot prove description edit: {exc}", file=sys.stderr)
    companions = {
        path
        for path in DESCRIPTION_COMPANIONS.intersection(paths)
        if paths[path] == "M"
        and all(ordinary_file(commit, path) for commit in (ancestor, head, base, merge))
    }
    return result, companions


def changed(base, head, merge=None):
    """Paths (both names of a renamed file), old/new page, and proven description edits."""
    ancestor = git("merge-base", base, head).strip()
    paths = status(ancestor, head)
    page = None
    if paths.get(PAGE) == "M":
        page = [git("show", f"{commit}:{PAGE}") for commit in (ancestor, head)]
    descriptions, companions = safe_metadata(base, head, ancestor, paths, merge)
    return list(paths), page, descriptions, companions


def metadata_only(paths, descriptions, companions=()):
    """Release/Zeek gate: exact descriptions and only the proven #1543 prose companions.

    Every other path retains the full existing release/Zeek gate, even if regular CI can narrow
    its product groups independently. The companion files still run their ordinary checks.
    """
    return (
        bool(descriptions)
        and set(descriptions) <= DESCRIPTION_FILES
        and set(companions) <= DESCRIPTION_COMPANIONS
        and set(paths) == set(descriptions) | set(companions)
    )


def main(args):
    gate = args[:1] == ["--metadata-only"]
    if gate:
        args = args[1:]
    found = set(ALL)
    narrow = False
    if args:
        try:
            paths, page, descriptions, companions = changed(*args)
            narrow = metadata_only(paths, descriptions, companions)
            if not narrow:
                descriptions = set()  # any unproven path retains the original CI classification
            found = select(paths, page, descriptions)
            for path in paths:
                print(
                    f"{path}: {' '.join(sorted(select([path], page, descriptions))) or '-'}",
                    file=sys.stderr,
                )
        except (OSError, subprocess.CalledProcessError, TypeError, ValueError) as exc:
            found = set(ALL)
            narrow = False
            print(f"Cannot classify changes; running full checks: {exc}", file=sys.stderr)
    if gate:
        print(f"metadata_only={'true' if narrow else 'false'}")
        return
    for group in GROUPS:
        print(f"{group}={'true' if group in found else 'false'}")


if __name__ == "__main__":
    main(sys.argv[1:])
