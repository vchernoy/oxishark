#!/usr/bin/env bash
# Decide what one run of .github/workflows/release.yml builds and publishes.
#
# Inputs (environment): EVENT, REF, REF_TYPE, REF_NAME from the GitHub context; KIND and
# REQUESTED from the workflow_dispatch inputs. DESCRIPTION_ONLY is the narrow PR metadata
# proof from tools/ci/changes.py; only the literal true on a PR disables the dry-run.
# Existing tags are read from origin.
# Outputs (to $GITHUB_OUTPUT): version, tag, prerelease, build, publish, official.
#
#   pull_request              build and test, never publish
#   push to main              publish vX.Y.Z-rc.1 only if the Cargo.toml version has no tag yet
#   push of a version tag     publish that tag (its X.Y.Z must equal Cargo.toml)
#   workflow_dispatch on main dry-run: build and test only
#                             prerelease: publish the next free vX.Y.Z-rc.N
#                             official: publish vX.Y.Z; REQUESTED must equal Cargo.toml
#
# An official release needs docs/release-notes/X.Y.Z.md; a pre-release without it gets a warning.
set -euo pipefail

crate=$(python3 -c 'import tomllib; print(tomllib.load(open("Cargo.toml", "rb"))["workspace"]["package"]["version"])')
tags=$(git ls-remote --tags --refs "${REMOTE:-origin}" "refs/tags/v$crate" "refs/tags/v$crate-*" | sed 's|.*refs/tags/||')
echo "workspace version $crate; existing tags for it: ${tags:-none}"

has() { printf '%s\n' "$tags" | grep -qxF "$1"; }
next_rc() {
  local n=1
  while has "v$crate-rc.$n"; do n=$((n + 1)); done
  echo "v$crate-rc.$n"
}
stop() { echo "::error::$*"; exit 1; }

tag="v$crate"
prerelease=false
build=true
publish=false
official=false

case "$EVENT" in
  pull_request)
    if [ "${DESCRIPTION_ONLY:-}" = true ]; then
      echo "Only validated description metadata changed; no release build needed for this PR."
      build=false
    fi
    ;;
  push)
    if [ "$REF_TYPE" = tag ]; then
      tag=$REF_NAME
      base=${tag#v}
      base=${base%%-*}
      [ "$base" = "$crate" ] ||
        stop "Tag $tag does not match the workspace version $crate in Cargo.toml."
      case "$tag" in *-*) prerelease=true ;; *) official=true ;; esac
      publish=true
    elif [ -n "$tags" ]; then
      echo "Version $crate already has a tag; nothing to release. Bump the version for a new pre-release."
      build=false
    else
      tag="v$crate-rc.1"
      prerelease=true
      publish=true
    fi
    ;;
  workflow_dispatch)
    case "${KIND:-dry-run}" in
      dry-run) ;;
      prerelease | official)
        [ "$REF" = refs/heads/main ] || stop "Publishing runs only from main (this run is on $REF)."
        has "v$crate" && stop "v$crate is already released officially. Bump the version in Cargo.toml first."
        if [ "$KIND" = official ]; then
          [ "${REQUESTED#v}" = "$crate" ] ||
            stop "Requested version '${REQUESTED:-}' differs from $crate in Cargo.toml."
          official=true
        else
          tag=$(next_rc)
          prerelease=true
        fi
        publish=true
        ;;
      *) stop "Unknown kind '$KIND'." ;;
    esac
    ;;
  *) stop "Unexpected event $EVENT." ;;
esac

notes=docs/release-notes/$crate.md
if [ "$publish" = true ] && [ ! -s "$notes" ]; then
  [ "$official" = false ] || stop "$notes is missing: an official release needs its release notes."
  echo "::warning::$notes is missing; the official release will not start without it."
fi

{
  echo "version=$crate"
  echo "tag=$tag"
  echo "prerelease=$prerelease"
  echo "build=$build"
  echo "publish=$publish"
  echo "official=$official"
} >> "${GITHUB_OUTPUT:-/dev/stdout}"
echo "tag $tag, prerelease $prerelease, build $build, publish $publish, official $official"
