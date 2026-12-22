# Releasing

Pushing a version tag publishes ready-to-run CLI binaries on a GitHub Release. The workflow is
[`.github/workflows/release.yml`](../.github/workflows/release.yml).

## What a release contains

| File | Contents |
|---|---|
| `oxishark-x86_64-unknown-linux-musl.tar.gz` | Linux x86_64, fully static (musl) |
| `oxishark-aarch64-unknown-linux-musl.tar.gz` | Linux arm64, fully static (musl) |
| `oxishark-aarch64-apple-darwin.tar.gz` | macOS, Apple Silicon |
| `oxishark-x86_64-apple-darwin.tar.gz` | macOS, Intel |
| `oxishark-x86_64-pc-windows-msvc.zip` | Windows x64, static C runtime |
| `oxishark-aarch64-pc-windows-msvc.zip` | Windows ARM64, static C runtime |
| `SHA256SUMS` | SHA-256 of every archive, in `sha256sum` format |
| `install.sh`, `install.ps1` | the installers from [`packaging/`](../packaging/) |
| `oxishark.rb` | the Homebrew formula, filled in for this release |

Each archive holds the `oxishark` executable, both licence files and the README. libzstd is
compiled from the bundled sources and linked statically on every target, and no build needs a
runtime that is not part of the OS: before packaging, CI checks `file` (static on Linux),
`otool -L` (system libraries only on macOS) and the PE import table (no `vcruntime`, `ucrtbase`
or zstd DLL on Windows). Every target builds on a runner with its own CPU, and the unpacked
archive must print the expected `--version` and answer the README DNS query on both sample
captures with an empty environment. The macOS Intel build is compiled on Apple Silicon and
smoke-tested there under Rosetta 2.

Archive names carry no version, so `https://github.com/vchernoy/oxishark/releases/latest/download/<file>`
always points at the newest full release.

## Cutting a release

1. Set `version` under `[workspace.package]` in `Cargo.toml` to the new version, update
   `Cargo.lock` (`cargo check`), and merge that change to `main`.
2. Tag the merge commit and push the tag:

   ```sh
   git tag v0.1.0
   git push origin v0.1.0
   ```

   A tag with a suffix, such as `v0.1.0-rc.1`, makes a pre-release. The part before the suffix
   must still equal the version in `Cargo.toml`, otherwise the workflow stops before building.
3. The workflow builds and tests all six targets, runs both installers and `brew install` against
   the new archives, and only then creates the release (or replaces its assets if it already
   exists). After publishing, it installs once more from the release itself on Linux, macOS and
   Windows.

Pull requests that change the workflow, `tools/release/` or `packaging/` run every step except
publishing, and so does a manual run (Actions → Release → Run workflow).

## Homebrew

[`packaging/homebrew/oxishark.rb.tmpl`](../packaging/homebrew/oxishark.rb.tmpl) is reviewed like
any other file. On each release `tools/release/fill_formula.py` replaces only `{{VERSION}}` (the tag without its `v`) and the
four `{{SHA256_...}}` placeholders from `SHA256SUMS`, fails if any placeholder is left, and the
result is attached to the release as `oxishark.rb`. CI audits it with `brew audit --strict` and
installs it from the local archives with `brew install` and `brew test`.

The formula is published by copying `oxishark.rb` from the release, unchanged, to
`Formula/oxishark.rb` in [vchernoy/homebrew-oxishark](https://github.com/vchernoy/homebrew-oxishark).
Users then install with:

```sh
brew install vchernoy/oxishark/oxishark
```

Until the tap token exists, the copy is done by hand (or by an agent) after each full release:

```sh
gh release download v0.1.0 --repo vchernoy/oxishark --pattern oxishark.rb
cp oxishark.rb ../homebrew-oxishark/Formula/oxishark.rb   # a clone of the tap
```

### Optional: let the workflow update the tap

The publish job pushes the formula to the tap itself once the repository has the secret
`HOMEBREW_TAP_TOKEN`; without it the step prints a notice and is skipped, and the release is
still published. Pre-releases never update the tap. To enable it:

1. On GitHub, open Settings → Developer settings → Personal access tokens → Fine-grained tokens →
   Generate new token.
2. Repository access: **Only select repositories** → `vchernoy/homebrew-oxishark`.
   Permissions: **Contents: Read and write** (nothing else). Pick an expiry and note it.
3. In `vchernoy/oxishark` → Settings → Secrets and variables → Actions → New repository secret,
   name it `HOMEBREW_TAP_TOKEN` and paste the token.

## Not done yet

macOS code signing and notarization, and Windows code signing, need paid certificates and are
a separate decision. A binary downloaded with a browser on macOS is blocked by Gatekeeper until
it is allowed in System Settings → Privacy & Security; `install.sh`, `curl` and Homebrew are not
affected.
