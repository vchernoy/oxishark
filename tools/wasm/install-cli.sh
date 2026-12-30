#!/usr/bin/env bash
# Install the workflow's pinned CLI outside CARGO_HOME/bin. rust-cache can
# restore an older executable even when the dedicated CLI cache misses.
set -euo pipefail
: "${RUNNER_TEMP:?missing runner scratch directory}"
: "${WASM_BINDGEN_VERSION:?missing pinned wasm-bindgen-cli version}"
: "${GITHUB_PATH:?missing GitHub Actions PATH file}"
root="$RUNNER_TEMP/oxishark-wasm-bindgen-cli"
binary="$root/bin/wasm-bindgen"
want="wasm-bindgen $WASM_BINDGEN_VERSION"

# A cache hit alone does not prove that the executable matches the pin.
if [[ ! -x "$binary" ]] || [[ "$("$binary" --version 2>/dev/null || true)" != "$want" ]]; then
  args=(--root "$root" --version "=$WASM_BINDGEN_VERSION" --locked)
  # Replace files only within our dedicated runner-local install root, never
  # in CARGO_HOME/bin (including unrelated cached CLI tools).
  if [[ -e "$root" ]]; then
    args+=(--force)
  fi
  cargo install wasm-bindgen-cli "${args[@]}"
fi

# Verify the actual binary and PATH before any build can use it.
export PATH="$root/bin:$PATH"
actual="$(wasm-bindgen --version)"
if [[ "$(command -v wasm-bindgen)" != "$binary" || "$actual" != "$want" ]]; then
  echo "expected $want from $binary; got $actual" >&2
  exit 1
fi
printf '%s\n' "$actual"
printf '%s\n' "$root/bin" >> "$GITHUB_PATH"
