#!/usr/bin/env bash
# Builds the browser bundle: web/pkg/{oxishark_wasm.js,oxishark_wasm_bg.wasm}.
# Needs: rustup target wasm32-unknown-unknown, wasm-bindgen-cli matching the wasm-bindgen crate
# version (`cargo install wasm-bindgen-cli --version =$(version) --locked`).
set -euo pipefail
cd "$(dirname "$0")/../.."
want=$(cargo metadata --format-version 1 | python3 -c '
import json, sys
print(next(p["version"] for p in json.load(sys.stdin)["packages"] if p["name"] == "wasm-bindgen"))')
have=$(wasm-bindgen --version | awk '{print $2}')
if [ "$want" != "$have" ]; then
  echo "wasm-bindgen-cli $have does not match crate $want" >&2
  echo "  cargo install wasm-bindgen-cli --version =$want --locked" >&2
  exit 1
fi
cargo build -p oxishark-wasm --target wasm32-unknown-unknown --release
rm -rf web/pkg
wasm-bindgen --target web --no-typescript --out-dir web/pkg \
  target/wasm32-unknown-unknown/release/oxishark_wasm.wasm
ls -l web/pkg
