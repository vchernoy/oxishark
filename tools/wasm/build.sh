#!/usr/bin/env bash
# Builds the browser bundle, service worker, standalone HTML and SHA-256 checksums.
# Needs Node.js with npm, Python 3 and the committed captures in web/examples/.
# Needs: rustup target wasm32-unknown-unknown, wasm-bindgen-cli matching the wasm-bindgen crate
# version (`cargo install wasm-bindgen-cli --version =$(version) --locked`).
set -euo pipefail
cd "$(dirname "$0")/../.."
want=$(cargo metadata --locked --format-version 1 | python3 -c '
import json, sys
print(next(p["version"] for p in json.load(sys.stdin)["packages"] if p["name"] == "wasm-bindgen"))')
have=$(wasm-bindgen --version | awk '{print $2}')
if [ "$want" != "$have" ]; then
  echo "wasm-bindgen-cli $have does not match crate $want" >&2
  echo "  cargo install wasm-bindgen-cli --version =$want --locked" >&2
  exit 1
fi
for f in small varied bad; do
  [ -s "web/examples/$f.pcap" ] || { echo "missing web/examples/$f.pcap (tools/corpus/gen_examples.py)" >&2; exit 1; }
done
cargo build --locked -p oxishark-wasm --target wasm32-unknown-unknown --release
rm -rf web/pkg
wasm-bindgen --target web --no-typescript --out-dir web/pkg \
  target/wasm32-unknown-unknown/release/oxishark_wasm.wasm
ls -l web/pkg web/examples
npm ci --prefix tools/wasm --no-audit --no-fund --ignore-scripts
node tools/wasm/bundle.mjs
node tools/wasm/docs.mjs
printf '# %s\n# %s\n# node %s\n' "$(rustc --version)" "$(wasm-bindgen --version)" "$(node --version)" > web/pkg/build.txt
python3 tools/wasm/stamp.py web
