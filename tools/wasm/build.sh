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
for f in small reassembly retransmission nxdomain arp icmp ndp dhcp fragments portscan teardown vlan httppipe tls varied bad; do
  [ -s "web/examples/$f.pcap" ] || { echo "missing web/examples/$f.pcap (tools/corpus/gen_examples.py)" >&2; exit 1; }
done
# Rust panic locations in dependencies can embed the builder's absolute
# registry path. Encode each flag separately so paths may contain spaces.
registry="${CARGO_HOME:-$HOME/.cargo}/registry/src"
flags=${CARGO_ENCODED_RUSTFLAGS-}
if [[ -z ${CARGO_ENCODED_RUSTFLAGS+x} ]]; then
  read -r -a args <<< "${RUSTFLAGS-}"
  flags=$(IFS=$'\x1f'; printf %s "${args[*]}")
fi
export CARGO_ENCODED_RUSTFLAGS="${flags:+$flags$'\x1f'}--remap-path-prefix=$registry=/oxishark-deps"
cargo build --locked -p oxishark-wasm --target wasm32-unknown-unknown --release
rm -rf web/pkg
wasm-bindgen --target web --no-typescript --out-dir web/pkg \
  target/wasm32-unknown-unknown/release/oxishark_wasm.wasm
if LC_ALL=C grep -aFq -- "$registry/" web/pkg/oxishark_wasm_bg.wasm; then
  echo "absolute Cargo registry path in browser Wasm" >&2
  exit 1
fi
ls -l web/pkg web/examples
npm ci --prefix tools/wasm --no-audit --no-fund --ignore-scripts
node tools/wasm/bundle.mjs
node tools/wasm/docs.mjs
node --test tools/wasm/docs-navigation.test.mjs tools/wasm/docs-topic-index.test.mjs tools/wasm/log-pages.test.mjs tools/wasm/eve.test.mjs tools/wasm/input-kind.test.mjs tools/wasm/columns-state.test.mjs tools/wasm/packet-export.test.mjs
printf '# %s\n# %s\n# node %s\n' "$(rustc --version)" "$(wasm-bindgen --version)" "$(node --version)" > web/pkg/build.txt
# The zstd decoder also depends on the wasm32 C toolchain.
compiler=${CC_wasm32_unknown_unknown:-${TARGET_CC:-${CC:-clang}}}
read -r -a cc <<< "$compiler"
"${cc[@]}" --version | sed -n '1s/^/# /p' >> web/pkg/build.txt
python3 tools/wasm/stamp.py web
