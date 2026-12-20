// Runs the built Wasm in Node on corpus files and compares its table with `oxishark table`
// (cell for cell, as TSV text). Usage: node tools/wasm/check.mjs [dir-or-file ...]
// Needs: tools/wasm/build.sh and `cargo build --release` (target/release/oxishark).
import { execFileSync } from "node:child_process";
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(fileURLToPath(import.meta.url), "../../..");
const { initSync, parse_capture } = await import(join(root, "web/pkg/oxishark_wasm.js"));
initSync({ module: readFileSync(join(root, "web/pkg/oxishark_wasm_bg.wasm")) });

const cli = join(root, "target/release/oxishark");
function* files(p) {
  if (statSync(p).isDirectory()) {
    for (const f of readdirSync(p).sort()) yield* files(join(p, f));
  } else if (/\.pcap(ng)?$/.test(p)) yield p;
}
const args = process.argv.slice(2);
const inputs = args.length ? args : [join(root, "corpus")];

let bad = 0, n = 0, frames = 0;
for (const input of inputs) {
  for (const f of files(input)) {
    n += 1;
    const res = JSON.parse(parse_capture(readFileSync(f)));
    let want;
    try {
      want = execFileSync(cli, ["table", f], { encoding: "utf8", maxBuffer: 1 << 30, stdio: ["ignore", "pipe", "ignore"] });
    } catch {
      // The CLI rejects the file: Wasm must reject it as well.
      if (res.ok) { console.log(`FAIL ${f}: CLI rejects, Wasm accepts`); bad += 1; }
      continue;
    }
    if (!res.ok) { console.log(`FAIL ${f}: Wasm error ${res.error}`); bad += 1; continue; }
    const got = [res.columns.join("\t"), ...res.rows.map((r) => r.join("\t"))].join("\n") + "\n";
    frames += res.rows.length;
    if (got !== want) {
      bad += 1;
      const g = got.split("\n"), w = want.split("\n");
      const i = g.findIndex((l, k) => l !== w[k]);
      console.log(`FAIL ${f}: first difference at line ${i + 1}\n  wasm: ${g[i]}\n  cli:  ${w[i]}`);
    }
  }
}
console.log(`${n} files, ${frames} frames, ${bad} mismatching`);
if (n === 0 || bad) process.exit(1);
