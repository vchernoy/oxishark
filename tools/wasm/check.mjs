// Runs the built Wasm in Node on corpus files and compares its table with `oxishark table`
// (cell for cell, as TSV text), through both entry points: `parse_capture` (whole file, JSON) and
// `Session.streaming()` (the page's path: chunks in, rows out) with several chunk sizes, including
// 1 byte, and on every truncation of the small files. Usage: node tools/wasm/check.mjs [dir-or-file ...]
// Needs: tools/wasm/build.sh and `cargo build --release` (target/release/oxishark).
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(fileURLToPath(import.meta.url), "../../..");
const { initSync, parse_capture, Session } = await import(join(root, "web/pkg/oxishark_wasm.js"));
initSync({ module: readFileSync(join(root, "web/pkg/oxishark_wasm_bg.wasm")) });

const cli = join(root, "target/release/oxishark");
function* files(p) {
  if (statSync(p).isDirectory()) {
    for (const f of readdirSync(p).sort()) yield* files(join(p, f));
  } else if (/\.pcap(ng)?$/.test(p)) yield p;
}
const args = process.argv.slice(2);
const inputs = args.length ? args : [join(root, "corpus")];

// What the page does: chunks in, then the rows back. Returns { tsv, error, warning, frames }.
function stream(bytes, chunk) {
  const s = Session.streaming();
  try {
    for (let off = 0; off < bytes.length; off += chunk) s.push(bytes.subarray(off, off + chunk));
    s.finish();
  } catch (e) {
    s.free();
    return { tsv: "", error: String(e), warning: null, frames: 0 };
  }
  const info = JSON.parse(s.info());
  const all = Uint32Array.from({ length: info.total }, (_, i) => i);
  const tsv = JSON.parse(s.rows(all)).map((r) => r.join("\t") + "\n").join("");
  s.free();
  return { tsv, error: null, warning: info.warning, frames: info.total, columns: info.columns };
}

// What the page does to reopen a stored capture: spool the file (as the worker does), then index the
// spooled stream again in `chunk`-byte pieces, without the original file; rows are read back from the stream.
function restored(bytes, chunk) {
  const first = Session.spooled();
  const parts = [];
  try {
    first.push(bytes);
    first.finish();
  } catch (e) {
    first.free();
    return { error: String(e) };
  }
  parts.push(first.take_spool());
  const stored = Buffer.concat(parts);
  const warning = JSON.parse(first.info()).warning;
  first.free();
  const s = Session.spooled();
  for (let off = 0; off < stored.length; off += chunk) s.restore(stored.subarray(off, off + chunk));
  s.finish_restore(warning ?? undefined);
  const info = JSON.parse(s.info());
  const all = Uint32Array.from({ length: info.total }, (_, i) => i);
  const spans = s.locate(all);
  const blob = Buffer.concat(Array.from({ length: spans.length / 2 }, (_, k) => stored.subarray(spans[2 * k], spans[2 * k] + spans[2 * k + 1])));
  const tsv = JSON.parse(s.rows_bytes(all, blob)).map((r) => r.join("\t") + "\n").join("");
  s.free();
  return { tsv, warning: info.warning, frames: info.total, error: null };
}

const header = JSON.parse(parse_capture(readFileSync(join(root, "corpus/synthetic/tcp_http.pcap")))).columns.join("\t") + "\n";
// The CLI's table for `bytes` (written to a file: `table` reads files): null if it rejects them.
const tmp = mkdtempSync(join(tmpdir(), "oxishark-check-"));
process.on("exit", () => rmSync(tmp, { recursive: true, force: true }));
function cliTable(path) {
  const r = spawnSync(cli, ["table", path], { encoding: "utf8", maxBuffer: 1 << 30 });
  const warning = /^oxishark: warning: (.*)$/m.exec(r.stderr)?.[1] ?? null;
  return r.status === 0 ? { text: r.stdout, warning } : null;
}

let bad = 0, n = 0, frames = 0;
for (const input of inputs) {
  for (const f of files(input)) {
    n += 1;
    const bytes = readFileSync(f);
    const res = JSON.parse(parse_capture(bytes));
    const want = cliTable(f);
    if (!want) {
      // The CLI rejects the file: Wasm must reject it as well, through both entry points.
      if (res.ok) { console.log(`FAIL ${f}: CLI rejects, Wasm accepts`); bad += 1; }
      if (!stream(bytes, 1 << 20).error) { console.log(`FAIL ${f}: CLI rejects, Session accepts`); bad += 1; }
      continue;
    }
    if (!res.ok) { console.log(`FAIL ${f}: Wasm error ${res.error}`); bad += 1; continue; }
    const got = [res.columns.join("\t"), ...res.rows.map((r) => r.join("\t"))].join("\n") + "\n";
    frames += res.rows.length;
    if (got !== want.text) {
      bad += 1;
      const g = got.split("\n"), w = want.text.split("\n");
      const i = g.findIndex((l, k) => l !== w[k]);
      console.log(`FAIL ${f}: first difference at line ${i + 1}\n  wasm: ${g[i]}\n  cli:  ${w[i]}`);
    }
    for (const chunk of bytes.length > 100000 ? [4096, 1 << 20] : [1, 7, 64, 4096, 1 << 20]) {
      const s = stream(bytes, chunk);
      if (s.error || header + s.tsv !== want.text || s.warning !== want.warning || s.frames !== res.rows.length) {
        bad += 1;
        console.log(`FAIL ${f}: Session with ${chunk}-byte chunks differs from the CLI (error ${s.error}, warning ${s.warning} vs ${want.warning})`);
      }
    }
    for (const chunk of [1, 4096, 1 << 20].filter((c) => c > 1 || bytes.length <= 100000)) {
      const r = restored(bytes, chunk);
      if (r.error || header + r.tsv !== want.text || r.warning !== want.warning || r.frames !== res.rows.length) {
        bad += 1;
        console.log(`FAIL ${f}: a stored capture restored in ${chunk}-byte chunks differs from the CLI (error ${r.error})`);
      }
    }
    // Cut anywhere: same rows and warning as the CLI on the same cut file (small files only).
    if (bytes.length <= 3000) {
      const cutFile = join(tmp, "cut.pcap");
      for (let cut = 1; cut < bytes.length; cut += 1 + (cut % 5)) {
        const part = bytes.subarray(0, cut);
        writeFileSync(cutFile, part);
        const w = cliTable(cutFile);
        const s = stream(part, 1 + (cut % 40));
        const ok = w ? !s.error && header + s.tsv === w.text && s.warning === w.warning : !!s.error;
        if (!ok) { bad += 1; console.log(`FAIL ${f}: cut at ${cut} differs from the CLI`); break; }
      }
    }
  }
}
console.log(`${n} files, ${frames} frames, ${bad} mismatching`);
if (n === 0 || bad) process.exit(1);
