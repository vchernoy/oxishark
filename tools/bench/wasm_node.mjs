// Runs the wasm build (wasm-bindgen --target nodejs) on one capture in Node and prints JSON:
// open time, one filter scan, rows, wasm linear-memory size. Wall times are noisy; the memory
// figures are deterministic. Usage: node wasm_node.mjs <pkg-dir> <capture.pcap>
import { createRequire } from "node:module";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

const require = createRequire(import.meta.url);
// The nodejs glue does not export the wasm memory; capture it from the instance it creates.
let wasmMemory = null;
const RealInstance = WebAssembly.Instance;
WebAssembly.Instance = class extends RealInstance {
  constructor(...a) { super(...a); wasmMemory = this.exports.memory; }
};
const pkg = require(resolve(process.argv[2], "oxishark_wasm.js"));
const bytes = readFileSync(process.argv[3]);
const ms = (f) => { const t = performance.now(); const r = f(); return [r, performance.now() - t]; };
const mem = () => wasmMemory?.buffer.byteLength ?? 0;

const [s, openMs] = ms(() => new pkg.Session(new Uint8Array(bytes)));
const total = s.frames();
const afterOpen = mem();
const out = { frames: total, capture_bytes: bytes.length, open_ms: openMs, wasm_mem_after_open: afterOpen, index_bytes: s.index_bytes() };
for (const [name, filter] of [["tcp443", "tcp.port == 443"], ["dns", "dns"], ["ipaddr", "udp and ip.addr == 10.1.2.0/24"]]) {
  const [res] = ms(() => s.set_filter(filter));
  const [hits, scanMs] = ms(() => s.scan(0, total));
  out[`scan_${name}_ms`] = scanMs;
  out[`scan_${name}_hits`] = hits.length;
}
// Every frame dissected (no summary): what a filter the summary cannot decide costs; with lazy
// dissection (issue #35) only the fields the filter reads are kept.
s.set_summary(false);
for (const [name, filter] of [["tcp443", "tcp.port == 443"], ["dns", "dns"], ["ipaddr", "udp and ip.addr == 10.1.2.0/24"], ["ttl", "ip.ttl > 60 and tcp.flags.syn == 1"]]) {
  s.set_filter(filter);
  const [hits, scanMs] = ms(() => s.scan(0, total));
  out[`dissect_${name}_ms`] = scanMs;
  out[`dissect_${name}_hits`] = hits.length;
}
s.set_summary(true);
const [rows, rowsMs] = ms(() => s.rows(Array.from({ length: Math.min(total, 5000) }, (_, i) => i)));
out.rows5000_ms = rowsMs;
out.rows5000_json_bytes = rows.length;
out.wasm_mem_end = mem();
console.log(JSON.stringify(out));
