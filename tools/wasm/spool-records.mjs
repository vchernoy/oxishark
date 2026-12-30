// #979: a small reproducible black-box control for the spool record format.
// Run after building the Wasm package, or set OXISHARK_WASM_PKG to an
// extracted CI package. --benchmark additionally reports a narrow restore
// baseline (not a capture-throughput benchmark or a performance threshold).
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { performance } from "node:perf_hooks";
import { fileURLToPath } from "node:url";

const pkg = resolve(process.env.OXISHARK_WASM_PKG ?? fileURLToPath(new URL("../../web/pkg", import.meta.url)));
const { initSync, Session } = await import(join(pkg, "oxishark_wasm.js"));
initSync({ module: readFileSync(join(pkg, "oxishark_wasm_bg.wasm")) });

let assertions = 0;
function eq(actual, expected) {
  assert.deepEqual(actual, expected);
  assertions++;
}
function throws(f, expected) {
  try {
    f();
  } catch (error) {
    eq(String(error), expected);
    return;
  }
  assert.fail("accepted malformed input");
}

// Fixed legacy header plus three bytes, with independent tagged fixtures.
const header = Buffer.from([
  8, 7, 6, 5, 4, 3, 2, 1, 0x15, 0xcd, 0x5b, 7, 16, 0, 0, 0, 1, 0, 0, 0, 3, 0, 0, 0,
]);
const data = Buffer.from([0x12, 0x34, 0x56]);
const extended = Buffer.from([
  2, 0, 0, 0, 7, 0, 0, 0, 0x16, 15, 0x78, 0x56, 0x34, 0x12, 42, 0, 0, 0,
  0, 0, 0, 0, 1, 0, 0, 0, 255, 255, 255, 255, 255, 255, 255, 255,
]);
const cases = [
  [0, [], false], [0x20, [], true], [0x40, [], true],
  [0x60, [3], true], [0x60, [255], false],
  [0x80, extended.subarray(0, 8), false], [0xe0, extended, true],
];

for (const [tag, extra, timed] of cases) {
  const h = Buffer.from(header);
  h[23] = tag;
  const record = Buffer.concat([h, Buffer.from(extra), data]);
  for (let n = 1; n < record.length; n++) {
    const s = Session.spooled();
    try {
      s.restore(record.subarray(0, n));
      eq(s.frames(), 0);
      throws(() => s.finish_restore(), "the stored capture is truncated");
    } finally {
      s.free();
    }
  }
  for (const size of [1, 5, record.length]) {
    const s = Session.spooled();
    try {
      for (let i = 0; i < record.length; i += size) s.restore(record.subarray(i, i + size));
      s.finish_restore();
      eq(s.frames(), 1);
      eq(Array.from(s.locate(Uint32Array.of(0))), [24 + extra.length, 3]);
      eq(s.has_timestamp(0), timed);
      eq(JSON.parse(s.frame_bytes(0, data)), { length: 3, hex: "123456", ranges: [] });
    } finally {
      s.free();
    }
  }
}
const invalid = [
  ...[10, 26, 254].map(digits => [[digits], "the stored capture has invalid timestamp precision"]),
  ...[0, 16, 255].map(mask => [[0x16, mask], "the stored capture has invalid packet options"]),
];
for (const [tail, error] of invalid) {
  const h = Buffer.from(header);
  h[23] = 0x60;
  const s = Session.spooled();
  try {
    throws(() => s.restore(Buffer.concat([h, Buffer.from(tail)])), error);
  } finally {
    s.free();
  }
}
{
  const h = Buffer.from(header);
  h.writeUInt32LE(0x10000001, 20);
  const s = Session.spooled();
  try {
    throws(() => s.restore(h), "the stored capture is corrupt (record too long)");
  } finally {
    s.free();
  }
}
eq(Session.spool_format(), 4);
console.log(`Spool record format: ${assertions} assertions passed`);

if (process.argv.includes("--benchmark")) {
  // Intentionally tiny captured frames isolate restore/indexing work. Reuse
  // the same 64 KiB chunks, bytes and Node version for both packages.
  const frames = 100_000;
  const h = Buffer.from(header);
  h[23] = 0x20;
  const record = Buffer.concat([h, data]);
  const buf = Buffer.alloc(frames * record.length);
  for (let off = 0; off < buf.length; off += record.length) record.copy(buf, off);
  const restoreMs = [];
  for (let t = 0; t < 4; t++) {
    const s = Session.spooled();
    try {
      const start = performance.now();
      for (let off = 0; off < buf.length; off += 65536) s.restore(buf.subarray(off, off + 65536));
      s.finish_restore();
      restoreMs.push(performance.now() - start);
      eq(s.frames(), frames);
      eq(Array.from(s.locate(Uint32Array.of(0, frames - 1))), [24, 3, (frames - 1) * record.length + 24, 3]);
    } finally {
      s.free();
    }
  }
  console.log(JSON.stringify({
    frames, bytes: buf.length, sha256: createHash("sha256").update(buf).digest("hex"),
    restore_ms: restoreMs, max_rss_kib: process.resourceUsage().maxRSS, assertions,
  }));
}
