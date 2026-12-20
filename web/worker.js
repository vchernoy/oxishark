// Web Worker: reads the picked file in slices, hands the bytes to the Wasm parser, returns JSON.
import init, { parse_capture } from "./pkg/oxishark_wasm.js";

const SLICE = 32 * 1024 * 1024;
// A JS typed array and Wasm linear memory both hold a copy of the capture, plus the JSON result
// (several times larger than the capture for dense traffic). Past this size the 4 GiB Wasm limit
// is likely to be hit, so we refuse early with a clear message instead of crashing the tab.
const MAX_BYTES = 1024 * 1024 * 1024;

const ready = init();

self.onmessage = async ({ data: file }) => {
  try {
    if (file.size > MAX_BYTES) {
      throw new Error(`file is ${(file.size / 2 ** 20).toFixed(0)} MiB; the browser build handles up to ` +
        `${MAX_BYTES / 2 ** 20} MiB (use the oxishark CLI for larger captures)`);
    }
    await ready;
    const bytes = new Uint8Array(file.size);
    for (let off = 0; off < file.size; off += SLICE) {
      const buf = await file.slice(off, off + SLICE).arrayBuffer();
      bytes.set(new Uint8Array(buf), off);
      self.postMessage({ type: "progress", done: Math.min(off + SLICE, file.size), total: file.size });
    }
    self.postMessage({ type: "parsing" });
    const t0 = performance.now();
    const json = parse_capture(bytes);
    self.postMessage({ type: "result", json, ms: performance.now() - t0 });
  } catch (e) {
    self.postMessage({ type: "error", message: String(e?.message ?? e) });
  }
};
