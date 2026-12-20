// Web Worker: reads the picked file in slices and pushes each slice into the Wasm incremental
// parser, which hands back TSV rows. Only one slice (and the unfinished record at its end) is in
// Wasm memory at a time, so the size of the file is not limited by memory.
import init, { StreamParser } from "./pkg/oxishark_wasm.js";

const SLICE = 4 * 1024 * 1024;

const ready = init();

self.onmessage = async ({ data: file }) => {
  let parser;
  try {
    await ready;
    parser = new StreamParser();
    self.postMessage({ type: "columns", columns: JSON.parse(StreamParser.columns()) });
    const t0 = performance.now();
    const rows = (text) => text && self.postMessage({ type: "rows", tsv: text });
    for (let off = 0; off < file.size; off += SLICE) {
      const buf = await file.slice(off, off + SLICE).arrayBuffer();
      rows(parser.push(new Uint8Array(buf)));
      const error = parser.error();
      if (error) throw new Error(error);
      self.postMessage({ type: "progress", done: Math.min(off + SLICE, file.size), total: file.size, frames: parser.frames() });
    }
    rows(parser.finish());
    const error = parser.error();
    if (error) throw new Error(error);
    self.postMessage({
      type: "done",
      frames: parser.frames(),
      warning: parser.warning() ?? null,
      ms: performance.now() - t0,
    });
  } catch (e) {
    self.postMessage({ type: "error", message: String(e?.message ?? e) });
  } finally {
    parser?.free();
  }
};
