// Web Worker: reads the picked file in slices, hands the bytes to the Wasm parser and then answers
// the page's queries: set a display filter and scan the frames in small steps, fetch table rows.
//
// Messages in:  {type:"open", blob} | {type:"filter", id, text} | {type:"rows", id, indices}
// Messages out: progress, parsing, opened, scan, filter-error, rows, error (see handlers below).
import init, { Session } from "./pkg/oxishark_wasm.js";

const SLICE = 32 * 1024 * 1024;
// A JS typed array and Wasm linear memory both hold a copy of the capture, plus the parsed frames.
// Past this size the 4 GiB Wasm limit is likely to be hit, so we refuse early with a clear message
// instead of crashing the tab.
const MAX_BYTES = 1024 * 1024 * 1024;
// A scan step takes about this long, so a new message (another filter, a rows request) waits at
// most that long.
const STEP_MS = 25;

const ready = init();
let session = null;
let total = 0;
let generation = 0; // bumped by every valid filter: a running scan stops when it notices

// Lets queued messages (a new filter, a rows request) run between two scan steps.
const channel = new MessageChannel();
const yieldToMessages = () => new Promise((resolve) => {
  channel.port1.onmessage = resolve;
  channel.port2.postMessage(0);
});

async function open(file) {
  if (file.size > MAX_BYTES) {
    throw new Error(`file is ${(file.size / 2 ** 20).toFixed(0)} MiB; the browser build handles up to ` +
      `${MAX_BYTES / 2 ** 20} MiB (use the oxishark CLI for larger captures)`);
  }
  await ready;
  generation += 1;
  session?.free();
  session = null;
  let bytes = new Uint8Array(file.size);
  for (let off = 0; off < file.size; off += SLICE) {
    const buf = await file.slice(off, off + SLICE).arrayBuffer();
    bytes.set(new Uint8Array(buf), off);
    self.postMessage({ type: "progress", done: Math.min(off + SLICE, file.size), total: file.size });
  }
  self.postMessage({ type: "parsing" });
  const t0 = performance.now();
  try {
    session = new Session(bytes);
  } finally {
    bytes = null; // the capture now lives in Wasm memory only
  }
  const info = JSON.parse(session.info());
  total = info.total;
  self.postMessage({ type: "opened", columns: info.columns, total, warning: info.warning, ms: performance.now() - t0 });
}

async function filter(id, text) {
  if (!session) return;
  const res = JSON.parse(session.set_filter(text));
  if (!res.ok) {
    // The previous filter (and its scan) stays in force.
    self.postMessage({ type: "filter-error", id, kind: res.kind, offset: res.offset, message: res.message });
    return;
  }
  const mine = ++generation;
  if (text.trim() === "") { // no filter: every frame is shown, nothing to scan
    self.postMessage({ type: "scan", id, all: true, hits: new Uint32Array(0), processed: total, total, done: true, ms: 0 });
    return;
  }
  const t0 = performance.now();
  let start = 0;
  let step = 500;
  let first = true;
  while (first || start < total) {
    if (mine !== generation) return; // superseded by a newer filter or a new file
    const t = performance.now();
    const hits = session.scan(start, step);
    const dt = performance.now() - t;
    start = Math.min(start + step, total);
    // Aim at STEP_MS per step, changing the step size gradually.
    step = Math.max(100, Math.min(500000, Math.round(step * Math.min(2, STEP_MS / Math.max(dt, 1)))));
    first = false;
    const done = start >= total;
    self.postMessage(
      { type: "scan", id, all: false, hits, processed: start, total, done, ms: performance.now() - t0 },
      hits.length ? [hits.buffer] : [],
    );
    if (!done) await yieldToMessages();
  }
}

self.onmessage = async ({ data }) => {
  try {
    if (data.type === "open") await open(data.blob);
    else if (data.type === "filter") await filter(data.id, data.text);
    else if (data.type === "rows" && session) {
      self.postMessage({ type: "rows", id: data.id, indices: data.indices, json: session.rows(data.indices) });
    }
  } catch (e) {
    self.postMessage({ type: "error", message: String(e?.message ?? e) });
  }
};
