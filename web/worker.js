// Web Worker: reads the picked file in slices and pushes each slice into the Wasm incremental
// parser (the file is never held whole, in JS or in Wasm), then answers the page's queries: set a
// display filter and scan the frames in small steps, fetch rows.
//
// Two storage modes:
//  - "opfs" (preferred): the captured bytes of the frames are spooled to a file in the Origin
//    Private File System (written through a synchronous access handle) and Wasm keeps only a
//    compact index (about 40 bytes per frame). Scans and rows read the bytes back from OPFS in
//    chunks and dissect them again. Nothing leaves the browser; the file is removed on close, on
//    the next open and (for stale ones) on the next page load.
//  - "memory" (fallback when OPFS is unavailable or fails: file:// pages, some private modes,
//    quota): the captured bytes stay in Wasm memory, which limits the file size to MAX_BYTES.
//
// Messages in:  {type:"open", blob} | {type:"filter", id, text} | {type:"rows", id, indices} | {type:"close"}
// Messages out: progress, parsing, opened, scan, filter-error, rows, closed, error (see handlers below).
import init, { Session } from "./pkg/oxishark_wasm.js";

const SLICE = 4 * 1024 * 1024;
// Memory mode: the captured bytes of every frame (about the size of the file) plus ~40 bytes of
// bookkeeping per frame stay in Wasm linear memory, which is limited to 4 GiB. Past this size
// that is likely to run out, so we refuse early with a clear message instead of crashing the tab.
const MAX_BYTES = 3 * 1024 * 1024 * 1024;
// OPFS mode: only the index is in Wasm memory (about 40 bytes per frame, doubled while the
// vector grows), so the file size is limited by the browser's storage quota, not by memory.
// The frame count is limited instead, well below what 4 GiB of Wasm memory could hold.
const MAX_FRAMES = 16_777_216;
const SPOOL_DIR = "oxishark-spool";
// A scan step takes about this long, so a new message (another filter, a rows request) waits at
// most that long.
const STEP_MS = 25;
// A scan step reads at most this many bytes back from OPFS.
const STEP_BYTES = 16 * 1024 * 1024;

const ready = init();
let session = null; // the open capture
let building = null; // the capture being parsed (freed if a close arrives meanwhile)
let spool = null; // {dir, name, handle}: the OPFS file of the open capture
let mode = "memory";
let total = 0;
let generation = 0; // bumped by every valid filter: a running scan stops when it notices
let epoch = 0; // bumped by every open and close: a running open stops when it notices
let readBuf = new Uint8Array(0); // bytes read back from OPFS, reused

// Lets queued messages (a new filter, a rows request) run between two scan steps.
const channel = new MessageChannel();
const yieldToMessages = () => new Promise((resolve) => {
  channel.port1.onmessage = resolve;
  channel.port2.postMessage(0);
});

const mib = (n) => `${(n / 2 ** 20).toFixed(0)} MiB`;

/** Removes the spool files nobody holds open (left by a closed tab or a crash). Files held by another tab are locked and stay. */
async function purgeStale(dir) {
  for await (const name of dir.keys()) {
    try { await dir.removeEntry(name); } catch { /* in use by another tab */ }
  }
}

/** Creates the spool file. Throws an Error whose message says why OPFS cannot be used. */
async function openSpool(size) {
  if (!self.navigator?.storage?.getDirectory) throw new Error("the Origin Private File System is not available here");
  let dir;
  let fh;
  try {
    const est = await navigator.storage.estimate?.();
    if (est?.quota && est.quota - (est.usage ?? 0) < size) {
      throw new Error(`not enough browser storage (${mib(est.quota - (est.usage ?? 0))} free, ${mib(size)} needed)`);
    }
    const root = await navigator.storage.getDirectory();
    dir = await root.getDirectoryHandle(SPOOL_DIR, { create: true });
    await purgeStale(dir);
    const name = `capture-${crypto.randomUUID()}.spool`;
    fh = await dir.getFileHandle(name, { create: true });
    if (!fh.createSyncAccessHandle) throw new Error("synchronous access handles are not supported");
    const handle = await fh.createSyncAccessHandle();
    return { dir, name, handle };
  } catch (e) {
    if (dir && fh) await dir.removeEntry(fh.name).catch(() => {});
    throw new Error(String(e?.message ?? e));
  }
}

/** Frees the open or half-built capture and removes its OPFS file. */
async function release() {
  session?.free();
  building?.free();
  session = null;
  building = null;
  total = 0;
  const sp = spool;
  spool = null;
  if (sp) {
    try { sp.handle.close(); } catch { /* already closed */ }
    try { await sp.dir.removeEntry(sp.name); } catch { /* the next page load purges it */ }
  }
}

/** Stops whatever is running (a scan, an open in progress) and frees the capture. */
async function closeCurrent() {
  epoch += 1;
  generation += 1;
  await release();
}

/** Reads `len` bytes at `at` of the spool into the reused buffer. */
function readSpool(at, len, dest = 0) {
  if (readBuf.length < dest + len) {
    const bigger = new Uint8Array(Math.max(dest + len, readBuf.length * 2));
    bigger.set(readBuf.subarray(0, dest));
    readBuf = bigger;
  }
  const got = spool.handle.read(readBuf.subarray(dest, dest + len), { at });
  if (got !== len) throw new Error(`short read from the spool file (${got} of ${len} bytes at ${at})`);
}

/** Parses the file into `next`; in spool mode the captured bytes go to OPFS meanwhile. */
async function parseInto(next, file, myEpoch) {
  let written = 0;
  for (let off = 0; off < file.size; off += SLICE) {
    const buf = await file.slice(off, off + SLICE).arrayBuffer();
    if (epoch !== myEpoch) return false;
    next.push(new Uint8Array(buf));
    if (spool) {
      const bytes = next.take_spool();
      spool.handle.write(bytes, { at: written });
      written += bytes.length;
    }
    if (next.frames() > MAX_FRAMES) {
      throw new Error(`the capture has more than ${MAX_FRAMES.toLocaleString("en-US")} frames; the browser build cannot index that many (use the oxishark CLI)`);
    }
    self.postMessage({ type: "progress", done: Math.min(off + SLICE, file.size), total: file.size, frames: next.frames() });
  }
  next.finish();
  if (spool) {
    const bytes = next.take_spool();
    spool.handle.write(bytes, { at: written });
    spool.handle.flush();
  }
  return true;
}

async function open(file) {
  await ready;
  await closeCurrent();
  const myEpoch = epoch;
  const t0 = performance.now();
  let reason = null; // why this is not the OPFS mode
  let tryOpfs = true;
  for (;;) {
    mode = "memory";
    if (tryOpfs) {
      try {
        const sp = await openSpool(file.size);
        if (epoch !== myEpoch) { // closed while the file was being created
          sp.handle.close();
          await sp.dir.removeEntry(sp.name).catch(() => {});
          return;
        }
        spool = sp;
        mode = "opfs";
      } catch (e) {
        reason = e.message;
      }
    }
    if (mode === "memory" && file.size > MAX_BYTES) {
      throw new Error(`file is ${mib(file.size)}; without browser storage the page handles up to ${mib(MAX_BYTES)}` +
        (reason ? ` (storage: ${reason})` : "") + " (use the oxishark CLI for larger captures)");
    }
    building = mode === "opfs" ? Session.spooled() : Session.streaming();
    try {
      if (!(await parseInto(building, file, myEpoch))) return; // closed or replaced meanwhile
      break;
    } catch (e) {
      if (epoch !== myEpoch) return; // the failure is a consequence of the close
      await release();
      if (mode !== "opfs" || !/quota/i.test(`${e?.name} ${e?.message}`)) throw e;
      // The browser refused more data: parse again without storage (if the file fits in memory).
      reason = `${e?.name}: ${e?.message}`;
      tryOpfs = false;
    }
  }
  session = building;
  building = null;
  const info = JSON.parse(session.info());
  total = info.total;
  self.postMessage({
    type: "opened", columns: info.columns, total, warning: info.warning, ms: performance.now() - t0,
    storage: { mode, reason, fileBytes: file.size, indexBytes: session.index_bytes() },
  });
}

/** Hits of frames [start, start + step) and how many frames that covered. */
function scanStep(start, step) {
  if (mode !== "opfs") return { hits: session.scan(start, step), n: Math.min(step, total - start) };
  const [off, bytes, n] = session.plan(start, step, STEP_BYTES);
  readSpool(off, bytes);
  return { hits: session.scan_bytes(start, n, readBuf.subarray(0, bytes), off), n };
}

/** Table rows (JSON) of the frames `indices`. */
function rowsOf(indices) {
  if (mode !== "opfs") return session.rows(indices);
  const spans = session.locate(indices);
  let at = 0;
  for (let k = 0; k < spans.length; k += 2) {
    readSpool(spans[k], spans[k + 1], at);
    at += spans[k + 1];
  }
  return session.rows_bytes(indices, readBuf.subarray(0, at));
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
    const { hits, n } = scanStep(start, step);
    const dt = performance.now() - t;
    start = Math.min(start + n, total);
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
    else if (data.type === "close") {
      await closeCurrent();
      self.postMessage({ type: "closed" });
    }
    else if (data.type === "filter") await filter(data.id, data.text);
    else if (data.type === "rows" && session) {
      self.postMessage({ type: "rows", id: data.id, indices: data.indices, json: rowsOf(data.indices) });
    }
  } catch (e) {
    self.postMessage({ type: "error", message: String(e?.message ?? e) });
  }
};
