// Web Worker: reads the picked file in slices and pushes each slice into the Wasm incremental
// parser (the file is never held whole, in JS or in Wasm), then answers the page's queries: set a
// display filter and scan the frames in small steps, fetch rows.
//
// Two storage modes:
//  - "opfs" (preferred): the captured bytes of the frames are spooled to a file in the Origin
//    Private File System (written through a synchronous access handle) and Wasm keeps only a
//    compact index (about 90 bytes per frame). Scans and rows read the bytes back from OPFS in
//    chunks and dissect them again. Nothing leaves the browser. The copy is kept for the next
//    visit (a manifest next to it marks it as finished) until the user forgets it or the browser
//    storage needs the room (the least recently opened copies go first); see store.js. An
//    unfinished or unkept copy (an example, a crashed tab) is removed.
//  - "memory" (fallback when OPFS is unavailable or fails: file:// pages, some private modes,
//    quota): the captured bytes stay in Wasm memory, which limits the file size to MAX_BYTES.
//
// Messages in:  {type:"layout", id, columns, time} | {type:"rules", id, text, enabled} | {type:"rules-check", id, text} | {type:"save", id, format, filter, expected} | {type:"save-cancel"} | {type:"save-size", id, format, indices, all} |
//               {type:"open", blob, name, lastModified, keep, summary} | {type:"open-stored", id, summary} | {type:"filter", id, text} |
//               {type:"rows", id, indices, colors, ver} | {type:"close", forget} | {type:"stats", ...} | {type:"stats-cancel"} | {type:"stats-notices", ...} |
//               {type:"follow", ...} | {type:"follow-text", ...} | {type:"follow-download", ...} | {type:"follow-cancel"} (worker-follow.js)
//               {type:"objects", ...} | {type:"objects-cancel"} | {type:"objects-file", ...} | {type:"objects-zip", ...} (worker-objects.js)
// Log-only worker: logs-open (bytes, sizes) → logs-ready (schemas), logs-page → logs-page.
// Messages out: progress, opened, scan, filter-error, rows, closed, error, save-progress, saved, save-error, save-size,
//               layout-set, rules-set, rules-checked, rule-counts (see handlers below).
import wasm from "./pkg/oxishark_wasm_bg.wasm";
import { initSync, Session, check_filters, filter_fields, inspect_logs } from "./pkg/oxishark_wasm.js";
import { FORMAT, readableFormat, evict, forgetCapture, idbDelete, idbGet, idbList, idbPut, listCaptures, manifestName, openDir, openSaveDir, purgeSaves, purgeStale, readManifest, saveName, spoolName, writeManifest } from "./store.js";
import { inflate, compression } from "./compression.mjs";
import { logPages } from "./log-pages.mjs";
import { createStats } from "./worker-stats.js";
import { createFollow } from "./worker-follow.js";
import { createObjects } from "./worker-objects.js";
import { createNames } from "./names-worker.js";
import { CHIPS } from "./legend.mjs";
import { inspectSelection } from "./share-review.mjs";

const SLICE = 4 * 1024 * 1024;
// Memory mode: the captured bytes of every frame (about the size of the file) plus ~40 bytes of
// bookkeeping per frame stay in Wasm linear memory, which is limited to 4 GiB. Past this size
// that is likely to run out, so we refuse early with a clear message instead of crashing the tab.
const MAX_BYTES = 3 * 1024 * 1024 * 1024;
// OPFS mode: only the index is in Wasm memory (about 40 bytes per frame, doubled while the
// vector grows), so the file size is limited by the browser's storage quota, not by memory.
// The frame count is limited instead, well below what 4 GiB of Wasm memory could hold.
const MAX_FRAMES = 8_388_608;
// A scan step takes about this long, so a new message (another filter, a rows request) waits at
// most that long.
const STEP_MS = 25;
// A scan step reads at most this many bytes back from OPFS.
const STEP_BYTES = 16 * 1024 * 1024;
// A save step reads this many captured bytes and produces at most about as many.
const SAVE_STEP_BYTES = 8 * 1024 * 1024;
// Without browser file storage the saved file is built in memory, which limits its size.
const MAX_MEMORY_SAVE = 1024 * 1024 * 1024;

initSync({ module: wasm });
let session = null; // the open capture
let building = null; // the capture being parsed (freed if a close arrives meanwhile)
let spool = null; // {dir, id, handle, kept}: the OPFS file of the open capture; kept = a manifest marks it as stored
let idbKept = null; // id of the IndexedDB record that keeps the open capture (the fallback where OPFS cannot keep it)
let mode = "memory";
let total = 0;
let generation = 0; // bumped by every valid filter: a running scan stops when it notices
let epoch = 0; // bumped by every open and close: a running open stops when it notices
let readBuf = new Uint8Array(0); // bytes read back from OPFS, reused
let saving = null; // {id, cancel}: the save in progress
let ruleGen = 0; // bumped by every rule change, open and close: a running rule count stops when it notices
let ruleOn = []; // per rule of the page's list: on and parsed (the others never color a row)
let useSummary = true; // answer filters from the per-frame summaries where they can (the page's ?summary=off turns it off)

// Lets queued messages (a new filter, a rows request) run between two scan steps.
// Several loops (the filter scan, the rule counts, a statistics pass) can wait at once.
const channel = new MessageChannel();
let waiting = [];
channel.port1.onmessage = () => {
  const now = waiting;
  waiting = [];
  for (const resolve of now) resolve();
};
const yieldToMessages = () => new Promise((resolve) => {
  waiting.push(resolve);
  channel.port2.postMessage(0);
});

/** A new session that also counts the frames of every legend chip while it indexes (see legend.mjs). */
function counting(next) {
  if (!next.set_count_filters(CHIPS.map((c) => c.filter).join("\n"))) throw new Error("a legend filter does not parse");
  return next;
}

const mib = (n) => `${(n / 2 ** 20).toFixed(0)} MiB`;
const bytesText = (n) => (n < 2 ** 20 ? `${n} bytes` : mib(n));

/** Free browser storage in bytes (Infinity when the browser does not say). */
async function freeBytes() {
  const est = await navigator.storage.estimate?.();
  return est?.quota ? est.quota - (est.usage ?? 0) : Infinity;
}

/**
 * Creates the spool file for a capture of `size` bytes, first freeing room by evicting stored
 * captures if the browser has too little. Throws an Error whose message says why OPFS cannot be used.
 */
async function openSpool(size) {
  let dir;
  let id;
  try {
    dir = await openDir();
    await purgeStale(dir);
    let free = await freeBytes();
    if (free < size) free += await evict(dir, size - free);
    if (free < size) throw new Error(`not enough browser storage (${mib(free)} free, ${mib(size)} needed)`);
    id = crypto.randomUUID();
    const fh = await dir.getFileHandle(spoolName(id), { create: true });
    if (!fh.createSyncAccessHandle) throw new Error("synchronous access handles are not supported");
    return { dir, id, handle: await fh.createSyncAccessHandle(), kept: false };
  } catch (e) {
    if (dir && id) await dir.removeEntry(spoolName(id)).catch(() => {});
    throw new Error(String(e?.message ?? e));
  }
}

/** Frees the open or half-built capture. Its OPFS file is removed unless it is a kept copy and `forget` is false. */
async function release(forget = false) {
  session?.free();
  building?.free();
  session = null;
  building = null;
  total = 0;
  const sp = spool;
  spool = null;
  const idbId = idbKept;
  idbKept = null;
  if (idbId && forget) await idbDelete(idbId).catch(() => {});
  if (sp) {
    try { sp.handle.close(); } catch { /* already closed */ }
    if (forget || !sp.kept) await forgetCapture(sp.dir, sp.id); // else the next page load purges it
  }
}

/** Stops whatever is running (a scan, an open in progress) and frees the capture. */
async function closeCurrent(forget = false) {
  epoch += 1;
  generation += 1;
  ruleGen += 1;
  ruleOn = [];
  stats.cancel();
  follow.cancel();
  objects.cancel();
  names.cancel();
  await release(forget);
}

// Statistics tabs (see worker-stats.js).
const stats = createStats({
  session: () => session, mode: () => mode, readSpool: (at, len) => readSpool(at, len), buffer: () => readBuf,
  yieldToMessages, post: (m) => self.postMessage(m), stepBytes: STEP_BYTES,
});
// HTTP objects dialog (see worker-objects.js).
const objects = createObjects({
  session: () => session, mode: () => mode, readSpool: (at, len) => readSpool(at, len), buffer: () => readBuf,
  yieldToMessages, post: (m) => self.postMessage(m), stepBytes: STEP_BYTES,
});
// The "Resolve names" View setting (see names-worker.js).
const names = createNames({
  session: () => session, mode: () => mode, readSpool: (at, len) => readSpool(at, len), buffer: () => readBuf,
  yieldToMessages, post: (m) => self.postMessage(m), stepBytes: STEP_BYTES,
});

// Follow stream (see worker-follow.js).
const follow = createFollow({
  session: () => session, mode: () => mode, readSpool: (at, len) => readSpool(at, len), buffer: () => readBuf,
  yieldToMessages, post: (m) => self.postMessage(m), stepBytes: STEP_BYTES,
});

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
async function parseInto(next, file, myEpoch, codec) {
  let written = 0;
  function push(chunk) {
    next.push(chunk);
    if (spool) {
      const bytes = next.take_spool();
      spool.handle.write(bytes, { at: written });
      written += bytes.length;
    }
    if (next.frames() > MAX_FRAMES) {
      throw new Error(`the capture has more than ${MAX_FRAMES.toLocaleString("en-US")} frames; the browser build cannot index that many (use the oxishark CLI)`);
    }
  }
  if (codec) {
    let reported = 0;
    for await (const { bytes, expanded } of inflate(file, codec, spool ? Infinity : MAX_BYTES)) {
      if (epoch !== myEpoch) return false;
      push(bytes);
      if (expanded - reported >= SLICE || !reported) {
        self.postMessage({ type: "progress", codec, expanded, frames: next.frames() });
        reported = expanded;
      }
    }
    if (epoch !== myEpoch) return false;
  } else {
    for (let off = 0; off < file.size; off += SLICE) {
      const buf = await file.slice(off, off + SLICE).arrayBuffer();
      if (epoch !== myEpoch) return false;
      push(new Uint8Array(buf));
      self.postMessage({ type: "progress", done: Math.min(off + SLICE, file.size), total: file.size, frames: next.frames() });
    }
  }
  next.finish();
  if (spool) {
    const bytes = next.take_spool();
    spool.handle.write(bytes, { at: written });
    spool.handle.flush();
  }
  return true;
}

/** The `opened` message for the capture just built; `extra` goes into `storage`. */
function announce(t0, extra) {
  session = building;
  building = null;
  session.set_summary(useSummary);
  const info = JSON.parse(session.info());
  total = info.total;
  let timed = 0; // the first frame with a time: a Simple Packet Block has none
  while (timed < total && !session.has_timestamp(timed)) timed++;
  if (timed === total) timed = 0; // or a stored capture that does not say
  self.postMessage({
    firstEpoch: total ? JSON.parse(rowsOf(Uint32Array.of(timed)).json)[0]?.[info.columns.indexOf("frame.time_epoch")] : "",
    untimedStart: timed > 0,
    fields: JSON.parse(filter_fields()),
    lostState: JSON.parse(session.lost_state()),
    type: "opened", columns: info.columns, available: info.available, digits: info.digits, total, overview: info.overview, counts: Array.from(session.filter_counts()), warning: info.warning, ms: performance.now() - t0,
    storage: { mode, indexBytes: session.index_bytes(), summaryBytes: session.summary_bytes(), ...extra },
  });
  return info;
}

/** Marks the finished spool as a stored capture: writes its manifest, then drops older copies of the same file. */
async function keepCopy(file, info) {
  const m = {
    format: FORMAT, id: spool.id, oxishark: Session.version(), name: file.name ?? "capture", fileBytes: file.size,
    lastModified: file.lastModified ?? 0, frames: info.total, digits: info.digits, spoolBytes: spool.handle.getSize(), warning: info.warning,
    saved: Date.now(), lastOpened: Date.now(),
  };
  try {
    await writeManifest(spool.dir, m);
  } catch (e) {
    await spool.dir.removeEntry(manifestName(m.id)).catch(() => {});
    return `not kept for the next visit: ${e?.name}: ${e?.message}`;
  }
  spool.kept = true;
  // Picking the same file again replaces its earlier copy.
  for (const c of await listCaptures(spool.dir)) {
    if (c.id !== m.id && c.name === m.name && c.fileBytes === m.fileBytes && c.lastModified === m.lastModified) {
      await forgetCapture(spool.dir, c.id);
    }
  }
  return null;
}

/**
 * Keeps the file itself in IndexedDB (the fallback where OPFS cannot keep a capture), replacing an
 * earlier copy of the same file. Returns null, or why it could not be kept.
 */
async function keepInIdb(file, blob, info) {
  const rec = {
    format: FORMAT, id: crypto.randomUUID(), oxishark: Session.version(), name: file.name ?? "capture", fileBytes: file.size,
    lastModified: file.lastModified ?? 0, frames: info.total, warning: info.warning, saved: Date.now(), lastOpened: Date.now(),
  };
  try {
    // Bytes, not the Blob: WebKit fails to store Blobs in IndexedDB in some contexts (private tabs, some iOS versions).
    rec.data = await blob.arrayBuffer();
    await idbPut(rec);
    idbKept = rec.id;
    for (const c of await idbList()) {
      if (c.id !== rec.id && c.name === rec.name && c.fileBytes === rec.fileBytes && c.lastModified === rec.lastModified) await idbDelete(c.id);
    }
    return null;
  } catch (e) {
    await idbDelete(rec.id).catch(() => {});
    return `${e?.name}: ${e?.message}`;
  }
}

async function open(file, name, lastModified, keep, memoryOnly, restored = null) {
  await closeCurrent();
  const myEpoch = epoch;
  const t0 = performance.now();
  let reason = memoryOnly ? "standalone file" : null; // why this is not the OPFS mode
  const codec = await compression(file);
  if (epoch !== myEpoch) return;
  let tryOpfs = !memoryOnly;
  let evicted = false;
  for (;;) {
    mode = "memory";
    if (tryOpfs) {
      try {
        const sp = await openSpool(codec ? 0 : file.size);
        if (epoch !== myEpoch) { // closed while the file was being created
          sp.handle.close();
          await forgetCapture(sp.dir, sp.id);
          return;
        }
        spool = sp;
        mode = "opfs";
      } catch (e) {
        reason = e.message;
      }
    }
    if (mode === "memory" && !codec && file.size > MAX_BYTES) {
      throw new Error(`file is ${mib(file.size)}; without browser storage the page handles up to ${mib(MAX_BYTES)}` +
        (reason ? ` (storage: ${reason})` : "") + " (use the oxishark CLI for larger captures)");
    }
    building = counting(mode === "opfs" ? Session.spooled() : Session.streaming());
    try {
      if (!(await parseInto(building, file, myEpoch, codec))) return; // closed or replaced meanwhile
      break;
    } catch (e) {
      if (epoch !== myEpoch) return; // the failure is a consequence of the close
      await release();
      if (mode !== "opfs" || !/quota/i.test(`${e?.name} ${e?.message}`)) throw e;
      // The browser refused more data: make room (stored captures nobody has open go) and try
      // once more, else parse again without storage (if the file fits in memory).
      reason = `${e?.name}: ${e?.message}`;
      // Never evict other captures to make room for an unknown expanded size.
      if (!codec && !evicted) {
        evicted = true;
        const dir = await openDir().catch(() => null);
        if (dir && (await evict(dir, Infinity)) > 0) continue;
      }
      tryOpfs = false;
    }
  }
  let kept = null;
  let backend = null;
  if (restored) {
    idbKept = restored.id;
    backend = "idb";
  } else if (keep && !memoryOnly) {
    const info = JSON.parse(building.info());
    const meta = { name, size: file.size, lastModified };
    if (mode === "opfs") kept = await keepCopy(meta, info);
    if (spool?.kept) backend = "opfs";
    else {
      // OPFS cannot keep it: keep the file itself in IndexedDB instead.
      const why = mode === "opfs" ? kept : `browser file storage unavailable: ${reason ?? "unknown"}`;
      const idb = await keepInIdb(meta, file, info);
      if (idb === null) { backend = "idb"; kept = null; }
      else kept = `${why}; IndexedDB: ${idb}`;
    }
  }
  announce(t0, {
    reason, fileBytes: file.size, stored: spool?.kept ? spool.id : idbKept, storedBackend: backend,
    keepRequested: Boolean(keep || restored), keepNote: kept, restored: Boolean(restored),
  });
}

/** Opens a capture kept in IndexedDB: the blob is indexed again like a picked file. */
async function openStoredIdb(id) {
  const rec = await idbGet(id).catch((e) => { throw new Error(`cannot read the kept capture: ${e?.name}: ${e?.message}`); });
  if (!rec) throw new Error("this stored capture no longer exists");
  if (!readableFormat(rec.format) || FORMAT !== Session.spool_format()) {
    throw new Error(`stored by an incompatible version (format ${rec.format}, oxishark ${rec.oxishark}); forget it and open the file again`);
  }
  await open(new Blob([rec.data]), rec.name, rec.lastModified, false, false, { id });
  idbPut({ ...rec, lastOpened: Date.now() }).catch(() => {});
}

/** Opens a stored capture: indexes its spooled stream again (no file is needed). */
async function openStored(id, backend = "opfs") {
  if (backend === "idb") return openStoredIdb(id);
  await closeCurrent();
  const myEpoch = epoch;
  const t0 = performance.now();
  mode = "opfs";
  let dir;
  try {
    dir = await openDir(false);
  } catch {
    throw new Error("the browser's private file storage is not available here");
  }
  const m = await readManifest(dir, id);
  if (!m) throw new Error("this stored capture no longer exists");
  if (!readableFormat(m.format) || FORMAT !== Session.spool_format()) {
    throw new Error(`stored by an incompatible version (format ${m.format}, oxishark ${m.oxishark}); forget it and open the file again`);
  }
  let handle;
  try {
    const fh = await dir.getFileHandle(spoolName(id));
    handle = await fh.createSyncAccessHandle();
  } catch (e) {
    if (e?.name === "NoModificationAllowedError" || e?.name === "InvalidStateError") {
      throw new Error("this capture is open in another tab of this browser");
    }
    throw new Error(`cannot open the stored capture: ${e?.name}: ${e?.message}`);
  }
  spool = { dir, id, handle, kept: true };
  try {
    const size = handle.getSize();
    if (size !== m.spoolBytes) throw new Error("the stored capture is incomplete or damaged; forget it and open the file again");
    building = counting(Session.spooled());
    for (let off = 0; off < size; off += SLICE) {
      const n = Math.min(SLICE, size - off);
      readSpool(off, n);
      if (epoch !== myEpoch) return;
      building.restore(readBuf.subarray(0, n));
      if (building.frames() > MAX_FRAMES) throw new Error("the stored capture has too many frames");
      self.postMessage({ type: "progress", done: off + n, total: size, frames: building.frames(), restoring: true });
      await yieldToMessages();
      if (epoch !== myEpoch) return;
    }
    if (Number.isInteger(m.digits)) building.set_time_digits(m.digits); // else inferred from the timestamps
    building.finish_restore(m.warning ?? undefined);
    if (building.frames() !== m.frames) throw new Error("the stored capture does not match its manifest; forget it and open the file again");
  } catch (e) {
    if (epoch === myEpoch) await release();
    throw e;
  }
  writeManifest(dir, { ...m, lastOpened: Date.now() }).catch(() => {});
  announce(t0, { reason: null, fileBytes: m.fileBytes, stored: id, storedBackend: "opfs", keepRequested: true, keepNote: null, restored: true });
}

/**
 * Hits of frames [start, start + step) and how many frames that covered. The summaries in the
 * index decide what they can (most filters on addresses, ports, flags and protocols); only the
 * frames they cannot decide are read back from OPFS and dissected.
 */
function scanStep(start, step) {
  const n = Math.min(step, total - start);
  if (mode !== "opfs") return { hits: session.scan(start, step), n };
  let left = session.scan_begin(start, step);
  while (left > 0) {
    const [off, bytes] = session.plan_pending(STEP_BYTES);
    readSpool(off, bytes);
    const done = session.scan_pending(readBuf.subarray(0, bytes), off);
    if (done === 0) throw new Error("the scan made no progress (the spool does not match the index)");
    left -= done;
  }
  return { hits: session.scan_take(), n };
}

/**
 * Table rows (JSON) of the frames `indices`, and, when `colors` is asked for and some rule is on, the
 * index of the first rule each frame passes (255 = none). Both come from the same bytes.
 */
function rowsOf(indices, colors = false) {
  const withColors = colors && ruleOn.some(Boolean);
  if (mode !== "opfs") return { json: session.rows(indices), colors: withColors ? session.rule_colors(indices) : null };
  const spans = session.locate(indices);
  let at = 0;
  for (let k = 0; k < spans.length; k += 2) {
    readSpool(spans[k], spans[k + 1], at);
    at += spans[k + 1];
  }
  const blob = readBuf.subarray(0, at);
  return { json: session.rows_bytes(indices, blob), colors: withColors ? session.rule_colors_bytes(indices, blob) : null };
}

/** How many frames of [start, start + step) rule `k` matches (the summaries first, then dissection of the rest). */
function countStep(k, start, step) {
  let left = session.count_begin(k, start, step);
  if (mode !== "opfs") {
    if (left > 0) session.count_pending(new Uint8Array(0), 0);
  } else {
    while (left > 0) {
      const [off, bytes] = session.count_plan(STEP_BYTES);
      readSpool(off, bytes);
      const done = session.count_pending(readBuf.subarray(0, bytes), off);
      if (done === 0) throw new Error("the rule count made no progress (the spool does not match the index)");
      left -= done;
    }
  }
  return session.count_take();
}

/**
 * Sets the user's coloring rules (see rules.mjs) and answers which parse; then counts the frames
 * each rule matches in the whole capture, rule by rule in small steps between other messages. A new
 * set of rules, an open or a close stops the count at its next step.
 */
function setRules(id, text, enabled) {
  if (!session) return;
  const results = JSON.parse(session.set_rules(text, enabled));
  ruleOn = results.map((r, k) => Boolean(r.ok && enabled[k]));
  const mine = ++ruleGen;
  self.postMessage({ type: "rules-set", id, results });
  countRules(id, mine).catch((e) => {
    if (mine === ruleGen) self.postMessage({ type: "error", message: String(e?.message ?? e) });
  });
}

async function countRules(id, mine) {
  const counts = ruleOn.map(() => null);
  const send = (done) => self.postMessage({ type: "rule-counts", id, counts: counts.slice(), done });
  for (let k = 0; k < ruleOn.length; k++) {
    if (!ruleOn[k]) continue;
    let hits = 0;
    let start = 0;
    let step = 500;
    while (start < total) {
      if (mine !== ruleGen) return;
      const t = performance.now();
      hits += countStep(k, start, step);
      const dt = performance.now() - t;
      start = Math.min(start + step, total);
      step = Math.max(100, Math.min(2_000_000, Math.round(step * Math.min(2, STEP_MS / Math.max(dt, 1)))));
      await yieldToMessages();
    }
    if (mine !== ruleGen) return;
    counts[k] = hits;
    send(false);
  }
  if (mine === ruleGen) send(true);
}

/**
 * Where a saved capture is built: a temporary OPFS file (constant memory), or memory chunks where
 * the browser has no file storage. `expected` is the size of the output in bytes.
 */
async function openSaveSink(expected) {
  let dir;
  try {
    dir = await openSaveDir();
  } catch (e) {
    if (expected > MAX_MEMORY_SAVE) {
      throw new Error(`the browser's file storage is not available (${e?.message ?? e}), so the file would be built in memory, which is limited to ${mib(MAX_MEMORY_SAVE)}; this one is ${mib(expected)} (use the oxishark CLI with -w)`);
    }
    return { parts: [], bytes: 0 };
  }
  await purgeSaves(dir).catch(() => {});
  const free = await freeBytes();
  if (free < expected) throw new Error(`not enough browser storage for the file (${bytesText(free)} free, ${bytesText(expected)} needed)`);
  const name = saveName();
  const fh = await dir.getFileHandle(name, { create: true });
  if (!fh.createSyncAccessHandle) {
    await dir.removeEntry(name).catch(() => {});
    throw new Error("the browser cannot write files in its private storage here (synchronous access handles are not supported)");
  }
  return { dir, name, handle: await fh.createSyncAccessHandle(), fh, bytes: 0 };
}

/** Appends `chunk` to the sink. */
function sinkWrite(sink, chunk) {
  if (!chunk.length) return;
  if (sink.handle) {
    let wrote;
    try {
      wrote = sink.handle.write(chunk, { at: sink.bytes });
    } catch (e) {
      if (/quota/i.test(`${e?.name} ${e?.message}`)) {
        throw new Error("the browser refused more storage for the saved file (not enough room, or a private window that limits file storage)");
      }
      throw e;
    }
    if (wrote !== chunk.length) throw new Error("the browser stored only part of the saved file (storage full?)");
  } else {
    sink.parts.push(chunk);
  }
  sink.bytes += chunk.length;
}

async function discardSink(sink) {
  if (!sink?.handle) return;
  try { sink.handle.close(); } catch { /* already closed */ }
  await sink.dir.removeEntry(sink.name).catch(() => {});
}

let reviewId = null;
async function review({ id, indices }) {
  const mine = session;
  reviewId = id;
  const current = () => reviewId === id && session === mine;
  const empty = new Uint8Array();
  function read(offset, length) {
    if (mode !== "opfs") return empty;
    readSpool(offset, length);
    return readBuf.subarray(0, length);
  }
  let result = null;
  try {
    result = await inspectSelection(indices, mine, read, yieldToMessages, current);
  } catch {
    // Keep capture text and any parser diagnostics out of the reply.
  }
  if (current()) {
    reviewId = null;
    self.postMessage({ type: "review-result", id, result });
  }
}

/**
 * Saves the frames that pass `filter` ("" = all) as `format`. The Wasm session reads the frames back
 * (from the spool in OPFS mode) and returns the output a step at a time; each piece is appended to
 * a temporary file, so memory does not depend on the number of frames. Replies: save-progress,
 * then saved (with the File) or save-error.
 */
async function save(id, format, filter, expected) {
  if (!session) throw new Error("no capture is open");
  if (saving) throw new Error("a save is already running");
  const job = { id, cancel: false };
  saving = job;
  const myEpoch = epoch;
  const mine = session;
  let sink = null;
  try {
    sink = await openSaveSink(expected);
    sinkWrite(sink, mine.write_begin(format, filter));
    while (!mine.write_done()) {
      if (job.cancel || epoch !== myEpoch) throw Object.assign(new Error("cancelled"), { cancelled: true });
      const [off, bytes] = mine.write_plan(SAVE_STEP_BYTES);
      let input = new Uint8Array(0);
      if (mode === "opfs") {
        readSpool(off, bytes);
        input = readBuf.subarray(0, bytes);
      }
      sinkWrite(sink, mine.write_step(input, off));
      const [frames, produced, looked] = mine.write_progress();
      self.postMessage({ type: "save-progress", id, frames, bytes: produced, looked, total });
      await yieldToMessages();
    }
    if (job.cancel || epoch !== myEpoch) throw Object.assign(new Error("cancelled"), { cancelled: true });
    const frames = mine.write_end();
    let file;
    if (sink.handle) {
      sink.handle.flush();
      sink.handle.close();
      file = await sink.fh.getFile();
    } else {
      file = new Blob(sink.parts, { type: "application/octet-stream" });
    }
    if (file.size !== sink.bytes) throw new Error(`the saved file has ${file.size} bytes instead of ${sink.bytes}`);
    self.postMessage({ type: "saved", id, file, frames, bytes: file.size, temp: sink.name ?? null });
    sink = null; // the page owns the temporary file now
  } catch (e) {
    if (epoch === myEpoch) { try { mine.write_end(); } catch { /* freed */ } }
    await discardSink(sink);
    self.postMessage({ type: "save-error", id, cancelled: Boolean(e?.cancelled), message: String(e?.message ?? e) });
  } finally {
    saving = null;
  }
}

async function filter(id, text) {
  if (!session) return;
  const res = JSON.parse(session.set_filter(text));
  if (!res.ok) {
    // The previous filter (and its scan) stays in force.
    self.postMessage({ type: "filter-error", id, ...res });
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
    step = Math.max(100, Math.min(2_000_000, Math.round(step * Math.min(2, STEP_MS / Math.max(dt, 1)))));
    first = false;
    const done = start >= total;
    self.postMessage(
      { type: "scan", id, all: false, hits, processed: start, total, done, ms: performance.now() - t0 },
      hits.length ? [hits.buffer] : [],
    );
    if (!done) await yieldToMessages();
  }
}

// Standalone HTML uses a dedicated channel for sequential Blob reads.
function localSlices(port, size) {
  return {
    size,
    slice(start, end) {
      return {
        arrayBuffer() {
          return new Promise((resolve, reject) => {
            port.onmessage = ({ data }) => {
              if (data) resolve(data);
              else reject(new Error("could not read the local capture"));
            };
            port.postMessage({ start, end });
          });
        },
      };
    },
  };
}

// The log dialog owns a separate instance of this worker and terminates it on close.
let logs = null;
self.onmessage = async ({ data }) => {
  try {
    if (data.type === "logs-open") {
      logs = logPages(data.bytes, data.sizes, inspect_logs);
      self.postMessage({ type: "logs-ready", logs: logs.logs });
    } else if (data.type === "logs-page") {
      self.postMessage({ type: "logs-page", id: data.id, ...logs.page(data) });
    } else if (data.type === "open") {
      useSummary = data.summary !== false;
      const file = data.port ? localSlices(data.port, data.size) : data.blob;
      try {
        await open(file, data.name, data.lastModified, data.keep, data.memoryOnly);
      } finally {
        data.port?.postMessage(null);
        data.port?.close();
      }
    } else if (data.type === "open-stored") {
      useSummary = data.summary !== false;
      await openStored(data.id, data.backend);
    }
    else if (data.type === "close") {
      await closeCurrent(Boolean(data.forget));
      self.postMessage({ type: "closed" });
    }
    else if (data.type === "filter") await filter(data.id, data.text);
    else if (data.type === "layout" && session) {
      const result = JSON.parse(session.set_columns(data.columns));
      const timeOk = result.ok && session.set_time_format(data.time);
      self.postMessage({ type: "layout-set", id: data.id, result, timeOk, digits: session.time_digits() });
    }
    else if (data.type === "rules-check") self.postMessage({ type: "rules-checked", id: data.id, results: JSON.parse(check_filters(data.text)) });
    else if (data.type === "rules") setRules(data.id, data.text, data.enabled);
    else if (data.type === "review") await review(data);
    else if (data.type === "review-cancel") { if (data.id === reviewId) reviewId = null; }
    else if (data.type === "save" && session) await save(data.id, data.format, data.filter, data.expected);
    else if (data.type === "save-cancel") { if (saving) saving.cancel = true; }
    else if (data.type === "save-size" && session) {
      self.postMessage({ type: "save-size", id: data.id, bytes: session.save_size(data.format, data.indices ?? new Uint32Array(0), Boolean(data.all)) });
    }
    else if (data.type === "stats") await stats.run(data.id, data.spec, data.filter, data.profile);
    else if (data.type === "stats-cancel") stats.cancel();
    else if (data.type === "stats-notices") stats.notices(data.id, data.off, data.on, data.custom, data.lists, data.library);
    else if (data.type === "follow") await follow.run(data.id, data.spec, data.frames);
    else if (data.type === "follow-text") follow.text(data.id, data.mode, data.peer, data.max);
    else if (data.type === "follow-download") follow.download(data.id, data.mode);
    else if (data.type === "follow-cancel") follow.cancel();
    else if (data.type === "objects") await objects.run(data.id);
    else if (data.type === "objects-cancel") objects.cancel();
    else if (data.type === "objects-file") objects.file(data.id, data.index);
    else if (data.type === "objects-zip") objects.zip(data.id);
    else if (data.type.startsWith("names-")) names.handle(data);
    else if (data.type === "details" && session) {
      let bytes = new Uint8Array();
      if (mode === "opfs") {
        const [off, len] = session.locate(Uint32Array.of(data.index));
        readSpool(off, len);
        bytes = readBuf.subarray(0, len);
      }
      self.postMessage({ type: "details", id: data.id, timed: session.has_timestamp(data.index),
        preview: session.frame_bytes(data.index, bytes), json: session.details(data.index, bytes) });
    }
    else if (data.type === "rows" && session) {
      session.set_previous_frames(data.previous ?? new Uint32Array(0));
      const { json, colors } = rowsOf(data.indices, data.colors);
      // Only viewport rows need timing provenance. Exports keep the raw cells.
      const timed = data.id >= 0 ? Uint8Array.from(data.indices, i => Number(session.has_timestamp(i))) : null;
      const epochs = data.id >= 0 && data.needEpoch ? Array.from(data.indices, i => session.reference_epoch(i)) : null;
      self.postMessage({ type: "rows", id: data.id, indices: data.indices, json, colors, timed, epochs, ver: data.ver });
    }
  } catch (e) {
    self.postMessage({ type: "error", message: String(e?.message ?? e) });
  }
};
