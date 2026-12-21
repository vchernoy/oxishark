// Stored captures in the Origin Private File System (OPFS), shared by the page (app.js: the list,
// "forget", the page-load purge) and the worker (worker.js: saving, reopening, eviction).
//
// A stored capture is two files in the directory SPOOL_DIR:
//   capture-<id>.spool  the spooled stream: for every frame a 24- or 32-byte record header (plus one byte for uncommon precisions) and the captured
//                       bytes (see SPOOL_FORMAT in crates/oxishark-wasm/src/session.rs). The worker
//                       holds it open through a synchronous access handle while the capture is open,
//                       which locks it against every other tab.
//   capture-<id>.json   the manifest, written last: a capture without a manifest is not finished.
// Wasm keeps no index on disk: opening a stored capture indexes the spool again (so a new oxishark
// version never reads a stale index), which is why the manifest only has to describe the spool.
//
// Fallback: where OPFS cannot be used (WebKit private tabs and some iOS configurations make
// navigator.storage.getDirectory() fail) a kept capture is the original file's bytes in IndexedDB,
// one record per capture (metadata plus the file's bytes). It is indexed again from the blob on open, in
// memory, exactly like a freshly picked file.
//
// Nothing here talks to a server; the files are readable only by this origin.

export const SPOOL_DIR = "oxishark-spool";
/** Version of the manifest and of the spooled stream; formats 1 and 2 predate per-record timestamp precision. */
export const FORMAT = 3;
export const readableFormat = (version) => version === 1 || version === 2 || version === FORMAT;

export const spoolName = (id) => `capture-${id}.spool`;
export const manifestName = (id) => `capture-${id}.json`;
const ID_RE = /^capture-(.+)\.(spool|json)$/;

/** The directory of stored captures (created on demand). Throws where OPFS is unavailable. */
export async function openDir(create = true) {
  if (location.protocol === "file:") throw new Error("standalone file");
  if (!globalThis.navigator?.storage?.getDirectory) throw new Error("the Origin Private File System is not available here");
  const root = await navigator.storage.getDirectory();
  return root.getDirectoryHandle(SPOOL_DIR, { create });
}

/** The manifest of capture `id`, or null when it is missing or unreadable. */
export async function readManifest(dir, id) {
  try {
    const file = await (await dir.getFileHandle(manifestName(id))).getFile();
    const m = JSON.parse(await file.text());
    return m && typeof m === "object" && m.id === id ? m : null;
  } catch {
    return null;
  }
}

/** Writes the manifest of `m.id` (a worker only: it uses a synchronous access handle). */
export async function writeManifest(dir, m) {
  const fh = await dir.getFileHandle(manifestName(m.id), { create: true });
  const h = await fh.createSyncAccessHandle();
  try {
    const bytes = new TextEncoder().encode(JSON.stringify(m));
    h.truncate(0);
    h.write(bytes, { at: 0 });
    h.flush();
  } finally {
    h.close();
  }
}

/** Every stored capture with a readable manifest, newest first: [{...manifest, usable}]. */
export async function listCaptures(dir) {
  const out = [];
  for await (const name of dir.keys()) {
    const m = /^capture-(.+)\.json$/.exec(name);
    if (!m) continue;
    const manifest = await readManifest(dir, m[1]);
    if (manifest) out.push({ ...manifest, usable: readableFormat(manifest.format) });
  }
  return out.sort((a, b) => (b.lastOpened ?? 0) - (a.lastOpened ?? 0));
}

/**
 * Deletes capture `id` (spool first, then the manifest). Returns false when another tab holds the
 * spool open (the browser refuses to delete it) and nothing was removed.
 */
export async function forgetCapture(dir, id) {
  try {
    await dir.removeEntry(spoolName(id));
  } catch (e) {
    if (e?.name !== "NotFoundError") return false; // locked by another tab
  }
  await dir.removeEntry(manifestName(id)).catch(() => {});
  return true;
}

/**
 * Removes what no tab can use: files nobody holds open that are not part of a finished capture (an
 * interrupted copy, a crash) and manifests whose spool is gone. Finished captures stay until they
 * are forgotten or evicted; a file another tab holds open is locked and is left alone.
 */
export async function purgeStale(dir) {
  const names = [];
  for await (const name of dir.keys()) names.push(name);
  const have = new Set(names);
  for (const name of names) {
    const m = ID_RE.exec(name);
    if (m) {
      const other = m[2] === "spool" ? manifestName(m[1]) : spoolName(m[1]);
      if (have.has(other) && (m[2] === "spool" || (await readManifest(dir, m[1])))) continue;
    }
    try { await dir.removeEntry(name); } catch { /* in use by another tab */ }
  }
}

/**
 * Evicts stored captures, least recently opened first, until `need` bytes are freed (never `keepId`;
 * captures another tab holds open are skipped). Returns the bytes freed.
 */
export async function evict(dir, need, keepId = null) {
  let freed = 0;
  const victims = (await listCaptures(dir)).filter((c) => c.id !== keepId).sort((a, b) => (a.lastOpened ?? 0) - (b.lastOpened ?? 0));
  for (const c of victims) {
    if (freed >= need) break;
    if (await forgetCapture(dir, c.id)) freed += c.spoolBytes ?? 0;
  }
  return freed;
}

// ---- Temporary files of "Save as capture" -------------------------------------------------------
//
// A saved capture is built step by step in a file of its own directory (never in the stored captures'
// directory, whose purge would delete it), offered for download, then deleted. The name carries the
// creation time so that a page load only removes files an hour old or more (a download of a file from
// another tab may still be reading a younger one).

export const SAVE_DIR = "oxishark-save";
const SAVE_RE = /^save-(\d+)-.+\.tmp$/;

/** The directory of temporary saved captures (created on demand). Throws where OPFS is unavailable. */
export async function openSaveDir(create = true) {
  if (location.protocol === "file:") throw new Error("standalone file");
  if (!globalThis.navigator?.storage?.getDirectory) throw new Error("the Origin Private File System is not available here");
  const root = await navigator.storage.getDirectory();
  return root.getDirectoryHandle(SAVE_DIR, { create });
}

/** A fresh temporary file name. */
export const saveName = () => `save-${Date.now()}-${crypto.randomUUID()}.tmp`;

/** Deletes temporary saved captures older than `maxAgeMs` (files another tab writes are locked and stay). */
export async function purgeSaves(dir, maxAgeMs = 3600 * 1000) {
  const names = [];
  for await (const name of dir.keys()) names.push(name);
  for (const name of names) {
    const m = SAVE_RE.exec(name);
    if (m && Date.now() - Number(m[1]) < maxAgeMs) continue;
    try { await dir.removeEntry(name); } catch { /* in use */ }
  }
}

// ---- IndexedDB fallback -------------------------------------------------------------------------

export const IDB_NAME = "oxishark-keep";
const IDB_STORE = "captures";

/** Opens the IndexedDB database of kept blobs. Rejects where IndexedDB is unavailable. */
export function idbOpen() {
  return new Promise((resolve, reject) => {
    if (!globalThis.indexedDB) return reject(new Error("IndexedDB is not available here"));
    let req;
    try { req = indexedDB.open(IDB_NAME, 1); } catch (e) { return reject(e); }
    req.onupgradeneeded = () => req.result.createObjectStore(IDB_STORE, { keyPath: "id" });
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error("cannot open IndexedDB"));
    req.onblocked = () => reject(new Error("IndexedDB is blocked by another tab"));
  });
}

/** Runs `fn(objectStore)` in a transaction and resolves with its request's result once the transaction completes. */
async function idbRun(mode, fn) {
  const db = await idbOpen();
  try {
    return await new Promise((resolve, reject) => {
      const tx = db.transaction(IDB_STORE, mode);
      let result;
      const req = fn(tx.objectStore(IDB_STORE));
      if (req) req.onsuccess = () => { result = req.result; };
      tx.oncomplete = () => resolve(result);
      tx.onerror = () => reject(tx.error ?? req?.error);
      tx.onabort = () => reject(tx.error ?? new Error("the IndexedDB transaction was aborted"));
    });
  } finally {
    db.close();
  }
}

/** Stores a record `{id, name, ..., data}`. */
export const idbPut = (rec) => idbRun("readwrite", (os) => os.put(rec));
/** The record of capture `id` (with its data), or undefined. */
export const idbGet = (id) => idbRun("readonly", (os) => os.get(id));
export const idbDelete = (id) => idbRun("readwrite", (os) => os.delete(id));
/** Every kept record without its data. */
export async function idbList() {
  const all = await idbRun("readonly", (os) => os.getAll());
  return (all ?? []).map(({ data, ...meta }) => meta);
}

// ---- Both backends ------------------------------------------------------------------------------

/** Every kept capture of both backends, newest first: [{...manifest, usable, backend: "opfs" | "idb"}]. */
export async function listAll() {
  const out = [];
  try {
    out.push(...(await listCaptures(await openDir(false))).map((c) => ({ ...c, backend: "opfs" })));
  } catch { /* no private file storage here, or nothing stored */ }
  try {
    out.push(...(await idbList()).map((c) => ({ ...c, usable: readableFormat(c.format), backend: "idb" })));
  } catch { /* no IndexedDB here, or nothing stored */ }
  return out.sort((a, b) => (b.lastOpened ?? 0) - (a.lastOpened ?? 0));
}

/** Deletes the kept capture `c` (an entry of listAll); false when another tab holds it open. */
export async function forgetAny(c) {
  if (c.backend === "idb") {
    await idbDelete(c.id);
    return true;
  }
  return forgetCapture(await openDir(false), c.id);
}
