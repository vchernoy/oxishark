// Stored captures in the Origin Private File System (OPFS), shared by the page (app.js: the list,
// "forget", the page-load purge) and the worker (worker.js: saving, reopening, eviction).
//
// A stored capture is two files in the directory SPOOL_DIR:
//   capture-<id>.spool  the spooled stream: for every frame a 24-byte record header and the captured
//                       bytes (see SPOOL_FORMAT in crates/oxishark-wasm/src/session.rs). The worker
//                       holds it open through a synchronous access handle while the capture is open,
//                       which locks it against every other tab.
//   capture-<id>.json   the manifest, written last: a capture without a manifest is not finished.
// Wasm keeps no index on disk: opening a stored capture indexes the spool again (so a new oxishark
// version never reads a stale index), which is why the manifest only has to describe the spool.
//
// Nothing here talks to a server; the files are readable only by this origin.

export const SPOOL_DIR = "oxishark-spool";
/** Version of the manifest and of the spooled stream; a stored capture of another format cannot be opened. */
export const FORMAT = 1;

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
    if (manifest) out.push({ ...manifest, usable: manifest.format === FORMAT });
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
