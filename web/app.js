// Main thread: file picker, worker plumbing, display filter, virtual-scrolling table.
// Only the rows in view are in the DOM; the worker holds the capture (its frame bytes in the
// browser's private file storage when available) and answers row requests. Nothing leaves the page.
const ROW_H = 20; // px, must match .r in style.css
const OVERSCAN = 10; // rows drawn above and below the visible window
const MAX_SPACER = 10_000_000; // px; browsers cap element height (about 33M), stay far below
const CACHE_MAX = 4000; // rows kept on the page; the worker has all of them
const MIN_COL = 40;
const SPOOL_DIR = "oxishark-spool"; // OPFS directory of web/worker.js
const RETIRE_MS = 1500; // how long a closing worker may take to delete its stored file

const $ = (id) => document.getElementById(id);
const status = (msg, err = false) => {
  $("status").textContent = msg;
  $("status").className = err ? "err" : "";
};
const clamp = (x, lo, hi) => Math.max(lo, Math.min(hi, x));

let worker;
let columns = [];
let widths = [];
let total = 0;
// Which frames the table shows: all of them, or the indices found so far by the current filter.
const view = { all: true, ids: new Uint32Array(0), n: 0 };
let filterSeq = 0; // id of the last filter sent to the worker
let scanId = 0; // id of the filter whose results are in `view`
const cache = new Map(); // frame index -> cells
const inflight = new Set(); // frame indices already requested
let requestSeq = 0;
let drawQueued = false;

const rowCount = () => (view.all ? total : view.n);
const frameAt = (i) => (view.all ? i : view.ids[i]);

function defaultWidth(name) {
  const wide = /time|src|dst|addr|mac|name|uri|host/.test(name) ? 150 : 90;
  return clamp(Math.round(name.length * 7.5 + 24), wide, 240);
}

function setColumns(names) {
  columns = names;
  widths = names.map(defaultWidth);
  const head = $("headrow");
  head.replaceChildren();
  names.forEach((name, i) => {
    const th = Object.assign(document.createElement("div"), { className: "h", textContent: name, title: name });
    const grip = Object.assign(document.createElement("div"), { className: "grip" });
    grip.addEventListener("pointerdown", (ev) => startResize(ev, i));
    th.appendChild(grip);
    head.appendChild(th);
  });
  applyWidths();
}

function totalWidth() {
  return widths.reduce((a, b) => a + b, 0);
}

function applyWidths() {
  const cells = $("headrow").children;
  widths.forEach((w, i) => { cells[i].style.width = `${w}px`; });
  $("headrow").style.width = `${totalWidth()}px`;
  $("spacer").style.width = `${totalWidth()}px`;
  lastKey = "";
  scheduleDraw();
}

function startResize(ev, col) {
  ev.preventDefault();
  const grip = ev.currentTarget;
  grip.setPointerCapture(ev.pointerId);
  const x0 = ev.clientX;
  const w0 = widths[col];
  const move = (e) => {
    widths[col] = Math.max(MIN_COL, w0 + e.clientX - x0);
    applyWidths();
  };
  const up = () => {
    grip.removeEventListener("pointermove", move);
    grip.removeEventListener("pointerup", up);
    grip.removeEventListener("pointercancel", up);
  };
  grip.addEventListener("pointermove", move);
  grip.addEventListener("pointerup", up);
  grip.addEventListener("pointercancel", up);
}

// Index of the first table row in view, for a scroll position (the spacer is capped in height, so
// with millions of rows the scroll position is mapped proportionally).
function geometry() {
  const vp = $("viewport");
  const vh = vp.clientHeight;
  const visible = Math.ceil(vh / ROW_H) + 1;
  const count = rowCount();
  const scaled = count * ROW_H > MAX_SPACER;
  const spacerH = scaled ? MAX_SPACER : count * ROW_H;
  const st = vp.scrollTop;
  const first = clamp(
    scaled ? Math.round((st / Math.max(1, spacerH - vh)) * (count - visible + 1)) : Math.floor(st / ROW_H),
    0, Math.max(0, count - 1),
  );
  return { count, spacerH, first, visible, top: scaled ? st : first * ROW_H };
}

let lastKey = "";
function draw() {
  drawQueued = false;
  const g = geometry();
  $("spacer").style.height = `${g.spacerH}px`;
  $("head").scrollLeft = $("viewport").scrollLeft;
  const from = Math.max(0, g.first - OVERSCAN);
  const to = Math.min(g.count, g.first + g.visible + OVERSCAN);
  const need = [];
  for (let i = from; i < to; i++) {
    const f = frameAt(i);
    if (!cache.has(f) && !inflight.has(f)) need.push(f);
  }
  if (need.length) request(need);

  $("range").textContent = g.count
    ? `rows ${g.first + 1}-${Math.min(g.count, g.first + g.visible - 1)} of ${g.count}` : "no rows";
  const key = `${from}|${to}|${g.top}|${view.all}|${view.n}|${cache.size}|${total}`;
  if (key === lastKey) return;
  lastKey = key;

  const rows = $("rows");
  rows.style.top = `${g.top - (g.first - from) * ROW_H}px`;
  const frag = document.createDocumentFragment();
  for (let i = from; i < to; i++) {
    const cells = cache.get(frameAt(i));
    const tr = document.createElement("div");
    tr.className = i % 2 ? "r odd" : "r";
    tr.dataset.row = String(i);
    columns.forEach((_, c) => {
      const td = document.createElement("div");
      td.className = "c";
      td.style.width = `${widths[c]}px`;
      td.textContent = cells ? cells[c] : "";
      tr.appendChild(td);
    });
    frag.appendChild(tr);
  }
  rows.replaceChildren(frag);
}

function scheduleDraw() {
  if (drawQueued) return;
  drawQueued = true;
  requestAnimationFrame(draw);
}

function request(indices) {
  for (const f of indices) inflight.add(f);
  worker.postMessage({ type: "rows", id: ++requestSeq, indices: Uint32Array.from(indices) });
}

function gotRows({ indices, json }) {
  const rows = JSON.parse(json);
  if (cache.size + rows.length > CACHE_MAX) cache.clear();
  indices.forEach((f, k) => {
    inflight.delete(f);
    if (rows[k]) cache.set(f, rows[k]);
  });
  scheduleDraw();
}

function resetView() {
  view.all = true;
  view.n = 0;
  scanId = 0;
  $("viewport").scrollTop = 0;
  lastKey = "";
}

// A new valid filter starts a new scan: the first message of it replaces the table content.
function gotScan(m) {
  if (m.id < scanId) return; // a cancelled scan's leftover
  if (m.id > scanId) {
    scanId = m.id;
    view.all = m.all;
    view.n = 0;
    inflight.clear();
    $("viewport").scrollTop = 0;
  }
  if (!view.all && m.hits.length) {
    if (view.n + m.hits.length > view.ids.length) {
      const bigger = new Uint32Array(Math.max(1024, (view.n + m.hits.length) * 2));
      bigger.set(view.ids.subarray(0, view.n));
      view.ids = bigger;
    }
    view.ids.set(m.hits, view.n);
    view.n += m.hits.length;
  }
  const found = view.all ? m.total : view.n;
  const bar = $("scanbar");
  bar.hidden = m.done;
  bar.max = m.total || 1;
  bar.value = m.processed;
  $("progress").textContent = view.all
    ? ""
    : `${m.done ? "done" : "filtering"}: ${m.processed} / ${m.total} frames, ${found} found` +
      (m.done ? ` in ${m.ms.toFixed(0)} ms` : "");
  scheduleDraw();
}

function onMessage({ data }) {
  if (data.type === "progress") {
    status(`reading ${(data.done / 2 ** 20).toFixed(0)} / ${(data.total / 2 ** 20).toFixed(0)} MiB, ${data.frames.toLocaleString()} frames`);
  } else if (data.type === "parsing") {
    status("parsing...");
  } else if (data.type === "error") {
    status(`error: ${data.message}`, true);
  } else if (data.type === "opened") {
    showStorage(data.storage);
    total = data.total;
    cache.clear();
    inflight.clear();
    resetView();
    setColumns(data.columns);
    $("filter").disabled = false;
    $("filter").value = "";
    showFilterError(null);
    $("progress").textContent = "";
    $("scanbar").hidden = true;
    status(`${total} frames parsed in ${data.ms.toFixed(0)} ms` + (data.warning ? `; warning: ${data.warning}` : ""));
    scheduleDraw();
  } else if (data.type === "scan") {
    gotScan(data);
  } else if (data.type === "filter-error") {
    if (data.id === filterSeq) showFilterError(data);
  } else if (data.type === "rows") {
    gotRows(data);
  }
}

function showFilterError(e) {
  const box = $("filter-msg");
  box.hidden = !e;
  $("filter").classList.toggle("invalid", Boolean(e));
  $("filter").setAttribute("aria-invalid", e ? "true" : "false");
  if (e) {
    const unsupported = e.kind === "unsupported" ? " (valid syntax, not supported yet)" : "";
    box.textContent = `${e.message.replace(/\.$/, "")}${unsupported}. The table still shows the last valid filter.`;
  }
}

const mib = (n) => `${(n / 2 ** 20).toFixed(n < 2 ** 20 ? 1 : 0)} MiB`;

function showStorage(st) {
  $("close").hidden = !st;
  // For tests and tooling: the storage mode and sizes as data attributes.
  $("storage").dataset.mode = st?.mode ?? "";
  $("storage").dataset.indexBytes = String(st?.indexBytes ?? 0);
  if (!st) {
    $("storage").textContent = "";
    $("storage").className = "";
  } else if (st.mode === "opfs") {
    $("storage").textContent = `stored in this browser (private file storage, ${mib(st.fileBytes)} at most); ` +
      `index in memory: ${mib(st.indexBytes)}. Nothing is uploaded.`;
    $("storage").className = "";
  } else {
    $("storage").textContent = `kept in memory only (browser file storage unavailable: ${st.reason ?? "unknown"}); ` +
      "large captures are limited by memory.";
    $("storage").className = "err";
  }
}

// Asks a worker to delete its stored file and waits (bounded) for it before terminating it.
function retire(w) {
  return new Promise((resolve) => {
    const finish = () => { clearTimeout(timer); w.terminate(); resolve(); };
    const timer = setTimeout(finish, RETIRE_MS);
    w.onmessage = ({ data }) => { if (data.type === "closed") finish(); };
    w.onerror = finish;
    w.postMessage({ type: "close" });
  });
}

let purged = Promise.resolve(); // the page-load purge: an open waits for it

/** Removes files a closed tab or a crash left in the private storage (files held by another tab stay). */
async function purgeStale() {
  try {
    const root = await navigator.storage.getDirectory();
    const dir = await root.getDirectoryHandle(SPOOL_DIR);
    for await (const name of dir.keys()) {
      try { await dir.removeEntry(name); } catch { /* in use by another tab */ }
    }
  } catch { /* no private storage here, or nothing stored */ }
}

// One path for both a picked file and a built-in example: a Blob goes to a fresh Worker.
async function open(blob, name) {
  const old = worker;
  worker = null;
  if (old) await retire(old);
  await purged;
  showStorage(null);
  worker = new Worker("worker.js", { type: "module" });
  worker.onmessage = onMessage;
  worker.onerror = (e) => status(`worker failed: ${e.message}`, true);
  total = 0;
  cache.clear();
  inflight.clear();
  filterSeq = 0;
  resetView();
  status(`reading ${name}...`);
  worker.postMessage({ type: "open", blob });
}

$("close").addEventListener("click", async () => {
  const old = worker;
  worker = null;
  if (old) await retire(old);
  total = 0;
  $("file").value = ""; // the same file can be picked again
  cache.clear();
  inflight.clear();
  resetView();
  setColumns([]);
  $("filter").value = "";
  $("filter").disabled = true;
  showFilterError(null);
  $("progress").textContent = "";
  $("scanbar").hidden = true;
  $("range").textContent = "";
  showStorage(null);
  status("Closed; stored data deleted. Choose a capture file.");
  scheduleDraw();
});

$("file").addEventListener("change", (ev) => {
  const file = ev.target.files[0];
  if (file) open(file, file.name);
});

for (const btn of document.querySelectorAll("button[data-example]")) {
  btn.addEventListener("click", async () => {
    const name = btn.dataset.example;
    status(`fetching ${name}...`);
    try {
      const res = await fetch(`examples/${name}`); // same origin, shipped with the page
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      open(await res.blob(), name);
    } catch (e) {
      status(`error: cannot load example ${name}: ${e.message}`, true);
    }
  });
}

// Every change cancels the running scan in the worker (it notices the new filter between steps).
$("filter").addEventListener("input", () => {
  if (!worker || !total) return;
  showFilterError(null);
  filterSeq += 1;
  worker.postMessage({ type: "filter", id: filterSeq, text: $("filter").value });
});

$("viewport").addEventListener("scroll", scheduleDraw, { passive: true });
new ResizeObserver(scheduleDraw).observe($("viewport"));
purged = purgeStale();
