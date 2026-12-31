// Main thread: file picker, worker plumbing, display filter, virtual-scrolling table.
// Only the rows in view are in the DOM; the worker holds the capture (its frame bytes in the
// browser's private file storage when available) and answers row requests. Nothing leaves the page.
import { clearBytes, showBytes } from "./bytes.js";
import { setupExercises } from "./exercise-ui.mjs";
import { buildPacketCommand } from "./packet-command.mjs";
import { csvLine } from "./csv.mjs";
import { setupShareReview } from "./share-review.mjs";
import { filterString } from "./literal.mjs";
import { epochNs, formatUtc, headings, parseUtc, referenceTime, signedTime, sizes, summary } from "./summary.mjs";
import { classify } from "./legend.mjs";
import { setupLegend } from "./legend-ui.mjs";
import { setupRules } from "./rules-ui.mjs";
import { setupNames } from "./names-ui.mjs";
import { setupLayouts } from "./layouts.mjs";
import { setupColumns } from "./columns-ui.mjs";
import { TIME_FIELD, TIME_FORMATS } from "./columns.mjs";
import { NARROW, twoLineRows } from "./two-line.mjs";
import workerSource from "./pkg/worker.txt";
import small from "./examples/small.pcap";
import retransmission from "./examples/retransmission.pcap";
import nxdomain from "./examples/nxdomain.pcap";
import arp from "./examples/arp.pcap";
import icmp from "./examples/icmp.pcap";
import ndp from "./examples/ndp.pcap";
import fragments from "./examples/fragments.pcap";
import dhcp from "./examples/dhcp.pcap";
import portscan from "./examples/portscan.pcap";
import teardown from "./examples/teardown.pcap";
import vlan from "./examples/vlan.pcap";
import httppipe from "./examples/httppipe.pcap";
import tls from "./examples/tls.pcap";
import varied from "./examples/varied.pcap";
import bad from "./examples/bad.pcap";
import reassembly from "./examples/reassembly.pcap";

const samples = { "small.pcap": small, "reassembly.pcap": reassembly, "retransmission.pcap": retransmission, "nxdomain.pcap": nxdomain, "arp.pcap": arp, "icmp.pcap": icmp, "ndp.pcap": ndp, "fragments.pcap": fragments, "dhcp.pcap": dhcp, "portscan.pcap": portscan, "teardown.pcap": teardown, "vlan.pcap": vlan, "httppipe.pcap": httppipe, "tls.pcap": tls, "varied.pcap": varied, "bad.pcap": bad };
// A blob worker inherits the document CSP, including connect-src 'none'.
// The URL is shared by successive workers and released when the page unloads.
const workerURL = URL.createObjectURL(new Blob([workerSource], { type: "text/javascript" }));
let rowHeight = 20; // px per table row: the row density, twice that for two-line rows
let lineHeight = 20; // px per line of text in a row: the row density chosen under View
const OVERSCAN = 10; // rows drawn above and below the visible window
const MAX_SPACER = 10_000_000; // px; browsers cap element height (about 33M), stay far below
const CACHE_MAX = 4000; // rows kept on the page; the worker has all of them
const MIN_COL = 40;
const RETIRE_MS = 1500; // how long a closing worker may take to delete its stored file

import { forgetAny, listAll, openDir, openSaveDir, purgeSaves, purgeStale } from "./store.js";

import { setupCompletion } from "./complete.js";
import { setupStats } from "./stats.js";
import { setupFollow } from "./follow.mjs";
import { setupEve } from "./eve-ui.mjs";
import { classifySelection, MAX_LOG_FILES } from "./input-kind.mjs";
import { setupLogs } from "./logs-ui.mjs";
import { setupObjects } from "./objects-ui.mjs";

const $ = (id) => document.getElementById(id);
// Built-in logs are selections too: use the same classifier and cancellation
// as files from the picker or drop target, including restoring sample focus.
const selectExample = (file, opener) => { void selectFiles([file], opener); };
const eve = setupEve($, selectExample);
const logs = setupLogs($, workerURL, selectExample);
// Store the preference only. System mode follows changes without restarting the worker.
const theme = $("theme");
const dark = matchMedia("(prefers-color-scheme: dark)");
function applyTheme() {
  document.documentElement.classList.toggle("dark", theme.value === "dark" || (theme.value === "system" && dark.matches));
}
try {
  const saved = localStorage.getItem("oxishark.theme");
  if (saved === "light" || saved === "dark") theme.value = saved;
} catch { /* storage denied */ }
applyTheme();
dark.addEventListener("change", applyTheme);
theme.addEventListener("change", () => {
  applyTheme();
  try {
    if (theme.value === "system") localStorage.removeItem("oxishark.theme");
    else localStorage.setItem("oxishark.theme", theme.value);
  } catch { /* session only */ }
});

const completion = setupCompletion($("filter"), $("choices"), $("error-position"));
const status = (msg, err = false) => {
  $("status").hidden = false;
  $("status").textContent = msg;
  $("status").className = err ? "err" : "";
};
// Statistics tabs (stats.js): the worker counts, the module draws; a click on a row sets the filter.
const stats = setupStats({
  $, firstEpoch: () => untimedStart ? "" : firstEpoch, send: (m) => worker?.postMessage(m), filterText: () => $("filter").value,
  select: (expression) => { insertFilter(expression); stats.show("packets"); },
  decorate: (tr, selector, tcpTarget) => followUi.decorateRow(tr, selector, tcpTarget),
});
// Follow stream (follow.mjs): from the inspector and from statistics rows.
const followUi = setupFollow({
  send: (m) => worker?.postMessage(m),
  select: (expression) => { insertFilter(expression); stats.show("packets"); },
});
// HTTP objects dialog (objects-ui.mjs), opened from the Export menu.
const objects = setupObjects({ $, send: (m) => worker?.postMessage(m), select: (expression) => { insertFilter(expression); stats.show("packets"); } });
const clamp = (x, lo, hi) => Math.max(lo, Math.min(hi, x));

// `?summary=off` makes every filter dissect every frame (for comparing timings); the results are the same.
const useSummary = new URLSearchParams(location.search).get("summary") !== "off";
let worker;
let columns = []; // the names of every cell of a row: the columns shown, then the fields the row coloring needs
let visible = 0; // how many of them are shown
let timeMode = "raw"; // the format of the time column
let layoutVer = 0; // bumped when the cells of a row change (columns, time format)
let fieldEntries = []; // the filter field list of the capture (for completion)
const widthOf = new Map(); // column name -> width in px, kept while columns come and go
let widths = []; // the widths of the columns shown
let total = 0;
// Which frames the table shows: all of them, or the indices found so far by the current filter.
const view = { all: true, ids: new Uint32Array(0), n: 0 };
let filterSeq = 0; // id of the last filter sent to the worker
let scanId = 0; // id of the filter whose results are in `view`
const filterTexts = new Map(); // filter id -> its text
let appliedFilter = ""; // the text of the filter whose results are in `view`
const cache = new Map(); // frame index -> cells
const inflight = new Set(); // frame indices already requested
let requestSeq = 0;
let drawQueued = false;

// Rows fetched under other coloring rules or another column layout are stale.
const rowsVersion = () => `${rulesUi.version()}.${layoutVer}`;
const rowCount = () => (view.all ? total : view.n);
const frameAt = (i) => (view.all ? i : view.ids[i]);

const colors = $("colors");
try { colors.checked = localStorage.getItem("oxishark.colors") !== "off"; } catch { /* storage unavailable */ }
function applyColors() {
  $("grid").classList.toggle("colored", colors.checked);
  $("legend").hidden = !colors.checked;
}
applyColors();
colors.addEventListener("change", () => {
  applyColors();
  try { localStorage.setItem("oxishark.colors", colors.checked ? "on" : "off"); } catch { /* session only */ }
});

let field, firstEpoch, untimedStart, precision;
let compact = false;
let reference = null;
let candidate = null;

const aligned = () => reference?.offset !== undefined;

function timeTitle() {
  if (aligned()) return "UTC aligned to frame " + reference.frame + " (display only)";
  return reference ? "Signed time from frame " + reference.frame : "Seconds since the first captured frame";
}

// Keep the temporary column outside displayed/widths, named layouts and exports.
const referenceWidth = () => aligned() ? 272 : 208;
// A longer UTC label must not change the saved Summary width.
const columnWidth = i => compact && i === 1 && aligned() ? referenceWidth() : widths[i];
const extraTime = () => reference !== null && !compact;
const needEpoch = () => extraTime() && (timeMode !== "raw" || field[TIME_FIELD] === undefined);

function setReference(value) {
  const wasActive = Boolean(reference);
  reference = value;
  $("time-reference").hidden = !value;
  const target = value ? formatUtc(value.ns + (value.offset ?? 0n)) : "";
  const anchor = value ? `frame ${value.frame} · epoch ${value.epoch}` : "";
  $("reference-label").textContent = aligned()
    ? `${$("capture-name").textContent} · ${anchor} · offset ${signedTime(value.offset)} · aligned ${target} · display only`
    : value ? `Δt from ${anchor} · display only` : "";
  $("grid").classList.toggle("aligned", aligned());
  $("relative-clock").hidden = !aligned();
  $("clock").open = false;
  $("clock-target").value = target === "—" ? "" : target;
  $("clock-error").textContent = "";
  if (!wasActive && needEpoch()) {
    // Cached rows and requests made before setting the reference lack the raw epoch.
    layoutVer += 1;
    cache.clear();
    inflight.clear();
  }
  if (value) $("viewport").scrollLeft = 0;
  setColumns(columns, visible, timeMode);
}

$("align-clock").addEventListener("submit", event => {
  event.preventDefault();
  if (!reference) return;
  const target = parseUtc($("clock-target").value.trim());
  if (target === null) {
    $("clock-error").textContent = "Use a UTC date and time like 2026-01-01T08:00:00Z, with up to nine fractional digits.";
    $("clock-target").focus();
    return;
  }
  setReference({ ...reference, offset: target - reference.ns });
  $("relative-clock").focus({ preventScroll: true });
});

$("relative-clock").addEventListener("click", () => {
  const { frame, epoch, ns } = reference;
  setReference({ frame, epoch, ns });
  $("reset-reference").focus({ preventScroll: true });
});

function offerReference(epoch) {
  const ns = epochNs(epoch);
  candidate = ns === null ? null : { frame: frameAt(selected) + 1, epoch, ns };
  $("set-reference").disabled = !candidate;
  $("set-reference").title = candidate ? "Show signed time from this frame in the packet table" : "No verified timestamp for this frame";
}

$("set-reference").addEventListener("click", () => {
  if (candidate) setReference(candidate);
});
$("reset-reference").addEventListener("click", () => {
  setReference(null);
  $("viewport").focus({ preventScroll: true });
});
let displayed = [];
function labelRow(row, cells, { proto, warning, color }) {
  // A rule of the user wins over the protocol color and the Warning color; the gutter still names the protocol.
  const user = rulesUi.colorOf(cells.rule);
  if (user >= 0) {
    row.classList.add(`u${user}`);
    row.dataset.rule = String(cells.rule);
  } else if (color) row.classList.add(color);
  if (color) row.dataset.protocol = (warning ? "! " : "") + proto;
}

function defaultWidth(name) {
  if (name === "frame.number") return 120;
  const wide = /time|src|dst|addr|mac|name|uri|host/.test(name) ? 150 : 90;
  return clamp(Math.round(name.length * 7.5 + 24), wide, 240);
}

function setColumns(names, shown = names.length, time = "raw") {
  columns = names;
  visible = shown;
  timeMode = time;
  field = Object.fromEntries(names.map((name, i) => [name, i]));
  compact = names.length > 0 && columnsUi.summary();
  $("grid").classList.toggle("summary", compact);
  twoLine.reset();
  fitRows();
  $("export-columns").textContent = `${shown} fields · ${compact ? "all fields, epoch time" : "current layout"}`;
  $("export-list").textContent = names.slice(0, shown).join(", ");
  displayed = compact ? headings : names.slice(0, shown);
  widths = displayed.map((name, i) => widthOf.get(name) ?? (compact ? sizes[i] : defaultWidth(name)));
  const head = $("headrow");
  head.replaceChildren();
  if (extraTime()) {
    const th = document.createElement("div");
    th.className = "h";
    th.textContent = aligned() ? "Aligned UTC" : "Time from reference";
    th.title = timeTitle();
    th.style.width = referenceWidth() + "px";
    head.appendChild(th);
  }
  displayed.forEach((name, i) => {
    const format = name === TIME_FIELD && time !== "raw" ? ` (-t ${TIME_FORMATS.find((f) => f.value === time)?.cli})` : "";
    const th = Object.assign(document.createElement("div"), { className: "h", textContent: name + format, title: name + format });
    if (compact && name === "Length") th.title = "Wire length in bytes. Hover over a value for captured length.";
    if (compact && name === "Time") {
      th.title = timeTitle();
      if (reference) th.textContent = aligned() ? "Aligned UTC" : "Δt";
    }
    const grip = Object.assign(document.createElement("div"), { className: "grip" });
    grip.addEventListener("pointerdown", (ev) => startResize(ev, i));
    if (!(compact && name === "Time" && aligned())) th.appendChild(grip);
    head.appendChild(th);
  });
  applyWidths();
}

function totalWidth() {
  return widths.reduce((sum, _, i) => sum + columnWidth(i), extraTime() ? referenceWidth() : 0);
}

function applyWidths() {
  const cells = $("headrow").children;
  const offset = extraTime() ? 1 : 0;
  widths.forEach((_, i) => { cells[i + offset].style.width = `${columnWidth(i)}px`; });
  const width = `calc(${totalWidth()}px + var(--protocol-width))`;
  $("headrow").style.width = width;
  $("spacer").style.width = width;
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
    widthOf.set(displayed[col], widths[col]);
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
  const visible = Math.ceil(vh / rowHeight) + 1;
  const count = rowCount();
  const scaled = count * rowHeight > MAX_SPACER;
  const spacerH = scaled ? MAX_SPACER : count * rowHeight;
  const st = vp.scrollTop;
  const first = clamp(
    scaled ? Math.round((st / Math.max(1, spacerH - vh)) * (count - visible + 1)) : Math.floor(st / rowHeight),
    0, Math.max(0, count - 1),
  );
  // At the end of a scaled list align the last row with the bottom edge.
  // Otherwise the partial first row adds height to the spacer on every redraw.
  const atEnd = scaled && first + visible - 1 >= count;
  const top = atEnd ? spacerH - (count - first) * rowHeight : scaled ? st : first * rowHeight;
  return { count, spacerH, first, visible, top };
}

// Two-line rows (two-line.mjs) for the Summary layout on a narrow screen. A change of the row height keeps the
// first row in view where it was.
const twoLine = twoLineRows($("grid"));
const narrow = matchMedia(NARROW);
function fitRows(force = false) {
  const changed = twoLine.set(compact && narrow.matches);
  const height = lineHeight * (twoLine.on ? 2 : 1);
  if (!changed && !force && height === rowHeight) return;
  const first = geometry().first;
  rowHeight = height;
  $("grid").style.setProperty("--row-height", height + "px");
  $("grid").style.setProperty("--row-line", lineHeight + "px");
  const g = geometry();
  $("spacer").style.height = g.spacerH + "px";
  const vp = $("viewport");
  vp.scrollTop = g.count * height > MAX_SPACER
    ? first * (g.spacerH - vp.clientHeight) / Math.max(1, g.count - g.visible + 1)
    : first * height;
  if (twoLine.on) vp.scrollLeft = 0;
  lastKey = "";
  scheduleDraw();
}
narrow.addEventListener("change", () => fitRows());

let lastKey = "";
function draw() {
  drawQueued = false;
  const g = geometry();
  $("spacer").style.height = `${g.spacerH}px`;
  $("head").scrollLeft = $("viewport").scrollLeft;
  const from = Math.max(0, g.first - OVERSCAN);
  const to = Math.min(g.count, g.first + g.visible + OVERSCAN);
  const need = [];
  const previous = timeMode === "dd" && !view.all ? [] : null;
  for (let i = from; i < to; i++) {
    const f = frameAt(i);
    if (!cache.has(f) && !inflight.has(f)) {
      need.push(f);
      if (previous) previous.push(i ? frameAt(i - 1) + 1 : 0);
    }
  }
  if (worker && need.length) request(need, previous && Uint32Array.from(previous));

  $("displayed").textContent = `${g.count} of ${total} displayed`;
  $("range").textContent = g.count
    ? `rows ${g.first + 1}-${Math.min(g.count, g.first + g.visible - 1)} of ${g.count}` : "no rows";
  const key = `${from}|${to}|${g.top}|${view.all}|${view.n}|${cache.size}|${total}`;
  if (key === lastKey) return;
  lastKey = key;

  const rows = $("rows");
  rows.style.top = `${g.top - (g.first - from) * rowHeight}px`;
  const frag = document.createDocumentFragment();
  for (let i = from; i < to; i++) {
    const cells = cache.get(frameAt(i));
    const tr = document.createElement("div");
    tr.className = i % 2 ? "r odd" : "r";
    tr.dataset.row = String(i);
    if (i === selected) tr.classList.add("selected");
    const label = cells && classify(cells, field);
    const values = cells && compact ? summary(cells, field, firstEpoch, precision, { ...label, names: namesUi, reference })
      : namesUi.cells(cells, displayed);
    twoLine.measure(values);
    if (extraTime()) {
      const td = document.createElement("div");
      td.className = "c";
      td.style.width = referenceWidth() + "px";
      if (cells) {
        const epoch = needEpoch() ? cells.epoch : cells[field[TIME_FIELD]];
        td.textContent = referenceTime(cells.timed ? epoch : "", reference.ns, reference.offset);
        td.title = td.textContent;
      }
      tr.appendChild(td);
    }
    for (let c = 0; c < displayed.length; c++) {
      const td = document.createElement("div");
      td.className = "c";
      td.style.width = `${columnWidth(c)}px`;
      td.textContent = values ? values[c] : "";
      if (compact && cells) td.title = c === 5
        ? `Wire: ${values[c]} bytes, captured: ${cells[field["frame.cap_len"]]} bytes` : values[c];
      tr.appendChild(td);
    }
    if (cells) labelRow(tr, cells, label);
    frag.appendChild(tr);
  }
  rows.replaceChildren(frag);
}

function scheduleDraw() {
  if (drawQueued) return;
  drawQueued = true;
  requestAnimationFrame(draw);
}

function request(indices, previous) {
  for (const f of indices) inflight.add(f);
  worker.postMessage({ type: "rows", id: ++requestSeq, indices: Uint32Array.from(indices), previous,
    colors: rulesUi.active(), needEpoch: needEpoch(), ver: rowsVersion() });
}

function gotRows({ indices, json, colors, timed, epochs, ver }) {
  // Rows fetched under older coloring rules are dropped (their colors may be wrong); they are asked for again.
  if (ver !== rowsVersion()) {
    for (const f of indices) inflight.delete(f);
    scheduleDraw();
    return;
  }
  const rows = JSON.parse(json);
  completion.observe(rows);
  if (cache.size + rows.length > CACHE_MAX) cache.clear();
  indices.forEach((f, k) => {
    inflight.delete(f);
    if (rows[k]) {
      if (colors) rows[k].rule = colors[k]; // index of the first rule the frame passes, 255 = none
      rows[k].timed = Boolean(timed[k]);
      if (epochs) rows[k].epoch = epochs[k];
      cache.set(f, rows[k]);
    }
  });
  scheduleDraw();
}

// Keep focus on the viewport. Virtual rows are replaced during scrolling.
let selected = -1;
let detailsId = 0;
let types = new Map();

function clearDetails(keepRow = false) {
  if (!keepRow) selected = -1;
  detailsId++;
  offerReference(null);
  $("details").hidden = true;
  dismissActions();
  clearBytes();
  followUi.clear();
  $("fields").replaceChildren();
  if (!keepRow) $("rows").querySelector(".selected")?.classList.remove("selected");
}

function selectRow(index) {
  if (!worker || index < 0 || index >= rowCount()) return;
  selected = index;
  offerReference(null);
  $("details").hidden = false;
  dismissActions();
  clearBytes();
  followUi.clear();
  $("fields").replaceChildren();
  $("details-title").textContent = "Frame " + (frameAt(index) + 1);
  const viewport = $("viewport");
  viewport.focus({ preventScroll: true });
  revealSelected();
  lastKey = "";
  scheduleDraw();
  worker.postMessage({ type: "details", id: ++detailsId, index: frameAt(index) });
}

function revealSelected() {
  if (selected < 0) return;
  const index = selected;
  const viewport = $("viewport");
  const g = geometry();
  const available = Math.max(1, Math.floor(viewport.clientHeight / rowHeight));
  if (index < g.first || index >= g.first + available) {
    const first = Math.max(0, index - Math.floor(available / 2));
    viewport.scrollTop = g.spacerH === MAX_SPACER
      ? first * (g.spacerH - viewport.clientHeight) / Math.max(1, g.count - g.visible + 1)
      : first * rowHeight;
  }
}

const actions = $("field-actions");
let actionColumn;

function dismissActions() {
  actions.close();
  actionColumn = null;
  for (const id of ["field-value", "field-name", "field-expression", "field-status"]) $(id).textContent = "";
}

actions.addEventListener("cancel", dismissActions);
$("field-cancel").addEventListener("click", dismissActions);
$("field-column").addEventListener("click", () => {
  const button = actionColumn;
  dismissActions();
  button.click();
});
$("field-apply").addEventListener("click", () => {
  const expression = $("field-expression").textContent;
  dismissActions();
  insertFilter(expression);
});
$("field-copy").addEventListener("click", async () => {
  const source = actionColumn;
  let status;
  try {
    await navigator.clipboard.writeText($("field-value").textContent);
    status = "Copied";
  } catch {
    status = "Clipboard unavailable. Select the value above to copy it manually.";
  }
  if (source === actionColumn) $("field-status").textContent = status;
});

function renderDetails(data) {
  if (data.id !== detailsId) return;
  const groups = new Map();
  const lines = new Map();
  const fieldList = JSON.parse(data.json);
  offerReference(data.timed ? fieldList.find(([, name]) => name === TIME_FIELD)?.[2][0] : null);
  followUi.offer(fieldList);
  for (const [layer, name, values] of fieldList) {
    if (!groups.has(layer)) {
      const group = document.createElement("details");
      group.open = true;
      group.append(Object.assign(document.createElement("summary"), { textContent: layer.toUpperCase() }));
      $("fields").append(group);
      groups.set(layer, group);
    }
    for (const value of values) {
      const line = document.createElement("div");
      const button = document.createElement("button");
      button.textContent = name;
      const type = types.get(name);
      const literal = type === "string" ? filterString(value) : value;
      const expression = type === "presence" ? name : name + " == " + literal;
      button.title = "Filter on " + expression;
      button.addEventListener("click", () => $("filter").value ? preview() : insertFilter(expression));
      const addColumn = Object.assign(document.createElement("button"), { type: "button", className: "addcol", textContent: "+ column" });
      addColumn.title = `Add ${name} as a table column`;
      addColumn.setAttribute("aria-label", `Add ${name} as a column`);
      addColumn.disabled = columnsUi.has(name) && !columnsUi.isDefault();
      addColumn.addEventListener("click", () => { columnsUi.add(name); addColumn.disabled = true; });
      const more = Object.assign(document.createElement("button"), { className: "field-more", textContent: "…" });
      more.setAttribute("aria-label", "Actions for " + name);
      more.setAttribute("aria-haspopup", "dialog");
      function preview() {
        actionColumn = addColumn;
        $("field-name").textContent = name;
        $("field-value").textContent = value;
        $("field-expression").textContent = expression;
        $("field-column").disabled = addColumn.disabled;
        actions.showModal();
      }
      more.addEventListener("click", preview);
      line.addEventListener("contextmenu", event => {
        event.preventDefault();
        more.focus({ preventScroll: true });
        preview();
      });
      line.append(button, addColumn, Object.assign(document.createElement("code"), { textContent: value }), more);
      lines.set(name, values.length === 1 ? line : null);
      groups.get(layer).append(line);
    }
  }
  showBytes(JSON.parse(data.preview), lines);
  $("field-pane").scrollTop = $("fields").scrollTop = 0;
  $("bytes").scrollTop = $("byte-body").scrollTop = 0;
  if ($("bytes").hidden || !$("bytes").open) $("field-pane").open = true;
}

$("rows").addEventListener("click", event => {
  const row = event.target.closest(".r");
  if (row) selectRow(Number(row.dataset.row));
});
$("viewport").addEventListener("keydown", event => {
  if (event.isComposing || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
  if (event.key.toLowerCase() === "f") $("filter").focus();
  else if (event.key === "Enter") selectRow(selected < 0 ? geometry().first : selected);
  else if (selected >= 0 && event.key === "ArrowDown") selectRow(selected + 1);
  else if (selected >= 0 && event.key === "ArrowUp") selectRow(selected - 1);
  else if (event.key === "Escape") closeInspector();
  else return;
  event.preventDefault();
});
function closeInspector() {
  clearDetails(true);
  revealSelected();
  $("viewport").focus({ preventScroll: true });
}
$("hide-details").addEventListener("click", closeInspector);
$("details").addEventListener("keydown", event => {
  if (event.key !== "Escape") return;
  event.stopPropagation();
  closeInspector();
});

// Store only a fraction of the available workspace, so the packet list remains usable.
const split = $("split");
function resizeInspector(percent) {
  const value = clamp(Math.round(percent), 30, 65);
  split.setAttribute("aria-valuenow", String(value));
  $("details").style.flexBasis = value + "%";
  revealSelected();
}
split.addEventListener("keydown", event => {
  const change = { ArrowUp: 5, ArrowDown: -5, Home: -100, End: 100 }[event.key];
  if (!change) return;
  event.preventDefault();
  resizeInspector(Number(split.getAttribute("aria-valuenow")) + change);
});
split.addEventListener("pointerdown", event => {
  if (event.button !== 0) return;
  split.setPointerCapture(event.pointerId);
});
split.addEventListener("pointermove", event => {
  if (!split.hasPointerCapture(event.pointerId)) return;
  const box = $("details").parentElement.getBoundingClientRect();
  resizeInspector(100 * (box.bottom - event.clientY) / box.height);
});

function resetView() {
  clearDetails();
  if (reference) setReference(null);
  view.all = true;
  view.n = 0;
  scanId = 0;
  commandFields = null;
  customLayout = false;
  refreshCommand();
  appliedFilter = "";
  filterTexts.clear();
  $("viewport").scrollTop = 0;
  lastKey = "";
}

// Snapshot the displayed frame order, including only hits already received.
// Negative request IDs keep export replies (even cancelled ones) out of the viewport cache.
let exporting = null;
function finishExport(message) {
  exporting = null;
  $("export-progress").textContent = message;
  $("cancel-export").hidden = true;
  $("export").disabled = $("filter").disabled;
}

function advanceExport(rows = []) {
  const job = exporting;
  try {
    let text = "";
    for (const row of rows) {
      if (!row || row.length !== columns.length) throw new Error("Incomplete row");
      if (job.csv) text += csvLine(row.slice(0, visible));
      else {
        if (job.done) text += ",";
        text += JSON.stringify(Object.fromEntries(columns.slice(0, visible).map((key, i) => [key, row[i]])));
      }
      job.done++;
    }
    if (text) job.parts.push(new Blob([text]));
    if (job.done < job.count) {
      $("export-progress").textContent = `Exporting ${job.done}/${job.count}${job.note}`;
      const end = Math.min(job.done + 128, job.count);
      const indices = job.ids ? job.ids.subarray(job.done, end)
        : Uint32Array.from({ length: end - job.done }, (_, i) => job.done + i);
      const previous = job.ids && timeMode === "dd"
        ? Uint32Array.from(indices, (_, i) => job.done + i ? job.ids[job.done + i - 1] + 1 : 0)
        : null;
      worker.postMessage({ type: "rows", id: job.id, indices, previous });
      return;
    }
    if (!job.csv) job.parts.push("]");
    const file = new Blob(job.parts, { type: job.csv ? "text/csv;charset=utf-8" : "application/json" });
    const link = document.createElement("a");
    link.download = job.csv ? "oxishark.csv" : "oxishark.json";
    const url = URL.createObjectURL(file);
    link.href = url;
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 30000);
    finishExport(`Exported ${job.count} rows${job.note}`);
  } catch (error) {
    finishExport(`Export failed: ${error.message}`);
  }
}

$("export").addEventListener("click", () => {
  const csv = $("export-format").value === "csv";
  exporting = {
    csv, id: -(++requestSeq), count: rowCount(), done: 0,
    ids: view.all ? null : view.ids.slice(0, view.n),
    parts: [csv ? csvLine(columns.slice(0, visible)) : "["],
    note: $("scanbar").hidden ? "" : " (partial results at export start)",
  };
  $("export").disabled = true;
  $("cancel-export").hidden = false;
  advanceExport();
});
$("cancel-export").addEventListener("click", () => finishExport("Export cancelled"));

// ---- Save as a capture file -----------------------------------------------------------------------
// The worker writes the frames (all, or those the current filter passes) with the CLI's writer to a
// temporary file in the browser's private storage, a step at a time; the page then offers that file:
// through the file picker where there is one (showSaveFilePicker), else as a download of an object URL
// made from the File (which the browser reads from disk, so memory stays constant). Browsers without
// file storage build the file in memory, up to a limit the worker reports.
const SAVE_EXT = { pcapng: "pcapng", pcap: "pcap", nsecpcap: "pcap" };
const TEMP_KEEP_MS = 10 * 60 * 1000; // how long a downloaded temporary file stays (the browser may still be reading it)
let saving = null; // {id, picker}
let saveSeq = 0;
let sizeSeq = 0;
let saveSize = null; // {frames, bytes} of what the button would save now, or null while unknown
const leftovers = new Set(); // temporary files offered for download and not yet deleted

const saveScope = () => ($("save-scope").value === "all" || view.all ? "all" : "filtered");
const saveFrames = () => (saveScope() === "all" ? total : view.n);

const shareReview = setupShareReview({
  $,
  send: (message) => worker?.postMessage(message),
  selection: () => ({
    count: saveFrames(),
    ids: saveScope() === "all" ? null : view.ids,
    partial: !commandFields,
  }),
  jump(frame) {
    closeDownloads();
    insertFilter(`frame.number == ${frame}`);
    stats.show("packets");
  },
});

/** Removes temporary saved files (all of them, or `name`). A file still read by a download may stay until the next try. */
async function dropTemps(name = null) {
  let dir;
  try { dir = await openSaveDir(false); } catch { return; }
  for (const n of name ? [name] : [...leftovers]) {
    try {
      await dir.removeEntry(n);
      leftovers.delete(n);
    } catch (e) {
      if (e?.name === "NotFoundError") leftovers.delete(n);
    }
  }
}

// Use only the worker-confirmed packet view. The editor may contain an invalid
// expression, and coloring can append fields beyond the visible prefix.
let commandFields = null;
let customLayout = false;
function packetCommand() {
  if (!worker || !commandFields) return { ok: false, reason: "A complete capture without analysis warnings is required." };
  const cli = $("command-cli");
  return buildPacketCommand({
    scope: stats.active(), complete: $("scanbar").hidden && !filterTexts.has(filterSeq),
    layout: customLayout ? "custom" : "default", columns: columns.slice(0, visible),
    availableFields: commandFields, appliedFilter, time: timeMode,
    output: $("command-output").value, shell: "posix", cli: cli.value,
    referenceVersion: cli.selectedOptions[0]?.dataset.referenceVersion,
  });
}

function refreshCommand() {
  const result = $("downloads").open && $("packet-cli").open ? packetCommand() : null;
  const preview = $("packet-command");
  preview.value = result?.command ?? "";
  preview.hidden = !result?.ok;
  $("command-note").textContent = result?.note ?? result?.reason ?? "";
  $("copy-command").disabled = !result?.ok;
  $("command-status").textContent = "";
}
$("packet-cli").addEventListener("toggle", refreshCommand);
$("command-output").addEventListener("change", refreshCommand);
$("command-cli").addEventListener("change", refreshCommand);
new MutationObserver(refreshCommand).observe($("tab-packets"), { attributes: true, attributeFilter: ["aria-selected"] });
$("copy-command").addEventListener("click", async () => {
  const preview = $("packet-command");
  const result = packetCommand();
  if (!result.ok || preview.value !== result.command) return refreshCommand();
  try {
    await navigator.clipboard.writeText(result.command);
    if (preview.value === result.command) $("command-status").textContent = "Copied.";
  } catch {
    if (preview.value !== result.command) return;
    preview.focus();
    preview.select();
    $("command-status").textContent = "Clipboard unavailable. Copy the selected command manually.";
  }
});

/** Updates the Save button: enabled when a capture is open and no scan or save is running. */
function updateScope() {
  refreshCommand();
  const count = rowCount();
  const expression = appliedFilter.trim() || "All frames";
  const pending = !$("scanbar").hidden;
  const invalid = !$("filter-msg").hidden;
  $("export-filter").textContent = expression;
  $("export-count").textContent = `Displayed frames (${count})` + (pending ? " · partial results" : "");
  $("save-scope").options[0].textContent = `Displayed frames (${count})`;
  $("save-scope").options[1].textContent = `All frames (${total})`;
  $("current-filter").hidden = !invalid && (count !== 0 || pending || !total);
  $("current-filter").textContent = invalid ? "Applied filter · " + expression : "No matches. Clear the filter to see all frames.";
  $("preview-count").textContent = invalid || !$("filter").value.trim() ? ""
    : pending || appliedFilter !== $("filter").value ? "…" : String(count);
}

function updateSave() {
  updateScope();
  const scanning = !$("scanbar").hidden;
  const key = `${$("save-format").value}|${saveScope()}|${scanId}`;
  const known = saveSize?.frames === saveFrames() && saveSize.key === key;
  $("save").disabled = !(Boolean(worker) && total > 0 && !scanning && !saving && known);
  shareReview.update(scanning ? null : key, Boolean(worker && !scanning && known && saveFrames()));
  $("save-scope").disabled = !worker || total === 0;
  $("save-format").disabled = !worker || total === 0 || Boolean(saving);
  $("cancel-save").hidden = !saving;
  if (!worker || total === 0) {
    saveSize = null;
    $("save").textContent = "Save";
    return;
  }
  const frames = saveFrames();
  if (scanning) {
    saveSize = null;
    $("save").textContent = "Save";
    return;
  }
  $("save").dataset.bytes = known ? String(saveSize.bytes) : "";
  if (known) {
    $("save").textContent = `Save ${frames.toLocaleString("en-US")} frames, ${mib(saveSize.bytes)}`;
  } else {
    $("save").textContent = `Save ${frames.toLocaleString("en-US")} frames`;
    const id = ++sizeSeq;
    const all = saveScope() === "all";
    worker.postMessage({
      type: "save-size", id, format: $("save-format").value, all,
      indices: all ? new Uint32Array(0) : view.ids.slice(0, view.n),
    });
  }
}

function gotSize(m) {
  if (m.id !== sizeSeq) return;
  saveSize = { frames: saveFrames(), bytes: m.bytes, key: `${$("save-format").value}|${saveScope()}|${scanId}` };
  updateSave();
}

function finishSave(message, isErr = false) {
  saving = null;
  $("save-progress").textContent = message;
  $("save-progress").className = isErr ? "err" : "";
  updateSave();
}

/** Hands the finished temporary file to the user. */
async function deliver(m, picked) {
  const frames = m.frames.toLocaleString("en-US");
  const format = $("save-format").value;
  const name = `oxishark.${SAVE_EXT[format]}`;
  if (picked) {
    try {
      await m.file.stream().pipeTo(await picked.createWritable());
    } finally {
      if (m.temp) await dropTemps(m.temp);
    }
    return `Saved ${frames} frames (${mib(m.bytes)}) as ${picked.name ?? name}`;
  }
  const url = URL.createObjectURL(m.file);
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), TEMP_KEEP_MS);
  if (m.temp) {
    leftovers.add(m.temp);
    setTimeout(() => dropTemps(m.temp), TEMP_KEEP_MS);
  }
  return `Saved ${frames} frames (${mib(m.bytes)}) as ${name}`;
}

async function startSave() {
  if (!worker || saving) return;
  const format = $("save-format").value;
  const all = saveScope() === "all";
  const job = { id: ++saveSeq, picker: null };
  // The picker needs the click's user activation, so it opens before the (long) save.
  if (typeof window.showSaveFilePicker === "function") {
    try {
      job.picker = await window.showSaveFilePicker({
        suggestedName: `oxishark.${SAVE_EXT[format]}`,
        types: [{ description: "Capture file", accept: { "application/octet-stream": [`.${SAVE_EXT[format]}`] } }],
      });
    } catch (e) {
      if (e?.name === "AbortError") { finishSave("Save cancelled"); return; }
      job.picker = null; // no picker here after all: download instead
    }
  }
  saving = job;
  $("save-progress").className = "";
  $("save-progress").textContent = "Saving...";
  updateSave();
  await dropTemps();
  if (job.cancelled) { // cancelled before the worker was asked
    finishSave("Save cancelled");
    return;
  }
  job.sent = true;
  worker.postMessage({
    type: "save", id: job.id, format, filter: all ? "" : appliedFilter,
    expected: saveSize?.bytes ?? 0,
  });
}

function gotSaveProgress(m) {
  if (saving?.id !== m.id) return;
  $("save-progress").textContent = `Saving: ${m.looked.toLocaleString("en-US")} / ${m.total.toLocaleString("en-US")} frames looked at, ` +
    `${m.frames.toLocaleString("en-US")} written (${mib(m.bytes)})`;
}

async function gotSaved(m) {
  const job = saving;
  if (job?.id !== m.id) return;
  try {
    finishSave(await deliver(m, job.picker));
  } catch (e) {
    finishSave(`Save failed: ${e?.message ?? e}`, true);
  }
}

function gotSaveError(m) {
  if (saving?.id !== m.id) return;
  finishSave(m.cancelled ? "Save cancelled" : `Save failed: ${m.message}`, !m.cancelled);
}

$("save").addEventListener("click", startSave);
$("cancel-save").addEventListener("click", () => {
  if (!saving) return;
  if (saving.sent) worker?.postMessage({ type: "save-cancel" });
  else saving.cancelled = true;
});
for (const id of ["save-scope", "save-format"]) $(id).addEventListener("change", updateSave);

// A new valid filter starts a new scan: the first message of it replaces the table content.
function gotScan(m) {
  if (m.id < scanId) return; // a cancelled scan's leftover
  if (m.id > scanId) {
    clearDetails();
    scanId = m.id;
    if (timeMode === "dd") {
      // The same frame may now have a different predecessor.
      layoutVer += 1;
      cache.clear();
    }
    appliedFilter = filterTexts.get(m.id) ?? "";
    for (const k of filterTexts.keys()) if (k <= m.id) filterTexts.delete(k);
    lastKey = ""; // A new filter may match different frames with the same count.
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
  if (m.done && m.id === filterSeq) {
    exercises.scanned(appliedFilter, commandFields);
    if (exerciseJump?.id === m.id && found === 1 && frameAt(0) + 1 === exerciseJump.frame) selectRow(0);
    exerciseJump = null;
  }
  bar.max = m.total || 1;
  bar.value = m.processed;
  $("progress").textContent = view.all
    ? ""
    : `${m.done ? "done" : "filtering"}: ${m.processed} / ${m.total} frames, ${found} found` +
      (m.done ? ` in ${m.ms.toFixed(0)} ms` : "");
  updateSave();
  scheduleDraw();
}

let opening = false;

// These are discarded analysis records, not counts of lost packets or incorrect rows.
function lostStateMessage(lost) {
  const counters = ["tcp_conversations", "pending_pings", "pending_dns", "udp_conversations", "ip_datagrams"];
  if (!lost || counters.some((key) => !Number.isInteger(lost[key]) || lost[key] < 0)) {
    return "Analysis may be incomplete. The worker did not report all analysis-state counters.";
  }
  const items = [];
  const add = (n, singular, plural = singular + "s") => {
    if (n > 0) items.push(`${n.toLocaleString()} ${n === 1 ? singular : plural}`);
  };
  add(lost.tcp_conversations, "TCP conversation");
  add(lost.pending_pings, "pending ping");
  add(lost.pending_dns, "pending DNS query", "pending DNS queries");
  add(lost.udp_conversations, "UDP conversation");
  add(lost.ip_datagrams, "unfinished IP datagram");
  return items.length
    ? `Analysis may be incomplete. To stay within memory limits, OxiShark discarded state for ${items.join(", ")}.`
    : "";
}

function workspace(active, lossMessage = "") {
  // Keep this visible across filters, tab changes and transient status messages.
  const warning = $("lost-state");
  warning.textContent = lossMessage;
  warning.hidden = !warning.textContent;
  document.body.classList.toggle("viewer", active);
  // A previous capture may finish while the next selection is still being
  // sniffed or after a newer routing error/log choice. Retain its chooser
  // and modal focus target until a new capture or explicit dismissal.
  const choosing = active && (inputPending || inputChooserRetained);
  document.body.classList.toggle("choosing", choosing);
  $("open-more").setAttribute("aria-expanded", String(choosing));
  $("recover").hidden = true;
  closeWorkspaceMenus();
}

function closeWorkspaceMenus() {
  $("guide").open = false;
  $("view").open = false;
  $("downloads").open = false;
}

function openError(message) {
  opening = false;
  exercises.loading(null);
  status(message, true);
  $("recover").hidden = false;
  if (!inputChooserRetained && !$("logs").open && !$("eve").open) $("recover").focus();
}

function onMessage({ data }) {
  if (data.type === "progress" && data.expanded != null) {
    status(`decompressing ${data.codec}, ${(data.expanded / 2 ** 20).toFixed(1)} MiB expanded, ${data.frames.toLocaleString()} frames`);
  } else if (data.type === "progress") {
    status(`${data.restoring ? "restoring" : "reading"} ${(data.done / 2 ** 20).toFixed(0)} / ${(data.total / 2 ** 20).toFixed(0)} MiB, ${data.frames.toLocaleString()} frames`);
  } else if (data.type === "parsing") {
    status("parsing...");
  } else if (data.type === "error") {
    if (exporting) finishExport("Export failed");
    if (saving) finishSave(`Save failed: ${data.message}`, true);
    if (opening) openError(`error: ${data.message}`);
    else status(`error: ${data.message}`, true);
    refreshStored();
  } else if (data.type === "opened") {
    opening = false;
    namesUi.opened(true);
    const lossMessage = lostStateMessage(data.lostState);
    workspace(true, lossMessage);
    showStorage(data.storage);
    refreshStored();
    total = data.total;
    cache.clear();
    inflight.clear();
    resetView();
    firstEpoch = data.firstEpoch;
    untimedStart = data.untimedStart;
    precision = data.digits;
    setColumns(data.columns);
    fieldEntries = data.fields;
    types = new Map(data.fields.map(([name, type]) => [name, type]));
    completion.reset(data.fields, data.columns);
    legend.setEnabled(true);
    legend.setCounts(data.counts);
    rulesUi.attach();
    commandFields = data.warning || lossMessage ? null : data.available;
    columnsUi.attach(data.available);
    $("filter").disabled = false;
    if (!document.body.classList.contains("choosing") && !$("logs").open && !$("eve").open &&
        (document.activeElement === document.body || $("welcome").contains(document.activeElement))) $("filter").focus({ preventScroll: true });
    $("export").disabled = false;
    $("filter").value = "";
    legend.refresh();
    showFilterError(null);
    $("progress").textContent = "";
    $("scanbar").hidden = true;
    $("save-scope").value = "filtered";
    finishSave("");
    stats.reset(true, Boolean(data.warning || lossMessage), { ...data.overview, total, warning: data.warning });
    objects.reset(true);
    const note = data.storage.keepNote;
    $("elapsed").textContent = `${data.storage.restored ? "Restored" : "Parsed"} in ${data.ms.toFixed(0)} ms`;
    status(`${total} frames ${data.storage.restored ? "restored from browser storage" : "parsed"} in ${data.ms.toFixed(0)} ms` +
      (data.warning ? `; warning: ${data.warning} (last complete frame: ${total})` : "") +
      (data.storage.stored && data.storage.keepRequested && !data.storage.restored ? "; kept for your next visit" : "") +
      (note ? `; NOT kept for your next visit: ${note}` : ""), Boolean(note));
    $("status").hidden = !data.warning && !note;
    exercises.opened();
    scheduleDraw();
  } else if (data.type === "review-result") {
    shareReview.receive(data);
  } else if (data.type === "save-progress") {
    gotSaveProgress(data);
  } else if (data.type === "saved") {
    gotSaved(data);
  } else if (data.type === "save-error") {
    gotSaveError(data);
  } else if (data.type === "save-size") {
    gotSize(data);
  } else if (data.type.startsWith("stats-")) {
    stats.message(data);
  } else if (data.type.startsWith("follow-")) {
    followUi.message(data);
  } else if (data.type.startsWith("objects-")) {
    objects.message(data);
  } else if (data.type === "details") {
    renderDetails(data);
  } else if (data.type === "scan") {
    gotScan(data);
  } else if (data.type === "layout-set") {
    columnsUi.applied(data);
  } else if (data.type === "rules-checked") {
    rulesUi.checked(data);
  } else if (data.type === "rules-set") {
    rulesUi.applied(data);
  } else if (data.type === "rule-counts") {
    rulesUi.counts(data);
  } else if (data.type === "filter-error") {
    filterTexts.delete(data.id);
    if (data.id === filterSeq) {
      showFilterError(data);
      updateScope();
    }
  } else if (data.type.startsWith("names-")) {
    namesUi.message(data);
  } else if (data.type === "rows") {
    if (data.id >= 0) gotRows(data);
    else if (exporting?.id === data.id) advanceExport(JSON.parse(data.json));
  }
}

// The legend chips (legend.mjs, legend-ui.mjs) set the filter text like typing does.
const legend = setupLegend($("legend"), $("filter"), (text) => {
  $("filter").value = text;
  $("filter").dispatchEvent(new Event("input"));
  completion.close();
});
legend.setEnabled(false);

// The user's coloring rules (rules.mjs, rules-ui.mjs): saved in this browser only, applied by the worker.
let storage = null;
try { storage = localStorage; } catch { /* storage unavailable: the rules last until the page closes */ }
const rulesUi = setupRules({
  $, storage: storage ?? { getItem: () => null, setItem() {}, removeItem() {} }, legend, send: (m) => worker?.postMessage(m),
  // The colors of the rows already fetched may be wrong: fetch them again.
  changed() { cache.clear(); inflight.clear(); lastKey = ""; scheduleDraw(); },
  redraw() { lastKey = ""; scheduleDraw(); },
  fix: (name, start, end) => insertFilter(name, start, end),
});

// The "Resolve names" View setting (names-ui.mjs): what the table shows, never the raw cells.
const namesUi = setupNames({
  $, storage: storage ?? { getItem: () => null, setItem() {} }, send: (m) => worker?.postMessage(m),
  changed() { lastKey = ""; scheduleDraw(); },
});

// The table's columns and the time format (columns.mjs, columns-ui.mjs): a preference of this browser only.
const columnsUi = setupColumns({
  $, storage: storage ?? { getItem: () => null, setItem() {}, removeItem() {} }, send: (m) => worker?.postMessage(m),
  changed({ names, visible: shown, time }) {
    layoutVer += 1;
    if (reference) $("viewport").scrollLeft = 0;
    setColumns(names, shown, time);
    customLayout = !columnsUi.isDefault();
    refreshCommand();
    completion.reset(fieldEntries, names);
    cache.clear();
    inflight.clear();
    lastKey = "";
    scheduleDraw();
  },
});

setupLayouts({
  $, storage, columnsUi,
  sizes: () => displayed.map((name, i) => [name, widths[i]]),
  resizeInspector,
  applyWidths(entries) {
    widthOf.clear();
    for (const [name, size] of entries) widthOf.set(name, size);
    setColumns(columns, visible, timeMode);
  },
  density(height) {
    lineHeight = height;
    fitRows(true);
  },
});

function insertFilter(text, start = 0, end = $("filter").value.length) {
  const input = $("filter");
  input.setRangeText(text, start, end, "end");
  input.focus();
  input.dispatchEvent(new Event("input"));
  completion.close();
}

const help = $("filter-help");
$("view").addEventListener("toggle", () => {
  if ($("view").open) {
    showHelp(false);
    $("downloads").open = false;
  }
});
function closeDownloads() {
  $("downloads").open = false;
  $("downloads").querySelector("summary").focus();
}
$("dismiss-export").addEventListener("click", closeDownloads);
$("downloads").addEventListener("toggle", () => {
  if (!$("downloads").open) return refreshCommand();
  $("view").open = false;
  showHelp(false);
  completion.close();
  updateScope();
});
function showHelp(open) {
  help.hidden = !open;
  if (open) {
    $("view").open = $("downloads").open = false;
    // iOS keeps the keyboard up while a button is tapped and a fixed sheet at the bottom would sit behind it.
    if (phone() && document.activeElement === $("filter")) $("filter").blur();
  }
  $("help-toggle").setAttribute("aria-expanded", String(open));
}
// On a phone the reference is a sheet over the page: it never opens by itself and a tap outside closes it.
const phone = () => matchMedia("(max-width: 740px)").matches;
try { showHelp(localStorage.getItem("oxishark.filterHelp") === "true" && !phone()); } catch { /* storage unavailable */ }
function setHelp(open) {
  showHelp(open);
  try { localStorage.setItem("oxishark.filterHelp", String(!help.hidden)); } catch { /* session only */ }
}
$("help-toggle").addEventListener("click", () => setHelp(help.hidden));
$("help-close").addEventListener("click", () => {
  setHelp(false);
  $("help-toggle").focus();
});
document.addEventListener("pointerdown", (ev) => {
  if (help.hidden || !phone() || help.contains(ev.target) || $("help-toggle").contains(ev.target)) return;
  showHelp(false);
});
for (const button of help.querySelectorAll("button:not(#help-close)")) {
  button.addEventListener("click", () => insertFilter(button.textContent));
}

function showFilterError(e) {
  const box = $("filter-msg");
  box.replaceChildren();
  box.hidden = !e;
  completion.mark(e?.offset);
  $("filter").classList.toggle("invalid", Boolean(e));
  $("filter").setAttribute("aria-invalid", e ? "true" : "false");
  if (e) {
    const unsupported = e.kind === "unsupported" ? " (valid syntax, not supported yet)" : "";
    box.textContent = `${e.message.replace(/\.$/, "")}${unsupported}. The table still shows the last valid filter.`;
    if (e.suggestions?.length) {
      const start = $("error-position").textContent.length;
      box.append(" Did you mean ");
      for (const name of e.suggestions) {
        const button = document.createElement("button");
        button.textContent = name;
        button.addEventListener("click", () => insertFilter(name, start, start + e.word.length));
        box.append(button);
      }
      box.append("?");
    }
  }
}

const mib = (n) => `${(n / 2 ** 20).toFixed(n < 2 ** 20 ? 1 : 0)} MiB`;

function showStorage(st) {
  $("close").hidden = !st;
  $("forget").hidden = !st?.stored;
  // For tests and tooling: the storage mode and sizes as data attributes.
  $("storage").dataset.mode = st?.mode ?? "";
  $("storage").dataset.indexBytes = String(st?.indexBytes ?? 0);
  $("storage").dataset.summaryBytes = String(st?.summaryBytes ?? 0);
  $("storage").dataset.stored = st?.stored ? "true" : "false";
  $("storage").dataset.storedId = st?.stored ?? "";
  $("storage-info").open = false;
  if (!st) {
    $("storage").textContent = "";
    $("storage").className = "";
  } else if (st.mode === "opfs") {
    const kept = st.stored
      ? `kept in this browser${st.storedBackend === "idb" ? " (IndexedDB)" : ""} for your next visit ("forget" deletes it)`
      : `not kept after you close it${st.keepNote ? ` (${st.keepNote})` : ""}`;
    $("storage").textContent = `stored in this browser (private file storage, ${mib(st.fileBytes)} at most); ` +
      `index in memory: ${mib(st.indexBytes)} (${mib(st.summaryBytes)} of it per-frame summaries for filters); ${kept}. Nothing is uploaded.`;
    $("storage").className = st.keepNote ? "err" : "";
  } else {
    const kept = st.stored
      ? "a copy of the file is kept in this browser's database (IndexedDB) for your next visit (\"forget\" deletes it)"
      : `not kept after you close it${st.keepNote ? ` (${st.keepNote})` : ""}`;
    $("storage").textContent = `kept in memory only (browser file storage unavailable: ${st.reason ?? "unknown"}); ` +
      `large captures are limited by memory; ${kept}.`;
    $("storage").className = st.stored ? "" : "err";
  }
  $("retention").textContent = st?.stored ? "Saved locally" : "Session only";
  $("close").textContent = "Close";
  $("close").title = st?.stored
    ? "Close the capture; its stored copy stays in this browser so you can open it again without the file"
    : "Close the capture and delete everything the page stored for it in this browser";
}

const when = (ms) => new Date(ms).toLocaleString();

let storedShown = null;
/** Lists the captures kept in this browser, each with "open" and "forget". */
async function refreshStored() {
  const box = $("stored-list");
  const items = await listAll();
  $("stored").hidden = items.length === 0;
  // Nothing open yet and something kept: offer the newest one right away.
  const last = items.find((c) => c.usable);
  const reopen = $("reopen");
  reopen.hidden = !last || Boolean(worker);
  if (last) {
    reopen.replaceChildren();
    const btn = Object.assign(document.createElement("button"), { textContent: `reopen ${last.name}`, id: "reopen-last" });
    btn.title = "Open the capture you kept last time without choosing the file";
    btn.addEventListener("click", () => openStored(last.id, last.backend, last.name));
    reopen.append(`Kept from your last visit: ${last.name} (${last.frames.toLocaleString()} frames, saved ${when(last.saved)}). `, btn);
  }
  // An unchanged list stays as it is: a new button would lose the focus and the key press on the old one.
  const shown = JSON.stringify(items.map((c) => [c.id, c.backend, c.name, c.frames, c.fileBytes, c.saved, c.usable, c.format]));
  if (shown === storedShown) return;
  storedShown = shown;
  box.replaceChildren(...items.map((c) => {
    const li = document.createElement("li");
    li.dataset.id = c.id;
    li.dataset.backend = c.backend;
    const label = document.createElement("span");
    label.textContent = `${c.name}: ${c.frames.toLocaleString()} frames, ${mib(c.fileBytes)}, saved ${when(c.saved)}` +
      (c.usable ? "" : ` (stored by an incompatible version, format ${c.format})`);
    const openBtn = Object.assign(document.createElement("button"), { textContent: "open", className: "open-stored", disabled: !c.usable });
    openBtn.title = "Open this capture again without choosing the file";
    openBtn.addEventListener("click", () => openStored(c.id, c.backend, c.name));
    const forgetBtn = Object.assign(document.createElement("button"), { textContent: "forget", className: "forget-stored" });
    forgetBtn.title = "Delete the stored copy from this browser";
    forgetBtn.addEventListener("click", async () => {
      if (await forgetAny(c).catch(() => false)) {
        status(`Forgot ${c.name}.`);
      } else {
        status(`${c.name} is open in another tab; close it there first.`, true);
      }
      refreshStored();
    });
    li.append(label, " ", openBtn, " ", forgetBtn);
    return li;
  }));
}

// Asks a worker to close (and delete its stored file when `forget` or when it is not a kept copy) and waits
// (bounded) for it before terminating it.
function retire(w, forget = false) {
  return new Promise((resolve) => {
    const finish = () => { clearTimeout(timer); w.terminate(); resolve(); };
    const timer = setTimeout(finish, RETIRE_MS);
    w.onmessage = ({ data }) => { if (data.type === "closed") finish(); };
    w.onerror = finish;
    w.postMessage({ type: "close", forget });
  });
}

// A second choice can arrive while the previous worker is still closing.
// Share its cleanup so only the latest request can start a replacement (#1072).
let captureRequest = 0;
let retiring = Promise.resolve();
// Header reads are independent of the active packet worker. Any newer choice,
// a sample/stored capture, or dismissal invalidates an outstanding read.
let inputRequest = 0, inputPending = false, inputChooserRetained = false;
function inputStatus(message, error = false) {
  $("input-status").textContent = message;
  $("input-status").className = error ? "err" : "";
}

// A native file dialog can outlive a capture's worker initialization. Keep
// its originating chooser visible even before a file input emits change.
function retainInputChooser() {
  inputChooserRetained = true;
  if (document.body.classList.contains("viewer")) {
    document.body.classList.add("choosing");
    $("open-more").setAttribute("aria-expanded", "true");
  }
}

function cancelInput() {
  inputRequest++;
  inputPending = false;
  inputChooserRetained = false;
  inputStatus("");
}

async function selectFiles(files, opener) {
  const id = ++inputRequest;
  const current = () => id === inputRequest;
  const keep = $("keep").checked;
  inputPending = true;
  retainInputChooser();
  inputStatus("Checking file headers…");
  const choice = await classifySelection(files, current);
  // WebKit can go on here while it delivers a resize notification. The layout changes in a task of its own (#1311).
  await new Promise(resolve => setTimeout(resolve));
  if (!current() || !choice) return;
  inputPending = false;
  if (choice.error) {
    inputStatus(choice.error, true);
    return; // No active capture, filter, inspector, or retention state changed.
  }
  inputStatus("");
  if (choice.kind === "capture") {
    const file = choice.files[0];
    open(file, file.name, keep);
  } else if (choice.kind === "logs") {
    eve.close();
    logs.openFiles(choice.files, opener);
  } else {
    logs.close();
    eve.openFile(choice.files[0], opener);
  }
}
function retireCurrent(forget = false) {
  shareReview.reset();
  columnsUi.detach(); // Invalidate profile previews and pending layout replies before retiring the worker.
  rulesUi.detach(); // Invalidate pending rules checks before replacing the worker.
  if (worker) {
    retiring = retire(worker, forget);
    worker = null;
  }
  return retiring;
}

let purged = Promise.resolve(); // the page-load purge: an open waits for it

/** Removes what a closed tab or a crash left unfinished (finished stored captures and files held by another tab stay). */
async function purgeOnLoad() {
  try {
    await purgeStale(await openDir(false));
  } catch { /* no private storage here, or nothing stored */ }
  try {
    await purgeSaves(await openSaveDir(false));
  } catch { /* no temporary saved files */ }
  await refreshStored();
}

/** Starts a fresh Worker and resets the page for a capture; `message` is the first thing the worker is told. */
async function begin(message, what, lesson = null) {
  cancelInput();
  eve.close();
  logs.close();
  exerciseJump = null;
  exercises.loading(lesson);
  const id = ++captureRequest;
  opening = true;
  workspace(false);
  status(what);
  finishExport("");
  $("export").disabled = true;
  completion.reset();
  $("filter").disabled = true;
  showStorage(null);
  await Promise.all([retireCurrent(), purged]);
  if (id !== captureRequest) return;
  stats.reset(false);
  objects.reset(false);
  $("reopen").hidden = true;
  worker = new Worker(workerURL);
  worker.onmessage = onMessage;
  worker.onerror = (e) => {
    if (exporting) finishExport("Export failed");
    if (opening) openError(`worker failed: ${e.message}`);
    else status(`worker failed: ${e.message}`, true);
  };
  total = 0;
  saving = null;
  saveSize = null;
  $("save-progress").textContent = "";
  updateSave();
  dropTemps();
  cache.clear();
  inflight.clear();
  filterSeq = 0;
  resetView();
  status(what);
  const memoryOnly = location.protocol === "file:";
  if (memoryOnly && message.type === "open") {
    // On file: WebKit can read a picked Blob in the page but not in a
    // blob: worker. Transfer just the slice requested by the parser.
    const { blob, ...metadata } = message;
    const { port1, port2 } = new MessageChannel();
    port1.onmessage = async ({ data }) => {
      if (!data) return port1.close();
      try {
        const bytes = await blob.slice(data.start, data.end).arrayBuffer();
        port1.postMessage(bytes, [bytes]);
      } catch {
        port1.postMessage(null);
      }
    };
    worker.postMessage({ ...metadata, memoryOnly, port: port2, size: blob.size }, [port2]);
  } else {
    worker.postMessage({ ...message, memoryOnly });
  }
}

// One path for both a picked file and a built-in example: a Blob goes to a fresh Worker.
// Only a file the user picked is kept for the next visit (and only if the box is ticked).
function open(blob, name, keep, lesson = null) {
  $("capture-name").textContent = name;
  return begin({ type: "open", blob, name, lastModified: blob.lastModified ?? 0, keep, summary: useSummary }, `reading ${name}...`, lesson);
}

function openStored(id, backend, name) {
  $("capture-name").textContent = name;
  return begin({ type: "open-stored", id, backend, summary: useSummary }, "restoring from browser storage...");
}

async function closeCapture(forget) {
  cancelInput();
  if (!worker) return;
  exercises.loading(null);
  exerciseJump = null;
  const id = ++captureRequest;
  finishExport("");
  $("export").disabled = true;
  await retireCurrent(forget);
  if (id !== captureRequest) return;
  stats.reset(false);
  objects.reset(false);
  total = 0;
  saving = null;
  saveSize = null;
  $("save-progress").textContent = "";
  updateSave();
  dropTemps();
  $("file").value = ""; // the same file can be picked again
  cache.clear();
  inflight.clear();
  resetView();
  setColumns([]);
  completion.reset();
  legend.setEnabled(false);
  legend.setCounts(null);
  rulesUi.detach();
  $("filter").value = "";
  legend.refresh();
  $("filter").disabled = true;
  showFilterError(null);
  $("progress").textContent = "";
  $("scanbar").hidden = true;
  $("range").textContent = "";
  const kept = !forget && $("storage").dataset.stored === "true";
  showStorage(null);
  workspace(false);
  $("capture-name").textContent = "";
  $("pick").focus();
  status(kept ? "Closed; the stored copy stays in this browser. Choose a capture file or open a stored one."
    : "Closed; stored data deleted. Choose a capture file.");
  scheduleDraw();
  await refreshStored();
}

$("close").addEventListener("click", () => closeCapture(false));
$("forget").addEventListener("click", () => closeCapture(true));

$("open-more").addEventListener("click", () => {
  const visible = document.body.classList.toggle("choosing");
  $("open-more").setAttribute("aria-expanded", String(visible));
  if (visible) {
    // A previous menu must not intercept Escape or take focus from the chooser.
    closeWorkspaceMenus();
    showHelp(false);
    $("pick").focus();
  } else cancelInput();
});
document.addEventListener("keydown", ev => {
  if (ev.defaultPrevented || ev.isComposing || ev.altKey || ev.ctrlKey || ev.metaKey || ev.shiftKey) return;
  if (ev.target === $("filter") && ev.key === "Enter") {
    ev.preventDefault();
    $("apply-filter").click();
    return;
  }
  if (ev.key !== "Escape" || actions.open || $("eve").open || $("logs").open) return;
  const storage = $("storage-info");
  if (storage.open && storage.contains(ev.target)) {
    storage.open = false;
    storage.querySelector("summary").focus();
  } else if ($("guide").open) {
    $("guide").open = false;
    $("guide").querySelector("summary").focus();
  } else if ($("downloads").open) {
    closeDownloads();
  } else if ($("view").open && ev.target !== $("filter")) {
    $("view").open = false;
    $("view").querySelector("summary").focus();
  } else if (!help.hidden) {
    showHelp(false);
    $("help-toggle").focus();
  } else if (document.body.classList.contains("choosing")) {
    cancelInput();
    document.body.classList.remove("choosing");
    $("open-more").setAttribute("aria-expanded", "false");
    $("open-more").focus();
  } else if (inputPending || inputChooserRetained) {
    cancelInput();
    $("pick").focus();
  }
});
let pickOpener = $("pick"), pickRequest = null, folderRequest = null;
function nativePickerStarted() {
  cancelInput();
  retainInputChooser();
  return inputRequest;
}
function nativePickerCanceled(request, opener) {
  if (request !== inputRequest) return; // a newer choice or dismissal won
  retainInputChooser();
  inputStatus("");
  if (opener?.getClientRects().length && !$("logs").open && !$("eve").open)
    opener.focus({ preventScroll: true });
}
function pick(event) {
  pickRequest = nativePickerStarted();
  pickOpener = event.currentTarget;
  $("file").value = "";
  $("file").click();
}
$("pick").addEventListener("click", pick);
$("recover").addEventListener("click", pick);
$("file").addEventListener("cancel", () => {
  nativePickerCanceled(pickRequest, pickOpener);
  pickRequest = null;
  pickOpener = $("pick");
});
const folder = $("input-folder");
if ("webkitdirectory" in folder) {
  $("open-folder").hidden = $("folder-help").hidden = false;
  $("open-folder").addEventListener("click", () => {
    folderRequest = nativePickerStarted();
    folder.value = "";
    folder.click();
  });
  folder.addEventListener("cancel", () => {
    nativePickerCanceled(folderRequest, $("open-folder"));
    folderRequest = null;
  });
  folder.addEventListener("change", () => {
    const request = folderRequest;
    folderRequest = null;
    if (request !== null && request !== inputRequest) {
      folder.value = "";
      return;
    }
    if (!folder.files.length) {
      nativePickerCanceled(request, $("open-folder"));
      return;
    }
    cancelInput();
    retainInputChooser();
    eve.close();
    // The existing folder reader validates count, aggregate size and nested
    // paths before reading files. It snapshots before the input is reset.
    logs.openFolder(folder.files, $("open-folder"));
    folder.value = "";
  });
}
const zone = $("dropzone");
for (const type of ["dragover", "drop"]) document.addEventListener(type, ev => {
  if (ev.dataTransfer?.types.includes("Files")) ev.preventDefault();
});
zone.addEventListener("dragover", ev => {
  if (!ev.dataTransfer?.types.includes("Files")) return;
  ev.preventDefault();
  ev.dataTransfer.dropEffect = "copy";
  zone.classList.add("drag");
});
zone.addEventListener("dragleave", ev => {
  if (!zone.contains(ev.relatedTarget)) zone.classList.remove("drag");
});
zone.addEventListener("drop", ev => {
  ev.preventDefault();
  zone.classList.remove("drag");
  const items = ev.dataTransfer?.items;
  // Do not accidentally enumerate a dropped directory or interpret it as a
  // single empty file. Folder opening is an explicit, separately checked path.
  for (let i = 0; i < Math.min(items?.length ?? 0, MAX_LOG_FILES); i++) {
    if (items[i]?.webkitGetAsEntry?.()?.isDirectory) {
      cancelInput();
      retainInputChooser();
      inputStatus("Drop files, not folders. Use Open Zeek folder when available.", true);
      return;
    }
  }
  void selectFiles(ev.dataTransfer?.files ?? [], $("pick"));
});

$("file").addEventListener("change", (ev) => {
  const request = pickRequest, opener = pickOpener;
  pickRequest = null;
  pickOpener = $("pick");
  if (request === null || request === inputRequest) {
    if (ev.target.files.length) void selectFiles(ev.target.files, opener);
    else nativePickerCanceled(request, opener);
  }
  ev.target.value = "";
});

let exerciseJump = null;
const exercises = setupExercises({
  $,
  active: () => opening || document.body.classList.contains("viewer"),
  start: lesson => open(new Blob([samples[lesson.filename]]), lesson.filename, false, lesson),
  apply(filter, frame) {
    stats.show("packets");
    insertFilter(filter);
    exerciseJump = frame ? { id: filterSeq, frame } : null;
  },
});

for (const btn of document.querySelectorAll("button[data-example]")) {
  btn.addEventListener("click", () => {
    const name = btn.dataset.example;
    open(new Blob([samples[name]]), name, false);
  });
}

$("clear-filter").addEventListener("click", () => insertFilter(""));
$("apply-filter").addEventListener("click", () => {
  $("filter").dispatchEvent(new Event("input"));
  completion.close();
  $("filter").focus();
});

// Every change cancels the running scan in the worker (it notices the new filter between steps).
$("filter").addEventListener("input", () => {
  if (!worker || !total) return;
  showFilterError(null);
  exercises.clearCommand();
  filterSeq += 1;
  filterTexts.set(filterSeq, $("filter").value);
  updateScope();
  stats.filterChanged();
  worker.postMessage({ type: "filter", id: filterSeq, text: $("filter").value });
});

$("viewport").addEventListener("scroll", scheduleDraw, { passive: true });
new ResizeObserver(scheduleDraw).observe($("viewport"));
if (location.protocol === "file:") {
  $("keep").checked = false;
  $("keep").closest("label").hidden = true;
  $("offline").textContent = "Works offline · memory only";
  $("offline").hidden = false;
} else {
  purged = purgeOnLoad();
  if ("serviceWorker" in navigator) {
    const hadController = Boolean(navigator.serviceWorker.controller);
    navigator.serviceWorker.addEventListener("controllerchange", () => {
      // A new build took over. Never reload by ourselves: an open capture would be lost.
      if (!hadController || $("update")) return;
      const note = Object.assign(document.createElement("div"), { id: "update", role: "status" });
      const btn = Object.assign(document.createElement("button"), { textContent: "reload" });
      btn.addEventListener("click", () => location.reload());
      note.append("A new version is available. ", btn, " (an open capture stays on this page until you reload).");
      $("reopen").after(note);
    });
    navigator.serviceWorker.register("./sw.js", { updateViaCache: "none" })
      .then(() => navigator.serviceWorker.ready)
      .then(() => { $("offline").hidden = false; })
      .catch(() => { /* Caching is optional. The analyzer still works in this tab. */ });
  }
}

// "More" at phone width (#698): shows or hides the filter tools folded behind it. Hiding them also closes the
// View and Export panels, which would otherwise come back open the next time.
function showTools(open) {
  document.body.classList.toggle("tools-open", open);
  $("tools-toggle").setAttribute("aria-expanded", String(open));
  if (!open) $("view").open = $("downloads").open = false;
}
$("tools-toggle").addEventListener("click", () => showTools(!document.body.classList.contains("tools-open")));
narrow.addEventListener("change", () => { if (!narrow.matches) showTools(false); });
