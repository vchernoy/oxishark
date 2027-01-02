import { checkInputRouting } from "./input-routing.mjs";
// Headless Chromium check of web/: open files through the page, then compare what the page shows with
// the CLI: the first rows of the (virtual) table, display filters (`oxishark -Y`), invalid filters,
// scrolling, column resizing and a large file with a filter changed mid-scan; then the browser storage
// (OPFS spool + index): contents, cleanup on close / next open / page load, a second tab's file left
// alone, the in-memory fallbacks (no OPFS, storage quota failure) and the stamped deployment copy.
// Nothing may leave the page: only GETs to the local server.
// Usage: node tools/wasm/browser.mjs [file.pcap] [screenshot.png]   one picked file (default: corpus tcp_http)
//        node tools/wasm/browser.mjs --examples [screenshot-dir]    click each "example" button
// Needs `playwright` (NODE_PATH is honoured), target/release/oxishark and, for --examples, target/release/oxiwatch.
import "./exercise-check.mjs";
import { checkTaskGuides } from "./task-guides.mjs";
import { getExercise } from "../../web/exercises.mjs";
import { lz4 } from "./lz4.mjs";
import { gzipSync } from "node:zlib";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createRequire } from "node:module";
import { readdirSync, cpSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { patchWorker } from "./patch-worker.mjs";
import { serve } from "./serve.mjs";
import { checkExampleGroups, checkMobile } from "./mobile.mjs";
import { captureReady, cliHierarchy, cliIo, cliTable, openCapture, pageTable, words } from "./stats-helpers.mjs";
import { checkTopicSearch } from "./docs-search.mjs";
import { checkExports, checkScope, download } from "./export.mjs";
import { checkCompletion } from "./completion.mjs";
import { checkDetails } from "./details.mjs";
import { checkReviewEvidence, checkReviewLimits, checkShareReview } from "./share-review.mjs";
import { checkSave, checkSaveCancel, checkSaveStorage } from "./save.mjs";
import { checkComposition, checkContrast, checkLegend, chipFiltersMatchColors } from "./legend.mjs";
import { checkScheme } from "./scheme.mjs";
import { checkExercises } from "./exercise-ui.mjs";
import "./overview-check.mjs";
import "./overview-wasm-check.mjs";
import { checkOverview } from "./overview-ui.mjs";
import { checkColumns, checkSummary } from "./columns.mjs";
import { checkRowLabels } from "./row-labels.mjs";
import { checkRules, checkRulesBig } from "./rules.mjs";
import { checkColumnProfile } from "./column-profile.mjs";
import { checkWorkspace } from "./workspace.mjs";
import { together } from "./together.mjs";

const root = resolve(fileURLToPath(import.meta.url), "../../..");
const require = createRequire(import.meta.url);
const { chromium } = require("playwright");
const examples = process.argv[2] === "--examples";
const shotDir = examples ? process.argv[3] : undefined;
const cli = join(root, "target/release/oxishark");
const ROW_H = 20; // web/app.js

const cases = examples
  ? ["small", "reassembly", "retransmission", "nxdomain", "arp", "icmp", "ndp", "dhcp", "fragments", "portscan", "teardown", "vlan", "httppipe", "tls", "varied", "bad"].map((n) => ({ name: n, file: join(root, `web/examples/${n}.pcap`), button: `button[data-example="${n}.pcap"]`, shot: shotDir && join(shotDir, `${n}.png`) }))
  : [{ name: "picked", file: resolve(process.argv[2] ?? join(root, "corpus/synthetic/tcp_http.pcap")), shot: process.argv[3] }];

// Display filters compared with `oxishark -Y` on every case file (those the CLI rejects must be rejected by the page).
const FILTERS = [
  "tcp", "udp", "dns", "icmp", "ip.addr == 127.0.0.1", "tcp.flags.reset == 1", "udp.port in {53, 9}",
  "frame.number > 3 and not icmp", "dns.qry.name contains \"example\"", "http.request.method == \"GET\"",
  "tcp.port == 1", "{ip.ttl + 1} * 2 == 130", "max(tcp.port) - min(tcp.port) > 1000", "frame contains \"GET\"", "udp and frame[-1] == 01:",
  "ip.src#1 and not ip#2",
];
const INVALID = ["nosuch.field == 1", "ip.addr ==", "http.host#1 == \"a\""];

const tableTsv = (file) => execFileSync(cli, ["table", file, "-o", "ip.defragment:TRUE"], { encoding: "utf8", maxBuffer: 1 << 28 })
  .split("\n").filter(Boolean).map((l) => l.split("\t"));
/** Frame numbers passing `-Y filter`, or null when the CLI rejects the filter. */
function cliMatches(file, filter) {
  try {
    return execFileSync(cli, ["-r", file, "-T", "fields", "-e", "frame.number", "-Y", filter],
      { encoding: "utf8", maxBuffer: 1 << 28, stdio: ["ignore", "pipe", "ignore"] }).split("\n").filter(Boolean);
  } catch { return null; }
}

/** `n` copies of the capture's records behind one pcap header: a large file for the scan checks. */
function bigCapture(file, copies) {
  const src = readFileSync(file);
  const body = src.subarray(24);
  const out = Buffer.concat([src.subarray(0, 24), ...Array.from({ length: copies }, () => body)]);
  const path = join(mkdtempSync(join(tmpdir(), "oxishark-big-")), "big.pcap");
  writeFileSync(path, out);
  return path;
}

/** Chip filters = row colors on the examples and the whole synthetic and loopback corpus (the CLI side of #231). */
function checkLegendFilters() {
  checkComposition();
  const files = [join(root, "web/examples"), join(root, "corpus/synthetic"), join(root, "corpus/loopback")]
    .flatMap((d) => readdirSync(d).filter((n) => /\.pcap(ng)?$/.test(n)).map((n) => join(d, n)));
  const total = {};
  for (const f of files) for (const [k, v] of Object.entries(chipFiltersMatchColors(f))) total[k] = (total[k] ?? 0) + v;
  console.log(`[legend] chip filters = row colors on ${files.length} captures:`, JSON.stringify(total));
  if (Object.values(total).some((n) => n === 0)) fail("[legend] a color never occurs in the corpus", total);
}

let failed = false;
const fail = (msg, extra) => { failed = true; console.log(`FAIL ${msg}`, extra ?? ""); };

const rendered = (page) => page.$$eval("#rows .r", (rs) => rs.map((r) => ({ row: Number(r.dataset.row), cells: [...r.children].map((c) => c.textContent) })));
const totalRows = async (page) => {
  const t = await page.textContent("#range");
  return t.includes(" of ") ? Number(t.split(" of ")[1]) : 0;
};
/** Sets the filter text and waits until the scan is done and the table has `want` rows. */
/**
 * The reassembly example: every HTTP request and response is cut into several TCP segments, so the page can only show
 * them on the last segment of each message (frames 7, 16, 21 and 24), the way tshark does.
 */
async function checkReassembly(page, file, setFilter, total) {
  const want = cliMatches(file, "http").map(Number);
  assert.deepEqual(want, [7, 16, 21, 24], "the CLI shows each message once, on its last segment");
  await setFilter(page, "http", want.length);
  const rows = (await rendered(page)).map((r) => Number(r.cells[0]));
  assert.deepEqual(rows, want, "the page shows the same frames");
  await setFilter(page, "tcp.segment", cliMatches(file, "tcp.segment").length);
  await setFilter(page, "http.request.method == POST", 1);
  await setFilter(page, "", total);
}

/**
 * The retransmission example: a lost segment (frame 8 of the flow is never acknowledged), three duplicate ACKs, a fast
 * retransmission and later a retransmission after a timeout. The page must flag the same frames as the CLI and color
 * them as warnings.
 */
async function checkRetransmission(page, file, setFilter, total) {
  const expect = {
    "tcp.analysis.flags": [11, 12, 13, 14, 18, 19],
    "tcp.analysis.duplicate_ack": [11, 12, 13, 18],
    "tcp.analysis.fast_retransmission": [14],
    "tcp.analysis.retransmission": [14, 19],
  };
  for (const [filter, want] of Object.entries(expect)) {
    assert.deepEqual(cliMatches(file, filter).map(Number), want, `the CLI flags ${filter}`);
    await setFilter(page, filter, want.length, 30000, String(want[0]));
    const rows = await rendered(page);
    assert.deepEqual(rows.map((r) => Number(r.cells[0])), want, `the page shows the same frames for ${filter}`);
    if (filter === "tcp.analysis.flags") {
      const classes = await page.$$eval("#rows .r", (rs) => rs.map((r) => r.className));
      for (const cls of classes) assert.match(cls, /\bWarning\b/, "flagged frames are colored as warnings");
    }
  }
  await setFilter(page, "", total);
  // A field without a value filters by its name: a comparison with it is an error (#1108).
  await page.locator('#rows [data-row="13"] .c').first().click();
  const flag = page.locator("#fields button", { hasText: /^tcp\.analysis\.fast_retransmission$/ });
  assert.equal(await flag.getAttribute("title"), "Filter on tcp.analysis.fast_retransmission");
  await flag.click();
  assert.equal(await page.inputValue("#filter"), "tcp.analysis.fast_retransmission");
  await page.waitForFunction(() => document.getElementById("range").textContent === "rows 1-1 of 1" &&
    document.querySelector("#rows .r .c")?.textContent === "14");
  await setFilter(page, "", total);
}

/** The DNS error example: the response codes of the eight answers (3 x NXDOMAIN, SERVFAIL, REFUSED, 3 without error). */
async function checkNxdomain(page, file, setFilter, total) {
  const expect = {
    "dns.flags.rcode == 3": [4, 8, 16],
    "dns.flags.rcode == 2": [10],
    "dns.flags.rcode == 5": [12],
    "dns.flags.rcode == 0 && dns.flags.response == 1": [2, 6, 14],
  };
  for (const [filter, want] of Object.entries(expect)) {
    assert.deepEqual(cliMatches(file, filter).map(Number), want, `the CLI selects ${filter}`);
    await setFilter(page, filter, want.length, 30000, String(want[0]));
    assert.deepEqual((await rendered(page)).map((r) => Number(r.cells[0])), want, `the page agrees for ${filter}`);
  }
  await setFilter(page, "", total);
}

/** Filters whose matching frames the CLI and the page must agree on; `expect` maps a filter to the frame numbers. */
async function checkFrames(page, file, setFilter, total, expect) {
  for (const [filter, want] of Object.entries(expect)) {
    assert.deepEqual(cliMatches(file, filter).map(Number), want, `the CLI selects ${filter}`);
    await setFilter(page, filter, want.length, 30000, String(want[0]));
    // the cells are drawn a frame after the rows appear: wait until they settle
    let got = [];
    for (let i = 0; i < 50; i++) {
      got = (await rendered(page)).map((r) => Number(r.cells[0]));
      if (JSON.stringify(got) === JSON.stringify(want)) break;
      await page.waitForTimeout(100);
    }
    assert.deepEqual(got, want, `the page agrees for ${filter}`);
  }
  await setFilter(page, "", total);
}

async function setFilter(page, text, want, timeout = 30000, first = null) {
  await page.fill("#filter", text);
  await page.waitForFunction(([w, blank, num]) => {
    const t = document.getElementById("range").textContent;
    const n = t.includes(" of ") ? Number(t.split(" of ")[1]) : 0;
    // The previous filter may have selected as many frames: with `num` the first row must be the new first frame.
    const row = document.querySelector("#rows .r");
    const head = num === null || (row !== null && row.firstChild.textContent === num);
    return n === w && head && (blank || /done:/.test(document.getElementById("progress").textContent));
  }, [want, text.trim() === "", first], { timeout });
}

async function checkFilters(page, c, tsv) {
  const byNumber = new Map(tsv.slice(1).map((r) => [r[0], r]));
  for (const f of FILTERS) {
    const want = cliMatches(c.file, f);
    if (!want) { continue; } // the CLI does not know this filter on this build
    try {
      await setFilter(page, f, want.length, 30000, want.length ? want[0] : null);
    } catch { fail(`[${c.name}] filter "${f}": page shows ${await totalRows(page)} rows, CLI ${want.length}`); continue; }
    await page.waitForFunction(() => [...document.querySelectorAll("#rows .r")].every((r) => r.firstChild.textContent !== ""), null, { timeout: 10000 });
    const rows = await rendered(page);
    const expect = want.slice(0, rows.length).map((n) => byNumber.get(n));
    const got = rows.map((r) => r.cells);
    if (JSON.stringify(got) !== JSON.stringify(expect) || rows.some((r, i) => r.row !== i)) fail(`[${c.name}] filter "${f}": rendered rows differ from the CLI`);
    else console.log(`[${c.name}] filter "${f}": ${want.length} frames, same as -Y`);
  }
  for (const f of INVALID) {
    const before = await totalRows(page);
    await page.fill("#filter", f);
    await page.waitForSelector("#filter-msg:not([hidden])", { timeout: 10000 });
    const msg = await page.textContent("#filter-msg");
    const invalidClass = await page.$eval("#filter", (e) => e.classList.contains("invalid") && e.getAttribute("aria-invalid") === "true");
    if (cliMatches(c.file, f) !== null) fail(`[${c.name}] CLI accepts "${f}" but the page rejects it`);
    else if (!msg || !invalidClass || (await totalRows(page)) !== before) fail(`[${c.name}] invalid filter "${f}" not handled: "${msg}"`);
    else console.log(`[${c.name}] invalid filter "${f}" -> "${msg}"`);
  }
  await setFilter(page, "", tsv.length - 1);
  if (await page.$eval("#filter-msg", (e) => !e.hidden)) fail(`[${c.name}] error message stays after clearing the filter`);
}

async function checkColors(page) {
  const first = page.locator("#rows .r").first();
  assert.equal(await first.getAttribute("data-protocol"), "TCP");
  assert.equal(await page.locator("#rows .HTTP").count(), 2);
  for (const colorScheme of ["dark", "light"]) {
    await page.emulateMedia({ colorScheme });
    await page.waitForFunction(want => getComputedStyle(document.documentElement).colorScheme === want, colorScheme);
    const palette = await page.locator("#legend .chip").evaluateAll(items => items.map(item => {
      function luminance(rgb) {
        return rgb.match(/\d+/g).reduce((sum, n, i) => {
          const v = Number(n) / 255;
          return sum + [0.2126, 0.7152, 0.0722][i] * (v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4);
        }, 0);
      }
      const { color, backgroundColor } = getComputedStyle(item);
      const a = luminance(color), b = luminance(backgroundColor);
      return [backgroundColor, (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05)];
    }));
    assert.equal(new Set(palette.map(([color]) => color)).size, 7);
    assert.ok(palette.every(([, ratio]) => ratio >= 4.5));
    assert.equal(await first.evaluate(row => getComputedStyle(row).backgroundColor), palette[2][0]);
  }
  await page.uncheck("#colors");
  assert.ok(await page.locator("#legend").isHidden());
  assert.equal(await first.evaluate(row => getComputedStyle(row).backgroundColor), "rgba(0, 0, 0, 0)");
  await page.reload();
  await page.click("#first-example");
  await page.waitForSelector("#colors");
  assert.ok(!await page.isChecked("#colors"));
  await page.check("#colors");
}

/** The table is virtual (few DOM rows), reaches the last row, and columns resize. */
async function checkTable(page, c, tsv) {
  const total = tsv.length - 1;
  const rows = await rendered(page);
  if (rows.length > 100) fail(`[${c.name}] ${rows.length} rows in the DOM: the table is not virtual`);
  const spacer = await page.$eval("#spacer", (e) => e.getBoundingClientRect().height);
  if (spacer !== total * ROW_H) fail(`[${c.name}] spacer ${spacer}px, expected ${total * ROW_H}px`);
  // Scroll to the end: the last frame is drawn and equals the CLI's last row.
  await page.$eval("#viewport", (e) => { e.scrollTop = e.scrollHeight; });
  await page.waitForFunction((n) => [...document.querySelectorAll("#rows .r")].some((r) => r.dataset.row === String(n - 1) && r.firstChild.textContent !== ""), total, { timeout: 10000 });
  const last = (await rendered(page)).find((r) => r.row === total - 1);
  if (JSON.stringify(last?.cells) !== JSON.stringify(tsv[total])) fail(`[${c.name}] last row differs`, last?.cells);
  // Somewhere in the middle.
  const mid = Math.floor(total / 2);
  await page.$eval("#viewport", (e, y) => { e.scrollTop = y; }, mid * ROW_H);
  await page.waitForFunction((n) => [...document.querySelectorAll("#rows .r")].some((r) => r.dataset.row === String(n) && r.firstChild.textContent !== ""), mid, { timeout: 10000 });
  const midRow = (await rendered(page)).find((r) => r.row === mid);
  if (JSON.stringify(midRow?.cells) !== JSON.stringify(tsv[mid + 1])) fail(`[${c.name}] row ${mid + 1} differs after scrolling`);
  await page.$eval("#viewport", (e) => { e.scrollTop = 0; });
  // Resize the second column by dragging its edge.
  const grip = await (await page.$("#headrow .h:nth-child(2) .grip")).boundingBox();
  const w0 = await page.$eval("#headrow .h:nth-child(2)", (e) => e.getBoundingClientRect().width);
  await page.mouse.move(grip.x + 3, grip.y + 5);
  await page.mouse.down();
  await page.mouse.move(grip.x + 3 + 60, grip.y + 5, { steps: 4 });
  await page.mouse.up();
  await page.waitForTimeout(100);
  const w1 = await page.$eval("#headrow .h:nth-child(2)", (e) => e.getBoundingClientRect().width);
  const cellW = await page.$eval("#rows .r .c:nth-child(2)", (e) => e.getBoundingClientRect().width);
  if (Math.abs(w1 - (w0 + 60)) > 1 || Math.abs(cellW - w1) > 1) fail(`[${c.name}] resize: header ${w0} -> ${w1}, cell ${cellW}`);
  else console.log(`[${c.name}] virtual table: ${rows.length} DOM rows for ${total}; last row, middle row, resize ok`);
}

/** A large file: a filter changed mid-scan shows only the last filter's frames, the page stays responsive. */
async function checkBig(page, file, copies) {
  const large = process.env.OXISHARK_LARGE_TEST === "1";
  const big = bigCapture(file, large ? 200 : copies);
  await page.goto(page.url());
  await openCapture(page, big, 120000);
  const all = tableTsv(big);
  console.log(`[big] ${await page.textContent("#status")}`);
  if (large) {
    await page.waitForSelector("#rows .r .c");
    await checkTable(page, { name: "big" }, all);
  }
  if ((await totalRows(page)) !== all.length - 1) fail("[big] frame count differs from the CLI");
  await page.evaluate(() => {
    window.__gaps = [];
    let t = performance.now();
    const tick = (now) => { window.__gaps.push(now - t); t = now; requestAnimationFrame(tick); };
    requestAnimationFrame(tick);
    window.__progress = new Set();
    new MutationObserver(() => window.__progress.add(document.getElementById("progress").textContent))
      .observe(document.getElementById("progress"), { childList: true, characterData: true, subtree: true });
  });
  const first = large ? 'http.request.method == "GET"' : "tcp", last = "dns.qry.name contains \"example\" and udp";
  const want = cliMatches(big, last);
  const number = large ? cliMatches(big, first)[0] : null;
  await page.fill("#filter", first);
  if (large) {
    // Switch from within the page as soon as a real hit is visible. A
    // fixed sleep could silently test two completed scans instead.
    const changed = await page.waitForFunction(([expected, next]) => {
      const progress = document.querySelector("#progress").textContent;
      if (!progress.startsWith("filtering:") ||
          document.querySelector("#rows .r .c")?.textContent !== expected) return false;
      const input = document.querySelector("#filter");
      input.value = next;
      input.dispatchEvent(new Event("input", { bubbles: true }));
      return progress;
    }, [number, last], { timeout: 30000 });
    console.log("[big] replaced filter at", await changed.jsonValue());
  } else {
    await page.waitForTimeout(30);
    await page.fill("#filter", last);
  }
  await page.waitForFunction((w) => {
    const t = document.getElementById("range").textContent;
    return t.includes(" of ") ? Number(t.split(" of ")[1]) === w && /done:/.test(document.getElementById("progress").textContent) : w === 0;
  }, want.length, { timeout: 120000 });
  await page.waitForFunction(n => document.querySelector("#rows .r .c")?.textContent === n, want[0]);
  const rows = await rendered(page);
  const byNumber = new Map(all.slice(1).map((r) => [r[0], r]));
  const ok = JSON.stringify(rows.map((r) => r.cells)) === JSON.stringify(want.slice(0, rows.length).map((n) => byNumber.get(n)));
  if (!ok) fail("[big] rows of the last filter differ from the CLI");
  const seen = await page.evaluate(() => [...window.__progress]);
  const gaps = await page.evaluate(() => window.__gaps);
  console.log(`[big] "${last}": ${want.length} of ${all.length - 1} frames as -Y; progress states seen: ${seen.length}; longest frame gap ${Math.max(...gaps).toFixed(0)} ms`);
  // The page must not stall while scanning: allow generous slack for a loaded CI machine.
  if (Math.max(...gaps) > 2000) fail(`[big] main thread stalled for ${Math.max(...gaps).toFixed(0)} ms`);
  // Include off-screen rows in the comparison, in order.
  const numbers = JSON.parse(await download(page, "json", large ? 180000 : undefined)).map(row => row["frame.number"]);
  assert.deepEqual(numbers, want);
  if (!large) await checkRulesBig(page, big, "big");
}

const SPOOL_DIR = "oxishark-spool"; // web/store.js

/** Files in the page's OPFS spool directory: [{name, size}]. */
const opfsFiles = (page) => page.evaluate(async (dirName) => {
  const root = await navigator.storage.getDirectory();
  let dir;
  try { dir = await root.getDirectoryHandle(dirName); } catch { return []; }
  const out = [];
  for await (const [name, h] of dir.entries()) {
    try { out.push({ name, size: (await h.getFile()).size }); } catch { /* removed meanwhile */ }
  }
  return out;
}, SPOOL_DIR);
const spools = async (page) => (await opfsFiles(page)).filter((f) => f.name.endsWith(".spool"));
const manifests = async (page) => (await opfsFiles(page)).filter((f) => f.name.endsWith(".json"));
const storageInfo = (page) => page.$eval("#storage", (e) => ({ mode: e.dataset.mode, index: Number(e.dataset.indexBytes), stored: e.dataset.stored === "true", text: e.textContent }));
const openFile = async (page, file) => {
  await page.setInputFiles("#file", []); // picking the same file again fires no change event otherwise
  await page.evaluate(() => { document.getElementById("status").textContent = "reading..."; });
  await openCapture(page, file, 120000);
  await page.waitForFunction(() => Boolean(document.querySelector("#rows .r .c")?.textContent), null, { timeout: 10000 });
};
/** Opens the first stored capture of the list (the page restores it without a file). */
const openStoredFirst = async (page, name = null) => {
  const sel = name ? `#stored-list li:has-text("${name}") .open-stored` : "#stored-list .open-stored";
  await page.evaluate(() => { document.getElementById("status").textContent = "restoring..."; });
  await page.click(sel);
  await page.waitForFunction(() => /frames (parsed|restored)|error/.test(document.getElementById("status").textContent), null, { timeout: 120000 });
};
const openStoredFirstBy = async (page, id) => {
  await page.evaluate(() => { document.getElementById("status").textContent = "restoring..."; });
  await page.click(`#stored-list li[data-id="${id}"] .open-stored`);
  await page.waitForFunction(() => /frames (parsed|restored)|error/.test(document.getElementById("status").textContent), null, { timeout: 120000 });
};
/** A copy of `file` under another name (a stored capture is identified by name, size and date). */
function copyAs(file, name) {
  const path = join(mkdtempSync(join(tmpdir(), "oxishark-copy-")), name);
  writeFileSync(path, readFileSync(file));
  return path;
}
/** Waits until `fn` returns a truthy value (polling), for cleanups that finish a moment after the click. */
async function until(fn, ms = 5000) {
  const end = Date.now() + ms;
  for (;;) {
    const v = await fn();
    if (v || Date.now() > end) return v;
    await new Promise((r) => setTimeout(r, 50));
  }
}

/** The filters and rows of `file` as shown by `page` equal the CLI's (frames in the page = `want` of `tsv`). */
async function sameAsCli(page, tag, file, filters) {
  const tsv = tableTsv(file);
  const byNumber = new Map(tsv.slice(1).map((r) => [r[0], r]));
  for (const f of filters) {
    const want = cliMatches(file, f);
    await setFilter(page, f, want.length, 30000, want.length ? want[0] : null);
    await page.waitForFunction(() => [...document.querySelectorAll("#rows .r")].every((r) => r.firstChild.textContent !== ""), null, { timeout: 10000 });
    const rows = await rendered(page);
    const ok = JSON.stringify(rows.map((r) => r.cells)) === JSON.stringify(want.slice(0, rows.length).map((n) => byNumber.get(n)));
    if (!ok) fail(`[${tag}] filter "${f}": rows differ from the CLI`);
    else console.log(`[${tag}] filter "${f}": ${want.length} frames, same as -Y`);
  }
  await setFilter(page, "", tsv.length - 1);
}

/** Browser storage: spool file and index, cleanup, a second tab, fallbacks. `file` is a few hundred frames or more. */
function compressed(file, codec = "gzip") {
  if (codec === "lz4") {
    const data = readFileSync(file);
    const buffer = Buffer.concat([lz4(data.subarray(0, 57)), lz4(data.subarray(57))]);
    return { name: "capture.lz4", mimeType: "application/octet-stream", buffer };
  }
  if (codec === "zstd") {
    const buffer = execFileSync("zstd", ["-q", "-c", "--check", file], { maxBuffer: 1 << 24 });
    return { name: "capture.zst", mimeType: "application/zstd", buffer };
  }
  return { name: "capture.gz", mimeType: "application/gzip", buffer: gzipSync(readFileSync(file)) };
}

async function checkCompressedStorage(page, file, tsv, codec) {
  const archive = compressed(file, codec);
  const corrupt = Buffer.from(archive.buffer);
  const checksum = codec === "lz4" ? 6 : corrupt.length - (codec === "gzip" ? 8 : 4);
  corrupt[checksum] ^= 1;
  for (const buffer of [archive.buffer.subarray(0, -4), corrupt]) {
    await page.setInputFiles("#file", []);
    await page.evaluate(() => { document.getElementById("status").textContent = ""; });
    await page.setInputFiles("#file", { ...archive, buffer });
    await page.waitForFunction(kind => document.getElementById("status").textContent.startsWith("error") &&
      document.getElementById("status").textContent.includes(kind), codec);
    assert.deepEqual(await opfsFiles(page), []);
  }
  await page.check("#keep");
  await openFile(page, archive);
  assert.equal((await storageInfo(page)).stored, true);
  await checkTable(page, { name: codec }, tsv);
  await page.click("#close");
  await page.reload();
  await openStoredFirst(page, archive.name);
  await checkTable(page, { name: codec + " restored" }, tsv);
  await page.click("#forget");
  await until(async () => (await opfsFiles(page)).length === 0);
}

// Give the first fragment of the sample 4,097 distinct IPv4 IDs. Only 4,096
// unfinished datagrams fit, so exactly one is discarded, including on restore.
function unfinishedDatagrams() {
  const sample = readFileSync(join(root, "web/examples/fragments.pcap"));
  const record = sample.subarray(24, 24 + 16 + sample.readUInt32LE(24 + 8));
  const buffer = Buffer.alloc(24 + 4097 * record.length);
  sample.copy(buffer, 0, 0, 24);
  for (let id = 0; id < 4097; id++) {
    const at = 24 + id * record.length;
    record.copy(buffer, at);
    const ip = at + 16 + 14; // pcap record header and Ethernet
    buffer.writeUInt16BE(id, ip + 4);
    buffer.writeUInt16BE(0, ip + 10);
    let sum = 0;
    for (let j = 0; j < 20; j += 2) sum += buffer.readUInt16BE(ip + j);
    while (sum > 0xffff) sum = (sum & 0xffff) + (sum >>> 16);
    buffer.writeUInt16BE(0xffff - sum, ip + 10);
  }
  return { name: "unfinished.pcap", mimeType: "application/octet-stream", buffer };
}

async function checkLostState(page) {
  const capture = unfinishedDatagrams();
  const warning = page.locator("#lost-state");
  await openFile(page, capture);
  assert.ok(await warning.isVisible());
  const message = await warning.textContent();
  assert.match(message, /discarded state for 1 unfinished IP datagram\.$/);
  // Both whole-input hints must honor the counters from the real opened message.
  const checkHint = async (tab) => {
    await page.click(tab);
    await page.waitForSelector("#log-cli");
    assert.match(await page.textContent("#log-cli"), /incomplete/);
    assert.equal(await page.$("#log-cli code"), null);
    await page.click("#tab-packets");
  };
  await checkHint("#tab-alerts");
  await setFilter(page, "frame.number == 1", 1, 30000, "1");
  assert.equal(await warning.textContent(), message);
  await page.click("#close");
  await page.waitForFunction(() => document.getElementById("filter").disabled);
  await page.waitForSelector("#stored-list .open-stored");
  assert.ok(await warning.isHidden());
  await openStoredFirst(page, capture.name);
  assert.ok(await warning.isVisible());
  assert.equal(await warning.textContent(), message);
  await checkHint("#tab-connections");
  await page.click("#forget");
  await page.waitForFunction(() => document.getElementById("filter").disabled);
  assert.ok(await warning.isHidden());
}

async function checkStorage(browser, base, file) {
  const filters = ["tcp", "dns.qry.name contains \"example\"", "udp.port in {53, 9}"];
  const tsv = tableTsv(file);
  const frames = tsv.length - 1;
  const newTab = async (ctx, patch) => {
    const page = await ctx.newPage();
    await page.addInitScript(() => localStorage.setItem("oxishark.preset", "all"));
    if (patch) await patchWorker(page, patch);
    page.on("pageerror", (e) => fail("[storage] page error", String(e)));
    await page.goto(base);
    assert.equal(await page.isChecked("#keep"), false);
    await page.check("#keep");
    return page;
  };

  // 1. Spooling: a spool file and its manifest in OPFS, a compact index, filters over spooled data.
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 700 } });
  const a = await newTab(ctx);
  await checkLostState(a);
  for (const codec of ["gzip", "zstd", "lz4"]) await checkCompressedStorage(a, file, tsv, codec);
  await a.check("#keep");
  await openFile(a, file);
  assert.ok(await a.isHidden("#lost-state"), "a normal capture has no state-loss warning");
  const st = await storageInfo(a);
  const files = await spools(a);
  const captured = readFileSync(file).length;
  if (st.mode !== "opfs") fail(`[storage] mode ${st.mode}: ${st.text}`);
  // The spool has a 24-byte record header per frame where a pcap has 16: at most 8 bytes per frame more than the file.
  if (files.length !== 1 || (await manifests(a)).length !== 1 || files[0].size === 0 || files[0].size > captured + 8 * frames) fail("[storage] expected one non-empty spool file (about the capture's size) and its manifest", await opfsFiles(a));
  if (!st.stored) fail("[storage] a picked file is not kept for the next visit", st);
  if (st.index <= 0 || st.index > frames * 400) fail(`[storage] index ${st.index} bytes for ${frames} frames is not compact (48 B of metadata and 36 B of summary per frame plus 96 B per TCP frame expected)`);
  console.log(`[storage] ${frames} frames: spool file ${files[0]?.size} B of ${captured} B, index ${st.index} B in Wasm (${(st.index / frames).toFixed(0)} B/frame)`);
  await sameAsCli(a, "storage/opfs", file, filters);
  // The same filters with the summaries off (every frame dissected): same results.
  const off = await ctx.newPage();
  await off.addInitScript(() => localStorage.setItem("oxishark.preset", "all"));
  off.on("pageerror", (e) => fail("[storage] page error", String(e)));
  await off.goto(`${base}?summary=off`);
  await off.check("#keep");
  await openFile(off, file);
  await sameAsCli(off, "storage/summary-off", file, filters);
  await off.click("#forget");
  await until(async () => (await spools(a)).length === 1);
  await off.close();

  // 2. A second tab loads the page: it purges unfinished files, but a capture held open by tab A stays and works.
  await a.evaluate(async (dirName) => { // an interrupted copy nobody holds open, and a manifest without its spool
    const dir = await (await navigator.storage.getDirectory()).getDirectoryHandle(dirName);
    for (const name of ["capture-stale.spool", "capture-orphan.json"]) {
      const fh = await dir.getFileHandle(name, { create: true });
      const w = await fh.createWritable();
      await w.write(new Uint8Array(1000));
      await w.close();
    }
  }, SPOOL_DIR);
  if ((await opfsFiles(a)).length !== 4) fail("[storage] could not plant the stale files");
  const b = await newTab(ctx);
  await until(async () => (await opfsFiles(b)).length === 2);
  const left = await opfsFiles(b);
  if (left.length !== 2 || left.some((f) => /stale|orphan/.test(f.name))) fail("[storage] page load did not purge exactly the unfinished files", left);
  else console.log("[storage] page load removed the unfinished files and left the capture tab A holds open");
  await setFilter(a, "udp", cliMatches(file, "udp").length);
  await setFilter(a, "", frames);
  // The same file in tab B: A holds the stored copy (locked), so B keeps its own next to it.
  await openFile(b, file);
  if ((await spools(b)).length !== 2) fail("[storage] two tabs should hold two spool files", await opfsFiles(b));
  // Tab B can neither forget nor open the capture A holds open (the browser's lock on the file); its own copy it can.
  const aId = await a.$eval("#storage", (e) => e.dataset.storedId);
  const bId = await b.$eval("#storage", (e) => e.dataset.storedId);
  await b.click("#close");
  await until(async () => (await b.$$("#stored-list li")).length === 2);
  await b.click(`#stored-list li[data-id="${aId}"] .forget-stored`);
  await until(async () => /another tab/.test(await b.textContent("#status")));
  if (!/another tab/.test(await b.textContent("#status")) || (await spools(a)).length !== 2) fail("[storage] tab B did not refuse to forget a capture that tab A holds open", { status: await b.textContent("#status"), files: (await opfsFiles(b)).map((f) => f.name) });
  else console.log("[storage] another tab cannot forget a capture that is open here (the browser's file lock)");
  await b.evaluate(() => { document.getElementById("status").textContent = "restoring..."; });
  await b.click(`#stored-list li[data-id="${aId}"] .open-stored`);
  await b.waitForFunction(() => /frames (parsed|restored)|error/.test(document.getElementById("status").textContent), null, { timeout: 30000 });
  const lockMsg = await b.textContent("#status");
  if (!/error.*another tab/.test(lockMsg)) fail("[storage] opening a capture another tab holds did not explain the lock", lockMsg);
  else console.log(`[storage] opening a capture held by another tab: "${lockMsg}"`);
  await openStoredFirstBy(b, bId);
  await b.click("#forget"); // B's own copy
  if (!(await until(async () => (await spools(a)).length === 1))) fail("[storage] tab B's forget left its copy", await opfsFiles(a));
  if (!(await until(async () => (await manifests(a)).length === 1))) fail("[storage] the manifest of the forgotten copy stays", await opfsFiles(a));
  await b.close();

  // 3. Closing keeps the stored copy; it reopens from the list (also after a reload) without the file, same rows.
  await a.click("#close");
  await until(async () => (await a.$$("#stored-list li")).length === 1);
  if ((await spools(a)).length !== 1 || !/stays/.test(await a.textContent("#status"))) fail("[storage] close should keep the stored copy", await a.textContent("#status"));
  await a.reload();
  await a.waitForSelector("#stored-list .open-stored");
  await a.check("#keep");
  const t0 = Date.now();
  await openStoredFirst(a);
  await a.waitForFunction(() => Boolean(document.querySelector("#rows .r .c")?.textContent), null, { timeout: 10000 });
  const restoreMs = Date.now() - t0;
  const restoredStatus = await a.textContent("#status");
  if (!/restored from browser storage/.test(restoredStatus) || (await totalRows(a)) !== frames) fail("[storage] restoring did not give the capture back", restoredStatus);
  await sameAsCli(a, "storage/restored", file, [...filters, "tcp.stream == 1"]);
  await checkLegend(a, file, "storage/restored"); // the counts are taken while the stored stream is indexed again
  await checkTable(a, { name: "restored" }, tsv);
  console.log(`[storage] reopened from the stored copy after a reload without the file: ${restoredStatus} (${restoreMs} ms)`);
  // Picking the same file again replaces its stored copy: still one.
  await openFile(a, file);
  const replaced = await until(async () => ((await spools(a)).length === 1 && (await manifests(a)).length === 1) || null);
  if (!replaced) fail("[storage] opening the same file again should replace its stored copy", await opfsFiles(a));
  // Forget deletes the copy and resets the page.
  await a.click("#forget");
  const gone = await until(async () => (await opfsFiles(a)).length === 0);
  const filterOff = await a.$eval("#filter", (e) => e.disabled);
  const closedStatus = await a.textContent("#status");
  if (!gone || !filterOff || !/deleted/.test(closedStatus) || (await totalRows(a)) !== 0 || (await a.$$("#stored-list li")).length !== 0) fail("[storage] forget did not delete the copy and reset the page", { gone, filterOff, closedStatus });
  else console.log("[storage] forget deleted the stored copy and reset the table");
  // Not keeping: the box unticked leaves nothing behind; a built-in example is never kept.
  await a.uncheck("#keep");
  await openFile(a, file);
  const unkept = await storageInfo(a);
  if (unkept.stored || (await manifests(a)).length !== 0 || !/not kept/.test(unkept.text)) fail("[storage] a file opened with the box unticked was kept", unkept);
  await a.click("#close");
  if (!(await until(async () => (await opfsFiles(a)).length === 0))) fail("[storage] close left an unkept capture", await opfsFiles(a));
  await a.check("#keep");
  await a.click('button[data-example="small.pcap"]');
  await a.waitForFunction(() => /frames parsed|error/.test(document.getElementById("status").textContent), null, { timeout: 30000 });
  if ((await storageInfo(a)).stored || (await manifests(a)).length !== 0) fail("[storage] an example was kept");
  await a.click("#close");
  await until(async () => (await opfsFiles(a)).length === 0);
  await openFile(a, file); // the page works again after a close
  if ((await totalRows(a)) !== frames || (await spools(a)).length !== 1) fail("[storage] cannot reopen after close");
  await a.click("#forget");
  await until(async () => (await opfsFiles(a)).length === 0);

  // 3b. Quota: with too little free room the oldest stored captures that nobody has open are evicted.
  const copies = ["old-a.pcap", "old-b.pcap", "new-c.pcap"].map((n) => copyAs(file, n));
  for (const c of copies.slice(0, 2)) {
    await openFile(a, c);
    await a.click("#close");
    await until(async () => (await a.$$("#stored-list li")).length >= 1);
  }
  if ((await spools(a)).length !== 2) fail("[storage] expected two stored captures before the quota test", await opfsFiles(a));
  // The page of tab Q reports a quota that fits two copies, not three.
  const limited = `const q = ${Math.round(captured * 2.4)}; navigator.storage.estimate = async () => {
    const dir = await (await navigator.storage.getDirectory()).getDirectoryHandle("${SPOOL_DIR}", { create: true });
    let usage = 0;
    for await (const [, h] of dir.entries()) usage += (await h.getFile()).size;
    return { quota: q, usage };
  };`;
  await a.close();
  const q = await newTab(ctx, limited);
  await openFile(q, copies[2]);
  await until(async () => (await q.$$eval("#stored-list li span", (e) => e.some((x) => /new-c/.test(x.textContent)))));
  const names = (await q.$$eval("#stored-list li span", (e) => e.map((x) => x.textContent))).join("|");
  if ((await spools(q)).length !== 2 || /old-a/.test(names) || !/old-b/.test(names) || !/new-c/.test(names)) fail("[storage] the quota did not evict exactly the oldest capture", names);
  else console.log(`[storage] quota: the oldest stored capture was evicted to make room (${names.replace(/saved [^|]*/g, "").slice(0, 120)})`);
  await q.click("#close");
  for (const n of ["old-b", "new-c"]) await q.click(`#stored-list li:has-text("${n}") .forget-stored`);
  if (!(await until(async () => (await opfsFiles(q)).length === 0))) fail("[storage] could not forget the stored captures", await opfsFiles(q));
  // A write refused midway (the browser's real quota) evicts what nobody has open and retries once.
  await openFile(q, copies[0]);
  await q.click("#close");
  await q.close();
  const once = "let thrown = false; const w = FileSystemSyncAccessHandle.prototype.write; FileSystemSyncAccessHandle.prototype.write = function (...a) { if (!thrown) { thrown = true; throw new DOMException('quota', 'QuotaExceededError'); } return w.apply(this, a); };";
  const r = await newTab(ctx, once);
  await openFile(r, copies[1]);
  await until(async () => (await r.$$eval("#stored-list li span", (e) => e.some((x) => /old-b/.test(x.textContent)))));
  const rs = await storageInfo(r);
  const rNames = (await r.$$eval("#stored-list li span", (e) => e.map((x) => x.textContent))).join("|");
  if (rs.mode !== "opfs" || !rs.stored || /old-a/.test(rNames)) fail("[storage] a refused write did not evict and retry", { rs, rNames });
  else console.log("[storage] a write refused for quota evicted an unused stored capture and the retry kept the new one in OPFS");
  await r.click("#forget");
  await until(async () => (await opfsFiles(r)).length === 0);
  await ctx.close();

  // 4. Fallbacks to memory: no OPFS at all, and a quota failure while spooling. Same results, a clear message.
  const patches = {
    "no OPFS": "Object.defineProperty(StorageManager.prototype, 'getDirectory', { value: undefined });",
    "quota exceeded": "FileSystemSyncAccessHandle.prototype.write = function () { throw new DOMException('quota', 'QuotaExceededError'); };",
  };
  for (const [name, patch] of Object.entries(patches)) {
    const c = await browser.newContext({ viewport: { width: 1280, height: 700 } });
    const p = await newTab(c, patch);
    await openFile(p, file);
    const s = await storageInfo(p);
    if (s.mode !== "memory" || !/memory only/.test(s.text)) fail(`[storage/${name}] expected the memory fallback`, s);
    if ((await totalRows(p)) !== frames) fail(`[storage/${name}] frame count differs from the CLI`);
    if ((await opfsFiles(p)).length !== 0) fail(`[storage/${name}] left a file in OPFS`, await opfsFiles(p));
    await sameAsCli(p, `storage/${name}`, file, filters);
    await openFile(p, compressed(file));
    assert.equal((await storageInfo(p)).mode, "memory");
    await checkTable(p, { name: "gzip fallback" }, tsv);
    await p.click("#close");
    await openStoredFirst(p, "capture.gz");
    await checkTable(p, { name: "gzip IndexedDB" }, tsv);
    console.log(`[storage/${name}] fallback: ${s.text}`);
    await c.close();
  }

  // 5. The deployed copy: pages.yml stamps every asset URL (?v=<commit>); the stamped page must work.
  const stamped = mkdtempSync(join(tmpdir(), "oxishark-stamped-"));
  cpSync(join(root, "web"), stamped, { recursive: true });
  execFileSync("python3", [join(root, "tools/wasm/stamp.py"), stamped, "0123456789abcdef", "42"], { stdio: "ignore" });
  const srv = await serve(0, stamped);
  const c = await browser.newContext({ viewport: { width: 1280, height: 700 } });
  const urls = [];
  c.on("request", (r) => urls.push(r.url()));
  const p = await c.newPage();
  p.on("pageerror", (e) => fail("[stamped] page error", String(e)));
  await p.goto(`http://127.0.0.1:${srv.address().port}/`);
  // The build line: on the start page, under Help, and in the offline HTML of the same deploy.
  const buildLine = /^OxiShark \d+\.\d+\.\d+, build 42, commit 0123456789ab$/;
  const start = p.locator("#welcome .build");
  if (!await start.isVisible() || (await p.locator(".build").allTextContents()).some((t) => !buildLine.test(t)) ||
      !(await start.locator("a").getAttribute("href")).endsWith("/commit/0123456789abcdef") ||
      readFileSync(join(stamped, "pkg/oxishark.html"), "utf8").split(", build 42, commit ").length !== 3 ||
      !readFileSync(join(root, "web/pkg/oxishark.html"), "utf8").includes("Development build")) {
    fail("[stamped] wrong build line", await p.locator(".build").allTextContents());
  }
  await p.click('button[data-example="varied.pcap"]');
  await p.waitForFunction(() => /frames parsed|error/.test(document.getElementById("status").textContent), null, { timeout: 30000 });
  const guide = await browser.newPage();
  const docsBase = new URL("docs/", p.url());
  const policy = await p.locator("meta[http-equiv]").getAttribute("content");
  guide.on("request", req => {
    if (new URL(req.url()).origin !== docsBase.origin) fail("external documentation request", req.url());
  });
  guide.on("console", msg => { if (msg.type() === "error") fail("docs console error", msg.text()); });
  for (const file of readdirSync(join(stamped, "docs")).filter(name => name.endsWith(".html"))) {
    const response = await guide.goto(new URL(file, docsBase).href);
    if (!response.ok() || await guide.locator("meta[http-equiv]").getAttribute("content") !== policy ||
        !(await guide.locator("link[rel=stylesheet]").getAttribute("href")).endsWith("?v=0123456789ab")) {
      fail("invalid deployed documentation", file);
    }
  }
  await checkTopicSearch(browser, guide, docsBase);
  await guide.close();
  const stampedMode = (await storageInfo(p)).mode;
  // sw.js must keep its stable registration URL to discover new versions.
  const unstamped = urls.filter((u) => !u.endsWith("/sw.js") && /\.(js|css|wasm|pcap)(\?|$)/.test(u) && !u.includes("?v=0123456789ab"));
  if (stampedMode !== "opfs" || /error/.test(await p.textContent("#status")) || unstamped.length) fail("[stamped] stamped copy does not work", { stampedMode, unstamped });
  else console.log(`[stamped] stamped copy loads, spools to OPFS (${await p.textContent("#status")})`);
  await p.waitForSelector("#offline");
  await c.setOffline(true);
  await p.reload();
  await p.click("#first-example");
  await p.waitForFunction(() => /5 frames parsed/.test(document.getElementById("status").textContent));
  await c.close();
  srv.close();
}

// Exercise each worker-backed statistics tab while the request monitor is active.
async function checkPrivateStats(page, file) {
  const filter = "ip";
  for (const [tab, what] of [["conversations", "conv"], ["endpoints", "endpoints"]]) {
    const rows = await pageTable(page, tab, { type: "ip", filter });
    assert.ok(rows.length > 0, tab);
    assert.deepEqual(rows.map(words), cliTable(file, what, "ip", filter));
  }
  const protocols = await pageTable(page, "protocols", { filter });
  assert.ok(protocols.length > 0);
  assert.deepEqual(protocols, cliHierarchy(file, filter));
  const rows = await pageTable(page, "io", { interval: "1", filter });
  const expected = cliIo(file, "1", filter);
  assert.deepEqual(rows.map(words), expected.map(([a, b, n, size]) => [a, "<>", b, n, size]));
  await page.check('input[name="stats-metric"][value="bytes"]');
  await page.waitForSelector("#stats-chart svg rect.bar");
  await page.click("#tab-packets");
}

// Watch the whole context (including workers) and the local server. A blob:
// worker is an in-memory object, not a network request.
async function checkPrivacy(browser, server) {
  await checkReviewLimits();
  const base = `http://127.0.0.1:${server.address().port}/`;
  const file = join(root, "web/examples/small.pcap");
  const allowed = new Set(["", "index.html", "style.css", "pkg/app.js", "manifest.webmanifest", "icon.svg", "sw.js"]
    .map((path) => base + path));
  for (const standalone of [false, true]) {
    const context = await browser.newContext({ offline: standalone });
    // Exercise the copy path without touching the host clipboard. Catch CSP
    // blocks too, since a blocked request may never reach the HTTP server.
    await context.addInitScript(() => {
      window.blockedDirectives = [];
      window.copiedLengths = [];
      document.addEventListener("securitypolicyviolation", event => {
        window.blockedDirectives.push(event.effectiveDirective);
      });
      Object.defineProperty(navigator, "clipboard", {
        value: { writeText: async text => { window.copiedLengths.push(text.length); } },
      });
    });
    const requests = [];
    const record = (req) => requests.push(req.url);
    server.on("request", record);
    context.on("request", (r) => {
      if (r.url().startsWith("blob:")) return;
      if (r.method() !== "GET" || !allowed.has(r.url()) && r.url() !== standaloneURL) fail("unexpected resource", r.url());
      requests.push(r.url());
    });
    const page = await context.newPage();
    await page.addInitScript(() => localStorage.setItem("oxishark.preset", "all"));
    page.on("websocket", () => fail("unexpected WebSocket in privacy check"));
    page.on("pageerror", (err) => fail("privacy check page error", String(err)));
    page.on("console", (m) => { if (m.type() === "error") fail("privacy check console error", m.text()); });
    const standaloneURL = pathToFileURL(join(root, "web/pkg/oxishark.html")).href;
    await page.goto(standalone ? standaloneURL : base);
    for (const mode of standalone ? ["standalone"] : ["online", "offline"]) {
      if (mode === "offline") {
        await context.setOffline(true);
        // Chromium can check for an updated service worker shortly after
        // navigation, even with the page offline. Finish that startup check
        // before choosing the file. No URL is exempt once processing starts.
        const update = new Promise(resolve => {
          const finish = () => {
            clearTimeout(timer);
            server.off("request", onRequest);
            resolve();
          };
          const onRequest = req => {
            if (req.method === "GET" && req.url === "/sw.js" && req.headers["service-worker"] === "script") finish();
          };
          const timer = setTimeout(finish, 5000); // no update due
          server.on("request", onRequest);
        });
        const response = await page.reload();
        await update;
        if (!response.fromServiceWorker()) fail("offline reload missed the service worker");
      }
      await page.waitForSelector("#offline");
      const csp = await page.locator("meta[http-equiv]").getAttribute("content");
      for (const rule of ["default-src 'none'", "connect-src 'none'", "form-action 'none'", "frame-src 'none'"]) {
        if (!csp.split("; ").includes(rule)) fail("missing CSP directive", rule);
      }
      if (standalone && requests.some((url) => url !== standaloneURL)) fail("standalone loaded resources", requests);
      requests.length = 0;
      if (standalone) {
        for (const ext of ["pcap", "pcapng"]) {
          await openFile(page, join(root, "docs/samples/dns_basic." + ext));
          assert.equal(await totalRows(page), 3);
          await setFilter(page, "dns", 2, 30000, "1");
          const names = await page.locator("#rows .r").evaluateAll(rows =>
            rows.map(row => [...row.children].find(cell => cell.textContent.endsWith(".example"))?.textContent));
          assert.deepEqual(names, ["alpha.example", "beta.example"]);
          const rows = JSON.parse(await download(page, "json"));
          assert.deepEqual(rows.map(row => [row["frame.number"], row["dns.qry.name"]]),
            [["1", "alpha.example"], ["3", "beta.example"]]);
          await page.click("#close");
          await page.waitForFunction(() => document.getElementById("filter").disabled);
        }
        console.log("[standalone] verified the DNS quick start and JSON exports for pcap and pcapng");
      }
      await checkReviewEvidence(page, openFile, setFilter);
      await openFile(page, file);
      if ((await totalRows(page)) !== 5 || /error/.test(await page.textContent("#status"))) fail("cannot parse local file", mode);
      if (standalone && (await storageInfo(page)).mode !== "memory") fail("standalone used OPFS");
      await sameAsCli(page, mode, file, ["http.request.method == \"GET\"", "frame.number == 3"]);
      await checkExports(page, cli, file, tableTsv(file), setFilter);
      await checkPrivateStats(page, file);
      await checkShareReview(page, setFilter);
      // Exercise both save paths under the same request and CSP monitors.
      // The picker stub collects bytes in memory without opening a system dialog.
      await checkSave(page, { cli, file, tag: mode + "/download", total: 5, review: true, filters: ["", "frame.number >= 3"] });
      await checkSave(page, { cli, file, tag: mode + "/picker", total: 5, picker: "stub", filters: ["frame.number == 2"] });
      for (const codec of ["gzip", "zstd", "lz4"]) {
        await openFile(page, { ...compressed(file, codec), name: "no-extension" });
        await checkTable(page, { name: mode + " " + codec }, tableTsv(file));
      }
      await page.click("#close");
      await page.waitForFunction(() => document.getElementById("filter").disabled);
      await page.click("#first-example");
      await page.waitForFunction(() => /5 frames parsed/.test(document.getElementById("status").textContent));
      await setFilter(page, "frame.number == 2", 1, 10000, "2");
      await page.locator("#viewport").press("Enter");
      const field = page.getByRole("button", { name: "ip.src", exact: true });
      await field.locator("..").locator("code").click();
      await page.waitForSelector("#dump .marked");
      await page.locator('#dump [data-offset="6"]').first().click();
      assert.equal(await page.textContent("#fields .mapped button"), "eth.src");
      for (const choice of ["hex", "ascii", "both"]) {
        await page.click(`[data-copy="${choice}"]`);
      }
      await page.click("#hide-details");
      assert.deepEqual(await page.evaluate(() => window.copiedLengths.map(n => n > 0)), [true, true, true]);
      assert.deepEqual(await page.evaluate(() => window.blockedDirectives), []);
      if (requests.length) fail(`[${mode}] requests after load`, requests);
      else console.log(`[${mode}] opened, filtered, exported CSV and JSON, saved captures, checked statistics, inspected and copied bytes without network requests`);
    }
    server.off("request", record);
    await context.close();
  }
}

/** Saving without browser file storage (built in memory) and with too little of it. */
async function checkSaveFallbacks(browser, base) {
  const file = join(root, "corpus/synthetic/tcp_http.pcap");
  const frames = tableTsv(file).length - 1;
  const noOpfs = "navigator.storage.getDirectory = () => Promise.reject(new DOMException('refused', 'SecurityError'));";
  const lowQuota = "navigator.storage.estimate = async () => ({ quota: 100, usage: 0 });";
  for (const [tag, patch] of [["save/memory", noOpfs], ["save/low-storage", lowQuota]]) {
    const ctx = await browser.newContext({ viewport: { width: 1280, height: 700 } });
    const page = await ctx.newPage();
    await page.addInitScript(() => localStorage.setItem("oxishark.preset", "all"));
    await patchWorker(page, patch);
    page.on("pageerror", (e) => fail(`[${tag}] page error`, String(e)));
    await page.goto(base);
    await openCapture(page, file, 30000);
    try {
      if (tag === "save/memory") await checkSave(page, { cli, file, tag, picker: "none", formats: ["pcapng", "pcap"], filters: ["", "tcp"], total: frames });
      else await checkSaveStorage(page, tag);
    } catch (e) { fail(`[${tag}] ${e.message}`); }
    await ctx.close();
  }
}

const server = await serve(0);
// Some checks watch every request to the server: this one has no other pages.
const quiet = await serve(0);
const browser = await chromium.launch();
const base = `http://127.0.0.1:${server.address().port}/`;
try {
  /** Every check of one capture, in a page of its own. */
  const checkCase = async (c) => {
    const page = await browser.newPage({ viewport: { width: 1280, height: 700 }, deviceScaleFactor: 1 });
    await page.addInitScript(() => localStorage.setItem("oxishark.preset", "all"));
    const errors = [];
    page.on("pageerror", (e) => errors.push(String(e)));
    page.on("console", (m) => m.type() === "error" && errors.push(m.text()));
    const requests = [];
    page.on("request", (r) => requests.push(`${r.method()} ${r.url()}`));
    await page.goto(base);
    // iOS greys out files whose type an `accept` list does not cover (a .pcap in iCloud Drive): the format comes from the content.
    assert.equal(await page.getAttribute("#file", "accept"), null, "the file input must not restrict types with accept");
    if (examples && c === cases[0]) await checkExampleGroups(page, 2);
    if (c.button) {
      await page.click(c.button);
      await page.waitForFunction(captureReady, basename(c.file), { timeout: 30000 });
    } else await openCapture(page, c.file, 30000);
    const status = await page.textContent("#status");
    const tsv = tableTsv(c.file);
    await page.waitForFunction(() => Boolean(document.querySelector("#rows .r .c")?.textContent), null, { timeout: 10000 });
    const rows = await rendered(page);
    const want = tsv.slice(1, 1 + rows.length);
    const same = JSON.stringify(rows.map((r) => r.cells)) === JSON.stringify(want) && (await totalRows(page)) === tsv.length - 1;
    console.log(`[${c.name}] ${status}`);
    console.log(`[${c.name}] table rows drawn: ${rows.length}, total frames ${await totalRows(page)} (CLI ${tsv.length - 1}), equal to CLI: ${same}`);
    if (!same || errors.length || /error/.test(status)) { failed = true; console.log(errors); }
    if ((await storageInfo(page)).mode !== "opfs") fail(`[${c.name}] frames are not spooled to OPFS`, await storageInfo(page));
    if (c.shot) await page.screenshot({ path: c.shot });
    if (c.name === "small") {
      await checkColors(page);
      await page.waitForSelector("#rows .TCP");
    }
    if (examples) await checkDetails(page, cli, c.file, tsv, setFilter);
    if (c.name === "reassembly") await checkReassembly(page, c.file, setFilter, tsv.length - 1);
    if (c.name === "retransmission") await checkRetransmission(page, c.file, setFilter, tsv.length - 1);
    if (c.name === "nxdomain") await checkNxdomain(page, c.file, setFilter, tsv.length - 1);
    const exercise = examples ? getExercise(c.name) : null;
    if (exercise) {
      await checkFrames(page, c.file, setFilter, tsv.length - 1,
        Object.fromEntries(exercise.selections.map(({ filter, frames }) => [filter, frames])));
    }
    if (c.name === "arp") {
      // 4 resolutions in 2 request/reply pairs plus a unicast one; probes, announcement, gratuitous reply, 3 unanswered
      await checkFrames(page, c.file, setFilter, tsv.length - 1, {
        "arp.opcode == 1": [1, 3, 5, 7, 8, 9, 11, 12, 13],
        "arp.opcode == 2": [2, 4, 6, 10],
        "arp.src.proto_ipv4 == 0.0.0.0": [7, 8],
        'arp.dst.proto_ipv4 == 192.168.1.99': [11, 12, 13],
      });
    }
    if (c.name === "icmp") {
      await checkFrames(page, c.file, setFilter, tsv.length - 1, {
        "icmp.type == 0": [2, 4, 6],
        "icmp.type == 11": [7, 8, 9, 10, 11, 12, 13, 14, 15],
        "icmp.type == 3 && icmp.code == 3": [16, 17, 18],
        "icmp.type == 3 && icmp.code == 1": [19],
      });
    }
    if (c.name === "ndp") {
      await checkFrames(page, c.file, setFilter, tsv.length - 1, {
        "icmpv6.type == 133": [2],
        "icmpv6.type == 134": [3, 12],
        "icmpv6.type == 135": [1, 4, 5, 7, 9],
        "icmpv6.type == 136": [6, 8, 10, 11],
        "ipv6.src == ::": [1, 4],
      });
    }
    if (c.name === "dhcp") {
      await checkFrames(page, c.file, setFilter, tsv.length - 1, {
        "dhcp.type == 1": [1, 3, 5, 7, 9, 11],
        "dhcp.type == 2": [2, 4, 6, 8, 10],
        "dhcp.id == 0x3903f326": [1, 2, 3, 4],
        "dhcp.ip.your != 0.0.0.0": [2, 4, 6, 10],
      });
    }
    if (c.name === "fragments") {
      await checkFrames(page, c.file, setFilter, tsv.length - 1, {
        "ip.flags.mf == 1": [1, 2, 4, 5, 8, 9, 10, 11, 13, 14, 16],
        "ip.frag_offset > 0": [2, 3, 5, 6, 7, 9, 11, 12, 14, 15, 17],
        "ip.frag_offset == 0 && ip.flags.mf == 1": [1, 4, 8, 10, 13, 16],
        // The fragments are reassembled (ip.defragment): the datagram shows on the last fragment.
        udp: [3, 6, 9],
        icmp: [12, 15],
        "ip.fragment.count == 3": [3, 6, 9, 12, 15],
        "ip.fragment == 7": [9],
        "udp.length == 3008": [3, 6, 9],
      });
    }
    if (c.name === "portscan") {
      // twelve ports: 3 open (SYN/ACK), 5 closed (RST/ACK), 3 filtered (the SYN is sent twice)
      await checkFrames(page, c.file, setFilter, tsv.length - 1, {
        "tcp.flags.syn == 1 && tcp.flags.ack == 1": [4, 11, 18],
        "tcp.flags.reset == 1 && tcp.flags.ack == 1": [2, 7, 9, 14, 23],
        "tcp.analysis.retransmission": [16, 21, 25],
      });
    }
    if (c.name === "teardown") {
      await checkFrames(page, c.file, setFilter, tsv.length - 1, {
        "tcp.flags.fin == 1": [7, 9, 15, 21, 42, 44],
        "tcp.flags.reset == 1": [29, 31],
        "tcp.analysis.zero_window": [38],
        "tcp.analysis.window_update": [39],
        "tcp.analysis.flags": [37, 38, 39],
      });
    }
    if (c.name === "httppipe") {
      // 3 pipelined requests share frame 4; five responses end on frames 6, 8, 11, 16 (chunked) and 21
      await checkFrames(page, c.file, setFilter, tsv.length - 1, {
        "http.request.method": [4, 13, 20],
        "http.request": [4, 13, 20],
        "http.response == 1": [6, 8, 11, 16, 21],
        "http.response.code == 200": [6, 8, 11, 16],
        "http.response.code == 201": [21],
        // the response in frame 6 carries the URI of the request it answers, as in tshark 4.4 and later
        'http.request.uri contains "/static/"': [4, 6],
      });
    }
    if (c.name === "tls") {
      // frames 4 and 21 are the two ClientHellos, 6 and 23 the ServerHellos (TLS 1.2 first, then TLS 1.3)
      await checkFrames(page, c.file, setFilter, tsv.length - 1, {
        "tls.handshake.type == 1": [4, 21],
        "tls.handshake.type == 2": [6, 23],
        'tls.handshake.extensions_server_name == "www.example.org"': [21],
        "tls.record.content_type == 23": [10, 11],
        "tls.record.content_type == 21": [12, 14],
      });
    }
    if (c.name === "vlan") {
      await checkFrames(page, c.file, setFilter, tsv.length - 1, {
        "eth.type == 0x8100": [1, 2, 3, 4, 5, 6, 11],
        "eth.type == 0x88a8": [8, 9, 10],
        "icmp.type == 8": [3, 7, 8, 10, 11],
        "udp": [5, 6],
      });
    }
    await checkTable(page, c, tsv);
    await checkFilters(page, c, tsv);
    await checkLegend(page, c.file, c.name);
    await checkContrast(page, c.name);
    await checkScheme(page, c.name);
    await checkRules(page, c.file, c.name, c.name === "small" ? "all" : "summary");
    await checkColumns(page, c.file, c.name);
    if (c.name === "varied") await checkExports(page, cli, c.file, tsv, setFilter);
    if (c.name === "varied") {
      const frames = tsv.length - 1;
      await checkSave(page, { cli, file: c.file, tag: "save/download", picker: "none", total: frames });
      await checkSave(page, { cli, file: c.file, tag: "save/picker", picker: "stub", formats: ["pcapng", "pcap"], filters: ["", "tcp"], total: frames });
      await setFilter(page, "", frames);
      await checkSaveCancel(page, "save");
    }
    if (c.name === "small") await checkCompletion(page, tsv, expr => cliMatches(c.file, expr));
    if (c.name === "varied") await checkBig(page, c.file, 40);
    if (errors.length) fail(`[${c.name}] page errors`, errors);
    const foreign = requests.filter((r) => !r.startsWith("GET http://127.0.0.1") && !r.startsWith("GET blob:"));
    if (foreign.length) fail("unexpected requests:", foreign);
    if (requests.some((r) => /\.(pcap|wasm)($|\?)/.test(r))) fail("example or Wasm fetched separately");
    await page.close();
  };
  // (not with a picked capture too: the file is the same)
  const storage = () => checkStorage(browser, base, join(root, "web/examples/varied.pcap"));
  // The longest first: the storage and the last two examples.
  // An error ends the run; the first FAIL names its capture, the later ones only lost their browser.
  const captures = [...cases].reverse().map((c) => () => checkCase(c).catch((e) => {
    fail(`[${c.name}] ${e.message.split("\n")[0]}`);
    throw e;
  }));
  await together(examples ? [
    storage,
    ...captures,
    () => checkColumnProfile(browser, root),
    () => checkWorkspace(browser, quiet, root, shotDir),
    () => checkInputRouting(browser, base, root),
    () => checkTaskGuides(browser, base, root),
    () => checkSummary(browser, base),
    () => checkRowLabels(browser, base, root),
    () => checkExercises(browser, base, root),
    () => checkScope(browser, base),
    () => checkMobile(browser, base),
  ] : [
    ...captures,
    () => checkPrivacy(browser, quiet),
    () => checkSaveFallbacks(browser, base),
  ]);
  if (examples) await checkOverview(browser, base, root);
  if (!examples) checkLegendFilters();
} finally {
  await browser.close();
  server.close();
  quiet.close();
}
process.exit(failed ? 1 : 0);
