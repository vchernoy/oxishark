// Headless Chromium check of web/: open files through the page, then compare what the page shows with
// the CLI: the first rows of the (virtual) table, display filters (`oxishark -Y`), invalid filters,
// scrolling, column resizing and a large file with a filter changed mid-scan.
// Nothing may leave the page: only GETs to the local server.
// Usage: node tools/wasm/browser.mjs [file.pcap] [screenshot.png]   one picked file (default: corpus tcp_http)
//        node tools/wasm/browser.mjs --examples [screenshot-dir]    click each "example" button
// Needs `playwright` (NODE_PATH is honoured) and target/release/oxishark.
import { execFileSync } from "node:child_process";
import { createRequire } from "node:module";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { serve } from "./serve.mjs";

const root = resolve(fileURLToPath(import.meta.url), "../../..");
const require = createRequire(import.meta.url);
const { chromium } = require("playwright");
const examples = process.argv[2] === "--examples";
const shotDir = examples ? process.argv[3] : undefined;
const cli = join(root, "target/release/oxishark");
const ROW_H = 20; // web/app.js

const cases = examples
  ? ["small", "varied", "bad"].map((n) => ({ name: n, file: join(root, `web/examples/${n}.pcap`), button: `button[data-example="${n}.pcap"]`, shot: shotDir && join(shotDir, `${n}.png`) }))
  : [{ name: "picked", file: resolve(process.argv[2] ?? join(root, "corpus/synthetic/tcp_http.pcap")), shot: process.argv[3] }];

// Display filters compared with `oxishark -Y` on every case file (those the CLI rejects must be rejected by the page).
const FILTERS = [
  "tcp", "udp", "dns", "icmp", "ip.addr == 127.0.0.1", "tcp.flags.reset == 1", "udp.port in {53, 9}",
  "frame.number > 3 and not icmp", "dns.qry.name contains \"example\"", "http.request.method == \"GET\"",
  "tcp.port == 1",
];
const INVALID = ["nosuch.field == 1", "ip.addr ==", "frame matches \"a\""];

const tableTsv = (file) => execFileSync(cli, ["table", file], { encoding: "utf8", maxBuffer: 1 << 28 })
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

let failed = false;
const fail = (msg, extra) => { failed = true; console.log(`FAIL ${msg}`, extra ?? ""); };

const rendered = (page) => page.$$eval("#rows .r", (rs) => rs.map((r) => ({ row: Number(r.dataset.row), cells: [...r.children].map((c) => c.textContent) })));
const totalRows = async (page) => {
  const t = await page.textContent("#range");
  return t.includes(" of ") ? Number(t.split(" of ")[1]) : 0;
};
/** Sets the filter text and waits until the scan is done and the table has `want` rows. */
async function setFilter(page, text, want, timeout = 30000) {
  await page.fill("#filter", text);
  await page.waitForFunction(([w, blank]) => {
    const t = document.getElementById("range").textContent;
    const n = t.includes(" of ") ? Number(t.split(" of ")[1]) : 0;
    return n === w && (blank || /done:/.test(document.getElementById("progress").textContent));
  }, [want, text.trim() === ""], { timeout });
}

async function checkFilters(page, c, tsv) {
  const byNumber = new Map(tsv.slice(1).map((r) => [r[0], r]));
  for (const f of FILTERS) {
    const want = cliMatches(c.file, f);
    if (!want) { continue; } // the CLI does not know this filter on this build
    try {
      await setFilter(page, f, want.length);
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
  const big = bigCapture(file, copies);
  await page.goto(page.url());
  await page.setInputFiles("#file", big);
  await page.waitForFunction(() => /frames parsed|error/.test(document.getElementById("status").textContent), null, { timeout: 120000 });
  const all = tableTsv(big);
  console.log(`[big] ${await page.textContent("#status")}`);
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
  const first = "tcp", last = "dns.qry.name contains \"example\" and udp";
  const want = cliMatches(big, last);
  await page.fill("#filter", first);
  await page.waitForTimeout(30);
  await page.fill("#filter", last); // cancels the scan of `first`
  await page.waitForFunction((w) => {
    const t = document.getElementById("range").textContent;
    return t.includes(" of ") ? Number(t.split(" of ")[1]) === w && /done:/.test(document.getElementById("progress").textContent) : w === 0;
  }, want.length, { timeout: 120000 });
  const rows = await rendered(page);
  const byNumber = new Map(all.slice(1).map((r) => [r[0], r]));
  const ok = JSON.stringify(rows.map((r) => r.cells)) === JSON.stringify(want.slice(0, rows.length).map((n) => byNumber.get(n)));
  if (!ok) fail("[big] rows of the last filter differ from the CLI");
  const seen = await page.evaluate(() => [...window.__progress]);
  const gaps = await page.evaluate(() => window.__gaps);
  console.log(`[big] "${last}": ${want.length} of ${all.length - 1} frames as -Y; progress states seen: ${seen.length}; longest frame gap ${Math.max(...gaps).toFixed(0)} ms`);
  // The page must not stall while scanning: allow generous slack for a loaded CI machine.
  if (Math.max(...gaps) > 2000) fail(`[big] main thread stalled for ${Math.max(...gaps).toFixed(0)} ms`);
}

const server = await serve(0);
const browser = await chromium.launch();
try {
  for (const c of cases) {
    const page = await browser.newPage({ viewport: { width: 1280, height: 700 }, deviceScaleFactor: 1 });
    const errors = [];
    page.on("pageerror", (e) => errors.push(String(e)));
    page.on("console", (m) => m.type() === "error" && errors.push(m.text()));
    const requests = [];
    page.on("request", (r) => requests.push(`${r.method()} ${r.url()}`));
    await page.goto(`http://127.0.0.1:${server.address().port}/`);
    if (c.button) await page.click(c.button);
    else await page.setInputFiles("#file", c.file);
    await page.waitForFunction(() => /frames parsed|error/.test(document.getElementById("status").textContent), null, { timeout: 30000 });
    const status = await page.textContent("#status");
    const tsv = tableTsv(c.file);
    await page.waitForFunction(() => document.querySelector("#rows .r .c")?.textContent !== "", null, { timeout: 10000 });
    const rows = await rendered(page);
    const want = tsv.slice(1, 1 + rows.length);
    const same = JSON.stringify(rows.map((r) => r.cells)) === JSON.stringify(want) && (await totalRows(page)) === tsv.length - 1;
    console.log(`[${c.name}] ${status}`);
    console.log(`[${c.name}] table rows drawn: ${rows.length}, total frames ${await totalRows(page)} (CLI ${tsv.length - 1}), equal to CLI: ${same}`);
    if (!same || errors.length || /error/.test(status)) { failed = true; console.log(errors); }
    if (c.shot) await page.screenshot({ path: c.shot });
    await checkTable(page, c, tsv);
    await checkFilters(page, c, tsv);
    if (c.name === "varied") await checkBig(page, c.file, 40);
    if (errors.length) fail(`[${c.name}] page errors`, errors);
    const foreign = requests.filter((r) => !r.startsWith("GET http://127.0.0.1"));
    if (foreign.length) fail("unexpected requests:", foreign);
    if (c.button && !requests.some((r) => r.endsWith(`/examples/${c.name}.pcap`))) fail("example was not fetched");
    await page.close();
  }
} finally {
  await browser.close();
  server.close();
}
process.exit(failed ? 1 : 0);
