import { checkInputRouting } from "./input-routing.mjs";
// Headless WebKit check of "keep for next visit" (issue #120): pick a capture, keep it, reload, reopen it
// from the "reopen" offer and from the stored list, and compare what the page shows with `oxishark table`.
// Runs in three browser contexts, because WebKit differs from Chromium here:
//   - an ephemeral context: WebKit may refuse the Origin Private File System there (like Safari's private
//     tabs), so the capture must then be kept in IndexedDB;
//   - a persistent context: OPFS works and is used;
//   - an ephemeral context whose IndexedDB is broken too: the UI must say that nothing was kept.
// Usage: node tools/wasm/webkit.mjs [file.pcap]     (needs `playwright` with the webkit browser, and target/release/oxishark)
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createRequire } from "node:module";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { lz4 } from "./lz4.mjs";
import { fileURLToPath, pathToFileURL } from "node:url";
import { serve } from "./serve.mjs";
import { checkMobile } from "./mobile.mjs";
import { checkScope } from "./export.mjs";
import { checkSave } from "./save.mjs";
import { checkContrast, checkLegend } from "./legend.mjs";
import { checkScheme } from "./scheme.mjs";
import { checkExercises } from "./exercise-ui.mjs";
import "./overview-check.mjs";
import "./overview-wasm-check.mjs";
import { checkOverview } from "./overview-ui.mjs";
import { checkColumns, checkSummary } from "./columns.mjs";
import { checkColumnProfile } from "./column-profile.mjs";
import { checkRowLabels } from "./row-labels.mjs";
import { checkRules } from "./rules.mjs";
import { together } from "./together.mjs";

const root = resolve(fileURLToPath(import.meta.url), "../../..");
const { webkit } = createRequire(import.meta.url)("playwright");
const cli = join(root, "target/release/oxishark");
const file = resolve(process.argv[2] ?? join(root, "web/examples/varied.pcap"));
const fileName = file.split("/").pop();
const tsv = execFileSync(cli, ["table", file, "-o", "ip.defragment:TRUE"], { encoding: "utf8", maxBuffer: 1 << 28 }).split("\n").filter(Boolean).map((l) => l.split("\t"));
const frames = tsv.length - 1;

let failed = false;
const fail = (msg, extra) => { failed = true; console.log(`FAIL ${msg}`, extra ?? ""); };

const DONE = () => /frames (parsed|restored)|error/.test(document.getElementById("status").textContent);
const total = async (page) => {
  const t = await page.textContent("#range");
  return t.includes(" of ") ? Number(t.split(" of ")[1]) : 0;
};
const info = (page) => page.$eval("#storage", (e) => ({ mode: e.dataset.mode, stored: e.dataset.stored === "true", text: e.textContent }));

/** The drawn rows equal the first rows of `oxishark table`, so does the last row, and a filter agrees with `-Y`. */
async function sameTable(page, tag) {
  await page.waitForFunction(() => document.querySelectorAll("#rows .r").length > 0 && [...document.querySelectorAll("#rows .r")].every((r) => r.firstChild.textContent !== ""), null, { timeout: 15000 });
  const rows = await page.$$eval("#rows .r", (rs) => rs.map((r) => [...r.children].map((c) => c.textContent)));
  const n = await total(page);
  if (n !== frames || JSON.stringify(rows) !== JSON.stringify(tsv.slice(1, 1 + rows.length))) fail(`[${tag}] table differs from the CLI (${n} frames, CLI ${frames})`, rows.findIndex((r, i) => JSON.stringify(r) !== JSON.stringify(tsv[1 + i])) + ": " + JSON.stringify(rows.find((r, i) => JSON.stringify(r) !== JSON.stringify(tsv[1 + i]))));
  await page.$eval("#viewport", (e) => { e.scrollTop = e.scrollHeight; });
  await page.waitForFunction((k) => [...document.querySelectorAll("#rows .r")].some((r) => r.dataset.row === String(k - 1) && r.firstChild.textContent !== ""), frames, { timeout: 15000 });
  const last = await page.$$eval("#rows .r", (rs) => rs.map((r) => [Number(r.dataset.row), [...r.children].map((c) => c.textContent)]));
  const lastRow = last.find(([i]) => i === frames - 1);
  if (JSON.stringify(lastRow?.[1]) !== JSON.stringify(tsv[frames])) fail(`[${tag}] last row differs from the CLI`, lastRow);
  const want = execFileSync(cli, ["-r", file, "-T", "fields", "-e", "frame.number", "-Y", "tcp"], { encoding: "utf8", maxBuffer: 1 << 28 }).split("\n").filter(Boolean);
  await page.fill("#filter", "tcp");
  await page.waitForFunction((w) => /done:/.test(document.getElementById("progress").textContent) && Number(document.getElementById("range").textContent.split(" of ")[1]) === w, want.length, { timeout: 30000 });
  await page.fill("#filter", "");
  await page.waitForFunction((w) => Number(document.getElementById("range").textContent.split(" of ")[1]) === w, frames, { timeout: 30000 });
  await page.$eval("#viewport", (e) => { e.scrollTop = 0; });
  // The clickable legend (#231): tap, untap, `||`, typed text and counts as the CLI.
  try { await checkLegend(page, file, tag); } catch (e) { fail(`[${tag}] legend: ${e.message}`); }
  try { await checkContrast(page, tag); } catch (e) { fail(`[${tag}] contrast: ${e.message}`); }
  try { await checkScheme(page, tag); } catch (e) { fail(`[${tag}] scheme: ${e.message}`); }
  // User coloring rules (#233), once: they reload the page.
  if (tag.endsWith("/picked")) { try { await checkRules(page, file, tag); } catch (e) { fail(`[${tag}] rules: ${e.stack ?? e.message}`); } }
  if (tag.endsWith("/picked")) { try { await checkColumns(page, file, tag); } catch (e) { fail(`[${tag}] columns: ${e.stack ?? e.message}`); } }
}

async function newTab(ctx, base) {
  const page = await ctx.newPage();
  await page.addInitScript(() => localStorage.setItem("oxishark.preset", "all"));
  page.on("pageerror", (e) => fail("page error", String(e)));
  await page.goto(base);
  return page;
}

/** Pick, keep, reload, reopen both ways, forget. `expectMode` is the storage mode this context should end up in (or null). */
async function keepFlow(ctx, base, tag, expectMode) {
  const page = await newTab(ctx, base);
  assert.equal(await page.isChecked("#keep"), false);
  await page.check("#keep");
  await page.setInputFiles("#file", file);
  await page.waitForFunction(DONE, null, { timeout: 60000 });
  const st = await info(page);
  const status = await page.textContent("#status");
  console.log(`[${tag}] picked: mode ${st.mode}, kept ${st.stored}; ${status}`);
  if (/error/.test(status) || !st.stored || !/kept for your next visit/.test(status)) fail(`[${tag}] the capture was not kept`, { st, status });
  if (expectMode && st.mode !== expectMode) fail(`[${tag}] expected mode ${expectMode}`, st);
  await sameTable(page, `${tag}/picked`);

  // Reload: nothing is open, the page offers the kept capture, and the stored list shows it.
  await page.reload();
  await page.waitForSelector("#reopen:not([hidden]) #reopen-last", { timeout: 15000 });
  const items = await page.$$eval("#stored-list li", (l) => l.map((e) => e.textContent));
  if (items.length !== 1 || !items[0].includes(fileName) || (await page.$eval("#stored", (e) => e.hidden))) fail(`[${tag}] stored list after reload`, items);
  await page.click("#reopen-last");
  await page.waitForFunction(DONE, null, { timeout: 60000 });
  const restored = await page.textContent("#status");
  if (!/restored from browser storage/.test(restored)) fail(`[${tag}] reopen did not restore the capture`, restored);
  await sameTable(page, `${tag}/reopened`);
  console.log(`[${tag}] after reload: listed, reopened from the offer: ${restored}`);

  // The list entry's own "open" works too (after another reload); forget deletes the copy.
  await page.reload();
  await page.waitForSelector("#stored-list .open-stored");
  await page.click("#stored-list .open-stored");
  await page.waitForFunction(DONE, null, { timeout: 60000 });
  await sameTable(page, `${tag}/list-open`);
  await page.click("#forget");
  await page.waitForFunction(() => /deleted/.test(document.getElementById("status").textContent), null, { timeout: 15000 });
  await page.reload();
  await page.waitForTimeout(500);
  if ((await page.$$("#stored-list li")).length !== 0 || !(await page.$eval("#reopen", (e) => e.hidden))) fail(`[${tag}] forget left a stored copy`);
  else console.log(`[${tag}] forget removed the kept capture`);
  await page.close();
}

/** With every kind of storage broken the page must say that the capture is not kept. */
async function visibleFailure(ctx, base) {
  const page = await ctx.newPage();
  await page.addInitScript(() => localStorage.setItem("oxishark.preset", "all"));
  page.on("pageerror", (e) => fail("page error", String(e)));
  // The worker is a blob: URL made by the page; prefix its source (see patch-worker.mjs).
  const patch = "IDBFactory.prototype.open = () => { throw new DOMException('disk is full', 'QuotaExceededError'); };\n" +
    "navigator.storage.getDirectory = () => Promise.reject(new DOMException('refused', 'SecurityError'));";
  await page.addInitScript((source) => {
    const create = URL.createObjectURL;
    URL.createObjectURL = (blob) => create.call(URL, blob.type === "text/javascript"
      ? new Blob([source, "\n", blob], { type: blob.type }) : blob);
  }, patch);
  await page.goto(base);
  assert.equal(await page.isChecked("#keep"), false);
  await page.check("#keep");
  await page.setInputFiles("#file", file);
  await page.waitForFunction(DONE, null, { timeout: 60000 });
  const status = await page.textContent("#status");
  const isErr = await page.$eval("#status", (e) => e.classList.contains("err"));
  const st = await info(page);
  if (st.stored || !/NOT kept for your next visit/.test(status) || !isErr) fail("[visible-failure] a capture that could not be kept is not reported", { st, status, isErr });
  else console.log(`[visible-failure] ${status}`);
  await sameTable(page, "visible-failure");
  await page.close();
}

/**
 * Save as a capture (issue #226): WebKit has no showSaveFilePicker, so the file is a download of an
 * object URL made from the temporary OPFS file (or from memory where WebKit refuses OPFS), and its bytes
 * equal `oxishark -w`.
 */
async function saveFlow(ctx, base, tag) {
  const page = await newTab(ctx, base);
  await page.setInputFiles("#file", file);
  await page.waitForFunction(DONE, null, { timeout: 60000 });
  const hasPicker = await page.evaluate(() => typeof window.showSaveFilePicker === "function");
  try {
    await checkSave(page, { cli, file, tag, picker: "native", formats: ["pcapng", "pcap"], filters: ["", "tcp", "frame.number == 0"], total: frames });
  } catch (e) { fail(`[${tag}] save`, e.message); }
  console.log(`[${tag}] save checked (showSaveFilePicker ${hasPicker ? "present" : "absent"}, storage mode ${(await info(page)).mode})`);
  await page.close();
}

const server = await serve(0);
const base = `http://127.0.0.1:${server.address().port}/`;
const browser = await webkit.launch();

async function standalone() {
  const context = await browser.newContext({ offline: true });
  const page = await context.newPage();
  const requests = [];
  page.on("request", request => {
    if (/^https?:/.test(request.url())) requests.push(request.url());
  });
  try {
    const url = pathToFileURL(join(root, "web/pkg/oxishark.html")).href;
    const data = readFileSync(join(root, "web/examples/varied.pcap"));
    for (const buffer of [data, lz4(data)]) {
      await page.goto(url);
      await page.setInputFiles("#file", { name: "local", mimeType: "application/octet-stream", buffer });
      await page.waitForFunction(DONE);
      assert.match(await page.textContent("#status"), /531 frames parsed/);
      await page.fill("#filter", "dns");
      await page.waitForFunction(() => document.querySelector("#range").textContent.endsWith("of 56"));
    }
    await page.goto(url);
    await page.click("#first-example");
    await page.waitForFunction(DONE);
    assert.match(await page.textContent("#status"), /5 frames parsed/);
    assert.deepEqual(requests, []);
    console.log("[webkit] standalone: plain, LZ4 and built-in example offline");
  } finally { await context.close(); }
}
const profile = mkdtempSync(join(tmpdir(), "oxishark-webkit-"));
try {
  const probe = await browser.newContext(); // does this WebKit give an ephemeral context OPFS at all?
  const pp = await probe.newPage();
  await pp.goto(base);
  const opfs = await pp.evaluate(() => navigator.storage.getDirectory().then(() => true, () => false));
  await probe.close();
  console.log(`[webkit] OPFS in an ephemeral context: ${opfs ? "available" : "refused (the IndexedDB fallback is exercised)"}`);
  await together([
    async () => {
      const eph = await browser.newContext({ viewport: { width: 1280, height: 700 } });
      await keepFlow(eph, base, "ephemeral", opfs ? "opfs" : "memory");
      await saveFlow(eph, base, "ephemeral/save");
      await eph.close();
    },
    async () => {
      const persistent = await webkit.launchPersistentContext(profile, { viewport: { width: 1280, height: 700 } });
      await keepFlow(persistent, base, "persistent", null);
      await saveFlow(persistent, base, "persistent/save");
      await persistent.close();
    },
    async () => {
      const broken = await browser.newContext({ viewport: { width: 1280, height: 700 } });
      await visibleFailure(broken, base);
      await broken.close();
    },
    () => checkSummary(browser, base),
    () => checkColumnProfile(browser, root),
    () => checkRowLabels(browser, base, root),
    () => checkExercises(browser, base, root),
    () => checkScope(browser, base),
    () => checkMobile(browser, base),
    () => checkInputRouting(browser, base, root),
    standalone,
  ]);
  await checkOverview(browser, base, root);
} finally {
  await browser.close();
  server.close();
}
process.exit(failed ? 1 : 0);
