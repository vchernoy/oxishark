// Measures the web page on one capture in headless Chromium: time to the first rows, whole-file
// open time, time of a few filter scans, peak memory of the browser's processes, OPFS and index sizes.
// Usage: node tools/wasm/measure.mjs file.pcap [--memory] [--reopen] [--no-summary]   (--no-summary: dissect every frame for every filter; --memory: block OPFS, measure the in-memory path;
//        --reopen: after the measurements close the capture, reload the page and reopen the stored copy without the file)
// Needs `playwright` (NODE_PATH is honoured). Generate captures with tools/bench/gen.py.
import { createRequire } from "node:module";
import { mkdtempSync, readFileSync, readdirSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { patchWorker } from "./patch-worker.mjs";
import { serve } from "./serve.mjs";

const { chromium } = createRequire(import.meta.url)("playwright");
const file = resolve(process.argv[2]);
const memoryOnly = process.argv.includes("--memory");
const query = process.argv.includes("--no-summary") ? "?summary=off" : "";
const FILTERS = ["tcp.port == 443", "udp and ip.addr == 10.1.2.0/24", "dns", "tcp.flags.syn == 1 and ip.src == 10.1.2.3", "tcp.len > 0 and dns.qry.name contains \"example\""];

/** Resident set size in bytes of the process `pid` and all its descendants (Linux). */
function treeRss(pid) {
  const kids = new Map();
  for (const d of readdirSync("/proc").filter((x) => /^\d+$/.test(x))) {
    try {
      const stat = readFileSync(`/proc/${d}/stat`, "utf8");
      const ppid = Number(stat.slice(stat.lastIndexOf(")") + 2).split(" ")[1]);
      (kids.get(ppid) ?? kids.set(ppid, []).get(ppid)).push(Number(d));
    } catch { /* process gone */ }
  }
  let sum = 0;
  const walk = (p) => {
    try { sum += Number(readFileSync(`/proc/${p}/statm`, "utf8").split(" ")[1]) * 4096; } catch { /* gone */ }
    (kids.get(p) ?? []).forEach(walk);
  };
  walk(pid);
  return sum;
}

const server = await serve(0);
// A persistent profile: the default (incognito-like) context caps OPFS writes at about 1 GiB, as a private window does.
const profile = mkdtempSync(join(tmpdir(), "oxishark-profile-"));
const ctx = await chromium.launchPersistentContext(profile, { viewport: { width: 1280, height: 700 } });
const page = await ctx.newPage();
if (memoryOnly) await patchWorker(page, "Object.defineProperty(StorageManager.prototype, 'getDirectory', { value: undefined });");
const errors = [];
page.on("pageerror", (e) => errors.push(String(e)));
await page.goto(`http://127.0.0.1:${server.address().port}/${query}`);
// playwright does not expose the browser's pid: it is the child of this process that is chrome.
const pid = readdirSync("/proc").filter((x) => /^\d+$/.test(x)).map(Number).find((p) => {
  try {
    const stat = readFileSync(`/proc/${p}/stat`, "utf8");
    return Number(stat.slice(stat.lastIndexOf(")") + 2).split(" ")[1]) === process.pid && /chrom/.test(readFileSync(`/proc/${p}/cmdline`, "utf8"));
  } catch { return false; }
});
if (!pid) throw new Error("cannot find the browser process");
let peak = 0;
const sampler = setInterval(() => { peak = Math.max(peak, treeRss(pid)); }, 150);
const gib = (n) => (n / 2 ** 30).toFixed(2);

const t0 = Date.now();
if (process.argv.includes("--reopen") && !memoryOnly) await page.check("#keep");
await page.setInputFiles("#file", file);
await page.waitForFunction(() => /frames parsed|error/.test(document.getElementById("status").textContent), null, { timeout: 900000 });
const openMs = Date.now() - t0;
await page.waitForFunction(() => document.querySelector("#rows .r .c")?.textContent !== "", null, { timeout: 60000 });
const firstRowsMs = Date.now() - t0;
const status = await page.textContent("#status");
await page.evaluate(async () => { const e = await navigator.storage.estimate(); document.title = JSON.stringify(e); });
console.log(`storage estimate: ${await page.title()}`);
const storage = await page.$eval("#storage", (e) => ({ mode: e.dataset.mode, index: Number(e.dataset.indexBytes), summary: Number(e.dataset.summaryBytes) }));
const frames = Number(status.split(" ")[0]);
console.log(`storage: ${await page.textContent("#storage")}`);
console.log(`file ${gib(statSync(file).size)} GiB, ${status}`);
console.log(`mode ${storage.mode}; time to first rows ${firstRowsMs} ms (open ${openMs} ms); index in Wasm ${(storage.index / 2 ** 20).toFixed(0)} MiB (${(storage.index / frames).toFixed(1)} B/frame, of which summaries ${(storage.summary / frames).toFixed(1)} B/frame)`);
const spool = await page.evaluate(async () => {
  try {
    const dir = await (await navigator.storage.getDirectory()).getDirectoryHandle("oxishark-spool");
    let n = 0;
    for await (const [, h] of dir.entries()) n += (await h.getFile()).size;
    return n;
  } catch { return 0; }
});
console.log(`OPFS spool ${gib(spool)} GiB; browser processes now ${gib(treeRss(pid))} GiB`);

// Rows at the end of the table (random access into the spool).
const t1 = Date.now();
await page.$eval("#viewport", (e) => { e.scrollTop = e.scrollHeight; });
await page.waitForFunction((n) => [...document.querySelectorAll("#rows .r")].some((r) => r.dataset.row === String(n - 1) && r.firstChild.textContent !== ""), frames, { timeout: 60000 });
console.log(`rows at the end of the table: ${Date.now() - t1} ms`);
await page.$eval("#viewport", (e) => { e.scrollTop = 0; });

for (const f of FILTERS) {
  const t = Date.now();
  await page.fill("#filter", f);
  await page.waitForFunction(() => /done:/.test(document.getElementById("progress").textContent), null, { timeout: 900000 });
  console.log(`filter "${f}": ${(await page.textContent("#progress")).replace(/^done: /, "")}; wall ${Date.now() - t} ms`);
  await page.fill("#filter", "");
}
if (process.argv.includes("--reopen") && !memoryOnly) {
  await page.click("#close");
  await page.goto(`http://127.0.0.1:${server.address().port}/${query}`);
  await page.waitForSelector("#stored-list .open-stored");
  const t2 = Date.now();
  await page.click("#stored-list .open-stored");
  await page.waitForFunction(() => /frames restored|error/.test(document.getElementById("status").textContent), null, { timeout: 900000 });
  await page.waitForFunction(() => document.querySelector("#rows .r .c")?.textContent !== "", null, { timeout: 60000 });
  console.log(`reopened from the stored copy: ${await page.textContent("#status")}; wall ${Date.now() - t2} ms; index ${(Number(await page.$eval("#storage", (e) => e.dataset.indexBytes)) / 2 ** 20).toFixed(0)} MiB`);
  await page.fill("#filter", FILTERS[0]);
  await page.waitForFunction(() => /done:/.test(document.getElementById("progress").textContent), null, { timeout: 900000 });
  console.log(`filter "${FILTERS[0]}" after reopening: ${(await page.textContent("#progress")).replace(/^done: /, "")}`);
}
clearInterval(sampler);
peak = Math.max(peak, treeRss(pid));
console.log(`peak resident memory of all browser processes: ${gib(peak)} GiB`);
if (errors.length) console.log("page errors:", errors);
await ctx.close();
server.close();
rmSync(profile, { recursive: true, force: true });
process.exit(errors.length ? 1 : 0);
