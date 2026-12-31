import { chromium, webkit } from "playwright";
import { createServer } from "node:http";
import { createHash } from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import assert from "node:assert/strict";

const html = readFileSync("oxishark.html");
const server = createServer((req, res) => {
  if (req.method !== "GET" || req.url !== "/") return res.writeHead(404).end();
  res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" }).end(html);
});
await new Promise(ok => server.listen(0, "127.0.0.1", ok));
const url = "http://127.0.0.1:" + server.address().port + "/";
const file = pathToFileURL("oxishark.html").href;

// Sum of sampled descendant RSS includes shared pages, Playwright helpers and browser overhead.
function rss() {
  const tree = new Map();
  for (const pid of readdirSync("/proc").filter(x => /^\d+$/.test(x))) {
    try {
      const s = readFileSync("/proc/" + pid + "/status", "utf8");
      const parent = Number(s.match(/^PPid:\s+(\d+)/m)[1]);
      const children = tree.get(parent) ?? [];
      children.push([Number(pid), Number(s.match(/^VmRSS:\s+(\d+)/m)?.[1] ?? 0)]);
      tree.set(parent, children);
    } catch { /* processes can exit between samples */ }
  }
  const sum = pid => (tree.get(pid) ?? []).reduce((n, [child, size]) => n + size + sum(child), 0);
  return sum(process.pid);
}

async function check(engine, mode, trial) {
  const served = mode !== "file";
  const opts = { viewport: { width: 1400, height: 950 }, serviceWorkers: "block", acceptDownloads: true };
  const browser = mode === "ephemeral" ? await engine.launch() : null;
  const ctx = browser ? await browser.newContext(opts) : await engine.launchPersistentContext("", opts);
  const result = { engine: engine.name(), version: ctx.browser()?.version(), mode, trial,
    external: 0, networkAfterLoad: 0, errors: 0, sockets: 0 };
  let loaded = false, timer;
  try {
    ctx.on("request", r => {
      if (!/^https?:/.test(r.url())) return;
      if (!served || !r.url().startsWith(url)) result.external++;
      if (loaded) result.networkAfterLoad++;
    });
    await ctx.route(/^https?:/, route => served && route.request().url() === url &&
      route.request().method() === "GET" ? route.continue() : route.abort());
    const page = await ctx.newPage();
    result.userAgent = await page.evaluate(() => navigator.userAgent);
    page.on("pageerror", () => result.errors++);
    page.on("websocket", () => result.sockets++);
    await page.goto(served ? url : file, { waitUntil: "networkidle" });
    await ctx.setOffline(true);
    loaded = true;
    result.access = served ? await page.evaluate(async () => {
      try { await navigator.storage.getDirectory(); return "available"; }
      catch (e) { return e.name; }
    }) : "memory by design";
    result.startKiB = result.peakKiB = rss();
    timer = setInterval(() => { result.peakKiB = Math.max(result.peakKiB, rss()); }, 100);
    await page.evaluate(() => {
      let last = performance.now();
      window.maxGap = 0;
      requestAnimationFrame(function tick(t) {
        window.maxGap = Math.max(window.maxGap, t - last);
        last = t;
        requestAnimationFrame(tick);
      });
    });
    const start = performance.now();
    await page.setInputFiles("#file", resolve("gen100.pcap"));
    await page.waitForFunction(() => document.querySelector("#rows .r .c")?.textContent === "1"
      && document.querySelector("#displayed").textContent === "128799 of 128799 displayed"
      && document.querySelector("#status").textContent.startsWith("128799 frames parsed"),
      null, { timeout: 120000 });
    result.openMs = performance.now() - start;
    const filter = performance.now();
    await page.fill("#filter", "dns");
    await page.waitForFunction(() => document.querySelector("#progress").textContent
      .startsWith("done: 128799 / 128799 frames, 5110 found ")
      && document.querySelector("#displayed").textContent === "5110 of 128799 displayed"
      && document.querySelector("#rows .r .c")?.textContent === "11", null, { timeout: 90000 });
    result.filterMs = performance.now() - filter;
    clearInterval(timer);
    result.maxGapMs = await page.evaluate(() => window.maxGap);
    assert(await page.isHidden("#lost-state"));
    const st = await page.$eval("#storage", e => ({ ...e.dataset }));
    result.storage = st.mode;
    result.indexBytes = Number(st.indexBytes);
    result.spoolBytes = 0;
    if (st.mode === "opfs") {
      result.spoolBytes = await page.evaluate(async () => {
        const dir = await (await navigator.storage.getDirectory()).getDirectoryHandle("oxishark-spool");
        let size = 0;
        for await (const [name, f] of dir.entries()) if (name.endsWith(".spool")) size += (await f.getFile()).size;
        return size;
      });
      assert(result.spoolBytes > 0 && result.spoolBytes <= 100497498 + 8 * 128799);
    }
    assert.equal(st.mode, served && result.access === "available" ? "opfs" : "memory");
    if (mode === "persistent") assert.equal(st.mode, "opfs");
    if (await page.isHidden("#export")) await page.click("#downloads > summary");
    await page.selectOption("#export-format", "json");
    const [download] = await Promise.all([page.waitForEvent("download", { timeout: 90000 }), page.click("#export")]);
    const rows = JSON.parse(readFileSync(await download.path(), "utf8"));
    await download.delete();
    result.rows = rows.length;
    assert.equal(rows.length, 5110);
    const ids = rows.map(r => r["frame.number"]).join("\n") + "\n";
    // Frozen public Linux RC: oxishark -n -r gen100.pcap -Y dns -T fields -e frame.number
    assert.equal(createHash("sha256").update(ids).digest("hex"),
      "000872e9c79ceadbc8413bfc0d82c4bf70cffcbd9d591be64957c237e7e3d46d");
    result.parity = true;
  } finally {
    clearInterval(timer);
    await ctx.close();
    await browser?.close();
    console.log(JSON.stringify(result));
  }
  assert.equal(result.external + result.networkAfterLoad + result.errors + result.sockets, 0);
}
try {
  for (const engine of [chromium, webkit]) {
    for (const mode of ["file", "persistent", "ephemeral"]) {
      for (let i = 1; i <= (mode === "ephemeral" ? 1 : 3); i++) {
        try { await check(engine, mode, i); }
        catch (e) { console.error(e.name, e.stack.split("\n").find(s => s.includes("rc-storage.mjs:"))); process.exitCode = 1; break; }
      }
    }
  }
} finally { server.close(); }
