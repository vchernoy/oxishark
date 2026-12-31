// One fresh WebKit profile per side. Persistent contexts support OPFS on Linux.
const { webkit } = require("playwright");
const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const { readFileSync } = require("node:fs");
const { resolve } = require("node:path");

const columns = ["frame.number", "frame.time_epoch", "frame.len", "ip.src", "ip.dst", "tcp.srcport", "tcp.dstport"];
const ranges = Array.from({ length: 100 }, (_, i) => (200 * i + 1) + ".." + (200 * i + 100));
const filter = "frame.number in {" + ranges.join(", ") + "}";
// SHA-256 from the Chromium downloads in #1393, comment 8265024021.
const expected = {
  csv: "c3ee8fca2686c77dd12d7ee8e117d6df7b01aad41f42d6c3169bced252049b5b",
  json: "de46fb5c47ac8829c30cad2f541f08160fec8cbf9837eaaae8ecf8fe6f8debf7",
};

function check(bytes, fmt) {
  const sha = createHash("sha256").update(bytes).digest("hex");
  assert.equal(sha, expected[fmt]);
  const rows = fmt === "csv" ? bytes.toString().trimEnd().split("\r\n") : JSON.parse(bytes.toString());
  const keys = fmt === "csv" ? rows.shift().split(",") : Object.keys(rows[0]);
  assert.deepEqual(keys, columns);
  assert.equal(rows.length, 10000);
  for (const [i, row] of rows.entries()) {
    const id = fmt === "csv" ? row.split(",")[0] : row["frame.number"];
    assert.equal(Number(id), i + 1 + 100 * Math.floor(i / 100));
  }
  return sha;
}

async function measure(page, fmt, i) {
  const download = page.waitForEvent("download", { timeout: 120000 });
  const start = performance.now();
  const completion = page.evaluate(format => new Promise((resolve, reject) => {
    const el = document.querySelector("#export-progress");
    const observer = new MutationObserver(() => {
      if (!/^(Exported|Export failed)/.test(el.textContent)) return;
      observer.disconnect();
      if (el.textContent !== "Exported 10000 rows") reject(Error(el.textContent));
      else resolve(performance.now() - t);
    });
    observer.observe(el, { childList: true, subtree: true });
    document.querySelector("#export-format").value = format;
    const t = performance.now();
    document.querySelector("#export").click();
  }), fmt);
  const [file, ms] = await Promise.all([download, completion]);
  const path = await file.path();
  const wall = performance.now() - start;
  assert.equal(file.suggestedFilename(), "oxishark." + fmt);
  const bytes = readFileSync(path);
  await file.delete();
  const sha = check(bytes, fmt);
  await page.evaluate(() => document.querySelector("#dismiss-export").click());
  return { fmt, i, ms, wall, sha, len: bytes.length };
}

async function main(rev) {
  assert.ok(["before", "after"].includes(rev));
  const playwright = require("playwright/package.json").version;
  assert.equal(playwright, "1.66.1");
  const { serve } = await import(resolve(rev, "tools/wasm/serve.mjs"));
  const context = await webkit.launchPersistentContext("", {
    headless: true, acceptDownloads: true, serviceWorkers: "block",
  });
  const server = await serve(0);
  const base = "http://127.0.0.1:" + server.address().port + "/";
  const errors = [];
  const page = await context.newPage();
  try {
    // The worker and downloads are local blob URLs, never network traffic.
    context.on("request", req => {
      if (req.method() !== "GET" || !(req.url().startsWith(base) || req.url().startsWith("blob:" + base))) {
        errors.push("unexpected request: " + new URL(req.url()).protocol);
      }
    });
    await context.route(/^https?:/, route => {
      const req = route.request();
      if (req.url().startsWith(base) && req.method() === "GET") return route.continue();
      errors.push("unexpected request");
      return route.abort();
    });
    await page.bringToFront();
    page.on("pageerror", err => errors.push(err.message));
    await page.addInitScript(cols => localStorage.setItem("oxishark.columns",
      JSON.stringify({ v: 1, columns: cols, time: "dd" })), columns);
    await page.goto(base);
    await page.setInputFiles("#file", {
      name: "test.pcap", mimeType: "application/octet-stream", buffer: readFileSync("test.pcap"),
    });
    await page.waitForFunction(() => /20000 frames parsed/.test(document.querySelector("#status").textContent),
      null, { timeout: 60000, polling: 100 });
    await page.fill("#filter", filter);
    await page.waitForFunction(() => document.querySelector("#range").textContent.endsWith(" of 10000")
      && /done:/.test(document.querySelector("#progress").textContent), null, { timeout: 60000, polling: 100 });
    assert.equal(await page.inputValue("#time-format"), "dd");
    const storage = await page.getAttribute("#storage", "data-mode");
    assert.equal(storage, "opfs");
    const version = context.browser()?.version() || await page.evaluate(() => navigator.userAgent);
    const times = [];
    // Warm CSV then JSON, measure JSON then CSV, as in the Chromium trial.
    for (const i of [0, 1]) {
      for (const fmt of i ? ["json", "csv"] : ["csv", "json"]) {
        times.push(await measure(page, fmt, i));
      }
    }
    assert.deepEqual(errors, []);
    console.log(JSON.stringify({ rev, playwright, version, storage, times }));
  } catch (err) {
    console.error(rev, errors, await page.evaluate(() =>
      ["status", "input-status", "range", "progress", "storage", "export-progress"]
        .map(id => [id, document.getElementById(id)?.textContent.slice(0, 160)])));
    throw err;
  } finally {
    await context.close();
    server.close();
  }
}

main(process.argv[2]).catch(err => { console.error(err); process.exitCode = 1; });
