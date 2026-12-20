// Headless Chromium check of web/: load a corpus file through the page, compare the first page of
// the table with the CLI's TSV, optionally save a screenshot.
// Usage: node tools/wasm/browser.mjs [file.pcap] [screenshot.png]   (needs `playwright`)
import { execFileSync } from "node:child_process";
import { createRequire } from "node:module";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { serve } from "./serve.mjs";

const root = resolve(fileURLToPath(import.meta.url), "../../..");
const require = createRequire(import.meta.url); // honours NODE_PATH
const { chromium } = require("playwright");
const file = resolve(process.argv[2] ?? join(root, "corpus/synthetic/tcp_http.pcap"));
const shot = process.argv[3];

const server = await serve(0);
const browser = await chromium.launch();
let failed = false;
try {
  const page = await browser.newPage({ viewport: { width: 1280, height: 600 }, deviceScaleFactor: 1 });
  const errors = [];
  page.on("pageerror", (e) => errors.push(String(e)));
  page.on("console", (m) => m.type() === "error" && errors.push(m.text()));
  const requests = [];
  page.on("request", (r) => requests.push(`${r.method()} ${r.url()}`));
  await page.goto(`http://127.0.0.1:${server.address().port}/`);
  await page.setInputFiles("#file", file);
  await page.waitForFunction(() => /frames parsed|error/.test(document.getElementById("status").textContent), null, { timeout: 30000 });
  console.log("status:", await page.textContent("#status"));
  const cells = await page.$$eval("#table tr", (trs) => trs.map((tr) => [...tr.children].map((c) => c.textContent)));
  const want = execFileSync(join(root, "target/release/oxishark"), ["table", file], { encoding: "utf8" })
    .split("\n").filter(Boolean).slice(0, cells.length).map((l) => l.split("\t"));
  const same = JSON.stringify(cells) === JSON.stringify(want);
  console.log(`table rows (with header): ${cells.length}, equal to CLI: ${same}`);
  if (!same || errors.length) { failed = true; console.log(errors); }
  // Nothing may leave the page: only GETs to the local server.
  const foreign = requests.filter((r) => !r.startsWith("GET http://127.0.0.1"));
  if (foreign.length) { failed = true; console.log("unexpected requests:", foreign); }
  if (shot) await page.screenshot({ path: shot });
} finally {
  await browser.close();
  server.close();
}
process.exit(failed ? 1 : 0);
