// Headless Chromium check of web/: open files through the page and compare the first page of the
// table with the CLI's TSV (`oxishark table`). Nothing may leave the page: only GETs to the local server.
// Usage: node tools/wasm/browser.mjs [file.pcap] [screenshot.png]   one picked file (default: corpus tcp_http)
//        node tools/wasm/browser.mjs --examples [screenshot-dir]    click each "example" button
//        node tools/wasm/browser.mjs --all [dir]                    every pcap/pcapng under dir (default corpus/),
//                                                                    first and last page against the CLI; a file the
//                                                                    CLI rejects must give an error on the page
// Needs `playwright` (NODE_PATH is honoured) and target/release/oxishark.
import { execFileSync, spawnSync } from "node:child_process";
import { readdirSync, statSync } from "node:fs";
import { createRequire } from "node:module";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { serve } from "./serve.mjs";

const root = resolve(fileURLToPath(import.meta.url), "../../..");
const require = createRequire(import.meta.url);
const { chromium } = require("playwright");
const examples = process.argv[2] === "--examples";
const shotDir = examples ? process.argv[3] : undefined;

const all = process.argv[2] === "--all";
function* walk(p) {
  if (statSync(p).isDirectory()) for (const f of readdirSync(p).sort()) yield* walk(join(p, f));
  else if (/\.pcap(ng)?$/.test(p)) yield p;
}

const cases = all
  ? [...walk(resolve(process.argv[3] ?? join(root, "corpus")))].map((f) => ({ name: f.replace(`${root}/`, ""), file: f }))
  : examples
  ? ["small", "varied", "bad"].map((n) => ({ name: n, file: join(root, `web/examples/${n}.pcap`), button: `button[data-example="${n}.pcap"]`, shot: shotDir && join(shotDir, `${n}.png`) }))
  : [{ name: "picked", file: resolve(process.argv[2] ?? join(root, "corpus/synthetic/tcp_http.pcap")), shot: process.argv[3] }];

const server = await serve(0);
const browser = await chromium.launch();
let failed = false;
try {
  for (const c of cases) {
    const page = await browser.newPage({ viewport: { width: 1280, height: 600 }, deviceScaleFactor: 1 });
    const errors = [];
    page.on("pageerror", (e) => errors.push(String(e)));
    page.on("console", (m) => m.type() === "error" && errors.push(m.text()));
    const requests = [];
    page.on("request", (r) => requests.push(`${r.method()} ${r.url()}`));
    await page.goto(`http://127.0.0.1:${server.address().port}/`);
    if (c.button) await page.click(c.button);
    else await page.setInputFiles("#file", c.file);
    await page.waitForFunction(() => /frames parsed|error/.test(document.getElementById("status").textContent), null, { timeout: 120000 });
    const status = await page.textContent("#status");
    const cli = spawnSync(join(root, "target/release/oxishark"), ["table", c.file], { encoding: "utf8", maxBuffer: 1 << 30 });
    if (cli.status !== 0) {
      // The CLI rejects the file: the page must say so (and must not have crashed).
      const ok = status.startsWith("error:");
      console.log(`[${c.name}] CLI rejects it; page: ${status} (${ok ? "ok" : "MISMATCH"})`);
      if (!ok) failed = true;
      await page.close();
      continue;
    }
    const cells = await page.$$eval("#table tr", (trs) => trs.map((tr) => [...tr.children].map((x) => x.textContent)));
    const cliRows = cli.stdout.split("\n").filter(Boolean).map((l) => l.split("\t"));
    const want = cliRows.slice(0, cells.length);
    const shownTotal = Number((await page.textContent("#range")).split(" of ")[1]);
    let same = JSON.stringify(cells) === JSON.stringify(want) && shownTotal === cliRows.length - 1;
    // The last page too: rows that arrived in the last batches.
    while (same && !(await page.$eval("#next", (b) => b.disabled))) await page.click("#next");
    if (same && shownTotal > 0) {
      const last = await page.$$eval("#table tbody tr", (trs) => trs.map((tr) => [...tr.children].map((x) => x.textContent)));
      same = JSON.stringify(last) === JSON.stringify(cliRows.slice(cliRows.length - last.length));
    }
    console.log(`[${c.name}] ${status}`);
    console.log(`[${c.name}] table rows (with header): ${cells.length}, total frames ${shownTotal} (CLI ${cliRows.length - 1}), equal to CLI: ${same}`);
    if (!same || errors.length || /error/.test(status)) { failed = true; console.log(errors); }
    const foreign = requests.filter((r) => !r.startsWith("GET http://127.0.0.1"));
    if (foreign.length) { failed = true; console.log("unexpected requests:", foreign); }
    if (c.button && !requests.some((r) => r.endsWith(`/examples/${c.name}.pcap`))) { failed = true; console.log("example was not fetched"); }
    if (c.shot) await page.screenshot({ path: c.shot });
    await page.close();
  }
} finally {
  await browser.close();
  server.close();
}
process.exit(failed ? 1 : 0);
