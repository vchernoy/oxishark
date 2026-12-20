// Headless Chromium check of web/: open files through the page and compare the first page of the
// table with the CLI's TSV (`oxishark table`). Nothing may leave the page: only GETs to the local server.
// Usage: node tools/wasm/browser.mjs [file.pcap] [screenshot.png]   one picked file (default: corpus tcp_http)
//        node tools/wasm/browser.mjs --examples [screenshot-dir]    click each "example" button
// Needs `playwright` (NODE_PATH is honoured) and target/release/oxishark.
import { execFileSync } from "node:child_process";
import { createRequire } from "node:module";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { serve } from "./serve.mjs";

const root = resolve(fileURLToPath(import.meta.url), "../../..");
const require = createRequire(import.meta.url);
const { chromium } = require("playwright");
const examples = process.argv[2] === "--examples";
const shotDir = examples ? process.argv[3] : undefined;

const cases = examples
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
    await page.waitForFunction(() => /frames parsed|error/.test(document.getElementById("status").textContent), null, { timeout: 30000 });
    const status = await page.textContent("#status");
    const cells = await page.$$eval("#table tr", (trs) => trs.map((tr) => [...tr.children].map((x) => x.textContent)));
    const cliRows = execFileSync(join(root, "target/release/oxishark"), ["table", c.file], { encoding: "utf8", maxBuffer: 1 << 28 })
      .split("\n").filter(Boolean).map((l) => l.split("\t"));
    const want = cliRows.slice(0, cells.length);
    const shownTotal = Number((await page.textContent("#range")).split(" of ")[1]);
    const same = JSON.stringify(cells) === JSON.stringify(want) && shownTotal === cliRows.length - 1;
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
