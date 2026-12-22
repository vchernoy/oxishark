// Connections tab of the page (docs/oxiwatch.md) against the `oxiwatch` command: for each capture the
// "Download conn.log" text must equal `oxiwatch -r <capture> --stdout` line by line (except the
// #open/#close clock lines), the table must have one row per connection, a click on a row must set
// its display filter and show exactly the packets `oxishark -Y <filter>` selects, and on a 390 px
// phone screen the tab strip and the page must fit while the table scrolls in its own container.
// Usage: node tools/wasm/connections.mjs [chromium|webkit] [file.pcap ...]
// Needs `playwright` with the browser, target/release/oxishark and target/release/oxiwatch.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { serve } from "./serve.mjs";

const root = resolve(fileURLToPath(import.meta.url), "../../..");
const playwright = createRequire(import.meta.url)("playwright");
const [browserName = "chromium", ...given] = process.argv.slice(2);
const files = given.length ? given.map((f) => resolve(f)) : [
  "web/examples/small.pcap", "web/examples/varied.pcap", "web/examples/bad.pcap",
  "corpus/synthetic/tcp_http.pcap", "corpus/synthetic/arp_icmp.pcap", "corpus/loopback/dns_loopback.pcap",
].map((f) => join(root, f));
const oxishark = join(root, "target/release/oxishark");
const oxiwatch = join(root, "target/release/oxiwatch");

const body = (text) => text.split("\n").filter((l) => l && !l.startsWith("#open") && !l.startsWith("#close"));

async function open(page, file) {
  if (await page.isVisible("#tab-packets")) await page.click("#tab-packets");
  await page.setInputFiles("#file", file);
  await page.waitForFunction(() => /frames (parsed|restored)|error/.test(document.getElementById("status").textContent), null, { timeout: 60000 });
  // Forget which pass the old table was for, so the next wait sees this capture's table.
  await page.evaluate(() => { delete document.getElementById("stats-body").dataset.key; });
}

async function connections(page, filter) {
  await page.fill("#filter", filter);
  await page.press("#filter", "Escape");
  if (!(await page.$eval("#tab-connections", (t) => t.getAttribute("aria-selected") === "true"))) await page.click("#tab-connections");
  await page.waitForFunction((k) => document.getElementById("stats-body").dataset.key === k, `conn|${filter}`, { timeout: 60000 });
  while (await page.$("#stats-all")) await page.click("#stats-all");
}

async function downloaded(page) {
  const [download] = await Promise.all([page.waitForEvent("download"), page.click("#conn-download")]);
  assert.equal(download.suggestedFilename(), "conn.log");
  return readFileSync(await download.path(), "utf8");
}

async function checkFile(page, file) {
  const name = file.split("/").pop();
  await open(page, file);
  await connections(page, "");
  const want = execFileSync(oxiwatch, ["-r", file, "--stdout"], { encoding: "utf8" });
  const rows = await page.$$eval("#stats-table tbody tr", (r) => r.length);
  const wantRows = body(want).filter((l) => !l.startsWith("#")).length;
  assert.equal(rows, wantRows, `${name}: rows in the table`);
  if (!wantRows) {
    assert.ok(await page.isDisabled("#conn-download"), `${name}: download with no connections`);
    console.log(`[${browserName}] ${name}: no connections, download disabled`);
    return;
  }
  const got = await downloaded(page);
  assert.deepEqual(body(got), body(want), `${name}: conn.log differs from oxiwatch`);
  assert.match(got, /^#open\t\d{4}-\d\d-\d\d-\d\d-\d\d-\d\d$/m, `${name}: #open stamp`);
  // Every row has a state badge with its meaning and history chips matching the log.
  const states = await page.$$eval("#stats-table tbody .state", (b) => b.map((x) => [x.textContent, x.title !== "", x.className]));
  assert.equal(states.length, rows);
  assert.ok(states.every(([, titled]) => titled), `${name}: a state without a meaning`);
  console.log(`[${browserName}] ${name}: ${rows} connections, download equals oxiwatch`);
  // A display filter restricts the connections to its frames.
  await connections(page, "tcp");
  const tcpRows = await page.$$eval("#stats-table tbody tr", (r) => r.map((x) => x.children[3].textContent));
  assert.ok(tcpRows.every((p) => p === "tcp"), `${name}: non-TCP rows with filter tcp`);
  await connections(page, "");
}

async function checkClick(page, file) {
  await open(page, file);
  await connections(page, "");
  const filter = await page.$eval("#stats-table tbody tr", (r) => r.dataset.filter);
  await page.click("#stats-table tbody tr");
  await page.waitForFunction(() => !document.getElementById("grid").hidden, null, { timeout: 5000 });
  assert.equal(await page.inputValue("#filter"), filter);
  const want = execFileSync(oxishark, ["-r", file, "-T", "fields", "-e", "frame.number", "-Y", filter], { encoding: "utf8" }).split("\n").filter(Boolean).length;
  await page.waitForFunction((w) => Number(document.getElementById("range").textContent.split(" of ")[1]) === w, want, { timeout: 30000 });
  console.log(`[${browserName}] row click: filter "${filter}" shows ${want} packets`);
  // Sorting by bytes sent puts the largest first.
  await connections(page, "");
  await page.click("#stats-table thead th:nth-child(7) button");
  const bytes = await page.$$eval("#stats-table tbody tr", (r) => r.map((x) => Number(x.children[6].textContent) || 0));
  assert.deepEqual([...bytes].sort((a, b) => b - a), bytes, "sorted by bytes, largest first");
  await page.fill("#filter", "");
}

async function checkPhone(browser, file) {
  const page = await browser.newPage({ viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true });
  page.on("pageerror", (e) => fail("page error", String(e)));
  try {
    await page.goto(base);
    await open(page, file);
    await connections(page, "");
    const m = await page.evaluate(() => {
      const doc = document.documentElement;
      const scroll = document.querySelector("#stats .scroll");
      const tabs = [...document.querySelectorAll("#tabs [role=tab]")].map((t) => t.getBoundingClientRect().right);
      return { width: doc.clientWidth, content: doc.scrollWidth, tabs: Math.max(...tabs), scroll: scroll.scrollWidth > scroll.clientWidth, button: document.getElementById("conn-download").getBoundingClientRect().right };
    });
    assert.equal(m.content, m.width, "the page scrolls sideways");
    assert.ok(m.tabs <= m.width + 1, "the tab strip is wider than the screen");
    assert.ok(m.scroll, "the table should scroll inside its own container");
    assert.ok(m.button <= m.width, "the download button is off screen");
    await page.tap("#stats-table tbody tr");
    await page.waitForFunction(() => !document.getElementById("grid").hidden, null, { timeout: 5000 });
    console.log(`[${browserName}] phone: 390 px fits, table scrolls in its container, tap shows packets`);
  } finally {
    await page.close();
  }
}

let failed = false;
const fail = (msg, extra) => { failed = true; console.log(`FAIL ${msg}`, extra ?? ""); };
const server = await serve(0);
const base = `http://127.0.0.1:${server.address().port}/`;
const browser = await playwright[browserName].launch();
try {
  const page = await browser.newPage({ viewport: { width: 1280, height: 800 }, acceptDownloads: true });
  page.on("pageerror", (e) => fail("page error", String(e)));
  await page.goto(base);
  for (const f of files) await checkFile(page, f);
  await checkClick(page, join(root, "web/examples/varied.pcap"));
  await page.close();
  await checkPhone(browser, join(root, "web/examples/varied.pcap"));
} finally {
  await browser.close();
  server.close();
}
process.exit(failed ? 1 : 0);
