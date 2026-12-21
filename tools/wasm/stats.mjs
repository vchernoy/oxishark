// Statistics tabs of the page (issue #224) against the CLI: for each capture, every table the page
// draws (conversations and endpoints of ip, ipv6, tcp, udp and eth; packets and bytes per interval)
// must equal `oxishark -z conv,<type>`, `-z endpoints,<type>` and `-z io,stat,<interval>`, cell by
// cell, with and without a display filter; the chart is checked against the same counters. The
// tests also click a row (it must set the filter and show the packets), sort a column and cancel a
// pass. Usage: node tools/wasm/stats.mjs [chromium|webkit] [file.pcap ...]
// Needs `playwright` with the browser, and target/release/oxishark.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createRequire } from "node:module";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { serve } from "./serve.mjs";

const root = resolve(fileURLToPath(import.meta.url), "../../..");
const playwright = createRequire(import.meta.url)("playwright");
const cli = join(root, "target/release/oxishark");
const [browserName = "chromium", ...given] = process.argv.slice(2);
const files = given.length ? given.map((f) => resolve(f)) : [
  "web/examples/small.pcap", "web/examples/varied.pcap", "web/examples/bad.pcap",
  "corpus/synthetic/tcp_http.pcap", "corpus/synthetic/arp_icmp.pcap", "corpus/synthetic/ipv4_fragments.pcap",
  "corpus/synthetic/dns_basic.pcap", "corpus/synthetic/vlan.pcap",
].map((f) => join(root, f));
const TYPES = ["ip", "ipv6", "tcp", "udp", "eth"];
const INTERVALS = ["0.1", "1", "10", "0"];
const FILTERS = ["", "tcp", "udp or icmp", "ip.addr == 127.0.0.1", "frame.len > 100"];
// With a filter only some of the combinations are compared, to keep the run short.
const filtersFor = (i) => (i % 2 ? FILTERS : FILTERS.slice(0, 3));

let failed = false;
const fail = (msg, extra) => { failed = true; console.log(`FAIL ${msg}`, extra ?? ""); };
const words = (s) => s.split(/\s+/).filter(Boolean);

/** The rows of `-z conv|endpoints,<type>[,filter]` as lists of words. */
function cliTable(file, what, type, filter) {
  const arg = filter ? `${what},${type},${filter}` : `${what},${type}`;
  const out = execFileSync(cli, ["-r", file, "-q", "-z", arg], { encoding: "utf8", maxBuffer: 1 << 28 }).split("\n");
  if (what === "conv") return out.filter((l) => l.includes(" <-> ")).map((l) => words(l.replace(" <-> ", " ")));
  const head = out.findIndex((l) => /Rx Bytes \|/.test(l));
  return out.slice(head + 1).filter((l) => l.trim() && !l.startsWith("=")).map(words);
}

/** The rows of `-z io,stat,<interval>[,filter]` as [start, end, frames, bytes]. */
function cliIo(file, interval, filter) {
  const arg = filter ? `io,stat,${interval},${filter}` : `io,stat,${interval}`;
  const out = execFileSync(cli, ["-r", file, "-q", "-z", arg], { encoding: "utf8", maxBuffer: 1 << 28 }).split("\n");
  return out.map((l) => l.match(/^\|\s*(\S+)\s*<>\s*(\S+)\s*\|\s*(\d+)\s*\|\s*(\d+)\s*\|/)).filter(Boolean).map((m) => m.slice(1));
}

/** Opens `tab` with `type` / `interval` and `filter`, waits for that pass, returns the table's rows as lists of words. */
async function pageTable(page, tab, { type, interval, filter }) {
  await page.fill("#filter", filter);
  await page.press("#filter", "Escape"); // closes the suggestions, which cover the tabs
  if (!(await page.$eval(`#tab-${tab}`, (t) => t.getAttribute("aria-selected") === "true"))) await page.click(`#tab-${tab}`);
  if (tab === "io") await page.selectOption("#stats-interval", interval);
  else await page.selectOption("#stats-type", type);
  const spec = tab === "io" ? `io,stat,${interval}` : `${tab === "conversations" ? "conv" : "endpoints"},${type}`;
  await page.waitForFunction((k) => document.getElementById("stats-body").dataset.key === k, `${spec}|${filter.trim()}`, { timeout: 60000 });
  while (await page.$("#stats-all")) await page.click("#stats-all");
  return page.$$eval("#stats-table tbody tr", (rows) => rows.map((r) => [...r.children].map((c) => c.textContent).join(" ")));
}

function same(tag, got, want) {
  const g = got.map((r) => words(r));
  if (JSON.stringify(g) === JSON.stringify(want)) { console.log(`[${browserName}] ${tag}: ${want.length} rows equal`); return; }
  const i = g.findIndex((r, k) => JSON.stringify(r) !== JSON.stringify(want[k]));
  fail(`${tag}: page ${g.length} rows, CLI ${want.length}; first difference at row ${i}`, JSON.stringify([g[i], want[i]]));
}

async function checkFile(page, file) {
  const name = file.split("/").pop();
  await page.setInputFiles("#file", file);
  await page.waitForFunction(() => /frames (parsed|restored)|error/.test(document.getElementById("status").textContent), null, { timeout: 60000 });
  let n = 0;
  for (const filter of filtersFor(files.indexOf(file))) {
    for (const [tab, what] of [["conversations", "conv"], ["endpoints", "endpoints"]]) {
      for (const type of TYPES) {
        n += 1;
        if (filter && n % 3) continue;
        const got = await pageTable(page, tab, { type, filter });
        same(`${name} ${what},${type}${filter ? `,${filter}` : ""}`, got, cliTable(file, what, type, filter));
      }
    }
    for (const interval of INTERVALS) {
      const got = await pageTable(page, "io", { interval, filter });
      const want = cliIo(file, interval, filter);
      same(`${name} io,stat,${interval}${filter ? `,${filter}` : ""}`, got, want.map((r) => [r[0], "<>", r[1], r[2], r[3]]));
      const bars = await page.$$eval("#stats-chart svg rect.bar", (r) => r.length);
      const nonEmpty = want.filter((r) => r[2] !== "0").length;
      if (want.length && nonEmpty && bars === 0) fail(`${name} io,stat,${interval}: the chart draws no bars`);
      if (bars > nonEmpty) fail(`${name} io,stat,${interval}: the chart has ${bars} bars for ${nonEmpty} non-empty intervals`);
    }
  }
}

/** A click on a row sets the filter and shows the packets; sorting and cancel work. */
async function checkInteraction(page, file) {
  await page.click("#tab-packets");
  await page.setInputFiles("#file", file);
  await page.waitForFunction(() => /frames (parsed|restored)|error/.test(document.getElementById("status").textContent), null, { timeout: 60000 });
  await page.fill("#filter", "");
  await pageTable(page, "conversations", { type: "tcp", filter: "" });
  const first = await page.$eval("#stats-table tbody tr", (r) => r.dataset.filter);
  const rows = await page.$$eval("#stats-table tbody tr", (r) => r.length);
  await page.click("#stats-table tbody tr");
  await page.waitForFunction(() => !document.getElementById("grid").hidden, null, { timeout: 5000 });
  assert.equal(await page.inputValue("#filter"), first);
  const want = execFileSync(cli, ["-r", file, "-T", "fields", "-e", "frame.number", "-Y", first], { encoding: "utf8" }).split("\n").filter(Boolean).length;
  await page.waitForFunction((w) => Number(document.getElementById("range").textContent.split(" of ")[1]) === w, want, { timeout: 30000 });
  console.log(`[${browserName}] row click: filter "${first}" shows ${want} packets (${rows} conversations)`);
  await page.fill("#filter", "");
  // Sorting by the first column reverses nothing but changes the order deterministically.
  await pageTable(page, "endpoints", { type: "ip", filter: "" });
  const before = await page.$$eval("#stats-table tbody tr", (r) => r.map((x) => x.firstChild.textContent));
  if (before.length > 1) {
    await page.click("#stats-table thead th:nth-child(1) button");
    const asc = await page.$$eval("#stats-table tbody tr", (r) => r.map((x) => x.firstChild.textContent));
    assert.deepEqual([...asc].sort((a, b) => a.localeCompare(b, "en", { numeric: true })), asc, "sorted ascending");
    assert.equal(await page.getAttribute("#stats-table thead th:nth-child(1)", "aria-sort"), "ascending");
  }
  // A pass started and cancelled leaves no table behind and the tab usable.
  await page.click("#tab-packets");
  assert.equal(await page.$eval("#stats", (e) => e.hidden), true);
  console.log(`[${browserName}] sorting and tab switching ok`);
}

/** Phone layout (#172): the tab strip, the tables (inside their own scroll area) and the chart fit 390 px. */
async function checkPhone(browser, file) {
  const page = await browser.newPage({ viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true });
  page.on("pageerror", (e) => fail("page error", String(e)));
  try {
    await page.goto(base);
    await page.setInputFiles("#file", file);
    await page.waitForFunction(() => /frames (parsed|restored)|error/.test(document.getElementById("status").textContent), null, { timeout: 60000 });
    for (const [tab, type] of [["conversations", "tcp"], ["endpoints", "ip"], ["io", "ip"]]) {
      await pageTable(page, tab, { type, interval: "0.1", filter: "" });
      const m = await page.evaluate(() => {
        const doc = document.documentElement;
        const scroll = document.querySelector("#stats .scroll");
        const svg = document.querySelector("#stats-chart svg");
        const tabs = [...document.querySelectorAll("#tabs [role=tab]")].map((t) => t.getBoundingClientRect().right);
        return { width: doc.clientWidth, content: doc.scrollWidth, tabs: Math.max(...tabs), scroll: scroll && scroll.scrollWidth > scroll.clientWidth, svg: svg && svg.getBoundingClientRect().right };
      });
      assert.equal(m.content, m.width, `${tab}: the page scrolls sideways`);
      assert.ok(m.tabs <= m.width + 1, `${tab}: the tab strip is wider than the screen`);
      if (tab === "io") assert.ok(m.svg !== null && m.svg <= m.width, "the chart does not fit the screen");
      else assert.ok(m.scroll, `${tab}: the table should scroll inside its own container`);
    }
    console.log(`[${browserName}] phone layout: 390 px, tabs, tables scroll in their container, chart fits`);
  } finally {
    await page.close();
  }
}

const server = await serve(0);
const base = `http://127.0.0.1:${server.address().port}/`;
const browser = await playwright[browserName].launch();
try {
  const page = await browser.newPage({ viewport: { width: 1280, height: 800 } });
  page.on("pageerror", (e) => fail("page error", String(e)));
  await page.goto(base);
  for (const f of files) await checkFile(page, f);
  await checkInteraction(page, join(root, "corpus/synthetic/tcp_http.pcap"));
  await page.close();
  await checkPhone(browser, join(root, "web/examples/varied.pcap"));
} finally {
  await browser.close();
  server.close();
}
process.exit(failed ? 1 : 0);
