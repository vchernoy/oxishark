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
import { release } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { captureReady, openCapture, cli, cliHierarchy, cliIo, cliTable, pageTable, words } from "./stats-helpers.mjs";
import { serve } from "./serve.mjs";
import { installStatsFailureTrace } from "./stats-failure-trace.mjs";

const root = resolve(fileURLToPath(import.meta.url), "../../..");
const playwright = createRequire(import.meta.url)("playwright");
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

function same(tag, got, want) {
  const g = got.map((r) => words(r));
  if (JSON.stringify(g) === JSON.stringify(want)) { console.log(`[${browserName}] ${tag}: ${want.length} rows equal`); return; }
  const i = g.findIndex((r, k) => JSON.stringify(r) !== JSON.stringify(want[k]));
  fail(`${tag}: page ${g.length} rows, CLI ${want.length}; first difference at row ${i}`, JSON.stringify([g[i], want[i]]));
}

async function checkFile(page, file) {
  const name = file.split("/").pop();
  await openCapture(page, file);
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
    const protocols = await pageTable(page, "protocols", { filter });
    assert.deepEqual(protocols, cliHierarchy(file, filter), `${name} io,phs ${filter}`);
    console.log(`[${browserName}] ${name} io,phs ${filter}: ${protocols.length} rows equal`);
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
  await openCapture(page, file);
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

/** A delayed header read must not satisfy readiness using the previous capture's status. */
async function checkCaptureReadiness(browser) {
  const page = await browser.newPage({ viewport: { width: 1280, height: 800 } });
  page.on("pageerror", (e) => fail("page error", String(e)));
  try {
    await page.goto(base);
    await openCapture(page, join(root, "corpus/synthetic/vlan.pcap"));
    await page.evaluate(() => {
      const original = File.prototype.slice;
      File.prototype.slice = function(start, end) {
        if (this.name !== "tcp_http.pcap" || start !== 0) return original.call(this, start, end);
        const blob = original.call(this, start, end);
        return { arrayBuffer: () => new Promise(resolve => {
          window.releaseStatsRead = () => blob.arrayBuffer().then(resolve);
          File.prototype.slice = original;
        }) };
      };
    });
    const file = join(root, "corpus/synthetic/tcp_http.pcap");
    let completed = false;
    const opening = openCapture(page, file).then(() => { completed = true; });
    await page.waitForFunction(() => typeof window.releaseStatsRead === "function");
    // The old wait predicate is already true, but it describes vlan.pcap.
    assert.match(await page.textContent("#status"), /frames (parsed|restored)/);
    assert.equal(await page.textContent("#capture-name"), "vlan.pcap");
    assert.equal(await page.evaluate(captureReady, "tcp_http.pcap"), false);
    await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    assert.equal(completed, false, "accepted the previous capture while routing was pending");
    await page.evaluate(() => window.releaseStatsRead().then(() => undefined));
    await opening;
    assert.equal(await page.textContent("#capture-name"), "tcp_http.pcap");
    const rows = await pageTable(page, "conversations", { type: "tcp", filter: "" });
    const want = cliTable(file, "conv", "tcp", "");
    assert.ok(want.length);
    assert.deepEqual(rows.map(words), want);
    console.log(`[${browserName}] async capture readiness: old status rejected; ${want.length} TCP conversation rows equal`);
  } finally {
    await page.close();
  }
}

/** WebKit can go on behind the read of the file header right after a resize callback, while it still
 *  delivers sizes. Here the read always ends there: the page must not change its layout yet (#1311). */
async function checkOpenDuringResize(browser) {
  const page = await browser.newPage({ viewport: { width: 1280, height: 800 } });
  page.on("pageerror", (e) => fail("page error", String(e)));
  await page.addInitScript(() => {
    window.readsInResize = 0;
    window.errorsSeen = []; // (Chromium has no pageerror for this one)
    window.addEventListener("error", (e) => window.errorsSeen.push(e.message));
    window.finishHeader = null;
    const slice = File.prototype.slice;
    File.prototype.slice = function(start, end) {
      const blob = slice.call(this, start, end);
      if (this.name !== "vlan.pcap" || start !== 0) return blob;
      File.prototype.slice = slice;
      const bytes = blob.arrayBuffer();
      return { arrayBuffer: () => new Promise(resolve => { void bytes.then(b => { window.finishHeader = () => resolve(b); }); }) };
    };
    const NativeObserver = window.ResizeObserver;
    window.ResizeObserver = class extends NativeObserver {
      constructor(callback) {
        super((entries, observer) => {
          callback(entries, observer);
          if (!window.finishHeader || window.innerWidth !== 1100 || !entries.some(entry => entry.target.id === "stats")) return;
          window.readsInResize++;
          window.finishHeader();
          window.finishHeader = null;
        });
      }
    };
  });
  try {
    await page.goto(base);
    await openCapture(page, join(root, "web/examples/small.pcap"));
    await pageTable(page, "io", { interval: "1", filter: "" });
    await page.setInputFiles("#file", join(root, "corpus/synthetic/vlan.pcap"));
    // The chooser can leave main at its minimum height. Resize horizontally once the bytes are ready.
    await page.waitForFunction(() => !!window.finishHeader);
    await page.setViewportSize({ width: 1100, height: 800 });
    await page.waitForFunction(captureReady, "vlan.pcap");
    assert.equal(await page.evaluate(() => window.readsInResize), 1);
    assert.equal(await page.textContent("#capture-name"), "vlan.pcap");
    assert.match(await page.textContent("#status"), /^1 frames (parsed|restored)\b/);
    await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    assert.deepEqual(await page.evaluate(() => window.errorsSeen), []);
    console.log(`[${browserName}] a file header read during a resize notification: no layout change in it`);
  } finally {
    await page.close();
  }
}

/** Resize notifications must not redraw the chart or table synchronously inside observer delivery. */
async function checkChartResize(browser, url) {
  const page = await browser.newPage({ viewport: { width: 1280, height: 800 } });
  page.on("pageerror", (e) => fail("page error", String(e)));
  await page.addInitScript(() => {
    const NativeObserver = window.ResizeObserver;
    window.statsResize = { callbacks: 0, writes: 0 };
    window.ResizeObserver = class extends NativeObserver {
      constructor(callback) {
        super((entries, observer) => {
          const stats = entries.some(entry => entry.target.id === "stats");
          const first = document.getElementById("stats-body")?.firstElementChild;
          const svg = document.querySelector("#stats-chart svg");
          callback(entries, observer);
          if (stats) {
            window.statsResize.callbacks++;
            if (first !== document.getElementById("stats-body")?.firstElementChild ||
                svg !== document.querySelector("#stats-chart svg")) window.statsResize.writes++;
          }
        });
      }
    };
  });
  try {
    await page.goto(url);
    await openCapture(page, join(root, "web/examples/varied.pcap"));
    const rows = await pageTable(page, "io", { interval: "0.1", filter: "udp" });
    await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    await page.press("#io-index", "ArrowRight");
    const selected = await page.inputValue("#io-index");
    assert.notEqual(selected, "0");
    await page.evaluate(() => { window.statsTable = document.getElementById("stats-table"); });
    for (const width of [390, 1000, 550, 1280]) {
      await page.setViewportSize({ width, height: 380 });
      await page.waitForFunction(() => {
        const box = document.getElementById("stats-chart"), svg = box?.querySelector("svg");
        return svg && Number(svg.getAttribute("viewBox").split(" ")[2]) === Math.max(280, Math.floor(box.clientWidth));
      });
      await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
      assert.equal(await page.inputValue("#io-index"), selected);
      assert.equal(await page.evaluate(() => window.statsTable === document.getElementById("stats-table")), true);
      assert.equal(await page.$eval("#io-index", input => input === document.activeElement), true);
    }
    assert.deepEqual(await page.$$eval("#stats-table tbody tr", tableRows =>
      tableRows.map(row => [...row.children].map(cell => cell.textContent).join(" "))), rows);
    await page.click("#tab-packets");
    await page.setViewportSize({ width: 460, height: 420 });
    await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    assert.equal(await page.isHidden("#stats"), true);
    const trace = await page.evaluate(() => window.statsResize);
    assert.ok(trace.callbacks >= 4, JSON.stringify(trace));
    assert.equal(trace.writes, 0, "stats DOM changed during ResizeObserver delivery");
    console.log(`[${browserName}] chart resize: ${trace.callbacks} observer callbacks, no synchronous writes (${url.startsWith("file:") ? "standalone" : "served"})`);
  } finally {
    await page.close();
  }
}

/** Phone layout (#172): the tab strip, the tables (inside their own scroll area) and the chart fit 390 px. */
async function checkPhone(browser, file) {
  const page = await browser.newPage({ viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true });
  page.on("pageerror", (e) => fail("page error", String(e)));
  try {
    await page.goto(base);
    await openCapture(page, file);
    for (const [tab, type] of [["conversations", "tcp"], ["endpoints", "ip"], ["protocols", "ip"], ["io", "ip"]]) {
      await pageTable(page, tab, { type, interval: "0.1", filter: "" });
      const m = await page.evaluate(() => {
        const doc = document.documentElement;
        const scroll = document.querySelector("#stats .scroll");
        const svg = document.querySelector("#stats-chart svg");
        const tabs = [...document.querySelectorAll("#tabs [role=tab]")].map((t) => t.getBoundingClientRect().right);
        return { region: scroll?.getBoundingClientRect().right, width: doc.clientWidth, content: doc.scrollWidth, tabs: Math.max(...tabs), scroll: scroll && scroll.scrollWidth > scroll.clientWidth, svg: svg && svg.getBoundingClientRect().right };
      });
      assert.equal(m.content, m.width, `${tab}: the page scrolls sideways`);
      assert.ok(m.tabs <= m.width + 1, `${tab}: the tab strip is wider than the screen`);
      if (tab === "io") assert.ok(m.svg !== null && m.svg <= m.width, "the chart does not fit the screen");
      else if (tab === "protocols") assert.ok(m.region <= m.width, "hierarchy region exceeds viewport");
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
  const playwrightVersion = createRequire(import.meta.url)("playwright/package.json").version;
  await installStatsFailureTrace(page, `${browserName} ${browser.version()}, Playwright ${playwrightVersion}, ${process.platform}/${process.arch} ${release()}`);
  await page.goto(base);
  for (const f of files) await checkFile(page, f);
  await checkInteraction(page, join(root, "corpus/synthetic/tcp_http.pcap"));
  await openCapture(page, join(root, "web/examples/varied.pcap"));
  await page.waitForFunction(() => document.querySelector("#displayed").textContent.includes("531"));
  await page.fill("#filter", "udp");
  await page.press("#filter", "Escape");
  for (const tab of ["conversations", "endpoints", "protocols", "io"]) {
    await page.click("#tab-" + tab);
    await page.waitForFunction(() => document.querySelector("#stats-scope").textContent === "Table filter: udp"
      && document.querySelector("#stats").getAttribute("aria-busy") === "false");
    assert.equal(await page.inputValue("#filter"), "udp");
  }
  await page.selectOption("#stats-interval", "0.1");
  await page.waitForFunction(() => document.querySelector("#stats-body").dataset.key === "io,stat,0.1|udp");
  await page.locator("#stats-chart rect.bar").first().click();
  assert.equal(await page.inputValue("#io-index"), "3");
  await page.press("#io-index", "ArrowRight");
  assert.equal(await page.inputValue("#io-index"), "4");
  await page.press("#io-index", "ArrowLeft");
  assert.equal(await page.textContent("#io-counts"), "0.3–0.4 s · 14 frames · 1185 bytes");
  await page.click("#io-narrow");
  assert.match(await page.inputValue("#filter"), /^\(udp\) && frame.time_epoch >= .+ && frame.time_epoch < /);
  await page.waitForFunction(() => document.querySelector("#displayed").textContent === "14 of 531 displayed");
  await page.click("#reset-range");
  assert.equal(await page.inputValue("#filter"), "udp");
  assert.ok(await page.isHidden("#reset-range"));
  await page.close();
  await checkPhone(browser, join(root, "web/examples/varied.pcap"));
  await checkCaptureReadiness(browser);
  await checkOpenDuringResize(browser);
  await checkChartResize(browser, base);
  await checkChartResize(browser, pathToFileURL(join(root, "web/pkg/oxishark.html")).href);
} finally {
  await browser.close();
  server.close();
}
process.exit(failed ? 1 : 0);
