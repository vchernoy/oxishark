// Problems tab (issue #701) against the CLI: on each capture, with and without a display filter, every
// group's count must equal the number of frames `oxishark -Y <its filter>` shows (the page's filter
// joined with `&&`), and a group with no frames must match none. A click on a group must put its
// filter in the box and show that many packets. At 390 px the tab must fit the screen.
// Usage: node tools/wasm/problems.mjs [chromium|webkit] [file.pcap ...]
// Needs `playwright` with the browser, and target/release/oxishark.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createRequire } from "node:module";
import { basename, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { cli } from "./stats-helpers.mjs";
import { serve } from "./serve.mjs";

const root = resolve(fileURLToPath(import.meta.url), "../../..");
const playwright = createRequire(import.meta.url)("playwright");
const [browserName = "chromium", ...given] = process.argv.slice(2);
const files = given.length ? given.map((f) => resolve(f)) : [
  "web/examples/retransmission.pcap", "web/examples/teardown.pcap", "web/examples/bad.pcap", "web/examples/nxdomain.pcap",
  "web/examples/varied.pcap", "web/examples/portscan.pcap", "corpus/synthetic/tcp_http.pcap",
].map((f) => join(root, f));
const FILTERS = ["", "tcp", "ip.addr == 10.0.0.0/8"];

let failed = false;
const fail = (msg, extra) => { failed = true; console.log(`FAIL ${msg}`, extra ?? ""); };
const shown = (file, filter) => execFileSync(cli, ["-r", file, "-Y", filter, "-T", "fields", "-e", "frame.number"], { encoding: "utf8", maxBuffer: 1 << 28 }).split("\n").filter(Boolean).length;
const opened = (page) => page.waitForFunction(() => /frames (parsed|restored)|error/.test(document.getElementById("status").textContent), null, { timeout: 60000 });

/** Opens the Problems tab with `filter`; returns the groups found and those with no frames. */
async function pageProblems(page, filter) {
  await page.fill("#filter", filter);
  await page.press("#filter", "Escape");
  if (!(await page.$eval("#tab-problems", (t) => t.getAttribute("aria-selected") === "true"))) await page.click("#tab-problems");
  await page.waitForFunction((k) => document.getElementById("stats-body").dataset.key === k
    && document.getElementById("stats").getAttribute("aria-busy") === "false", `problems|${filter.trim()}`, { timeout: 60000 });
  return page.evaluate(() => ({
    found: [...document.querySelectorAll("#stats-table tbody tr")].map((r) => ({ id: r.dataset.group, filter: r.dataset.filter, count: Number(r.children[2].textContent.replace(/,/g, "")), severity: r.children[0].textContent })),
    clean: [...document.querySelectorAll("#problems-clean li")].map((l) => ({ id: l.dataset.group, filter: l.dataset.filter })),
  }));
}

async function checkFile(page, file) {
  const name = basename(file);
  if (await page.isVisible("#tab-packets")) await page.click("#tab-packets");
  await page.setInputFiles("#file", file);
  await opened(page);
  for (const filter of FILTERS) {
    const got = await pageProblems(page, filter);
    assert.ok(got.found.length + got.clean.length >= 19, `${name}: every group is listed`);
    for (const g of got.found) {
      const want = shown(file, g.filter);
      if (g.count !== want) fail(`${name} [${filter}] ${g.id}: page ${g.count}, oxishark -Y "${g.filter}" ${want}`);
      if (!["Error", "Warning", "Note"].includes(g.severity)) fail(`${name} ${g.id}: severity ${g.severity}`);
    }
    for (const g of got.clean) {
      const want = shown(file, g.filter);
      if (want !== 0) fail(`${name} [${filter}] ${g.id}: the page found no frames, oxishark -Y "${g.filter}" shows ${want}`);
    }
    console.log(`[${browserName}] ${name}${filter ? ` [${filter}]` : ""}: ${got.found.map((g) => `${g.id} ${g.count}`).join(", ") || "no problems"}; counts equal`);
  }
}

/** A click on a group sets its filter and shows its frames. */
async function checkClick(page) {
  const file = join(root, "web/examples/teardown.pcap");
  if (await page.isVisible("#tab-packets")) await page.click("#tab-packets");
  await page.setInputFiles("#file", file);
  await opened(page);
  const got = await pageProblems(page, "");
  const rst = got.found.find((g) => g.id === "rst");
  assert.ok(rst, "teardown.pcap has resets");
  await page.click("#stats-table tbody tr[data-group=rst]");
  await page.waitForFunction(() => !document.getElementById("grid").hidden, null, { timeout: 5000 });
  assert.equal(await page.inputValue("#filter"), rst.filter);
  await page.waitForFunction((w) => document.getElementById("displayed").textContent.startsWith(`${w} of `), rst.count, { timeout: 30000 });
  console.log(`[${browserName}] click: "${rst.filter}" shows ${rst.count} packets`);
  // With a page filter, the click keeps it.
  const within = await pageProblems(page, "tcp.port == 80");
  const row = within.found.find((g) => g.id === "rst");
  if (row) {
    await page.click("#stats-table tbody tr[data-group=rst]");
    await page.waitForFunction(() => !document.getElementById("grid").hidden, null, { timeout: 5000 });
    assert.equal(await page.inputValue("#filter"), "(tcp.port == 80) && (tcp.flags.reset == 1)");
    await page.waitForFunction((w) => document.getElementById("displayed").textContent.startsWith(`${w} of `), row.count, { timeout: 30000 });
    console.log(`[${browserName}] click within a filter: ${row.count} packets`);
  }
}

async function checkPhone(browser) {
  const page = await browser.newPage({ viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true });
  page.on("pageerror", (e) => fail("page error", String(e)));
  try {
    await page.goto(base);
    await page.setInputFiles("#file", join(root, "web/examples/bad.pcap"));
    await opened(page);
    await pageProblems(page, "");
    const m = await page.evaluate(() => {
      const right = (e) => e?.getBoundingClientRect().right ?? 0;
      return { width: document.documentElement.clientWidth, content: document.documentElement.scrollWidth, tabs: Math.max(...[...document.querySelectorAll("#tabs [role=tab]")].map(right)), region: right(document.querySelector("#stats .scroll")) };
    });
    assert.equal(m.content, m.width, "the page scrolls sideways");
    assert.ok(m.tabs <= m.width + 1, "the tab strip is wider than the screen");
    assert.ok(m.region <= m.width + 1, "the table region is wider than the screen");
    console.log(`[${browserName}] phone layout: 390 px, the Problems tab fits`);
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
  await checkClick(page);
  await page.close();
  await checkPhone(browser);
} catch (e) {
  fail(String(e?.stack ?? e));
} finally {
  await browser.close();
  server.close();
}
process.exit(failed ? 1 : 0);
