// "More statistics" tab (issue #703) against the CLI: for each capture and each statistic of the
// picker (plen, ptype, ip_hosts, ip_srcdst, dests, ip_ttl and their IPv6 forms, icmp,srt, icmpv6,srt,
// dns,tree, hosts), the text the page shows must equal `oxishark -r <capture> -q -z <stat>[,<filter>]`
// byte for byte (`-N d -z hosts` for the host names), with and without a display filter; a CLI
// refusal must show as the same message. The table drawn from a tree must have every row of the text.
// Also: the download gives the same text, a host row sets the filter, and the tab fits a phone.
// Usage: node tools/wasm/more-stats.mjs [chromium|webkit] [file.pcap ...]
// Needs `playwright` with the browser, and target/release/oxishark.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { cli } from "./stats-helpers.mjs";
import { serve } from "./serve.mjs";
import { MORE_STATS, parseTree } from "../../web/more-stats.mjs";

const root = resolve(fileURLToPath(import.meta.url), "../../..");
const playwright = createRequire(import.meta.url)("playwright");
const [browserName = "chromium", ...given] = process.argv.slice(2);
const files = given.length ? given.map((f) => resolve(f)) : [
  "web/examples/varied.pcap", "web/examples/icmp.pcap", "web/examples/ndp.pcap", "web/examples/nxdomain.pcap",
  "web/examples/fragments.pcap", "web/examples/dhcp.pcap", "corpus/synthetic/icmpv6_types.pcap",
  "corpus/synthetic/ip_fields.pcap", "corpus/synthetic/dns_basic.pcap",
].map((f) => join(root, f));
const FILTERS = ["", "udp or icmp or icmpv6", "frame.len > 100"];

let failed = false;
const fail = (msg, extra) => { failed = true; console.log(`FAIL ${msg}`, extra ?? ""); };

/** `{ text }` printed by the CLI, or `{ error }` (its message without the program name). */
function cliText(file, stat, filter) {
  const applies = MORE_STATS.find(([s]) => s === stat)[2];
  const z = applies && filter ? `${stat},${filter}` : stat;
  const args = ["-r", basename(file), "-q", ...(stat === "hosts" ? ["-N", "d"] : []), "-z", z];
  const r = spawnSync(cli, args, { cwd: dirname(file), encoding: "utf8", maxBuffer: 1 << 28 });
  if (r.status === 0) return { text: r.stdout };
  return { error: r.stderr.trim().replace(/^oxishark: /, "") };
}

/** Opens the tab with `stat` and `filter`, waits for that pass, returns what the page shows. */
async function pageResult(page, stat, filter) {
  await page.fill("#filter", filter);
  await page.press("#filter", "Escape");
  if (!(await page.$eval("#tab-more", (t) => t.getAttribute("aria-selected") === "true"))) await page.click("#tab-more");
  await page.selectOption("#stats-more-kind", stat);
  await page.waitForFunction((k) => document.getElementById("stats-body").dataset.key === k
    && document.getElementById("stats").getAttribute("aria-busy") === "false", `${stat}|${filter.trim()}`, { timeout: 60000 });
  return page.evaluate(() => ({
    text: document.getElementById("more-text")?.textContent ?? null,
    note: document.getElementById("stats-note").textContent,
    rows: [...document.querySelectorAll("#stats-table tbody tr")].map((r) => [...r.children].map((c) => c.textContent)),
  }));
}

async function checkFile(page, file, k) {
  const name = basename(file);
  if (await page.isVisible("#tab-packets")) await page.click("#tab-packets");
  await page.setInputFiles("#file", file);
  await page.waitForFunction(() => /frames (parsed|restored)|error/.test(document.getElementById("status").textContent), null, { timeout: 60000 });
  for (const filter of k % 2 ? FILTERS : FILTERS.slice(0, 2)) {
    for (const [stat, , applies] of MORE_STATS) {
      const tag = `${name} ${stat}${filter ? ` [${filter}]` : ""}`;
      const want = cliText(file, stat, filter);
      const got = await pageResult(page, stat, filter);
      if (want.error !== undefined) {
        if (got.text !== null || got.note !== want.error) fail(`${tag}: the CLI says "${want.error}", the page says "${got.note}"`);
        else console.log(`[${browserName}] ${tag}: same refusal`);
        continue;
      }
      if (got.text !== want.text) {
        const a = (got.text ?? "").split("\n");
        const b = want.text.split("\n");
        const i = b.findIndex((l, j) => l !== a[j]);
        fail(`${tag}: the text differs from the CLI at line ${i}`, JSON.stringify([a[i], b[i]]));
        continue;
      }
      if (filter && !applies && !got.note.includes("does not apply")) fail(`${tag}: no note that the filter does not apply`);
      const tree = parseTree(want.text);
      if (tree) {
        for (const r of tree.rows) {
          if (r.cells.length !== tree.columns.length || !/^\d+$/.test(r.cells[1])) fail(`${tag}: a row does not line up with the columns`, JSON.stringify(r));
        }
        const rows = tree.rows.map(({ level, cells: [topic, ...rest] }) => ["  ".repeat(level) + topic, ...rest]);
        assert.deepEqual(got.rows, rows, `${tag}: table rows`);
      }
      console.log(`[${browserName}] ${tag}: text equal${tree ? `, ${tree.rows.length} table rows` : ""}`);
    }
  }
}

/** The download gives the CLI text; a host row sets the filter and shows its packets. */
async function checkInteraction(page) {
  const varied = join(root, "web/examples/varied.pcap");
  if (await page.isVisible("#tab-packets")) await page.click("#tab-packets");
  await page.setInputFiles("#file", varied);
  await page.waitForFunction(() => document.querySelector("#displayed").textContent.includes("531"));
  await pageResult(page, "plen,tree", "");
  const [download] = await Promise.all([page.waitForEvent("download"), page.click("#more-download")]);
  assert.equal(download.suggestedFilename(), "plen-tree.txt");
  assert.equal(readFileSync(await download.path(), "utf8"), cliText(varied, "plen,tree", "").text);
  console.log(`[${browserName}] download: plen-tree.txt equals the CLI text`);

  const nxdomain = join(root, "web/examples/nxdomain.pcap");
  if (await page.isVisible("#tab-packets")) await page.click("#tab-packets");
  await page.setInputFiles("#file", nxdomain);
  await page.waitForFunction(() => /frames (parsed|restored)/.test(document.getElementById("status").textContent), null, { timeout: 60000 });
  const hosts = await pageResult(page, "hosts", "");
  assert.ok(hosts.rows.length > 0, "nxdomain.pcap has host names");
  const first = await page.$eval("#stats-table tbody tr", (r) => r.dataset.filter);
  await page.click("#stats-table tbody tr");
  await page.waitForFunction(() => !document.getElementById("grid").hidden, null, { timeout: 5000 });
  assert.equal(await page.inputValue("#filter"), first);
  const want = spawnSync(cli, ["-r", nxdomain, "-T", "fields", "-e", "frame.number", "-Y", first], { encoding: "utf8" }).stdout.split("\n").filter(Boolean).length;
  assert.ok(want > 0, `${first} matches no frame in the CLI`);
  await page.waitForFunction((w) => document.getElementById("displayed").textContent.startsWith(`${w} of `), want, { timeout: 30000 })
    .catch(async (e) => { throw new Error(`${e.message}: displayed "${await page.textContent("#displayed")}", want ${want}`); });
  console.log(`[${browserName}] host row click: filter "${first}" shows ${want} packets`);
}

/** At 390 px the tab strip, the picker and the table fit; the table scrolls in its own region. */
async function checkPhone(browser) {
  const page = await browser.newPage({ viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true });
  page.on("pageerror", (e) => fail("page error", String(e)));
  try {
    await page.goto(base);
    await page.setInputFiles("#file", join(root, "web/examples/varied.pcap"));
    await page.waitForFunction(() => /frames (parsed|restored)|error/.test(document.getElementById("status").textContent), null, { timeout: 60000 });
    for (const stat of ["dests,tree", "icmp,srt"]) {
      await pageResult(page, stat, "");
      const m = await page.evaluate(() => {
        const doc = document.documentElement;
        const right = (e) => e?.getBoundingClientRect().right ?? 0;
        const tabs = [...document.querySelectorAll("#tabs [role=tab]")].map(right);
        const regions = [...document.querySelectorAll("#stats .scroll")].filter((e) => e.offsetParent).map(right);
        return { width: doc.clientWidth, content: doc.scrollWidth, tabs: Math.max(...tabs), picker: right(document.getElementById("stats-more-kind")), regions: Math.max(0, ...regions) };
      });
      assert.equal(m.content, m.width, `${stat}: the page scrolls sideways`);
      assert.ok(m.tabs <= m.width + 1, `${stat}: the tab strip is wider than the screen`);
      assert.ok(m.picker <= m.width + 1, `${stat}: the picker is wider than the screen`);
      assert.ok(m.regions <= m.width + 1, `${stat}: a scroll region is wider than the screen`);
    }
    console.log(`[${browserName}] phone layout: 390 px, the More statistics tab fits`);
  } finally {
    await page.close();
  }
}

const server = await serve(0);
const base = `http://127.0.0.1:${server.address().port}/`;
const browser = await playwright[browserName].launch();
try {
  const page = await browser.newPage({ viewport: { width: 1280, height: 800 }, acceptDownloads: true });
  page.on("pageerror", (e) => fail("page error", String(e)));
  await page.goto(base);
  for (const [k, f] of files.entries()) await checkFile(page, f, k);
  await checkInteraction(page);
  await page.close();
  await checkPhone(browser);
} catch (e) {
  fail(String(e?.stack ?? e));
} finally {
  await browser.close();
  server.close();
}
process.exit(failed ? 1 : 0);
