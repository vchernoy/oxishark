// Connections tab of the page (docs/oxiwatch.md) against the `oxiwatch` command: for each capture the
// "Download conn.log" text must equal `oxiwatch -r <capture> --stdout` line by line (except the
// #open/#close clock lines), the table must have one row per connection, and every protocol log in
// the tab's log picker (dns.log, http.log, ssl.log, x509.log, files.log, ftp.log, ssh.log, dhcp.log, ntp*.log) must have
// one row per line of `oxiwatch -r <capture> --stdout --log <name>` and download exactly that text. A click
// on a row (of conn.log or of a protocol log) must set its connection's display filter and show
// exactly the packets `oxishark -Y <filter>` selects (not those of another connection on the same ports), and on a 390 px phone screen the tab strip and
// the page must fit while the table scrolls in its own container.
// Usage: node tools/wasm/connections.mjs [chromium|webkit] [file.pcap ...]
// Needs `playwright` with the browser, target/release/oxishark and target/release/oxiwatch.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { createRequire } from "node:module";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { serve } from "./serve.mjs";
import { checkLogExamples } from "./log-examples.mjs";
import { checkEve } from "./eve.mjs";
import { checkLogs as checkImportedLogs } from "./logs.mjs";

const root = resolve(fileURLToPath(import.meta.url), "../../..");
const playwright = createRequire(import.meta.url)("playwright");
const [browserName = "chromium", ...given] = process.argv.slice(2);
// Every capture of web/examples and captures that give the other logs (ssl, ftp, ssh, dhcp, ntp).
const examples = readdirSync(join(root, "web/examples")).filter((f) => f.endsWith(".pcap")).sort().map((f) => `web/examples/${f}`);
const files = given.length ? given.map((f) => resolve(f)) : [
  ...examples,
  "corpus/synthetic/tcp_http.pcap", "corpus/synthetic/arp_icmp.pcap", "corpus/loopback/dns_loopback.pcap",
  "corpus/synthetic/tls12_443.pcap", "corpus/synthetic/dhcp_lease.pcap", "corpus/synthetic/edge_seed100.pcap",
  "crates/oxiwatch/tests/data/ftp_cases.pcap", "crates/oxiwatch/tests/data/zeek_ssh.pcap", "crates/oxiwatch/tests/data/zeek_ntp.pcap",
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

async function downloaded(page, name = "conn") {
  const [download] = await Promise.all([page.waitForEvent("download"), page.click("#conn-download")]);
  assert.equal(download.suggestedFilename(), `${name}.log`);
  return readFileSync(await download.path(), "utf8");
}

/** Shows one log of the Connections tab (the tab must be open with its result). */
async function pickLog(page, name) {
  await page.selectOption("#conn-log", name);
  await page.waitForFunction((n) => document.getElementById("conn-download")?.textContent === `Download ${n}.log`, name, { timeout: 5000 });
  while (await page.$("#stats-all")) await page.click("#stats-all");
}

/** Each protocol log of the picker against `oxiwatch --stdout --log <name>`; returns the logs with rows. */
async function checkLogs(page, file, name) {
  const logs = await page.$$eval("#conn-log option", (o) => o.map((x) => [x.value, x.disabled]));
  assert.ok(logs.length >= 7, `${name}: the log picker lists ${logs.length} logs`);
  const shown = [];
  for (const [log, disabled] of logs) {
    if (log === "conn") continue;
    const want = execFileSync(oxiwatch, ["-r", file, "--stdout", "--log", log], { encoding: "utf8" });
    const wantRows = body(want).filter((l) => !l.startsWith("#")).length;
    if (disabled) {
      assert.equal(want, "", `${name}: ${log}.log is empty in the page but not in oxiwatch`);
      continue;
    }
    await pickLog(page, log);
    const rows = await page.$$eval("#stats-table tbody tr", (r) => r.length);
    assert.equal(rows, wantRows, `${name}: rows of ${log}.log`);
    const cols = await page.$$eval("#stats-table thead th", (t) => t.map((x) => x.textContent).join("\t"));
    assert.equal(cols, want.split("\n").find((l) => l.startsWith("#fields\t")).slice(8), `${name}: columns of ${log}.log`);
    assert.deepEqual(body(await downloaded(page, log)), body(want), `${name}: ${log}.log differs from oxiwatch`);
    const unfiltered = await page.$$eval("#stats-table tbody tr", (r) => r.filter((x) => !x.dataset.filter).length);
    assert.equal(unfiltered, 0, `${name}: ${log}.log rows without a display filter`);
    shown.push(`${log} ${rows}`);
  }
  await pickLog(page, "conn");
  return shown;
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
  const logs = await checkLogs(page, file, name);
  console.log(`[${browserName}] ${name}: ${rows} connections${logs.length ? `, ${logs.join(", ")}` : ""}; downloads equal oxiwatch`);
  // A display filter restricts the connections to its frames.
  await connections(page, "tcp");
  assert.equal(await page.$("#log-cli code"), null, "no whole-input command for a filtered log");
  const tcpRows = await page.$$eval("#stats-table tbody tr", (r) => r.map((x) => x.children[3].textContent));
  // An ICMP error that quotes a TCP header matches `tcp` too (its connection is the ICMP one).
  assert.ok(tcpRows.every((p) => p === "tcp" || p.startsWith("icmp ")), `${name}: non-TCP rows with filter tcp`);
  await connections(page, "");
}

/** A matching-scope download must reproduce a nonempty subset, including its protocol logs (#964). */
async function checkFilteredDownloads(page, file) {
  const filter = "frame.number <= 8"; // First four of eight complete DNS exchanges.
  const dir = mkdtempSync(join(tmpdir(), "oxishark-matching-"));
  const subset = join(dir, "first-four.pcap");
  try {
    execFileSync(oxishark, ["-r", file, "-Y", filter, "-w", subset]);
    await open(page, file);
    await connections(page, filter);
    for (const [scope, capture, count] of [["matching", subset, 4], ["whole", file, 8]]) {
      if (scope === "whole") {
        await page.selectOption("#stats-scope-choice", scope);
        await page.waitForFunction(() => document.getElementById("stats-body").dataset.key === "conn|");
      }
      assert.equal(await page.inputValue("#stats-scope-choice"), scope);
      assert.equal(await page.inputValue("#filter"), filter);
      for (const name of ["conn", "dns"]) {
        await pickLog(page, name);
        const want = execFileSync(oxiwatch, ["-r", capture, "--stdout", "--log", name], { encoding: "utf8" });
        assert.equal(body(want).filter(line => !line.startsWith("#")).length, count, `${scope} ${name} rows`);
        assert.deepEqual(body(await downloaded(page, name)), body(want), `${scope} ${name} download`);
        if (scope === "matching") {
          assert.equal(await page.$("#log-cli code"), null);
          assert.match(await page.textContent("#log-cli"), /save the filtered capture first/);
        } else {
          assert.equal(await page.textContent("#log-cli code"), `oxiwatch -r CAPTURE.pcap --stdout --log ${name}`);
        }
      }
    }
    await pickLog(page, "conn");
    await page.fill("#filter", "");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

async function checkClick(page, file) {
  await open(page, file);
  await connections(page, "");
  assert.equal(await page.textContent("#log-cli code"), "oxiwatch -r CAPTURE.pcap --stdout --log conn");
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
  // A click on a dns.log row shows the packets of its connection; sorting by trans_id orders it.
  await page.fill("#filter", "");
  await connections(page, "");
  await pickLog(page, "dns");
  assert.equal(await page.textContent("#log-cli code"), "oxiwatch -r CAPTURE.pcap --stdout --log dns");
  const transId = (await page.$$eval("#stats-table thead th", (t) => t.map((x) => x.textContent))).indexOf("trans_id") + 1;
  await page.click(`#stats-table thead th:nth-child(${transId}) button`);
  const ids = await page.$$eval(`#stats-table tbody td:nth-child(${transId})`, (t) => t.map((x) => Number(x.textContent)));
  assert.deepEqual([...ids].sort((a, b) => b - a), ids, "dns.log sorted by trans_id, largest first");
  const dnsFilter = await page.$eval("#stats-table tbody tr", (r) => r.dataset.filter);
  await page.click("#stats-table tbody tr");
  await page.waitForFunction(() => !document.getElementById("grid").hidden, null, { timeout: 5000 });
  assert.equal(await page.inputValue("#filter"), dnsFilter);
  const dnsWant = execFileSync(oxishark, ["-r", file, "-T", "fields", "-e", "frame.number", "-Y", dnsFilter], { encoding: "utf8" }).split("\n").filter(Boolean).length;
  await page.waitForFunction((w) => Number(document.getElementById("range").textContent.split(" of ")[1]) === w, dnsWant, { timeout: 30000 });
  console.log(`[${browserName}] dns.log row click: filter "${dnsFilter}" shows ${dnsWant} packets`);
  await page.fill("#filter", "");
  // Back to conn.log for the next checks.
  await connections(page, "");
  await pickLog(page, "conn");
  await page.fill("#filter", "");
}

/** Connections one after the other on the same ports: each row shows its own packets only (#779). */
async function checkSamePorts(page, file) {
  await open(page, file);
  await connections(page, "");
  const rows = await page.$$eval("#stats-table tbody tr", (r) => r.map((x) => x.dataset.filter));
  const first = rows.findIndex((f) => f.includes("tcp.port == 40001"));
  for (const [row, packets] of [[first, 8], [first + 1, 1]]) {
    assert.ok(rows[row].includes("tcp.port == 40001"), "two rows on port 40001");
    await connections(page, "");
    await page.click(`#stats-table tbody tr:nth-child(${row + 1})`);
    await page.waitForFunction((w) => !document.getElementById("grid").hidden && Number(document.getElementById("range").textContent.split(" of ")[1]) === w, packets, { timeout: 30000 });
    assert.equal(await page.inputValue("#filter"), rows[row]);
  }
  await page.fill("#filter", "");
  console.log(`[${browserName}] two connections on the same ports: 8 packets and 1 packet`);
}

/** The JA3, JA4 and HASSH columns: by the box above ssl.log, and by a rule that names one (#878). */
async function checkFingerprints(page, file) {
  const want = (log) => execFileSync(oxiwatch, ["-r", file, "--fingerprints", "--stdout", "--log", log], { encoding: "utf8" });
  const columns = () => page.$$eval("#stats-table thead th", (t) => t.map((x) => x.textContent));
  await open(page, file);
  await connections(page, "");
  await pickLog(page, "ssl");
  assert.ok(!(await columns()).includes("ja3"), "ja3 without asking for it");
  await page.check("#conn-fingerprints");
  await page.waitForFunction(() => document.getElementById("stats-body").dataset.key === "conn,fingerprints|", null, { timeout: 60000 });
  for (const log of ["ssl", "ssh"]) {
    await pickLog(page, log);
    assert.equal(await page.textContent("#log-cli code"), `oxiwatch -r CAPTURE.pcap --fingerprints --stdout --log ${log}`);
    assert.deepEqual(body(await downloaded(page, log)), body(want(log)), `${log}.log with fingerprints differs from oxiwatch`);
  }
  await page.uncheck("#conn-fingerprints");
  await page.waitForFunction(() => document.getElementById("stats-body").dataset.key === "conn|", null, { timeout: 60000 });
  assert.ok(!(await columns()).includes("hassh"), "hassh after the box was cleared");
  // A rule switches them on.
  await page.click("#tab-alerts");
  await page.waitForSelector("#alert-custom", { state: "attached" });
  await page.evaluate(() => { document.getElementById("alert-own").open = true; });
  await page.fill("#alert-custom", 'rule My::Client { log ssl; where ja3 == "11138d9933242c3a03b6aad35a296476"; group id.orig_h; above 0 }');
  await page.click("#alert-apply");
  await page.waitForFunction(() => /My::Client/.test(document.getElementById("stats-table")?.textContent ?? ""), null, { timeout: 60000 });
  assert.equal(await page.$$eval("#stats-table tbody tr", (r) => r.length), 1, "one client is on the list");
  await page.evaluate(() => { document.getElementById("alert-own").open = true; });
  await page.fill("#alert-custom", "");
  await page.click("#alert-apply");
  console.log(`[${browserName}] fingerprints: ssl.log and ssh.log equal oxiwatch --fingerprints, and a rule on ja3 switches them on`);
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
    await pickLog(page, "http");
    const w = await page.evaluate(() => ({ width: document.documentElement.clientWidth, content: document.documentElement.scrollWidth, picker: document.getElementById("conn-log").getBoundingClientRect().right }));
    assert.equal(w.content, w.width, "the page scrolls sideways with http.log");
    assert.ok(w.picker <= w.width, "the log picker is off screen");
    await page.tap("#stats-table tbody tr");
    await page.waitForFunction(() => !document.getElementById("grid").hidden, null, { timeout: 5000 });
    console.log(`[${browserName}] phone: 390 px fits (conn.log and http.log), table scrolls in its container, tap shows packets`);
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
  await checkFilteredDownloads(page, join(root, "web/examples/nxdomain.pcap"));
  await checkClick(page, join(root, "web/examples/varied.pcap"));
  await checkSamePorts(page, join(root, "crates/oxiwatch/tests/data/conn_timers.pcap"));
  await checkFingerprints(page, join(root, "crates/oxiwatch/tests/data/fingerprints.pcap"));
  await page.close();
  await checkPhone(browser, join(root, "web/examples/varied.pcap"));
  await checkImportedLogs(browser, base, root, oxiwatch);
  await checkEve(browser, base, root);
  await checkLogExamples(browser, base, root);
} finally {
  await browser.close();
  server.close();
}
process.exit(failed ? 1 : 0);
