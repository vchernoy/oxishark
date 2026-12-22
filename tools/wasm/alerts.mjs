// Alerts tab of the page (docs/oxiwatch.md, "Rules and notice.log") against the `oxiwatch` command:
// with every built-in rule on, the "Download notice.log" text must equal
// `oxiwatch -r <capture> --rules crates/oxiwatch/rules/builtin.rules --stdout --log notice` line by
// line (except the #open/#close clock lines), the table must have one row per notice, and a click on
// an alert must set a display filter that shows exactly the packets `oxishark -Y <filter>` selects.
// Turning a rule off removes its alerts (and is remembered), the user's own rules add theirs, a
// mistake in them is reported, and the tab fits a 390 px phone screen.
// Usage: node tools/wasm/alerts.mjs [chromium|webkit] [file.pcap ...]
// Needs `playwright` with the browser, target/release/oxishark and target/release/oxiwatch.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { serve } from "./serve.mjs";

const root = resolve(fileURLToPath(import.meta.url), "../../..");
const playwright = createRequire(import.meta.url)("playwright");
const [browserName = "chromium", ...given] = process.argv.slice(2);
const files = given.length ? given.map((f) => resolve(f)) : [
  "web/examples/portscan.pcap", "web/examples/nxdomain.pcap", "web/examples/varied.pcap", "web/examples/small.pcap",
  "crates/oxiwatch/tests/data/rules_events.pcap",
].map((f) => join(root, f));
const oxishark = join(root, "target/release/oxishark");
const oxiwatch = join(root, "target/release/oxiwatch");
const builtin = join(root, "crates/oxiwatch/rules/builtin.rules");

const body = (text) => text.split("\n").filter((l) => l && !l.startsWith("#open") && !l.startsWith("#close"));
const notices = (file, rules = [builtin]) =>
  execFileSync(oxiwatch, ["-r", file, ...rules.flatMap((r) => ["--rules", r]), "--stdout", "--log", "notice"], { encoding: "utf8" });

async function open(page, file) {
  if (await page.isVisible("#tab-packets")) await page.click("#tab-packets");
  await page.setInputFiles("#file", file);
  await page.waitForFunction(() => /frames (parsed|restored)|error/.test(document.getElementById("status").textContent), null, { timeout: 60000 });
  await page.evaluate(() => { delete document.getElementById("stats-body").dataset.key; });
}

/** Opens the Alerts tab and waits for its table (or its error). */
async function alerts(page) {
  if (!(await page.$eval("#tab-alerts", (t) => t.getAttribute("aria-selected") === "true"))) await page.click("#tab-alerts");
  await page.waitForFunction(() => document.getElementById("stats-body").dataset.key === "conn|" && document.getElementById("alert-rules"), null, { timeout: 60000 });
  while (await page.$("#stats-all")) await page.click("#stats-all");
}

/** Waits until the table on screen is for a new notices answer, after `act`. */
async function redrawn(page, act) {
  await page.evaluate(() => { document.getElementById("alert-rules").dataset.old = "1"; });
  await act();
  await page.waitForFunction(() => { const r = document.getElementById("alert-rules"); return r && !r.dataset.old; }, null, { timeout: 30000 });
}

async function downloaded(page) {
  const [download] = await Promise.all([page.waitForEvent("download"), page.click("#notice-download")]);
  assert.equal(download.suggestedFilename(), "notice.log");
  return readFileSync(await download.path(), "utf8");
}

const rowsOf = (page) => page.$$eval("#stats-table tbody tr", (r) => r.map((x) => [x.children[1].textContent, x.dataset.filter ?? ""]));

async function checkFile(page, file) {
  const name = file.split("/").pop();
  await open(page, file);
  await alerts(page);
  const want = notices(file);
  const wantRows = body(want).filter((l) => !l.startsWith("#"));
  const rows = await rowsOf(page);
  assert.equal(rows.length, wantRows.length, `${name}: alerts in the table`);
  assert.deepEqual(rows.map(([note]) => note), wantRows.map((l) => l.split("\t")[10]), `${name}: alert names`);
  if (!rows.length) {
    assert.ok(await page.isDisabled("#notice-download"), `${name}: download with no alerts`);
    console.log(`[${browserName}] ${name}: no alerts, as oxiwatch`);
    return;
  }
  assert.deepEqual(body(await downloaded(page)), body(want), `${name}: notice.log differs from oxiwatch`);
  assert.ok(rows.every(([, f]) => f), `${name}: an alert without packets`);
  console.log(`[${browserName}] ${name}: ${rows.length} alerts (${rows.map(([n]) => n).join(", ")}), download equals oxiwatch`);
}

async function checkClick(page, file) {
  await open(page, file);
  await alerts(page);
  const [[note, filter]] = await rowsOf(page);
  await page.click("#stats-table tbody tr");
  await page.waitForFunction(() => !document.getElementById("grid").hidden, null, { timeout: 5000 });
  assert.equal(await page.inputValue("#filter"), filter);
  const want = execFileSync(oxishark, ["-r", file, "-T", "fields", "-e", "frame.number", "-Y", filter], { encoding: "utf8" }).split("\n").filter(Boolean).length;
  assert.ok(want > 0, "the alert's filter selects packets");
  await page.waitForFunction((w) => Number(document.getElementById("range").textContent.split(" of ")[1]) === w, want, { timeout: 30000 });
  console.log(`[${browserName}] ${note} click: ${want} packets`);
  await page.fill("#filter", "");
  await page.press("#filter", "Escape");
}

async function checkSwitches(page, file) {
  await open(page, file);
  await alerts(page);
  const before = (await rowsOf(page)).map(([n]) => n);
  assert.ok(before.includes("Scan::Port_Scan"), "the port scan fires");
  // Turning the rule off removes its alerts; the switch is remembered on the next visit.
  await redrawn(page, () => page.uncheck("#alert-rules input[value='Scan::Port_Scan']"));
  const after = (await rowsOf(page)).map(([n]) => n);
  assert.deepEqual(after, before.filter((n) => n !== "Scan::Port_Scan"), "rule off");
  await page.reload();
  await open(page, file);
  await alerts(page);
  assert.equal(await page.isChecked("#alert-rules input[value='Scan::Port_Scan']"), false, "the switch is remembered");
  await redrawn(page, () => page.check("#alert-rules input[value='Scan::Port_Scan']"));
  assert.deepEqual((await rowsOf(page)).map(([n]) => n), before, "rule on again");
  // The user's own rules: notices equal oxiwatch with the same file, a mistake is reported.
  const mine = "rule My::Rejects {\n    where conn_state == REJ\n    group id.orig_h\n    above 4\n}\n";
  await page.click("#alert-own summary");
  await page.fill("#alert-custom", mine);
  await redrawn(page, () => page.click("#alert-apply"));
  const own = join(root, "target/alerts-mine.rules");
  writeFileSync(own, mine);
  assert.deepEqual(body(await downloaded(page)), body(notices(file, [builtin, own])), "own rules differ from oxiwatch");
  assert.ok((await rowsOf(page)).some(([n]) => n === "My::Rejects"), "own rule fired");
  await page.fill("#alert-custom", "rule Broken {\n    above\n}\n");
  await redrawn(page, () => page.click("#alert-apply"));
  assert.match(await page.textContent("#stats-note"), /your rules: line \d+/, "a mistake is reported");
  await page.fill("#alert-custom", "");
  await redrawn(page, () => page.click("#alert-apply"));
  assert.deepEqual((await rowsOf(page)).map(([n]) => n), before, "own rules removed");
  console.log(`[${browserName}] switches: a rule off removes its alerts and is remembered; own rules equal oxiwatch; mistakes reported`);
}

async function checkPhone(browser, file) {
  const page = await browser.newPage({ viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true });
  page.on("pageerror", (e) => fail("page error", String(e)));
  try {
    await page.goto(base);
    await open(page, file);
    await alerts(page);
    const m = await page.evaluate(() => {
      const doc = document.documentElement;
      const right = (id) => document.getElementById(id).getBoundingClientRect().right;
      return { width: doc.clientWidth, content: doc.scrollWidth, download: right("notice-download"), rules: right("alert-rules") };
    });
    assert.equal(m.content, m.width, "the page scrolls sideways");
    assert.ok(m.download <= m.width && m.rules <= m.width + 1, "the Alerts controls are off screen");
    await page.tap("#stats-table tbody tr");
    await page.waitForFunction(() => !document.getElementById("grid").hidden, null, { timeout: 5000 });
    console.log(`[${browserName}] phone: 390 px fits, tap on an alert shows packets`);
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
  await checkClick(page, join(root, "web/examples/portscan.pcap"));
  await checkClick(page, join(root, "web/examples/nxdomain.pcap"));
  await checkSwitches(page, join(root, "web/examples/portscan.pcap"));
  await page.close();
  await checkPhone(browser, join(root, "web/examples/portscan.pcap"));
} finally {
  await browser.close();
  server.close();
}
process.exit(failed ? 1 : 0);
