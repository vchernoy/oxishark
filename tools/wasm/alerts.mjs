// Alerts tab of the page (docs/oxiwatch.md, "Rules and notice.log") against the `oxiwatch` command:
// with every built-in rule on, the "Download notice.log" text must equal
// `oxiwatch -r <capture> --rules crates/oxiwatch/rules/builtin.rules --stdout --log notice` line by
// line (except the #open/#close clock lines), the table must have one row per notice, and a click on
// an alert must set a display filter that shows exactly the packets `oxishark -Y <filter>` selects.
// Turning a rule off removes its alerts (and is remembered), the user's own rules add theirs, a
// mistake in them is reported, the rule library (built-in and example rules, hints from the open
// file, Edit makes a copy in My rules) works, an alert over alerts opens those behind it, and the tab fits a 390 px phone screen.
// Usage: node tools/wasm/alerts.mjs [chromium|webkit] [file.pcap ...]
// Needs `playwright` with the browser, target/release/oxishark and target/release/oxiwatch.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { repeatedEndpoint } from "./alert-fixtures.mjs";
import { checkButtons } from "./scheme.mjs";
import { serve } from "./serve.mjs";
import { openCapture } from "./stats-helpers.mjs";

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
  await openCapture(page, file);
  await page.evaluate(() => { delete document.getElementById("stats-body").dataset.key; });
}

/** Wait for both the connection pass and the alert rule evaluation. */
async function alerts(page) {
  if (!(await page.$eval("#tab-alerts", (t) => t.getAttribute("aria-selected") === "true"))) await page.click("#tab-alerts");
  await page.waitForFunction(() => document.getElementById("stats").getAttribute("aria-busy") !== "true"
    && document.getElementById("stats-body").dataset.key === "conn|" && document.getElementById("alert-rules"), null, { timeout: 60000 });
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

/** The frame numbers on screen in the packet list, top to bottom (the first column is "No."). */
async function shownFrames(page, count) {
  await page.waitForFunction((n) => Number(document.getElementById("range").textContent.split(" of ")[1]) === n
    && document.querySelectorAll("#rows .r").length === n
    && [...document.querySelectorAll("#rows .r")].every((r) => r.firstChild.textContent !== ""), count, { timeout: 30000 });
  assert.equal(await page.$eval("#headrow .h", (h) => h.textContent.trim().split(/\s/)[0]), "No.", "the first column is the frame number");
  const rows = await page.$$eval("#rows .r", (rs) => rs.map((r) => [Number(r.dataset.row), Number(r.firstChild.textContent)]));
  return rows.sort((x, y) => x[0] - y[0]).map(([, n]) => n);
}

/**
 * A click on the alert `note` must show exactly the frames `expected` (numbers known from how the
 * capture is made, in capture order), in the page and in `oxishark -Y <the filter the row gave>`.
 * Going to the Alerts tab and back must keep that selection.
 */
async function checkClick(page, file, note, expected) {
  await open(page, file);
  await alerts(page);
  const rows = await rowsOf(page);
  const at = rows.findIndex(([n]) => n === note);
  assert.ok(at >= 0, `${note}: the alert is in the table (${rows.map(([n]) => n).join(", ")})`);
  const filter = rows[at][1];
  await page.click(`#stats-table tbody tr:nth-child(${at + 1})`);
  await page.waitForFunction(() => !document.getElementById("grid").hidden, null, { timeout: 5000 });
  assert.equal(await page.inputValue("#filter"), filter);
  const cli = execFileSync(oxishark, ["-r", file, "-T", "fields", "-e", "frame.number", "-Y", filter], { encoding: "utf8" })
    .split("\n").filter(Boolean).map(Number);
  assert.deepEqual(cli, expected, `${note}: oxishark -Y ${filter} selects other frames than the capture holds for this alert`);
  assert.deepEqual(await shownFrames(page, expected.length), expected, `${note}: the page shows other frames`);
  // Back to the alerts and to the packets again: same filter, same frames.
  await page.click("#tab-alerts");
  await page.click("#tab-packets");
  assert.equal(await page.inputValue("#filter"), filter, `${note}: the filter survives a visit to the Alerts tab`);
  assert.deepEqual(await shownFrames(page, expected.length), expected, `${note}: the frames survive a visit to the Alerts tab`);
  console.log(`[${browserName}] ${note} click: frames ${expected.join(", ")}`);
  await page.fill("#filter", "");
  await page.press("#filter", "Escape");
}

/**
 * The scope of the connection pass (#964): the Alerts tab works on the whole input, as `oxiwatch -r` does,
 * unless "Frames matching the filter" is chosen. nxdomain.pcap has one DNS::NXDOMAIN_Storm; the requests
 * alone (`dns.flags.response == 0`) hold no NXDOMAIN answer, so a recomputation over them has none.
 */
async function checkScope(page, file) {
  const requests = "dns.flags.response == 0";
  const command = "oxiwatch -r CAPTURE.pcap --rules crates/oxiwatch/rules/builtin.rules --stdout --log notice";
  const settled = (key) => page.waitForFunction((k) => document.getElementById("stats").getAttribute("aria-busy") !== "true"
    && document.getElementById("stats-body").dataset.key === k && document.getElementById("alert-rules"), key, { timeout: 60000 });
  const scope = () => page.textContent("#stats-scope");
  const dnsCount = page.locator("#alert-rules .rule").filter({ has: page.locator("input[value='DNS::NXDOMAIN_Storm']") }).locator(".alert-count");
  const names = async () => (await rowsOf(page)).map(([n]) => n);
  await open(page, file);
  // Reuse an unfiltered Connections pass. Alerts must still apply its own
  // whole-input setting when the user types a filter.
  await page.click("#tab-connections");
  await page.waitForSelector("#conn-log");
  assert.equal(await page.inputValue("#stats-scope-choice"), "matching");
  await alerts(page);
  assert.equal(await page.inputValue("#stats-scope-choice"), "whole", "alerts start on the whole input");
  assert.match(await scope(), /^Scope: whole input$/);
  assert.deepEqual(await names(), ["DNS::NXDOMAIN_Storm"], "the full log has one storm");
  await checkDnsRule(page);
  assert.equal(await page.textContent("#log-cli code"), command);
  // A filter does not change the whole-input pass (no new count), and the scope line says so.
  await page.fill("#filter", requests);
  await page.press("#filter", "Escape");
  await page.waitForTimeout(600);
  assert.equal(await page.getAttribute("#stats", "aria-busy"), "false");
  assert.equal(await page.getAttribute("#stats-body", "data-key"), "conn|", "the whole-input pass is kept");
  assert.match(await scope(), /^Scope: whole input .*opening a row replaces the display filter/);
  assert.equal(await dnsCount.textContent(), "1 alert in the whole input");
  assert.deepEqual(await names(), ["DNS::NXDOMAIN_Storm"]);
  assert.equal(await page.textContent("#log-cli code"), command, "the display filter alone does not change the command");
  // Matching frames: the replies are gone, so is the storm; the download is the (empty) oxiwatch result.
  // Change scope and cancel in the same task so even a fast worker cannot
  // finish first. The previous whole-input log must never be actionable.
  const during = await page.evaluate(() => {
    const choice = document.getElementById("stats-scope-choice");
    choice.value = "matching";
    choice.dispatchEvent(new Event("change"));
    const busy = document.getElementById("stats").getAttribute("aria-busy");
    const old = () => Boolean(document.querySelector("#alert-results, #notice-download, #log-cli, #stats-table"));
    const counting = old();
    document.getElementById("stats-cancel").click();
    return { busy, counting, cancelled: old() };
  });
  assert.deepEqual(during, { busy: "true", counting: false, cancelled: false });
  assert.equal(await page.textContent("#stats-note"), "cancelled");
  assert.equal(await scope(), "");
  await page.click("#tab-packets");
  await page.click("#tab-alerts");
  await settled(`conn|${requests}`);
  assert.match(await scope(), /^Scope: frames matching "dns\.flags\.response == 0"$/);
  assert.deepEqual(await names(), [], "no storm among the requests");
  assert.equal(await dnsCount.textContent(), "0 alerts in matching frames");
  assert.equal(await page.$("#log-cli code"), null, "no whole-input command on the requests");
  assert.match(await page.textContent("#log-cli"), /save the filtered capture first/);
  const only = join(root, "target/alerts-requests.pcap");
  rmSync(only, { force: true });
  execFileSync(oxishark, ["-r", file, "-Y", requests, "-w", only]);
  assert.deepEqual(body(notices(only)), [], "oxiwatch finds none in the requests either");
  assert.ok(await page.isDisabled("#notice-download"), "nothing to download for the requests");
  // No DNS log rows in this subset, even though the capture contains DNS.
  await page.fill("#filter", "tcp");
  await page.press("#filter", "Escape");
  await settled("conn|tcp");
  assert.equal(await dnsCount.textContent(), "no dns.log rows in matching frames");
  // An invalid filter must not leave the old "No alerts" verdict on screen.
  await page.fill("#filter", "dns.flags.response ==");
  await page.press("#filter", "Escape");
  await page.waitForFunction(() => document.getElementById("stats-note").textContent === "The filter is not valid.");
  assert.equal(await page.$("#alert-results"), null);
  assert.equal(await scope(), "");
  // A valid filter that keeps the replies finds the storm again.
  await page.fill("#filter", "dns");
  await page.press("#filter", "Escape");
  await settled("conn|dns");
  assert.deepEqual(await names(), ["DNS::NXDOMAIN_Storm"]);
  assert.deepEqual(body(await downloaded(page)), body(notices(file)), "matching scope with every frame equals oxiwatch");
  // Clearing the filter gives the whole input back, with the choice kept.
  assert.ok(await page.$eval("#filter", input => {
    input.value = "";
    input.dispatchEvent(new Event("input", { bubbles: true }));
    return !document.querySelector("#alert-results, #notice-download, #log-cli, #stats-table");
  }), "a filter edit retires the previous alert during debounce");
  await page.press("#filter", "Escape");
  await settled("conn|");
  assert.match(await scope(), /^Scope: whole input \(no display filter\)$/);
  assert.deepEqual(await names(), ["DNS::NXDOMAIN_Storm"]);
  assert.equal(await page.textContent("#log-cli code"), command, "clearing the filter restores the command");
  // Tabs keep their own choice: Connections filters its table by default.
  await page.fill("#filter", requests);
  await page.press("#filter", "Escape");
  await page.click("#tab-connections");
  await page.waitForFunction((k) => document.getElementById("stats-body").dataset.key === k, `conn|${requests}`, { timeout: 30000 });
  assert.equal(await page.inputValue("#stats-scope-choice"), "matching", "the table follows the display filter");
  assert.match(await scope(), /^Scope: frames matching "dns\.flags\.response == 0"$/);
  await page.click("#tab-alerts");
  await settled(`conn|${requests}`);
  assert.equal(await page.inputValue("#stats-scope-choice"), "matching", "the choice of the Alerts tab is kept");
  // A new capture: the scope is stated again and the alerts equal oxiwatch for it.
  await page.fill("#filter", "");
  await page.press("#filter", "Escape");
  await open(page, join(root, "web/examples/portscan.pcap"));
  await alerts(page);
  assert.deepEqual(await names(), body(notices(join(root, "web/examples/portscan.pcap"))).filter((l) => !l.startsWith("#")).map((l) => l.split("\t")[10]));
  assert.equal(await page.inputValue("#stats-scope-choice"), "whole", "a new capture starts with the default scope");
  assert.match(await scope(), /^Scope: whole input$/);
  assert.equal(await page.textContent("#log-cli code"), command, "a new capture uses the default rules and scope");
  // The reader keeps the complete records before the cut. That cannot stand for the full file.
  await open(page, { name: "partial.pcap", mimeType: "application/octet-stream", buffer: readFileSync(file).subarray(0, -1) });
  await alerts(page);
  assert.match(await page.textContent("#status"), /warning:/);
  assert.equal(await page.$("#log-cli code"), null, "a partial read has no whole-input command");
  assert.match(await page.textContent("#log-cli"), /incomplete/);
  assert.match(await page.textContent("#stats-note"), /incomplete/);
  assert.equal(await dnsCount.textContent(), "0 alerts in analyzed frames (possibly incomplete)");
  console.log(`[${browserName}] scope: whole input keeps the storm under a request filter, matching frames drop it (as oxiwatch on the requests)`);
}

async function checkDnsRule(page) {
  assert.match(await page.textContent("#alert-library > summary"), /3 built-in, 0 example/);
  assert.equal(await page.isVisible("#alert-rules"), false);
  assert.ok(await page.$eval("#stats-table tbody tr", row => {
    const rect = row.getBoundingClientRect();
    return rect.height > 0 && rect.top >= 0 && rect.bottom <= innerHeight;
  }), "the first notice fits before scrolling");
  await showLibrary(page);
  const dns = page.locator("#alert-rules .rule").filter({ has: page.locator("input[value='DNS::NXDOMAIN_Storm']") });
  await dns.locator("summary").press("Enter");
  assert.match(await dns.locator("pre").innerText(), /above\s+2\b/);
  assert.match(await dns.locator("pre").innerText(), /window\s+60s/);
  await page.locator("#alert-library > summary").press("Enter");
}

async function showLibrary(page) {
  const summary = page.locator("#alert-library > summary");
  if (!await page.$eval("#alert-library", el => el.open)) await summary.press("Enter");
  assert.ok(await page.isVisible("#alert-rules"), "the rule library opens from the keyboard");
}

async function checkSwitches(page, file) {
  await open(page, file);
  await alerts(page);
  const before = (await rowsOf(page)).map(([n]) => n);
  assert.ok(before.includes("Scan::Port_Scan"), "the port scan fires");
  await showLibrary(page);
  // Turning the rule off removes its alerts; the switch is remembered on the next visit.
  await redrawn(page, () => page.uncheck("#alert-rules input[value='Scan::Port_Scan']"));
  const after = (await rowsOf(page)).map(([n]) => n);
  assert.deepEqual(after, before.filter((n) => n !== "Scan::Port_Scan"), "rule off");
  assert.equal(await page.$("#log-cli code"), null, "a built-in rule was disabled");
  await page.reload();
  await open(page, file);
  await alerts(page);
  assert.match(await page.textContent("#alert-library > summary"), /2 built-in/);
  await showLibrary(page);
  assert.equal(await page.isChecked("#alert-rules input[value='Scan::Port_Scan']"), false, "the switch is remembered");
  await redrawn(page, () => page.check("#alert-rules input[value='Scan::Port_Scan']"));
  assert.deepEqual((await rowsOf(page)).map(([n]) => n), before, "rule on again");
  // The user's own rules: notices equal oxiwatch with the same file, a mistake is reported.
  const mine = "rule My::Rejects {\n    where conn_state == REJ\n    group id.orig_h\n    above 4\n}\n"
    + "rule My::Small {\n    where (orig_bytes + resp_bytes) / 1000 < orig_pkts and ts + duration < ts + 1h\n    group uid\n    above 0\n}\n";
  await page.click("#alert-own summary");
  await page.fill("#alert-custom", mine);
  await redrawn(page, () => page.click("#alert-apply"));
  assert.equal(await page.$("#log-cli code"), null, "custom rules need a separate file");
  const own = join(root, "target/alerts-mine.rules");
  writeFileSync(own, mine);
  assert.deepEqual(body(await downloaded(page)), body(notices(file, [builtin, own])), "own rules differ from oxiwatch");
  assert.ok((await rowsOf(page)).some(([n]) => n === "My::Rejects"), "own rule fired");
  await page.fill("#alert-custom", "rule Broken {\n    above\n}\n");
  await redrawn(page, () => page.click("#alert-apply"));
  assert.match(await page.textContent("#stats-note"), /your rules: line \d+/, "a mistake is reported");
  await page.fill("#alert-custom", "rule Broken {\n    where conn_state - 1 > 2\n    above 1\n}\n");
  await redrawn(page, () => page.click("#alert-apply"));
  assert.match(await page.textContent("#stats-note"), /your rules: line 2: in where: conn_state is a text: it cannot be calculated with/);
  await page.fill("#alert-custom", "");
  await redrawn(page, () => page.click("#alert-apply"));
  assert.deepEqual((await rowsOf(page)).map(([n]) => n), before, "own rules removed");
  console.log(`[${browserName}] switches: a rule off removes its alerts and is remembered; own rules equal oxiwatch; mistakes reported`);
}

/** The rule library: all ready-made rules, built-in on, examples off, rules with rows first, Edit copies. */
async function checkLibrary(page, file) {
  await page.evaluate(() => { localStorage.clear(); });
  await page.reload();
  await open(page, file);
  await alerts(page);
  await showLibrary(page);
  const list = await page.$$eval("#alert-rules .rule", (rs) => rs.map((r) => ({
    label: r.querySelector("label").textContent.trim(),
    key: r.querySelector("input").value,
    on: r.querySelector("input").checked,
    idle: r.classList.contains("idle"),
    count: r.querySelector(".alert-count").textContent,
    about: r.querySelector(".alert-about").textContent,
  })));
  assert.equal(list.length, 19, "3 built-in and 16 example rules");
  assert.equal(new Set(list.map((r) => r.key)).size, 19, "the keys are unique");
  assert.equal(list.filter((r) => r.label.startsWith("built-in / ")).length, 3);
  assert.equal(list.filter((r) => r.label.startsWith("example / ")).length, 16);
  assert.deepEqual(list.filter((r) => r.on).map((r) => r.label).sort(),
    ["built-in / Conn::Repeated_Failures", "built-in / DNS::NXDOMAIN_Storm", "built-in / Scan::Port_Scan"], "only the built-in rules are on");
  assert.ok(list.every((r) => r.about.length > 20), "every rule has a description");
  assert.ok(list.some((r) => r.label === "built-in / Scan::Port_Scan") && list.some((r) => r.label === "example / Scan::Port_Scan"), "same name, two sources");
  // Rules whose log has rows in this file come first; each says how many alerts it gives here.
  const firstIdle = list.findIndex((r) => r.idle);
  assert.ok(firstIdle > 0 && list.slice(firstIdle).every((r) => r.idle), "rules with rows first");
  assert.ok(list.slice(0, firstIdle).every((r) => /alerts? (in the whole input|with all rules on)/.test(r.count)), "alert counts");
  assert.match(list.find((r) => r.key === "Example::Multi::Several_Alerts").count, /^\d+ alerts? with all rules on$/);
  assert.equal(list.find((r) => r.key === "Scan::Port_Scan").count, "1 alert in the whole input");
  assert.match(list.find((r) => r.key === "DNS::NXDOMAIN_Storm").count, /no dns\.log rows/);
  // Turning an example on runs it under its own name, next to the built-in rule of that name.
  await redrawn(page, () => page.check("#alert-rules input[value='Example::Scan::Port_Scan']"));
  assert.match(await page.$eval("#stats-note", (n) => n.textContent), /alerts|No alerts/, "an example rule runs");
  assert.equal(await page.$("#log-cli code"), null, "an example rule was enabled");
  await redrawn(page, () => page.uncheck("#alert-rules input[value='Example::Scan::Port_Scan']"));
  // Edit copies the example to My rules; the threshold is a field, the whole text is in the box.
  await page.click("#alert-rules button[data-key='Example::Scan::Port_Scan']");
  await page.waitForSelector("#alert-mine .rule");
  assert.equal(await page.$eval("#alert-mine strong", (n) => n.textContent), "My::Scan::Port_Scan");
  assert.equal(await page.inputValue("#alert-mine input[data-key=above]"), "50");
  assert.equal(await page.inputValue("#alert-mine input[data-key=window]"), "60s");
  assert.match(await page.inputValue("#alert-custom"), /rule My::Scan::Port_Scan \{[\s\S]*above\s+50/);
  await redrawn(page, async () => { await page.fill("#alert-mine input[data-key=above]", "3"); await page.press("#alert-mine input[data-key=above]", "Tab"); });
  const mine = await page.inputValue("#alert-custom");
  assert.match(mine, /above\s+3\n/);
  const own = join(root, "target/alerts-copy.rules");
  writeFileSync(own, mine);
  assert.deepEqual(body(await downloaded(page)), body(notices(file, [builtin, own])), "the copy differs from oxiwatch");
  assert.ok((await rowsOf(page)).some(([n]) => n === "My::Scan::Port_Scan"), "the copy fired");
  // The original is unchanged: a second copy starts from 50 again, and the example is still off.
  await page.click("#alert-rules button[data-key='Example::Scan::Port_Scan']");
  await page.waitForFunction(() => document.querySelectorAll("#alert-mine .rule").length === 2);
  assert.equal(await page.inputValue("#alert-mine .rule:nth-child(2) input[data-key=above]"), "50");
  assert.equal(await page.isChecked("#alert-rules input[value='Example::Scan::Port_Scan']"), false);
  // Saved values keep working: the copy and the switches survive a reload.
  await page.reload();
  await open(page, file);
  await alerts(page);
  assert.equal(await page.$$eval("#alert-mine .rule", (r) => r.length), 2, "My rules are remembered");
  await page.fill("#alert-custom", "");
  await redrawn(page, () => page.click("#alert-apply"));
  console.log(`[${browserName}] library: 3 built-in + 16 example rules, hints first, Edit copies and the original stays`);
}

async function checkListReplacement(page) {
  // Replace a matching list twice. Control both reads so the first
  // replacement must not publish a temporary result or a stale download.
  const pick = (net) => page.setInputFiles("#alert-lists", { name: "nets.txt", mimeType: "text/plain", buffer: Buffer.from(net + "\n") });
  await page.evaluate(() => {
    const input = document.getElementById("alert-lists");
    function delay() {
      const file = input.files[0];
      const read = file.arrayBuffer.bind(file);
      file.arrayBuffer = async () => {
        const bytes = await read();
        await new Promise(resolve => { window.finishList = resolve; });
        return bytes;
      };
    }
    input.addEventListener("change", delay, { capture: true });
  });
  const finish = async () => {
    await page.waitForFunction(() => window.finishList !== undefined);
    await page.evaluate(() => { window.finishList(); delete window.finishList; });
  };
  await pick("0.0.0.0/0");
  const pending = async () => {
    assert.equal(await page.locator("#alert-results, #notice-download, #log-cli").count(), 0, "no evidence while replacing lists");
    assert.match(await page.textContent("#stats-note"), /Reading rule lists/);
  };
  await pending();
  await pick("127.0.0.1");
  await finish();
  await page.waitForFunction(() => window.finishList !== undefined);
  await pending();
  await page.click("#tab-connections");
  await page.waitForSelector("#log-cli code");
  await page.click("#tab-alerts");
  await pending();
  await page.click("#tab-connections");
  const command = await page.textContent("#log-cli code");
  await finish();
  assert.equal(await page.textContent("#log-cli code"), command, "list completion leaves Connections alone");
  await page.click("#tab-alerts");
  await page.waitForSelector("#notice-download");
  assert.ok(!(await rowsOf(page)).some(([n]) => n === "My::Listed"), "only the final list is active");
  const log = await downloaded(page);
  assert.match(log, /Scan::Port_Scan/);
  assert.doesNotMatch(log, /My::Listed/);
}

/** Alerts over alerts: "combined" opens what is behind them, a list file is picked, a missing rule is named. */
async function checkCombined(page, file) {
  await open(page, file);
  await alerts(page);
  const before = await rowsOf(page);
  if (!(await page.$eval("#alert-own", (d) => d.open))) await page.click("#alert-own summary");
  const over = "rule My::Both {\n    log notice\n    group src\n    count distinct note\n    above 1\n}\n";
  const listed = 'set nets addr from "intel/nets.txt"\nrule My::Listed {\n    where id.orig_h in $nets\n    group id.orig_h\n    above 0\n}\n';
  await page.fill("#alert-custom", over + listed);
  await redrawn(page, () => page.click("#alert-apply"));
  assert.match(await page.textContent("#stats-note"), /My rules wait for nets\.txt: pick it under List files/);
  assert.deepEqual((await rowsOf(page)).map(([n]) => n), before.map(([n]) => n), "the other rules run meanwhile");
  // A file that is no text is refused with a reason.
  await redrawn(page, () => page.setInputFiles("#alert-lists", { name: "nets.txt", mimeType: "text/plain", buffer: Buffer.from([0x31, 0xff, 0x0a]) }));
  assert.match(await page.textContent(".alert-list-errors"), /nets\.txt: the file is no UTF-8 text/);
  // Text typed but not applied is taken with the file, not lost.
  await page.fill("#alert-custom", "");
  await redrawn(page, () => page.click("#alert-apply"));
  if (!(await page.$eval("#alert-own", (d) => d.open))) await page.click("#alert-own summary");
  await page.fill("#alert-custom", over + listed);
  await redrawn(page, () => page.setInputFiles("#alert-lists", { name: "nets.txt", mimeType: "text/plain", buffer: Buffer.from("0.0.0.0/0\n") }));
  assert.equal(await page.inputValue("#alert-custom"), over + listed, "typed text is kept");
  assert.equal(await page.$(".alert-list-errors"), null);
  assert.ok((await rowsOf(page)).some(([n]) => n === "My::Listed"), "the rule with a list fires");
  await checkListReplacement(page);
  await page.fill("#alert-custom", over);
  await redrawn(page, () => page.click("#alert-apply"));
  const button = "#stats-table tbody .alert-parts";
  assert.equal((await page.$$(button)).length, 1, "one combined alert");
  const row = (await rowsOf(page)).find(([n]) => n.startsWith("My::Both"));
  assert.ok(row, "the combined alert is there");
  await page.click(button);
  const parts = await page.$$eval("#stats-table .alert-part", (rows) => rows.map((r) => r.textContent));
  assert.equal(parts.length, before.length, "the alerts behind it");
  assert.ok(parts.some((t) => t.startsWith("Scan::Port_Scan: ")), parts.join("; "));
  assert.equal(await page.getAttribute(button, "aria-expanded"), "true");
  await page.click(button);
  assert.equal((await page.$$("#stats-table .alert-part")).length, 0, "closed again");
  await page.click(button);
  await redrawn(page, () => page.click("#alert-apply"));
  assert.equal((await page.$$("#stats-table .alert-part")).length, parts.length, "stays open when drawn again");
  const scan = await page.$eval("#stats-table tbody tr:not(.alert-part)", (tr) => tr.dataset.filter);
  await page.click("#stats-table .alert-part");
  await page.waitForFunction(() => !document.getElementById("grid").hidden, null, { timeout: 5000 });
  assert.equal(await page.inputValue("#filter"), scan, "a click on an alert behind it shows its packets");
  await page.fill("#filter", "");
  await alerts(page);
  // A sequence: one line per step, each with its packets.
  const steps = "rule My::Steps {\n    first conn where conn_state == REJ\n    then conn where conn_state == REJ\n    by id.orig_h\n    within 1h\n}\n";
  await page.fill("#alert-custom", steps);
  await redrawn(page, () => page.click("#alert-apply"));
  await page.click(button);
  const stepRows = await page.$$eval("#stats-table .alert-part", (rows) => rows.map((r) => [r.textContent, Boolean(r.dataset.filter)]));
  assert.deepEqual(stepRows, [["1 row of conn.log", true], ["1 row of conn.log", true]]);
  // The example that needs another example says so.
  await showLibrary(page);
  const login = "#alert-rules input[value='Example::SSH::Login_By_Password_Guesser']";
  await redrawn(page, () => page.check(login));
  assert.match(await page.textContent(".alert-needs"), /Needs the example SSH::Password_Guessing/);
  await redrawn(page, () => page.check("#alert-rules input[value='Example::SSH::Password_Guessing']"));
  assert.equal(await page.$(".alert-needs"), null);
  // Edit gives a copy that finds the example it needs.
  await page.fill("#alert-custom", "");
  await redrawn(page, () => page.click("#alert-apply"));
  await redrawn(page, () => page.click("#alert-rules .alert-edit[data-key='Example::SSH::Login_By_Password_Guesser']"));
  assert.match(await page.inputValue("#alert-custom"), /note == Example::SSH::Password_Guessing/);
  // The box has the copy at once, so that typing while the worker answers does not lose it.
  const both = await page.evaluate(() => {
    document.querySelector("#alert-rules .alert-edit[data-key='Example::HTTP::Many_Not_Found']").click();
    return document.getElementById("alert-custom").value;
  });
  assert.match(both, /rule My::SSH::Login_By_Password_Guesser[^]*rule My::HTTP::Many_Not_Found/);
  await page.waitForFunction(() => document.querySelectorAll("#alert-mine .my").length === 2);
  assert.doesNotMatch(await page.textContent("#stats-note"), /there is no rule/);
  await redrawn(page, () => page.uncheck(login));
  await redrawn(page, () => page.uncheck("#alert-rules input[value='Example::SSH::Password_Guessing']"));
  await page.fill("#alert-custom", "");
  await redrawn(page, () => page.click("#alert-apply"));
  console.log(`[${browserName}] combined: ${parts.length} alerts behind one, list file picked, missing example named`);
}

async function checkPhone(browser, file) {
  const page = await browser.newPage({ viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true });
  page.on("pageerror", (e) => fail("page error", String(e)));
  try {
    await page.goto(base);
    await open(page, file);
    await alerts(page);
    assert.equal(await page.isVisible("#alert-rules"), false);
    await page.tap("#alert-library > summary");
    const m = await page.evaluate(() => {
      const doc = document.documentElement;
      const right = (id) => document.getElementById(id).getBoundingClientRect().right;
      return { width: doc.clientWidth, content: doc.scrollWidth, download: right("notice-download"), rules: right("alert-rules") };
    });
    assert.equal(m.content, m.width, "the page scrolls sideways");
    assert.ok(m.download <= m.width && m.rules <= m.width + 1, "the Alerts controls are off screen");
    await page.tap("#alert-library > summary");
    await page.tap("#stats-table tbody tr");
    await page.waitForFunction(() => !document.getElementById("grid").hidden, null, { timeout: 5000 });
    console.log(`[${browserName}] phone: 390 px fits, tap on an alert shows packets`);
  } finally {
    await page.close();
  }
}

// The file:// build must include the capture, rule library and worker. Use
// the real example button and keyboard selection, without a local server.
async function checkStandalone(browser) {
  const page = await browser.newPage({ offline: true, viewport: { width: 1280, height: 720 } });
  const url = pathToFileURL(join(root, "web/pkg/oxishark.html")).href;
  const requests = [];
  page.on("request", request => {
    if (request.url() !== url && !request.url().startsWith("blob:")) requests.push(request.url());
  });
  page.on("pageerror", e => fail("standalone Alerts page error", String(e)));
  try {
    await page.goto(url);
    await page.click('[data-example="nxdomain.pcap"]');
    await page.waitForSelector("#grid .r");
    await alerts(page);
    assert.equal(await page.textContent("#stats-scope"), "Scope: whole input");
    assert.deepEqual((await rowsOf(page)).map(([name]) => name), ["DNS::NXDOMAIN_Storm"]);
    await checkDnsRule(page);
    const filter = "dns.flags.response == 0";
    await page.fill("#filter", filter);
    await page.press("#filter", "Escape");
    await page.waitForFunction(() => document.getElementById("displayed").textContent === "8 of 16 displayed");
    await page.locator("#stats-table tbody tr").press("Enter");
    assert.deepEqual(await shownFrames(page, 6), [3, 4, 7, 8, 15, 16], "opening a whole-input alert includes replies");
    assert.notEqual(await page.inputValue("#filter"), filter);

    await page.fill("#filter", filter);
    await page.press("#filter", "Escape");
    await alerts(page);
    await redrawn(page, () => page.selectOption("#stats-scope-choice", "matching"));
    assert.equal(await page.getAttribute("#stats-body", "data-key"), "conn|" + filter);
    assert.match(await page.textContent("#stats-note"), /^No alerts\./);
    assert.deepEqual(await rowsOf(page), []);
    assert.ok(await page.isDisabled("#notice-download"));
    assert.deepEqual(requests, []);
    console.log(`[${browserName}] standalone offline: built-in DNS rule, six evidence frames, requests-only empty result`);
  } finally {
    await page.close();
  }
}

/** The time column counts from the first frame, with the UTC time as its hint; the buttons of every tab have one look (#1421). */
async function checkLooks(page, file) {
  await open(page, file);
  await alerts(page);
  assert.equal(await page.textContent("#stats-table thead th"), "Time (s)");
  const wants = body(notices(file)).filter((l) => !l.startsWith("#")).map((l) => l.split("\t")[0]);
  const first = execFileSync(oxishark, ["-r", file, "-c", "1", "-T", "fields", "-e", "frame.time_epoch"], { encoding: "utf8" }).trim();
  const cells = await page.$$eval("#stats-table tbody tr td:first-child", (r) => r.map((x) => [x.textContent, x.title]));
  assert.deepEqual(cells, wants.map((ts) => [(Number(ts) - Number(first)).toFixed(6),
    new Date(Math.floor(Number(ts)) * 1000).toISOString().slice(0, 19) + "." + ts.split(".")[1].padEnd(9, "0") + "Z"]));
  const tabs = await page.$$eval("#tabs [role=tab]:not([disabled])", (t) => t.map((x) => x.id));
  for (const tab of tabs) {
    await page.click("#" + tab);
    if (tab !== "tab-packets") {
      await page.waitForFunction(() => document.getElementById("stats").getAttribute("aria-busy") === "false", null, { timeout: 30000 });
      await page.evaluate(() => document.querySelectorAll("#stats details").forEach((d) => { d.open = true; }));
    }
    await checkButtons(page, `${browserName} ${tab}`);
  }
  await page.click("#tab-packets");
  console.log(`[${browserName}] looks: alert times from the first frame, no native button in ${tabs.length} tabs`);
}

let failed = false;
const fail = (msg, extra) => { failed = true; console.log(`FAIL ${msg}`, extra ?? ""); };
const server = await serve(0);
const base = `http://127.0.0.1:${server.address().port}/`;
const browser = await playwright[browserName].launch();
try {
  const page = await browser.newPage({ viewport: { width: 1280, height: 720 }, acceptDownloads: true });
  page.on("pageerror", (e) => fail("page error", String(e)));
  await page.goto(base);
  for (const f of files) await checkFile(page, f);
  // Expected frames by construction (tools/corpus/gen_examples.py), not from the page's selector.
  // nxdomain.pcap: query i is frame 2i+1 and its reply 2i+2; the replies 4, 8 and 16 are NXDOMAIN.
  await checkClick(page, join(root, "web/examples/nxdomain.pcap"), "DNS::NXDOMAIN_Storm", [3, 4, 7, 8, 15, 16]);
  // portscan.pcap: the scanner's connections fail in this order: ports 21, 23, 25 and 110 (refused,
  // two frames each), 139 (unanswered, SYN and its repeat) and 445. The alerts fire at the sixth
  // distinct failure, so they show those six connections (frames 1-2, 6-9, 13-16 and 20-21); the
  // open ports (frames 3-5, 10-12 and 17-19) are no failures, and ports 3306 and 8080 (frames 22-25)
  // fail after the alert was raised.
  const scanned = [1, 2, 6, 7, 8, 9, 13, 14, 15, 16, 20, 21];
  await checkClick(page, join(root, "web/examples/portscan.pcap"), "Scan::Port_Scan", scanned);
  await checkClick(page, join(root, "web/examples/portscan.pcap"), "Conn::Repeated_Failures", scanned);
  // The same four-tuple refused seven times, with a UDP datagram of the same ports in between.
  const repeated = repeatedEndpoint();
  const repeatedFile = join(root, "target/alerts-repeated.pcap");
  writeFileSync(repeatedFile, repeated.file);
  await checkClick(page, repeatedFile, repeated.alert, repeated.expected);
  await checkLooks(page, join(root, "web/examples/portscan.pcap"));
  await checkScope(page, join(root, "web/examples/nxdomain.pcap"));
  await checkSwitches(page, join(root, "web/examples/portscan.pcap"));
  await checkLibrary(page, join(root, "web/examples/portscan.pcap"));
  await checkCombined(page, join(root, "web/examples/portscan.pcap"));
  await page.close();
  await checkPhone(browser, join(root, "web/examples/portscan.pcap"));
  await checkStandalone(browser);
} finally {
  await browser.close();
  server.close();
}
process.exit(failed ? 1 : 0);
