import { buildPacketCommand, TSHARK_REFERENCE_VERSION } from "../../web/packet-command.mjs";
import { fileURLToPath } from "node:url";
import { csvLine } from "../../web/csv.mjs";
import { clickDownload } from "./download.mjs";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";

export async function download(page, format, timeout) {
  const restoreView = await page.$eval("#view", e => e.open);
  if (await page.isHidden("#export")) await page.click("#downloads > summary");
  await page.selectOption("#export-format", format);
  const file = await clickDownload(page, "#export", timeout);
  assert.equal(file.suggestedFilename(), "oxishark." + format);
  const data = readFileSync(await file.path(), "utf8");
  await file.delete();
  await page.click("#dismiss-export");
  if (restoreView) await page.click("#view > summary");
  return data;
}

export async function checkExports(page, cli, file, [columns, ...rows], setFilter) {
  // Cancel before the first batch returns. A late reply must not affect the next export.
  await page.evaluate(() => {
    document.querySelector("#export").click();
    document.querySelector("#cancel-export").click();
  });
  assert.match(await page.textContent("#export-progress"), /cancelled/);
  const objects = rows.map(row => Object.fromEntries(columns.map((name, i) => [name, row[i]])));
  assert.deepEqual(JSON.parse(await download(page, "json")), objects);

  const expr = "frame.number == 2";
  await setFilter(page, expr, 1, 10000, "2");
  assert.deepEqual(JSON.parse(await download(page, "json")), [objects[1]]);
  const csv = await download(page, "csv");
  const expected = execFileSync(cli, ["-r", file, "-T", "fields", "-Y", expr,
    "-E", "header=y", "-E", "separator=,", ...columns.flatMap(name => ["-e", name])], { encoding: "utf8" });
  assert.equal(csv, expected.replaceAll("\n", "\r\n"));
  await setFilter(page, "frame.number == 0", 0);
  assert.equal(await download(page, "json"), "[]");
  assert.equal(await download(page, "csv"), columns.join(",") + "\r\n");
  await setFilter(page, "", rows.length);
}

assert.equal(csvLine(["a,b", 'a"b', "a\rb", "a\nb", "é", ""]),
  '"a,b","a""b","a\rb","a\nb",é,\r\n');

/** Retain the last good subset through a syntax error and reopen its original bytes. */
export async function checkScope(browser, base) {
  const page = await browser.newPage({ viewport: { width: 1280, height: 720 } });
  try {
    await page.goto(base);
    await page.click('[data-example="varied.pcap"]');
    await page.waitForSelector("#grid.summary .r");
    await page.fill("#filter", "dns");
    await page.click("#apply-filter");
    const ready = () => page.waitForFunction(() => document.querySelector("#save").textContent.startsWith("Save 56 frames"));
    await ready();
    assert.equal(await page.textContent("#preview-count"), "56");
    await page.fill("#filter", "dns &&");
    await page.waitForSelector("#filter-msg");
    assert.equal(await page.textContent("#current-filter"), "Applied filter · dns");
    await page.click("#downloads > summary");
    assert.equal(await page.textContent("#export-filter"), "dns");
    assert.match(await page.textContent("#export-list"), /dns.qry.name/);
    assert.deepEqual(await page.locator("#save-scope option").allTextContents(), ["Displayed frames (56)", "All frames (531)"]);
    await page.click("#packet-cli > summary");
    await page.waitForSelector("#command-note:text('Choose custom fields')");
    assert.ok(await page.isDisabled("#copy-command"));
    await page.click("#packet-cli > summary");
    await page.click("#dismiss-export");
    await page.fill("#filter", "frame.number == 0");
    await page.waitForSelector("#current-filter:text('No matches')");
    await page.click("#clear-filter");
    await page.waitForFunction(() => document.querySelector("#displayed").textContent === "531 of 531 displayed");
    await page.fill("#filter", "dns");
    await ready();
    const rows = JSON.parse(await download(page, "json"));
    assert.equal(rows.length, 56);
    await page.click("#downloads > summary");
    await page.evaluate(() => { window.showSaveFilePicker = undefined; });
    const file = await clickDownload(page, "#save", 30000);
    const buffer = readFileSync(await file.path());
    await file.delete();
    await page.click("#dismiss-export");
    await page.click("#close");
    await page.waitForSelector("#pick");
    await page.setInputFiles("#file", { name: "subset.pcapng", mimeType: "application/octet-stream", buffer });
    await page.waitForFunction(() => document.querySelector("#displayed").textContent === "56 of 56 displayed");
    await page.fill("#filter", "dns");
    await page.waitForFunction(() => document.querySelector("#progress").textContent.includes("56 found"));
    const reopened = JSON.parse(await download(page, "json"));
    const values = records => records.map(r => [r["frame.time_epoch"], r["dns.id"], r["dns.qry.name"]]);
    assert.deepEqual(values(reopened), values(rows));
    await checkPacketCommands(page);
    console.log("[scope] invalid expression, recovery, zero results and 56 DNS frames exported and reopened");
  } finally {
    await page.close();
  }
  await checkStandalonePacketCommand(browser);
}

// Exercise the real standalone application in both engines, with no host
// clipboard access even if a browser happens to support it in file://.
async function checkStandalonePacketCommand(browser) {
  const context = await browser.newContext({ offline: true });
  try {
    const requests = [];
    const errors = [];
    context.on("request", request => {
      if (/^https?:/.test(request.url())) requests.push(request.url());
    });
    const page = await context.newPage();
    page.on("pageerror", err => errors.push(err.message));
    const columns = ["dns.qry.name", "frame.number"];
    const filter = "dns.flags.rcode == 3";
    await page.addInitScript(fields => {
      localStorage.setItem("oxishark.columns", JSON.stringify({ columns: fields, time: "raw" }));
      window.copyAttempts = [];
      Object.defineProperty(navigator, "clipboard", {
        configurable: true,
        value: { writeText: async text => {
          window.copyAttempts.push(text);
          throw new Error("Clipboard denied in test");
        } },
      });
    }, columns);
    const url = new URL("../../web/pkg/oxishark.html", import.meta.url).href;
    await page.goto(url);
    await page.click('[data-example="nxdomain.pcap"]');
    await page.waitForFunction(list => document.querySelector("#export-list").textContent === list, columns.join(", "));
    await page.fill("#filter", filter);
    await page.waitForFunction(() => document.querySelector("#progress").textContent.includes("3 found") &&
      document.querySelector("#scanbar").hidden);
    await page.fill("#filter", filter + " &&");
    await page.waitForSelector("#filter-msg");
    await page.click("#downloads > summary");
    await page.click("#packet-cli > summary");
    await page.waitForSelector("#packet-command");
    const snapshot = {
      scope: "packets", complete: true, layout: "custom", columns, availableFields: columns,
      appliedFilter: filter, time: "raw", output: "tsv", shell: "posix",
    };
    const oxi = buildPacketCommand({ ...snapshot, cli: "oxishark" });
    const ref = buildPacketCommand({ ...snapshot, cli: "tshark", referenceVersion: TSHARK_REFERENCE_VERSION });
    assert.ok(oxi.ok && ref.ok);
    assert.equal(await page.inputValue("#packet-command"), oxi.command);
    await page.selectOption("#command-cli", "tshark");
    assert.equal(await page.inputValue("#packet-command"), ref.command);
    assert.deepEqual(await page.evaluate(() => window.copyAttempts), []);

    async function manualCopy(command) {
      await page.click("#copy-command");
      await page.waitForSelector("#command-status:text('Clipboard unavailable')");
      const selection = await page.$eval("#packet-command", e => ({
        focused: document.activeElement === e, start: e.selectionStart, end: e.selectionEnd,
        text: e.value.slice(e.selectionStart, e.selectionEnd),
      }));
      assert.deepEqual(selection, { focused: true, start: 0, end: command.length, text: command });
    }
    await manualCopy(ref.command);
    assert.deepEqual(await page.evaluate(() => window.copyAttempts), [ref.command]);

    // An absent Clipboard API follows the same manual fallback. Changing the
    // tool must first clear the previous status and must never copy implicitly.
    await page.selectOption("#command-cli", "oxishark");
    assert.equal(await page.inputValue("#packet-command"), oxi.command);
    assert.equal(await page.textContent("#command-status"), "");
    await page.evaluate(() => { Object.defineProperty(navigator, "clipboard", { value: undefined }); });
    await manualCopy(oxi.command);
    assert.deepEqual(await page.evaluate(() => window.copyAttempts), [ref.command]);

    await page.selectOption("#command-cli", "tshark");
    await page.selectOption("#command-output", "csv");
    assert.ok(await page.isDisabled("#copy-command"));
    assert.equal(await page.inputValue("#packet-command"), "");
    assert.equal(await page.textContent("#command-status"), "");
    assert.deepEqual(await page.evaluate(() => window.copyAttempts), [ref.command]);
    assert.equal(page.url(), url);
    assert.deepEqual(errors, []);
    assert.deepEqual(requests, []);
    console.log("[scope] standalone packet command denial and missing clipboard select manual copy; zero HTTP requests");
  } finally {
    await context.close();
  }
}

// Compare the preview and clipboard to the model, then pass its argv directly
// to the CLI for these synthetic fixtures. Never execute a preview in a shell.
async function checkPacketCommands(page) {
  const cli = fileURLToPath(new URL("../../target/release/oxishark", import.meta.url));
  for (const [file, filter, columns, count] of [
    ["nxdomain.pcap", "dns.flags.rcode == 3", ["dns.qry.name", "frame.number"], 3],
    ["reassembly.pcap", "http.request.method", ["http.request.uri", "frame.number", "http.request.method"], 2],
  ]) {
    await page.evaluate(columns => localStorage.setItem("oxishark.columns", JSON.stringify({ columns, time: "raw" })), columns);
    await page.reload();
    await page.evaluate(() => {
      window.copies = [];
      Object.defineProperty(navigator, "clipboard", { value: { writeText: async s => window.copies.push(s) } });
    });
    const url = page.url();
    await page.click(`[data-example="${file}"]`);
    await page.waitForFunction(list => document.querySelector("#export-list").textContent === list, columns.join(", "));
    await page.fill("#filter", filter);
    await page.waitForFunction(n => document.querySelector("#progress").textContent.includes(`${n} found`) &&
      document.querySelector("#scanbar").hidden, count);
    await page.fill("#filter", filter + " &&");
    await page.waitForSelector("#filter-msg");
    await page.click("#downloads > summary");
    await page.click("#packet-cli > summary");
    await page.waitForSelector("#packet-command");
    const snapshot = {
      scope: "packets", complete: true, layout: "custom", columns, availableFields: columns,
      appliedFilter: filter, time: "raw", shell: "posix", cli: "oxishark",
    };
    assert.equal(await page.inputValue("#command-output"), "tsv");
    assert.equal(await page.inputValue("#command-cli"), "oxishark");
    const expected = buildPacketCommand({ ...snapshot, output: "tsv" });
    assert.ok(expected.ok);
    assert.equal(await page.inputValue("#packet-command"), expected.command);
    assert.deepEqual(await page.evaluate(() => window.copies), []);
    await page.click("#copy-command");
    assert.deepEqual(await page.evaluate(() => window.copies), [expected.command]);
    const csv = buildPacketCommand({ ...snapshot, output: "csv" });
    assert.ok(csv.ok);
    const format = await page.inputValue("#export-format");
    await page.selectOption("#command-output", "csv");
    assert.equal(await page.inputValue("#export-format"), format);
    assert.equal(await page.inputValue("#packet-command"), csv.command);
    assert.equal(await page.textContent("#command-status"), "");
    assert.deepEqual(await page.evaluate(() => window.copies), [expected.command]);
    await page.click("#copy-command");
    assert.deepEqual(await page.evaluate(() => window.copies), [expected.command, csv.command]);
    assert.equal(page.url(), url);

    // Choosing the reference is explicit and cannot silently change formats,
    // field order, the last valid filter, or the regular browser download.
    const ref = buildPacketCommand({ ...snapshot, output: "tsv", cli: "tshark", referenceVersion: TSHARK_REFERENCE_VERSION });
    assert.ok(ref.ok);
    assert.match(await page.textContent('#command-cli option[value="tshark"]'), new RegExp(TSHARK_REFERENCE_VERSION.replaceAll(".", "\\.")));
    await page.selectOption("#command-cli", "tshark");
    assert.equal(await page.inputValue("#command-output"), "csv");
    assert.equal(await page.inputValue("#export-format"), format);
    assert.match(await page.textContent("#command-note"), /only supports raw TSV/);
    assert.ok(await page.isHidden("#packet-command"));
    assert.ok(await page.isDisabled("#copy-command"));
    assert.equal(await page.inputValue("#packet-command"), "");
    assert.equal(await page.textContent("#command-status"), "");
    await page.selectOption("#command-output", "tsv");
    assert.equal(await page.inputValue("#packet-command"), ref.command);
    assert.match(await page.textContent("#command-note"), /Only the exact query shapes on the committed DNS and split HTTP fixtures were verified/);
    assert.deepEqual(await page.evaluate(() => window.copies), [expected.command, csv.command]);
    await page.click("#copy-command");
    assert.deepEqual(await page.evaluate(() => window.copies), [expected.command, csv.command, ref.command]);
    assert.equal(page.url(), url);

    const rows = JSON.parse(await download(page, "json"));
    assert.equal(rows.length, count);
    const args = expected.argv.slice(1);
    args[1] = fileURLToPath(new URL("../../web/examples/" + file, import.meta.url));
    const tsv = execFileSync(cli, args, { encoding: "utf8" });
    assert.equal(tsv, [columns, ...rows.map(row => columns.map(name => row[name]))].map(row => row.join("\t") + "\n").join(""));

    // These two selections contain only present, plain cells. Compare the
    // CLI's quoted values to the browser's ordered JSON values, including IDs.
    const csvArgs = csv.argv.slice(1);
    csvArgs[1] = args[1];
    const quoted = execFileSync(cli, csvArgs, { encoding: "utf8" });
    const lines = rows.map(row => columns.map(name => '"' + row[name].replaceAll('"', '""') + '"').join(","));
    assert.equal(quoted, [columns.join(","), ...lines].join("\n") + "\n");

    // A valid but different applied query must not get a reference command.
    await page.fill("#filter", "frame.number == 1");
    await page.waitForFunction(() => document.getElementById("export-filter").textContent === "frame.number == 1" &&
      document.getElementById("scanbar").hidden);
    if (!(await page.$eval("#downloads", e => e.open))) await page.click("#downloads > summary");
    if (!(await page.$eval("#packet-cli", e => e.open))) await page.click("#packet-cli > summary");
    await page.waitForSelector("#command-note:text('outside the verified TShark reference subset')");
    const guide = await page.textContent("#command-note");
    for (const shape of [
      "dns.flags.rcode == 3 → dns.qry.name, frame.number",
      "http.request.method → http.request.uri, frame.number, http.request.method",
      "http.request.method → frame.number, tcp.segment, http.request.method",
    ]) assert.ok(guide.includes(shape), shape);
    assert.equal(await page.inputValue("#packet-command"), "");
    assert.ok(await page.isDisabled("#copy-command"));
    await page.selectOption("#command-cli", "oxishark");
    assert.equal(await page.inputValue("#packet-command"), buildPacketCommand({ ...snapshot, appliedFilter: "frame.number == 1", output: "tsv" }).command);
    assert.ok(!(await page.isDisabled("#copy-command")));
    await page.selectOption("#command-cli", "tshark");
    assert.ok(await page.isDisabled("#copy-command"));
    assert.deepEqual(await page.evaluate(() => window.copies), [expected.command, csv.command, ref.command]);

    // Start with a valid packet command, so entry into a log view must clear it.
    await page.selectOption("#command-cli", "oxishark");
    const packet = buildPacketCommand({ ...snapshot, appliedFilter: "frame.number == 1", output: "tsv" });
    assert.ok(packet.ok);
    assert.equal(await page.inputValue("#packet-command"), packet.command);
    await page.click("#dismiss-export");
    await page.click("#tab-connections");
    await page.click("#downloads > summary");
    await page.waitForSelector("#command-note:text('Only the packet view')");
    assert.ok(await page.isDisabled("#copy-command"));
    assert.equal(await page.inputValue("#packet-command"), "");
    await page.selectOption("#command-output", "csv");
    assert.ok(await page.isDisabled("#copy-command"));
    await page.selectOption("#command-cli", "tshark");
    await page.selectOption("#command-output", "tsv");
    assert.ok(await page.isDisabled("#copy-command"));
    assert.equal(await page.inputValue("#packet-command"), "");
    await page.selectOption("#command-cli", "oxishark");
    if (file === "nxdomain.pcap") {
      await checkLogScopePacketCommands(page, packet.command, [expected.command, csv.command, ref.command], url);
    }
  }
}

// The packet command is never equivalent to an OxiWatch log command, even
// when the displayed filter is the same. Exercise both actual scope choices.
async function checkLogScopePacketCommands(page, packetCommand, copies, url) {
  await page.click("#dismiss-export");
  const filter = "frame.number == 1";
  async function checkLogScope(tab, scope) {
    await page.selectOption("#stats-scope-choice", scope);
    await page.waitForFunction(([scope, filter]) => {
      const text = document.querySelector("#stats-scope").textContent;
      return scope === "matching" ? text === 'Scope: frames matching "' + filter + '"' :
        text.startsWith("Scope: whole input");
    }, [scope, filter]);
    if (scope === "matching") {
      await page.waitForSelector("#log-cli:text('save the filtered capture first')");
      assert.equal(await page.$("#log-cli code"), null);
    } else {
      await page.waitForSelector("#log-cli code");
      assert.match(await page.textContent("#log-cli code"), new RegExp(" --log " + (tab === "connections" ? "conn" : "notice") + "$"));
    }
    await page.click("#downloads > summary");
    if (!(await page.$eval("#packet-cli", e => e.open))) await page.click("#packet-cli > summary");
    for (const cli of ["oxishark", "tshark"]) {
      await page.selectOption("#command-cli", cli);
      await page.waitForSelector("#command-note:text('display filter alone does not restrict CLI logs')");
      assert.ok(await page.isDisabled("#copy-command"));
      assert.equal(await page.inputValue("#packet-command"), "");
      assert.equal(await page.textContent("#command-status"), "");
    }
    assert.equal(await page.inputValue("#filter"), filter);
    assert.deepEqual(await page.evaluate(() => window.copies), copies);
    await page.selectOption("#command-cli", "oxishark");
    await page.click("#dismiss-export");
  }
  await checkLogScope("connections", "matching");
  await checkLogScope("connections", "whole");
  await page.click("#tab-alerts");
  await checkLogScope("alerts", "whole");
  await checkLogScope("alerts", "matching");
  await page.click("#tab-packets");
  await page.click("#downloads > summary");
  if (!(await page.$eval("#packet-cli", e => e.open))) await page.click("#packet-cli > summary");
  await page.waitForSelector("#packet-command");
  assert.equal(await page.inputValue("#packet-command"), packetCommand);
  assert.ok(!(await page.isDisabled("#copy-command")));
  assert.equal(await page.textContent("#command-status"), "");
  assert.equal(await page.inputValue("#filter"), filter);
  assert.deepEqual(await page.evaluate(() => window.copies), copies);
  assert.equal(page.url(), url);
  console.log("[scope] both log scopes refuse packet commands; return to packets preserves the applied command");
}
