import { buildPacketCommand } from "../../web/packet-command.mjs";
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

    await page.click("#tab-connections");
    await page.click("#downloads > summary");
    await page.waitForSelector("#command-note:text('Only the packet view')");
    assert.ok(await page.isDisabled("#copy-command"));
    assert.equal(await page.inputValue("#packet-command"), "");
    await page.selectOption("#command-output", "tsv");
    assert.ok(await page.isDisabled("#copy-command"));
    assert.equal(await page.inputValue("#packet-command"), "");
  }
}
