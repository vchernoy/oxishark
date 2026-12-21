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
    console.log("[scope] invalid expression, recovery, zero results and 56 DNS frames exported and reopened");
  } finally {
    await page.close();
  }
}
