import { csvLine } from "../../web/csv.mjs";
import { clickDownload } from "./download.mjs";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";

export async function download(page, format, timeout) {
  await page.selectOption("#export-format", format);
  const file = await clickDownload(page, "#export", timeout);
  assert.equal(file.suggestedFilename(), "oxishark." + format);
  const data = readFileSync(await file.path(), "utf8");
  await file.delete();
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
