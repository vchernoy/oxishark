import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { filterLiteral, filterString } from "../../web/literal.mjs";

export async function checkDetails(page, cli, file, [columns, ...rows], setFilter) {
  const viewport = page.locator("#viewport");
  async function compare(number) {
    await page.waitForFunction(n => document.querySelector("#fields code")?.textContent === String(n), number);
    const shown = await page.locator("#fields div").evaluateAll(lines => lines.map(line =>
      [line.querySelector("button").textContent, line.querySelector("code").textContent]));
    const values = new Map();
    for (const [name, value] of shown) {
      if (!values.has(name)) values.set(name, []);
      values.get(name).push(value);
    }
    const actual = columns.map(name => (values.get(name) ?? []).join(","));
    const expected = execFileSync(cli, ["-r", file, "-T", "fields", "-Y", "frame.number == " + number,
      ...columns.flatMap(name => ["-e", name])], { encoding: "utf8" }).trimEnd().split("\t");
    assert.deepEqual(actual.join("\t").trimEnd(), expected.join("\t"));
  }

  const repeated = rows.findIndex(row => row.some(value => value.includes("|")));
  if (repeated >= 0) {
    await page.locator(`#rows [data-row="${repeated}"] .c`).first().click();
    await compare(repeated + 1);
    await viewport.press("Escape");
    assert.equal(await page.locator("#rows .selected").getAttribute("data-row"), String(repeated));
    await viewport.press("Enter");
    await compare(repeated + 1);
    await page.locator('#rows [data-row="0"] .c').first().click();
    await compare(1);
    await viewport.press("Escape");
  }
  await viewport.press("Enter");
  await compare(1);
  await viewport.press("ArrowDown");
  await compare(2);
  await viewport.press("ArrowUp");
  await compare(1);
  await viewport.press("Escape");
  assert.ok(await page.locator("#details").isHidden());
  await page.locator('#rows [data-row="1"] .c').first().click();
  await compare(2);
  await page.locator("#fields button").first().click();
  assert.equal(await page.inputValue("#filter"), "frame.number == 2");
  await page.waitForSelector("#details", { state: "hidden" });
  // Closing details precedes the asynchronous filter result. Wait for its row
  // so the reset cannot match the previous unfiltered range.
  await page.waitForFunction(() => document.getElementById("range").textContent === "rows 1-1 of 1" &&
    document.querySelector("#rows .r .c")?.textContent === "2");
  await setFilter(page, "", rows.length);
}

assert.equal(filterString('é\x01f"\\u0001\n'), '"é\\x01f\\"\\\\u0001\\x0a"');
assert.equal(filterLiteral("string", "a"), '"a"');
assert.equal(filterLiteral("mac", "00:11:22:33:44:55"), "00:11:22:33:44:55");
assert.equal(filterLiteral("bytes", "00000a"), "00:00:0a");
assert.equal(filterLiteral("bytes", "10"), "10:");
assert.equal(filterLiteral("bytes", "<MISSING>"), '""');
