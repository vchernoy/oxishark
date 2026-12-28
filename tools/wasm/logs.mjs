// Called by the Connections browser check, with the same installed browsers and CLI.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

export async function checkLogs(browser, base, root, oxiwatch) {
  const file = join(root, "web/examples/nxdomain.pcap");
  const source = (log) => execFileSync(oxiwatch, ["-r", file, "--stdout", ...(log === "conn" ? [] : ["--log", log])]);
  const dns = source("dns");
  const conn = source("conn");
  const upload = (name, buffer) => ({ name, buffer, mimeType: "application/octet-stream" });
  const input = upload("renamed.tsv", dns);
  const snapshot = Buffer.from([
    "#separator \\x09", "#set_separator\t,", "#empty_field\t(empty)", "#unset_field\t-", "#path\tdns",
    "#fields\tcustom\tts", "#types\tstring\ttime",
    ...Array.from({ length: 26 }, (_, i) => `<b>row-${i}</b>\t${i + 1}.0`),
  ].join("\r\n"));
  for (const url of [base, pathToFileURL(join(root, "web/pkg/oxishark.html")).href]) {
    const page = await browser.newPage({ serviceWorkers: "block", viewport: { width: 390, height: 844 } });
    try {
      const errors = [];
      page.on("pageerror", (err) => errors.push(err.message));
      await page.goto(url);
      await page.waitForSelector("#open-logs");
      const requests = [];
      page.on("request", (r) => { if (/^https?:/.test(r.url())) requests.push(r.url()); });
      await page.context().setOffline(true);
      await page.click("#open-logs");
      await page.setInputFiles("#logs-input", [input, upload("other", conn)]);
      await page.waitForSelector("#logs-body tr");
      const rows = () => page.$$eval("#logs-body tr", (trs) => trs.map((tr) => Array.from(tr.cells, (cell) => cell.textContent)));
      const expected = (buffer) => buffer.toString().split(/\r?\n/).flatMap((line, i) =>
        line && !line.startsWith("#") ? [[String(i + 1), ...line.split("\t")]] : []).slice(0, 25);
      assert.deepEqual(await rows(), expected(dns));
      assert.equal(await page.textContent("#logs-picker option:checked"), "dns.log");
      await page.locator("#logs-head button").first().click();
      await page.waitForSelector("#logs-body tr");
      assert.equal(await page.locator("#logs-head th").first().getAttribute("aria-sort"), "descending");
      await page.selectOption("#logs-picker", { index: 1 });
      await page.waitForSelector("#logs-body tr");
      assert.deepEqual(await rows(), expected(conn));
      assert.equal(await page.locator("#logs-head th").first().getAttribute("aria-sort"), "ascending");

      await page.setInputFiles("#logs-input", [input, upload("duplicate.tsv", dns)]);
      await page.waitForFunction(() => document.getElementById("logs-status").textContent.includes("duplicate log"));
      assert.deepEqual(await rows(), []);
      await page.setInputFiles("#logs-input", upload("bad.log", Buffer.from("invalid")));
      await page.waitForFunction(() => document.getElementById("logs-status").textContent.includes("expected #separator"));
      assert.ok(await page.isHidden("#logs-result"));

      await page.setInputFiles("#logs-input", upload("snapshot", snapshot));
      await page.waitForSelector("#logs-body tr");
      assert.match(await page.textContent("#logs-status"), /without #close/);
      assert.match(await page.textContent("#logs-fields"), /uid/);
      assert.match(await page.textContent("#logs-fields"), /custom/);
      assert.equal(await page.locator("#logs-body b").count(), 0);
      assert.deepEqual(await rows(), expected(snapshot));
      await page.click("#logs-next");
      await page.waitForSelector("#logs-body tr");
      assert.deepEqual(await rows(), [["33", "<b>row-25</b>", "26.0"]]);
      // Sort from page two. Check numeric order across the page boundary,
      // stable source lines, keyboard activation and a return to file order.
      const time = page.locator("#logs-head th").nth(2);
      const sourceLine = page.locator("#logs-head th").first();
      await time.locator("button").press("Enter");
      await page.waitForSelector("#logs-body tr");
      assert.equal(await time.getAttribute("aria-sort"), "ascending");
      assert.deepEqual(await rows(), expected(snapshot));
      await time.locator("button").press("Enter");
      await page.waitForSelector("#logs-body tr");
      assert.equal(await time.getAttribute("aria-sort"), "descending");
      assert.deepEqual((await rows()).map(r => r[0]), Array.from({ length: 25 }, (_, i) => String(33 - i)));
      await page.click("#logs-next");
      await page.waitForSelector("#logs-body tr");
      assert.deepEqual(await rows(), [["8", "<b>row-0</b>", "1.0"]]);
      await sourceLine.locator("button").click();
      await page.waitForSelector("#logs-body tr");
      assert.deepEqual(await rows(), expected(snapshot));
      assert.equal(await sourceLine.getAttribute("aria-sort"), "ascending");
      assert.equal(await time.getAttribute("aria-sort"), null);
      await time.locator("button").click();
      await page.waitForSelector("#logs-body tr");
      await page.selectOption("#logs-field", { label: "ts" });
      await page.fill("#logs-query", "row-2<");
      await page.press("#logs-query", "Enter");
      await page.waitForFunction(() => document.getElementById("logs-count").textContent === "0 rows");
      await page.selectOption("#logs-field", { label: "custom" });
      await page.press("#logs-query", "Enter");
      await page.waitForSelector("#logs-body tr");
      assert.deepEqual(await rows(), [["10", "<b>row-2</b>", "3.0"]]);
      assert.equal(await time.getAttribute("aria-sort"), "ascending");
      if (url === base) {
        const [download] = await Promise.all([page.waitForEvent("download"), page.click("#logs-download")]);
        assert.deepEqual(readFileSync(await download.path()), snapshot);
      }
      await page.keyboard.press("Escape");
      await page.waitForSelector("#logs", { state: "hidden" });
      await page.click("#open-logs");
      assert.deepEqual(await rows(), []);
      await page.click("#logs-close");
      assert.deepEqual(requests, []);
      assert.deepEqual(errors, []);
      await page.setInputFiles("#file", file);
      await page.waitForSelector("#rows .r");
      await page.click("#open-more");
      await page.click("#open-logs");
      await page.setInputFiles("#logs-input", input);
      await page.waitForSelector("#logs-body tr");
      assert.deepEqual(await rows(), expected(dns));
      await page.click("#logs-close");
      await page.click("#open-more");
      await page.waitForSelector("#rows .r");
      assert.deepEqual(errors, []);
    } finally {
      await page.close();
    }
  }
}
