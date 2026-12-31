import { openOffline } from "./offline-boot.mjs";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { dnsLog, eveLog } from "../../web/log-examples.mjs";
import { clickDownload } from "./download.mjs";

export async function checkLogExamples(browser, base, root) {
  for (const url of [base, pathToFileURL(join(root, "web/pkg/oxishark.html")).href]) {
    const page = await browser.newPage({ serviceWorkers: "block", viewport: { width: 390, height: 844 } });
    const errors = [], requests = [];
    page.on("pageerror", error => errors.push(error.message));
    try {
      await openOffline(page, url, root, requests);
      const wait = (id, count) => page.waitForFunction(([id, count]) =>
        document.getElementById(id + "-count").textContent === count, [id, count]);
      const line = (id, number) => page.waitForFunction(([id, number]) =>
        document.querySelector("#" + id + "-body td")?.textContent === String(number), [id, number]);

      for (const [id, name, text] of [
        ["logs", "dns.log", dnsLog],
        ["eve", "eve.json", eveLog],
      ]) {
        const button = page.locator("#" + id + "-example");
        assert.ok(await button.evaluate(b => b.scrollWidth <= b.clientWidth && b.getBoundingClientRect().right <= innerWidth));
        await button.press("Enter");
        await wait(id, "1–4 of 4");
        const rows = page.locator("#" + id + "-body tr");
        const original = await rows.allTextContents();
        if (id === "logs") {
          assert.equal(await page.textContent("#logs-picker option:checked"), "dns.log");
          await page.getByRole("button", { name: "query", exact: true }).press("Enter");
          await line(id, 11);
          assert.match(await rows.first().textContent(), /api\.example\.org/);
          await page.fill("#logs-query", "NXDOMAIN");
          await page.press("#logs-query", "Enter");
          await wait(id, "1–2 of 2");
          assert.deepEqual(await rows.locator("td:first-child").allTextContents(), ["10", "12"]);
        } else {
          assert.match(await page.textContent("#eve-status"), /External alerts: 2 · Other events.*: 1 · Invalid lines: 1/);
          await page.selectOption("#eve-kind", "alert");
          await wait(id, "1–2 of 2");
          await page.getByRole("button", { name: "Severity", exact: true }).press("Enter");
          await line(id, 4);
          assert.match(await rows.first().textContent(), /Example TLS connection/);
          await page.selectOption("#eve-kind", "invalid");
          await wait(id, "1–1 of 1");
          await line(id, 3);
          await page.fill("#eve-query", "NXDOMAIN");
          await page.selectOption("#eve-kind", "other");
          await wait(id, "1–1 of 1");
          await line(id, 2);
          assert.deepEqual(await rows.first().locator("td").allTextContents().then(cells => cells.slice(19, 22)),
            ["response", "AAAA", "NXDOMAIN"]);
          assert.doesNotMatch(await rows.first().textContent(), /missing\.example\.org/);
        }
        await page.click("#" + id + "-close");
        assert.equal(await page.evaluate(() => document.activeElement.id), id + "-example");
        const download = await clickDownload(page, "#" + id + "-original");
        assert.equal(download.suggestedFilename(), name);
        const buffer = readFileSync(await download.path());
        assert.deepEqual(buffer, Buffer.from(text));

        // Reopen the download through the ordinary picker, without the sample's view state.
        const chosen = page.waitForEvent("filechooser");
        await page.click("#pick");
        await (await chosen).setFiles({ name, buffer, mimeType: "application/octet-stream" });
        await wait(id, "1–4 of 4");
        assert.deepEqual(await rows.allTextContents(), original);
        await page.click("#" + id + "-close");
        assert.equal(await page.evaluate(() => document.activeElement.id), "pick");
        assert.ok(await page.isHidden("#grid"));
      }

      await page.locator('[data-example="nxdomain.pcap"]').press("Enter");
      await page.waitForFunction(() => document.getElementById("displayed").textContent === "16 of 16 displayed");
      await page.locator("#open-more").press("Enter");
      for (const id of ["logs", "eve"]) {
        await page.click("#" + id + "-example");
        await wait(id, "1–4 of 4");
        await page.click("#" + id + "-close");
        assert.equal(await page.evaluate(() => document.activeElement.id), id + "-example");
        assert.equal(await page.textContent("#capture-name"), "nxdomain.pcap");
        assert.equal(await page.textContent("#displayed"), "16 of 16 displayed");
      }
      await page.locator("#dropzone").evaluate(zone => {
        const slice = File.prototype.slice;
        File.prototype.slice = function(start, end) {
          if (this.name === "delayed-eve" && start === 0) {
            const blob = slice.call(this, start, end);
            return { arrayBuffer: () => new Promise(resolve => {
              window.releaseDelayedExample = () => {
                File.prototype.slice = slice;
                return blob.arrayBuffer().then(resolve);
              };
            }) };
          }
          return slice.call(this, start, end);
        };
        const dataTransfer = new DataTransfer();
        dataTransfer.items.add(new File(['{"event_type":"dns"}'], "delayed-eve"));
        zone.dispatchEvent(new DragEvent("drop", { bubbles: true, cancelable: true, dataTransfer }));
      });
      await page.waitForFunction(() => typeof window.releaseDelayedExample === "function");
      await page.click("#logs-example");
      await wait("logs", "1–4 of 4");
      await page.evaluate(() => window.releaseDelayedExample());
      assert.ok(await page.isHidden("#eve"));
      await page.click("#logs-close");
      assert.equal(await page.evaluate(() => document.activeElement.id), "logs-example");
      assert.equal(await page.textContent("#displayed"), "16 of 16 displayed");
      assert.deepEqual(errors, []);
      assert.deepEqual(requests, []);
    } finally {
      await page.close();
    }
  }
}
