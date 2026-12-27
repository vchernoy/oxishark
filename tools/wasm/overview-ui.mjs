// Real browser coverage for the overview, using independent fixture expectations.
// Called from the existing Chromium and WebKit checks; no additional CI workflow.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

export async function checkOverview(browser, base, root) {
  for (const offline of [false, true]) {
    const page = await browser.newPage({
      offline, viewport: offline ? { width: 390, height: 844 } : { width: 1280, height: 720 },
    });
    const errors = [];
    page.on("pageerror", (error) => errors.push(error.message));
    page.on("request", (request) => {
      if (offline && /^https?:/.test(request.url())) errors.push(request.url());
    });
    const url = offline ? pathToFileURL(join(root, "web/pkg/oxishark.html")).href : base;
    const metric = (id) => page.locator("[data-metric=" + id + "]");
    const value = async (id, expected) => {
      await page.waitForFunction(({ id, expected }) =>
        document.querySelector("[data-metric=" + id + "]")?.dataset.value === expected, { id, expected });
      assert.equal(await metric(id).getAttribute("data-value"), expected);
    };
    const shown = (frames) => page.waitForFunction(expected =>
      document.getElementById("displayed").textContent === expected, frames);
    const rows = (expected) => page.waitForFunction(frames =>
      Array.from(document.querySelectorAll("#rows .r .c:first-child"), c => c.textContent).join(",") === frames, expected);
    const settled = () => page.waitForFunction(() =>
      document.getElementById("stats-body").dataset.key === "overview|" &&
      document.getElementById("stats").getAttribute("aria-busy") === "false");
    const openFile = async (name, data) => {
      await page.setInputFiles("#file", { name, mimeType: "application/octet-stream", buffer: data });
      await page.waitForSelector("body.viewer #tab-overview:not([disabled])");
    };
    try {
      await page.goto(url);
      await page.locator('button[data-example="nxdomain.pcap"]').click();
      await shown("16 of 16 displayed");
      assert.equal(await page.locator("#tab-packets").getAttribute("aria-selected"), "true", "opening a capture must not wait for overview passes");
      await page.fill("#filter", "dns.flags.rcode == 2");
      await page.press("#filter", "Escape");
      await rows("10");
      const t0 = performance.now();
      await page.click("#tab-overview");
      await value("frames", "16");
      await value("captured-bytes", "1,662");
      await value("duration", "7.117 s");
      const factsMs = performance.now() - t0;
      assert.equal(await page.inputValue("#filter"), "dns.flags.rcode == 2");
      assert.match(await page.textContent("#stats-scope"), /Scope: whole input/);
      await settled();
      await value("connections", "8");
      await value("failed", "0");
      await value("nxdomain", "3");
      await value("servfail", "1");
      await value("dns-error", "1");
      await value("notices", "1");
      const diagnosisMs = performance.now() - t0;
      assert.match(await metric("notices").textContent(), /DNS::NXDOMAIN_Storm/);
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
      const evidenceT = performance.now();
      await metric("nxdomain").locator("button").press("Enter");
      await rows("4,8,16");
      assert.equal(await page.inputValue("#filter"), "dns.flags.rcode == 3");
      const evidenceMs = performance.now() - evidenceT;
      await page.click("#overview-return");
      await value("nxdomain", "3");
      assert.equal(await page.inputValue("#filter"), "dns.flags.rcode == 2");
      await metric("connections").locator("button").click();
      await page.waitForFunction(() =>
        document.querySelectorAll("#stats-table tbody tr").length === 8 &&
        document.getElementById("stats-scope-choice").value === "whole");
      assert.equal(await page.inputValue("#filter"), "dns.flags.rcode == 2");
      await page.click("#overview-return");
      await metric("notices").locator("button").click();
      await page.waitForSelector("#alert-results");
      assert.match(await page.textContent("#alert-results"), /DNS::NXDOMAIN_Storm/);
      if ((await page.locator("#alert-library").getAttribute("open")) === null) await page.click("#alert-library > summary");
      await page.locator('#alert-rules input[value="DNS::NXDOMAIN_Storm"]').uncheck();
      await page.waitForFunction(() => document.getElementById("stats-note").textContent.includes("No alerts"));
      await page.click("#overview-return");
      await settled();
      await value("notices", "0"); // must not reuse the previous rule profile's cached count

      // Switch input while the overview is selected: old capture results and the return filter
      // must not reappear. Independent retransmission evidence includes both frames 14 and 19.
      const retransmission = readFileSync(join(root, "web/examples/retransmission.pcap"));
      await openFile("retransmission.pcap", retransmission);
      await shown("23 of 23 displayed");
      assert.equal(await page.locator("#tab-packets").getAttribute("aria-selected"), "true");
      assert.ok(await page.isHidden("#overview-return"));
      await page.click("#tab-overview");
      await settled();
      await value("frames", "23");
      await value("retransmission", "2");
      await metric("retransmission").locator("button").click();
      await rows("14,19");

      // Uncapped totals: copy the independently checked DNS fixture records 40 times with
      // nonoverlapping time ranges. Each copy has three NXDOMAIN frames; no summary list caps it.
      const dns = readFileSync(join(root, "web/examples/nxdomain.pcap"));
      const repeated = Buffer.concat([dns.subarray(0, 24), ...Array.from({ length: 40 }, (_, i) => {
        const copy = Buffer.from(dns.subarray(24));
        for (let off = 0; off < copy.length; off += 16 + copy.readUInt32LE(off + 8)) {
          copy.writeUInt32LE(copy.readUInt32LE(off) + i * 60, off);
        }
        return copy;
      })]);
      await openFile("many-dns.pcap", repeated);
      await shown("640 of 640 displayed");
      await page.click("#tab-overview");
      await settled();
      await value("frames", "640");
      await value("nxdomain", "120");

      await openFile("short.pcap", dns.subarray(0, dns.length - 5));
      await shown("15 of 15 displayed");
      await page.click("#tab-overview");
      await value("frames", "15");
      assert.match(await metric("frames").textContent(), /Observed \(incomplete\)/);
      await settled();
      assert.match(await metric("nxdomain").textContent(), /Observed \(incomplete\)/);
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
      assert.deepEqual(errors, []);
      console.log("[Overview/" + (offline ? "offline 390px" : "site") + "] click to capture facts " + factsMs.toFixed(1) +
        "ms, click to complete diagnosis " + diagnosisMs.toFixed(1) + "ms, NXDOMAIN evidence " + evidenceMs.toFixed(1) + "ms");
    } finally {
      await page.close();
    }
  }
}
