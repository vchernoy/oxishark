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
      assert.equal(await page.textContent("#stats-scope"), 'Scope: whole input (the display filter "dns.flags.rcode == 2" is unchanged; evidence can temporarily replace it)');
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
      assert.equal(await page.inputValue("#filter"), "dns.flags.rcode == 2");
      assert.equal(await page.textContent("#stats-scope"), "Scope: whole input (opening a row replaces the display filter)");
      assert.match(await page.textContent("#alert-results"), /DNS::NXDOMAIN_Storm/);
      if ((await page.locator("#alert-library").getAttribute("open")) === null) await page.click("#alert-library > summary");
      await page.locator('#alert-rules input[value="DNS::NXDOMAIN_Storm"]').uncheck();
      await page.waitForFunction(() => document.getElementById("stats-note").textContent.includes("No alerts"));
      await page.click("#overview-return");
      await settled();
      await value("notices", "0"); // must not reuse the previous rule profile's cached count

      // A list picked from Alerts can finish reading after returning to Overview. Hold that
      // file read, let a real missing-list overview finish, then release it without refocusing
      // or changing tabs. The overview must count again under the now-complete profile.
      await metric("notices").locator("button").click();
      await page.waitForSelector("#alert-results");
      if ((await page.locator("#alert-own").getAttribute("open")) === null) await page.click("#alert-own > summary");
      await page.fill("#alert-custom", 'set nets addr from "overview-list.txt"\nrule My::Listed {\n    where id.orig_h in $nets\n    group id.orig_h\n    above 0\n}\n');
      await page.evaluate(() => {
        const original = File.prototype.arrayBuffer;
        let release;
        const gate = new Promise((r) => { release = r; });
        const state = { started: false, release() {
          File.prototype.arrayBuffer = original;
          release();
        } };
        File.prototype.arrayBuffer = function () {
          if (this.name !== "overview-list.txt") return original.call(this);
          state.started = true;
          return gate.then(() => original.call(this));
        };
        window.__overviewListGate = state;
      });
      await page.setInputFiles("#alert-lists", { name: "overview-list.txt", mimeType: "text/plain", buffer: Buffer.from("0.0.0.0/0\n") });
      await page.waitForFunction(() => window.__overviewListGate.started);
      await page.click("#overview-return");
      await settled();
      await value("notices", "0");
      assert.match(await metric("notices").textContent(), /overview-list\.txt/);
      await page.evaluate(() => window.__overviewListGate.release());
      await page.waitForFunction(() => {
        const cell = document.querySelector("[data-metric=notices]");
        return document.getElementById("stats").getAttribute("aria-busy") === "false" &&
          Number(cell?.dataset.value) > 0 && !cell?.textContent.includes("wait for overview-list.txt");
      });
      assert.equal(await page.locator("#tab-overview").getAttribute("aria-selected"), "true");
      const updatedNotices = Number(await metric("notices").getAttribute("data-value"));
      await metric("notices").locator("button").click();
      await page.waitForSelector("#alert-results");
      assert.match(await page.textContent("#alert-results"), /My::Listed/);
      assert.equal(await page.locator("#alert-results tbody tr").count(), updatedNotices);
      if ((await page.locator("#alert-own").getAttribute("open")) === null) await page.click("#alert-own > summary");
      await page.fill("#alert-custom", "");
      await page.click("#alert-apply");
      await page.waitForFunction(() => document.getElementById("stats-note").textContent.includes("No alerts"));
      await page.click("#overview-return");
      await settled();
      await value("notices", "0");

      // A completed Overview can stay cached when Packets is active. Hold the next Protocols
      // request so the pending view is observable, rather than depending on capture speed.
      await page.click("#tab-packets");
      await page.evaluate(() => {
        const original = Worker.prototype.postMessage;
        const state = { started: false, release: null };
        Worker.prototype.postMessage = function (m, ...rest) {
          if (!state.started && m?.type === "stats" && m.spec === "io,phs") {
            state.started = true;
            state.release = () => {
              Worker.prototype.postMessage = original;
              return original.call(this, m, ...rest);
            };
            return;
          }
          return original.call(this, m, ...rest);
        };
        window.__overviewStatsGate = state;
      });
      await page.click("#tab-protocols");
      await page.waitForFunction(() => window.__overviewStatsGate.started &&
        document.getElementById("stats").getAttribute("aria-busy") === "true");
      assert.equal(await page.locator("#stats-body [data-metric]").count(), 0, "old Overview evidence controls must not appear under Protocols");
      await page.evaluate(() => window.__overviewStatsGate.release());
      await page.waitForFunction(() => document.getElementById("stats-body").dataset.key?.startsWith("io,phs|") &&
        document.getElementById("stats").getAttribute("aria-busy") === "false");
      await page.click("#tab-overview");
      await settled();
      await value("notices", "0");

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
