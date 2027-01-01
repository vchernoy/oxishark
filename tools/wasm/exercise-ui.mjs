// Use independent frame numbers here so catalog or filtering drift fails the UI check.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { checkButtons } from "./scheme.mjs";
import { installStatsFailureTrace } from "./stats-failure-trace.mjs";

export async function checkExercises(browser, base, root) {
  for (const offline of [false, true]) {
    const page = await browser.newPage({
      offline, viewport: offline ? { width: 390, height: 844 } : { width: 1280, height: 720 },
    });
    const errors = [];
    let phase = "startup";
    page.on("pageerror", e => errors.push(e.message));
    page.on("request", req => {
      if (offline && /^https?:/.test(req.url())) errors.push(req.url());
    });
    const url = offline ? pathToFileURL(join(root, "web/pkg/oxishark.html")).href + "#" : base + "?";
    const actions = page.locator("#exercise-actions button");
    const ready = () => page.waitForSelector("body.viewer #exercise-solution:not([hidden])");
    async function apply(expected, index = 0) {
      phase = "apply exercise action " + index;
      await actions.nth(index).press("Enter");
      await page.waitForFunction(frames => Array.from(document.querySelectorAll("#rows .r .c:first-child"),
        cell => cell.textContent).join(",") === frames, expected);
    }
    async function verifySelection(file, filter, frames) {
      assert.equal(await page.inputValue("#filter"), filter);
      await page.waitForSelector("#exercise-cli");
      const args = ["-Y", filter, "-T", "fields",
        "-E", "header=y", "-E", "separator=/t", "-E", "occurrence=a", "-E", "aggregator=|",
        "-E", "quote=n", "-e", "frame.number"];
      const preview = ["oxishark", "-r", "CAPTURE.pcap", ...args];
      const command = preview.map(arg => `'${arg}'`).join(" ");
      await page.waitForFunction(expected =>
        document.querySelector("#exercise-cli")?.textContent === expected, command);
      assert.equal(await page.textContent("#exercise-cli"), command);
      assert.equal(await page.textContent("#exercise-file"), file);
      // Replay the fixed arguments once. Never execute text from the page.
      if (!offline) {
        const output = execFileSync(join(root, "target/release/oxishark"),
          ["-r", "web/examples/" + file, ...args], { cwd: root, encoding: "utf8" });
        assert.deepEqual(output.trimEnd().split(/\r?\n/), ["frame.number", ...frames.split(",")]);
      }
    }
    async function checkSelection(file, index, filter, frames) {
      await apply(frames, index);
      await verifySelection(file, filter, frames);
    }
    async function choose(id) {
      phase = "choose exercise " + id;
      await page.click("#open-more");
      await page.locator(`#exercise-links a[href$="exercise=${id}"]`).press("Enter");
      await page.waitForSelector("body:not(.choosing) #exercise-solution[hidden]", { state: "attached" });
    }
    async function replace() {
      phase = "confirm replacement capture";
      page.once("dialog", dialog => dialog.accept());
      await actions.first().click();
      await ready();
    }
    try {
      await installStatsFailureTrace(page, `exercises ${browser.version()} ${offline ? "standalone" : "served"}`, () => phase);
      for (const invalid of ["unknown", "nxdomain&filter=tcp"]) {
        await page.goto(url + "exercise=" + invalid);
        assert.ok(await page.isHidden("#exercise"));
      }
      phase = "start DNS exercise";
      await page.goto(url + "exercise=nxdomain");
      await page.waitForSelector("#exercise-question");
      assert.equal(await page.locator("body.viewer").count(), 0);
      await page.locator("#exercise-hint > summary").press("Enter");
      assert.ok(await page.isVisible("#exercise-tip"));
      await actions.first().press("Enter");
      await ready();
      assert.ok(await page.isHidden("#exercise-answer"));
      await apply("4,8,16");
      await page.click("#exercise-solution > summary");
      await verifySelection("nxdomain.pcap",
        "dns.flags.rcode == 3 && dns.flags.response == 1", "4,8,16");
      assert.match(await page.textContent("#exercise-answer"), /DNS::NXDOMAIN_Storm/);
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
      await checkSelection("nxdomain.pcap", 1,
        "dns.flags.response == 1 && dns.flags.rcode == 0 && dns.count.answers == 0", "6");
      await checkSelection("nxdomain.pcap", 2, "dns.flags.response == 1 && dns.flags.rcode == 2", "10");
      await checkSelection("nxdomain.pcap", 3, "dns.flags.response == 1 && dns.flags.rcode == 5", "12");
      phase = "DNS exercise inspector";
      await page.getByRole("button", { name: "Frame 16", exact: true }).press("Enter");
      await page.waitForFunction(() => document.querySelector("#details-title").textContent === "Frame 16");
      await page.click("#hide-details");

      await choose("retransmission");
      page.once("dialog", dialog => dialog.dismiss());
      await actions.first().click();
      assert.equal(await page.textContent("#capture-name"), "nxdomain.pcap");
      assert.equal(await page.inputValue("#filter"), "frame.number == 16");
      phase = "exercise history back";
      await page.goBack();
      await ready();
      assert.ok(await page.isHidden("#exercise-command"));
      phase = "exercise history forward";
      await page.goForward();
      await page.waitForFunction(() => document.querySelector("#exercise-title").textContent.includes("Lost and resent"));
      assert.equal(await page.textContent("#capture-name"), "nxdomain.pcap");
      await replace();
      await apply("14,19");
      await page.locator("#exercise-solution > summary").press("Enter");
      await verifySelection("retransmission.pcap", "tcp.analysis.retransmission", "14,19");
      await checkSelection("retransmission.pcap", 1, "tcp.analysis.fast_retransmission", "14");

      await choose("tls");
      await replace();
      await apply("4,21");
      await page.locator("#exercise-solution > summary").press("Enter");
      await verifySelection("tls.pcap", "tls.handshake.type == 1", "4,21");
      assert.match(await page.textContent("#exercise-answer"), /TLS 1\.3.*encrypted/);
      for (const [index, type, frame] of [[1, 1, "4"], [2, 2, "6"]]) {
        const filter = `tls.handshake.type == ${type} && tls.handshake.extensions_alpn_str == "h2"`;
        await checkSelection("tls.pcap", index, filter, frame);
      }
      await checkSelection("tls.pcap", 3, "tls.handshake.type == 2", "6,23");
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
      phase = "TLS exercise inspector";
      await page.getByRole("button", { name: "Frame 23", exact: true }).press("Enter");
      await page.waitForFunction(() => document.querySelector("#details-title").textContent === "Frame 23");
      await page.click("#hide-details");

      await choose("reassembly");
      await replace();
      await apply("7,21");
      await page.locator("#exercise-solution > summary").press("Enter");
      await verifySelection("reassembly.pcap", "http.request.method", "7,21");

      // A local file with a matching name must not inherit exercise answers.
      phase = "pick matching-name local fixture";
      await page.setInputFiles("#file", { name: "reassembly.pcap", mimeType: "application/octet-stream",
        buffer: readFileSync(join(root, "web/examples/small.pcap")) });
      await page.waitForFunction(() => document.querySelector("#displayed").textContent === "5 of 5 displayed");
      assert.ok(await page.isHidden("#exercise"));
      await choose("reassembly");
      assert.match(await actions.first().textContent(), /^Start /);
      await checkButtons(page, "exercise");
      await page.click("#exercise-dismiss");
      assert.ok(await page.isHidden("#exercise"));
      assert.equal(await page.textContent("#displayed"), "5 of 5 displayed");
      assert.deepEqual(errors, []);
    } finally {
      await page.close();
    }
  }
}
