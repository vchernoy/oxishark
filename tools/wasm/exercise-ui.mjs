// Use independent frame numbers here so catalog or filtering drift fails the UI check.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

export async function checkExercises(browser, base, root) {
  for (const offline of [false, true]) {
    const page = await browser.newPage({
      offline, viewport: offline ? { width: 390, height: 844 } : { width: 1280, height: 720 },
    });
    const errors = [];
    page.on("pageerror", e => errors.push(e.message));
    page.on("request", req => {
      if (offline && /^https?:/.test(req.url())) errors.push(req.url());
    });
    const url = offline ? pathToFileURL(join(root, "web/pkg/oxishark.html")).href + "#" : base + "?";
    const actions = page.locator("#exercise-actions button");
    const ready = () => page.waitForSelector("body.viewer #exercise-solution:not([hidden])");
    async function apply(expected, index = 0) {
      await actions.nth(index).press("Enter");
      await page.waitForFunction(frames => Array.from(document.querySelectorAll("#rows .r .c:first-child"),
        cell => cell.textContent).join(",") === frames, expected);
    }
    async function choose(id) {
      await page.click("#open-more");
      await page.locator(`#exercise-links a[href$="exercise=${id}"]`).press("Enter");
      await page.waitForSelector("body:not(.choosing) #exercise-solution[hidden]", { state: "attached" });
    }
    async function replace() {
      page.once("dialog", dialog => dialog.accept());
      await actions.first().click();
      await ready();
    }
    try {
      for (const invalid of ["unknown", "nxdomain&filter=tcp"]) {
        await page.goto(url + "exercise=" + invalid);
        assert.ok(await page.isHidden("#exercise"));
      }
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
      await page.waitForSelector("#exercise-cli");
      const cli = await page.textContent("#exercise-cli");
      assert.ok(cli.includes(await page.inputValue("#filter")) && cli.includes("'frame.number'"));
      assert.match(await page.textContent("#exercise-answer"), /DNS::NXDOMAIN_Storm/);
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
      await page.locator("#exercise-answer button").last().click();
      await page.waitForFunction(() => document.querySelector("#details-title").textContent === "Frame 16");
      await page.click("#hide-details");

      await choose("retransmission");
      page.once("dialog", dialog => dialog.dismiss());
      await actions.first().click();
      assert.equal(await page.textContent("#capture-name"), "nxdomain.pcap");
      assert.equal(await page.inputValue("#filter"), "frame.number == 16");
      await page.goBack();
      await ready();
      assert.ok(await page.isHidden("#exercise-command"));
      await page.goForward();
      await page.waitForFunction(() => document.querySelector("#exercise-title").textContent.includes("Lost and resent"));
      assert.equal(await page.textContent("#capture-name"), "nxdomain.pcap");
      await replace();
      await apply("14,19");
      await apply("14", 1);
      await choose("reassembly");
      await replace();
      await apply("7,21");

      // A local file with a matching name must not inherit exercise answers.
      await page.setInputFiles("#file", { name: "reassembly.pcap", mimeType: "application/octet-stream",
        buffer: readFileSync(join(root, "web/examples/small.pcap")) });
      await page.waitForFunction(() => document.querySelector("#displayed").textContent === "5 of 5 displayed");
      assert.ok(await page.isHidden("#exercise"));
      await choose("reassembly");
      assert.match(await actions.first().textContent(), /^Start /);
      await page.click("#exercise-dismiss");
      assert.ok(await page.isHidden("#exercise"));
      assert.equal(await page.textContent("#displayed"), "5 of 5 displayed");
      assert.deepEqual(errors, []);
    } finally {
      await page.close();
    }
  }
}
