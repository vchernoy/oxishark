import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { serve } from "./serve.mjs";

const { chromium, webkit } = createRequire(import.meta.url)("playwright");
export async function checkLayouts() {
  const server = await serve(0);
  const base = "http://127.0.0.1:" + server.address().port;
  try {
    for (const engine of [chromium, webkit]) {
      const browser = await engine.launch();
      try {
        for (const denied of [false, true]) {
          const page = await browser.newPage({ viewport: denied ? { width: 390, height: 844 } : { width: 1280, height: 800 } });
          page.setDefaultTimeout(15000);
          if (denied) await page.addInitScript(() => Object.defineProperty(window, "localStorage", {
            get() { throw new DOMException("denied", "SecurityError"); },
          }));
          await page.goto(base);
          if (!denied) {
            await page.evaluate(() => localStorage.setItem("oxishark.columns", JSON.stringify({
              v: 1, columns: ["frame.number", "frame.time_epoch"], time: "ud",
            })));
            await page.reload();
          }
          const open = async () => {
            await page.click('[data-example="varied.pcap"]');
            await page.waitForSelector("#rows .r");
            if (!denied) await page.waitForFunction(() => document.querySelector("#headrow").textContent.includes("-t ud"));
          };
          const settings = async () => {
            // At phone width View is folded behind "More" (#698).
            if (await page.isVisible("#tools-toggle") && !await page.isVisible("#view > summary")) await page.click("#tools-toggle");
            await page.click("#view > summary");
            if (!await page.$eval("#columns", e => e.open)) await page.click("#columns > summary");
          };
          await open();
          if (!denied) {
            const grip = await page.locator("#headrow .grip").first().boundingBox();
            await page.mouse.move(grip.x + 2, grip.y + 5);
            await page.mouse.down();
            await page.mouse.move(grip.x + 57, grip.y + 5);
            await page.mouse.up();
            await page.locator("#viewport").press("Enter");
            await page.press("#split", "ArrowUp");
            await page.click("#hide-details");
          }
          const width = () => page.$eval("#headrow .h", e => e.offsetWidth);
          const saved = await width();
          await settings();
          // Summary at phone width draws two lines per row (#698): the row is twice the density.
          const lines = await page.$eval("#grid", g => g.classList.contains("two-line") ? 2 : 1);
          assert.equal(lines, denied ? 2 : 1);
          for (const density of [20, 30]) {
            const h = density * lines;
            await page.selectOption("#density", String(density));
            await page.$eval("#viewport", e => { e.scrollTop = e.scrollHeight; });
            await page.waitForFunction(h => {
              const last = document.querySelector('#rows [data-row="530"]');
              return last?.offsetHeight === h && last.firstChild.textContent === "531"
                && last.getBoundingClientRect().bottom <= document.querySelector("#viewport").getBoundingClientRect().bottom + 1;
            }, h);
          }
          await page.fill("#filter", 'dns.qry.name contains "example"');
          await page.press("#filter", "Escape");
          if (!await page.isVisible("#layout-name")) await settings();
          await page.fill("#layout-name", "Review");
          await page.click("#layout-save");
          if (!denied) {
            assert.doesNotMatch(await page.evaluate(() => localStorage.getItem("oxishark.layouts.v1")), /example|dns.qry.name/);
            await page.reload();
            await open();
            await settings();
          } else assert.match(await page.textContent("#layout-status"), /Only in this tab/);
          await page.click("#layout-reset");
          await page.waitForFunction(() => document.querySelector("#preset").value === "summary" && document.querySelector("#density").value === "20");
          await page.click("#layout-load");
          await page.waitForFunction(() => document.querySelector("#density").value === "30");
          assert.equal(await width(), saved);
          if (!denied) {
            assert.equal(await page.inputValue("#time-format"), "ud");
            assert.equal(await page.getAttribute("#split", "aria-valuenow"), "57");
          }
          assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
          await page.click("#layout-delete");
          assert.equal(await page.inputValue("#layout-list"), "");
          console.log(engine.name(), denied ? "phone, storage denied" : "desktop, legacy columns", "layout and scrolling ok");
          await page.close();
        }
      } finally { await browser.close(); }
    }
  } finally { server.close(); }
}
