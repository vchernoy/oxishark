import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createRequire } from "node:module";
import { checkLayouts } from "./layouts.mjs";
import { serve } from "./serve.mjs";

const { chromium, webkit } = createRequire(import.meta.url)("playwright");
const cli = (file, ...args) => execFileSync("target/release/oxishark", ["-r", file, ...args], { encoding: "utf8" });
const server = await serve(0);
try {
  for (const engine of [chromium, webkit]) {
    const browser = await engine.launch();
    try {
      const page = await browser.newPage();
      page.setDefaultTimeout(10000);
      await page.addInitScript(() => Object.defineProperty(navigator, "clipboard", {
        value: { writeText: async text => { window.copied = text; } },
      }));
      for (const file of ["web/examples/small.pcap", "web/examples/varied.pcap",
        "corpus/synthetic/dns_basic.pcap", "corpus/synthetic/vlan.pcap",
        "corpus/synthetic/rawip_229.pcap", "corpus/synthetic/malformed.pcap",
        "corpus/synthetic/edge_seed100.pcap"]) {
        await page.goto(`http://127.0.0.1:${server.address().port}/`);
        await page.setInputFiles("#file", file);
        await page.waitForSelector("#rows .r");
        const last = Number(cli(file, "-Tfields", "-eframe.number").trim().split("\n").at(-1));
        // Frame 4 in edge_seed100 has 37 captured bytes of 46 on the wire.
        for (const n of file.endsWith("edge_seed100.pcap") ? [4] : new Set([1, last])) {
          const filter = "frame.number == " + n;
          await page.fill("#filter", filter);
          await page.waitForFunction(value => document.querySelector("#rows .c")?.textContent === value
            && document.querySelector("#range").textContent.endsWith("of 1"), String(n));
          await page.locator("#viewport").press("Enter");
          await page.waitForSelector("#bytes");
          const expected = cli(file, "-Y", filter, "-x").replace(/\n$/, "");
          assert.equal(await page.textContent("#dump"), expected, file + " frame " + n);
          if (file.endsWith("dns_basic.pcap") && n === 1) {
            const layers = JSON.parse(cli(file, "-Y", filter, "-Tjsonraw", "-j", "frame"))[0]._source.layers;
            for (const [field, offset, size] of [["eth.src", layers.eth_raw[1]+6, 6],
              ["ip.src", layers.ip_raw[1]+12, 4], ["udp.dstport", layers.udp_raw[1]+2, 2]]) {
              await page.locator("#fields div").filter({ has: page.getByRole("button", { name: field, exact: true }) }).locator("code").click();
              const marked = await page.locator("#dump .marked").evaluateAll(nodes => nodes.map(e => +e.dataset.offset));
              assert.deepEqual([...new Set(marked)], Array.from({length:size}, (_, i) => offset + i));
            }
            await page.locator('#dump [data-offset="6"]').first().click();
            assert.equal(await page.textContent("#fields .mapped button"), "eth.src");
            const field = page.locator("#fields div").filter({ has: page.getByRole("button", { name: "dns.qry.name", exact: true }) }).first();
            const name = await field.locator("code").textContent();
            await field.locator("code").click({ button: "right" });
            assert.equal(await page.textContent("#field-expression"), 'dns.qry.name == "' + name + '"');
            await page.click("#field-copy");
            assert.equal(await page.evaluate(() => window.copied), name);
            await page.keyboard.press("Escape");
            await page.waitForSelector("#field-actions", { state: "hidden" });
            assert.equal(await page.inputValue("#filter"), filter);
            await field.locator(".field-more").press("Enter");
            await page.click("#field-cancel");
            await field.locator("button").first().click();
            assert.equal(await page.inputValue("#filter"), filter);
            await page.click("#field-cancel");
            const hex = layers.frame_raw[0].match(/../g);
            await page.click('[data-copy="hex"]');
            assert.equal(await page.evaluate(() => window.copied), hex.join(" "));
            await page.click('[data-copy="ascii"]');
            assert.equal(await page.evaluate(() => window.copied),
              Buffer.from(hex.join(""), "hex").toString("latin1").replace(/[^ -~]/g, "."));
            await page.click('[data-copy="both"]');
            assert.equal(await page.evaluate(() => window.copied), expected);
            await field.locator(".field-more").press("Enter");
            await page.click("#field-apply");
            assert.equal(await page.inputValue("#filter"), 'dns.qry.name == "' + name + '"');
            await page.waitForSelector("#details", { state: "hidden" });
          }
          await page.locator("#viewport").press("Escape");
        }
        console.log(engine.name(), file, last);
      }
      await page.goto(`http://127.0.0.1:${server.address().port}/`);
      await page.click("#first-example");
      await page.click('#rows [data-row="3"] .c:first-child');
      await page.waitForSelector("#dump span");
      const height = () => page.$eval("#details", el => el.clientHeight);
      const initial = await height();
      await page.press("#split", "ArrowUp");
      assert.ok(await height() > initial);
      const grip = await page.locator("#split").boundingBox();
      await page.mouse.move(grip.x + 20, grip.y + 6);
      await page.mouse.down();
      await page.mouse.move(grip.x + 20, grip.y + 90);
      await page.mouse.up();
      assert.ok(await height() < initial);
      assert.ok(await page.isVisible('#rows [data-row="3"].selected'));
      for (const [pane, content] of [["field-pane", "fields"], ["bytes", "dump"]]) {
        await page.click("#" + pane + " > summary");
        assert.ok(await page.isHidden("#" + content));
        await page.click("#" + pane + " > summary");
        assert.ok(await page.isVisible("#" + content));
      }
      await page.press("#dump", "Escape");
      assert.ok(await page.isHidden("#details"));
      assert.equal(await page.evaluate(() => document.activeElement.id), "viewport");
      await page.keyboard.press("Enter");
      await page.waitForSelector("#dump span");
      assert.equal(await page.textContent("#details-title"), "Frame 4");
      await page.keyboard.press("ArrowDown");
      await page.waitForSelector("#dump span");
      assert.equal(await page.textContent("#dump"), cli("web/examples/small.pcap", "-Y", "frame.number == 5", "-x").replace(/\n$/, ""));
      await page.setViewportSize({width: 320, height: 700});
      await page.locator("#viewport").press("Enter");
      await page.waitForSelector("#bytes");
      await page.goto(`http://127.0.0.1:${server.address().port}/`);
      await page.setInputFiles("#file", "corpus/synthetic/vlan.pcap");
      await page.waitForSelector("#rows .r");
      await page.locator("#viewport").press("Enter");
      await page.click("#bytes summary");
      assert.match(await page.textContent("#dump"), /\n0008  /);
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
      assert.ok(await page.isHidden("#fields"));
      await page.click("#field-pane > summary");
      assert.ok(await page.isHidden("#dump"));
      await page.locator("#fields div").filter({ has: page.getByRole("button", { name: "ip.src", exact: true }) }).locator("code").click();
      assert.ok(await page.isVisible("#dump"));
      assert.ok(await page.isHidden("#fields"));
      assert.equal(await page.locator("#dump .marked").first().getAttribute("data-offset"), "30");
      await page.click("#field-pane > summary");
      await page.getByRole("button", { name: "Actions for ip.src", exact: true }).first().press("Enter");
      await page.click("#field-column");
      await page.waitForFunction(() => document.querySelector("#preset").value === "custom"
        && document.querySelector("#headrow").textContent.includes("ip.src"));
    } finally { await browser.close(); }
  }
} finally { server.close(); }

await checkLayouts();
