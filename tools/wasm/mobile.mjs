// Exercise phone layouts with persisted captures in both Chromium and WebKit.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync, readdirSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(fileURLToPath(import.meta.url), "../../..");

async function fits(page, stage) {
  const [width, content, controls] = await page.evaluate(() => {
    const doc = document.documentElement;
    const outside = [...document.querySelectorAll("header a, #file, #filter, button, footer a")]
      .filter(e => e.offsetWidth && !e.closest("#details") && (e.getBoundingClientRect().right > doc.clientWidth + 1 || e.getBoundingClientRect().left < -1))
      .map(e => e.id || e.textContent);
    return [doc.clientWidth, doc.scrollWidth, outside];
  });
  assert.equal(width, 390, stage);
  assert.equal(content, width, stage);
  assert.deepEqual(controls, [], stage);
}

async function checkRows(page, expected) {
  await page.waitForFunction(n => {
    const rows = [...document.querySelectorAll("#rows .r")];
    return rows.length === n && rows.every(r => r.firstChild.textContent);
  }, expected.length);
  for (const colors of [true, false]) {
    await page.setChecked("#colors", colors);
    const actual = await page.evaluate(() => {
      const headers = [...document.querySelectorAll("#headrow .h")];
      const viewport = document.querySelector("#viewport");
      if (viewport.scrollWidth <= viewport.clientWidth) throw Error("packet table lost its scroll area");
      return [...document.querySelectorAll("#rows .r")].map(row => {
        const cells = [...row.children];
        const badge = getComputedStyle(row, "::before");
        if (row.dataset.protocol && (!badge.content.includes(row.dataset.protocol) ||
            cells[0].offsetLeft < parseFloat(badge.width))) throw Error("protocol gutter overlaps data");
        return cells.map((cell, i) => {
          if (cell.getBoundingClientRect().left !== headers[i].getBoundingClientRect().left || cell.offsetWidth !== headers[i].offsetWidth)
            throw Error("misaligned column " + i);
          if (cell.hasAttribute("data-protocol") || !["none", "normal"].includes(getComputedStyle(cell, "::after").content))
            throw Error("generated text inside field " + i);
          return cell.textContent;
        });
      });
    });
    assert.deepEqual(actual, expected);
    await fits(page, "loaded capture, colors=" + colors);
  }
  await page.check("#colors");
}

export async function checkMobile(browser, base) {
  const page = await browser.newPage({ viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true });
  try {
    const file = join(root, "corpus/synthetic/arp_icmp.pcap");
    const expected = execFileSync(join(root, "target/release/oxishark"), ["table", file], { encoding: "utf8" })
      .split("\n").filter(Boolean).slice(1).map(line => line.split("\t"));
    await page.goto(base);
    await fits(page, "empty");
    for (const id of ["first-example", "file", "keep", "status", "storage", "close", "forget", "stored", "reopen"]) {
      assert.ok(await page.locator("#files #" + id).evaluate(el =>
        !!(el.compareDocumentPosition(document.querySelector("#filter")) & Node.DOCUMENT_POSITION_FOLLOWING)), id);
    }
    await page.setInputFiles("#file", { name: "capture-" + "x".repeat(90) + ".pcap", mimeType: "application/octet-stream", buffer: readFileSync(file) });
    await checkRows(page, expected);
    assert.equal(await page.locator("#rows .ICMP").count(), 2);
    // The legend chips are tap targets of at least 44x44 px that wrap instead of overflowing (#231).
    const chips = await page.locator("#legend .chip").evaluateAll(bs => bs.map(b => { const r = b.getBoundingClientRect(); return [b.dataset.chip, r.width, r.height]; }));
    assert.equal(chips.length, 7);
    for (const [name, w, h] of chips) assert.ok(w >= 44 && h >= 44, `chip ${name} is ${w}x${h}`);
    await fits(page, "legend");
    await page.tap('#legend [data-chip="ICMP"]');
    await page.waitForFunction(() => /done:/.test(document.getElementById("progress").textContent) && document.getElementById("range").textContent.endsWith(" of 2"));
    assert.equal(await page.locator("#rows .ICMP").count(), 2);
    await page.tap('#legend [data-chip="ICMP"]');
    await page.waitForFunction(n => document.querySelectorAll("#rows .r").length === n, expected.length);
    await page.reload();
    await page.waitForSelector("#reopen-last");
    await fits(page, "stored capture");
    await page.click("#reopen-last");
    await checkRows(page, expected);
    await page.click("#help-toggle");
    await fits(page, "filter help");
    for (const name of readdirSync(join(root, "web/docs")).filter(n => n.endsWith(".html"))) {
      const response = await page.goto(new URL("docs/" + name, base).href);
      assert.ok(response.ok(), name);
      await fits(page, name);
    }
    console.log("[mobile] 390px, file controls, restored cells, protocol gutter, filters and docs ok");
  } finally {
    await page.close();
  }
}
