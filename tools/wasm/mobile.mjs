// Exercise phone layouts with persisted captures in both Chromium and WebKit.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync, readdirSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { checkScheme } from "./scheme.mjs";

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

async function checkOpening(page) {
  assert.ok(await page.isHidden("#filter"));
  assert.ok(await page.isHidden("#tabs"));
  assert.ok(await page.isHidden("#grid"));
  assert.equal(await page.isChecked("#keep"), false);
  const choosing = page.waitForEvent("filechooser");
  await page.locator("#pick").focus();
  await page.keyboard.press("Enter");
  const chooser = await choosing;
  await chooser.setFiles({ name: "unreadable.pcap", mimeType: "application/octet-stream", buffer: Buffer.alloc(64, 255) });
  await page.waitForFunction(() => document.getElementById("input-status").textContent.includes("Unrecognized"));
  assert.ok(await page.isVisible("#input-status"));
  const truncated = readFileSync(join(root, "corpus/synthetic/dns_basic.pcap")).subarray(0, -1);
  await page.locator("#dropzone").evaluate((zone, bytes) => {
    const dataTransfer = new DataTransfer();
    dataTransfer.items.add(new File([Uint8Array.from(bytes)], "partial.pcap"));
    zone.dispatchEvent(new DragEvent("drop", { bubbles: true, cancelable: true, dataTransfer }));
  }, [...truncated]);
  await page.waitForSelector("#rows .r");
  assert.match(await page.textContent("#status"), /last complete frame: 1/);
  assert.equal(await page.locator("#storage").getAttribute("data-stored"), "false");
  assert.ok(await page.isHidden("#welcome"));
  await page.click("#open-more");
  assert.ok(await page.isVisible("#pick"));
  await page.keyboard.press("Escape");
  assert.equal(await page.evaluate(() => document.activeElement.id), "open-more");
  await page.click("#close");
  await page.waitForSelector("#pick");
  assert.ok(await page.isHidden("#stored"));
}

// Every button looks the same (#390): one height and radius, text centered in the box.
async function checkButtons(page) {
  const ids = ["open-more", "close", "forget", "downloads > summary", "view > summary", "help-toggle", "tools-toggle", "clear-filter", "apply-filter", "highlight"];
  const boxes = await page.evaluate(ids => ids.map(id => {
    const el = document.querySelector("#" + id);
    if (!el || !el.offsetWidth) return null;
    const r = el.getBoundingClientRect(), s = getComputedStyle(el);
    const range = document.createRange();
    range.selectNodeContents(el);
    const t = range.getBoundingClientRect();
    const hit = getComputedStyle(el, "::after");
    return { id, height: r.height, radius: s.borderTopLeftRadius, font: s.fontSize, off: Math.abs((t.top + t.bottom) / 2 - (r.top + r.bottom) / 2),
      overflow: el.scrollWidth - el.clientWidth, hit: parseFloat(hit.height) };
  }).filter(Boolean), ids);
  // The filter box sets the height (#586): buttons are within 2 px of it, the chips stay small swatches.
  const filter = await page.$eval("#filter", e => e.getBoundingClientRect().height);
  assert.equal(filter, 36, "filter box height");
  assert.ok(boxes.length >= 7, "toolbar buttons found: " + boxes.map(b => b.id));
  for (const b of boxes) {
    assert.ok(Math.abs(b.height - filter) <= 2, `${b.id} is ${b.height}px high, the filter box ${filter}px`);
    assert.ok(b.hit >= 44, `${b.id} tap area is ${b.hit}px high`);
    assert.ok(b.overflow <= 0, `${b.id} label overflows its button by ${b.overflow}px`);
    assert.equal(b.radius, "8px", `${b.id} radius`);
    assert.equal(b.font, "14px", `${b.id} font`);
    assert.ok(b.off <= 1.5, `${b.id} text is ${b.off}px off the center`);
  }
}

// The "Highlight matching rows" label stays inside its button at every phone width (#586).
async function checkLabel(page) {
  const size = page.viewportSize();
  for (const width of [390, 360, 320]) {
    await page.setViewportSize({ width, height: size.height });
    const { over, right, doc } = await page.evaluate(() => {
      const b = document.getElementById("highlight"), r = b.getBoundingClientRect();
      const range = document.createRange();
      range.selectNodeContents(b);
      const t = range.getBoundingClientRect();
      return { over: Math.max(b.scrollWidth - b.clientWidth, r.left - t.left, t.right - r.right, r.top - t.top, t.bottom - r.bottom),
        right: r.right, doc: document.documentElement.clientWidth };
    });
    assert.ok(over <= 0.5, `Highlight label sticks out of its button by ${over}px at ${width}px`);
    assert.ok(right <= doc + 1, `Highlight button runs off the page at ${width}px`);
  }
  await page.setViewportSize(size);
}

// The filter reference closes by tapping "?" again, its Close button or anywhere outside (#390). It stays clear of
// the "new version" line and leaves the toolbar usable.
async function checkHelp(page) {
  const open = () => page.$eval("#filter-help", e => !e.hidden);
  await page.evaluate(() => {
    const note = Object.assign(document.createElement("div"), { id: "update", textContent: "A new version is available. " });
    document.getElementById("reopen").after(note);
    scrollTo(0, 0);
  });
  await page.tap("#help-toggle");
  assert.equal(await open(), true, "first tap opens");
  const covered = await page.evaluate(() => {
    const a = document.getElementById("update").getBoundingClientRect(), b = document.getElementById("filter-help").getBoundingClientRect();
    return a.bottom > b.top && a.top < b.bottom && a.right > b.left && a.left < b.right;
  });
  assert.equal(covered, false, "the reference covers the new-version line");
  assert.equal(await page.$eval("#help-toggle", e => e.getAttribute("aria-expanded")), "true");
  await page.tap("#help-toggle");
  assert.equal(await open(), false, "second tap closes");
  await page.tap("#help-toggle");
  await page.tap("#capture-name");
  assert.equal(await open(), false, "a tap outside closes");
  await page.tap("#help-toggle");
  await page.tap("#help-close");
  assert.equal(await open(), false, "Close closes");
  assert.equal(await page.evaluate(() => document.activeElement.id), "help-toggle");
  await page.tap("#help-toggle");
  await page.tap("#filter-help p");
  assert.equal(await open(), true, "a tap inside keeps it open");
  await page.tap("#help-toggle");
  assert.equal(await page.$eval("#filter", e => e.value), "", "Close or text must not edit the filter");
  // Escape, and a tap on a plain non-interactive element (iOS fires no click there, only pointer events).
  await page.tap("#help-toggle");
  await page.keyboard.press("Escape");
  assert.equal(await open(), false, "Escape closes");
  await page.tap("#help-toggle");
  await page.tap("h1");
  assert.equal(await open(), false, "a tap on plain text closes");
  // With the filter focused (keyboard up on a real phone) opening the sheet drops the focus, so the sheet is not
  // left behind the keyboard, and the sheet sits fully inside the visible page.
  await page.tap("#filter");
  assert.equal(await page.evaluate(() => document.activeElement.id), "filter");
  await page.tap("#help-toggle");
  assert.equal(await open(), true, "opens while the filter is focused");
  assert.notEqual(await page.evaluate(() => document.activeElement.id), "filter", "the filter keeps the keyboard up");
  const box = await page.$eval("#filter-help", e => { const r = e.getBoundingClientRect(); return [r.top, r.bottom, innerHeight]; });
  assert.ok(box[0] >= 0 && box[1] <= box[2], `the sheet is cut off by the screen: ${box}`);
  await page.tap("#help-close");
  assert.equal(await open(), false, "Close closes after the filter was focused");
  // Quick repeated taps: every tap toggles (no double-tap zoom swallows one), ending in the expected state.
  for (const taps of [2, 3, 6, 7]) {
    const before = await open();
    for (let i = 0; i < taps; i++) await page.tap("#help-toggle", { delay: 0 });
    assert.equal(await open(), taps % 2 ? !before : before, `${taps} quick taps on "?"`);
  }
  for (let i = 0; i < 5; i++) {
    await page.tap("#help-toggle");
    await page.tap(i % 2 ? "#help-close" : "#capture-name");
    assert.equal(await open(), false, `open and close, round ${i}`);
  }
  assert.equal(await page.evaluate(() => getComputedStyle(document.getElementById("help-toggle")).touchAction), "manipulation");
  assert.equal(await page.evaluate(() => scrollX), 0, "no horizontal scroll or zoom after the taps");
  assert.equal(await page.evaluate(() => visualViewport.scale), 1, "page was zoomed by the taps");
  if (await open()) await page.tap("#help-toggle");
  await page.evaluate(() => document.getElementById("update").remove());
}

// The sample list is grouped under small headings; a group has the given number of columns (2 on desktop, 1 on a
// phone), every example file has exactly one button, and nothing sticks out of the page.
export async function checkExampleGroups(page, columns) {
  const groups = await page.evaluate(() => [...document.querySelectorAll("#samples h4")].map(h => {
    const list = h.nextElementSibling;
    const buttons = [...list.querySelectorAll("button[data-example]")];
    const lefts = new Set(buttons.map(b => Math.round(b.getBoundingClientRect().left)));
    return { title: h.textContent, files: buttons.map(b => b.dataset.example), columns: lefts.size, below: h.getBoundingClientRect().bottom <= buttons[0].getBoundingClientRect().top };
  }));
  assert.deepEqual(groups.map(g => g.title), ["TCP", "DNS", "Network", "Applications and mixed"]);
  const shown = groups.flatMap(g => g.files).sort();
  const files = readdirSync(join(root, "web/examples")).filter(f => f.endsWith(".pcap")).sort();
  assert.deepEqual(shown, files, "one button per example file");
  for (const g of groups) {
    assert.ok(g.below, g.title);
    assert.equal(g.columns, Math.min(columns, g.files.length), g.title + " columns");
  }
}

const visible = (page, sel) => page.$eval(sel, (e) => !!e.offsetWidth);

// Rows on screen: index, top and bottom against the packet list, and whether every part of the row is inside it.
const rowBoxes = (page) => page.evaluate(() => {
  const vp = document.getElementById("viewport").getBoundingClientRect();
  return [...document.querySelectorAll("#rows .r")].map((r) => {
    const b = r.getBoundingClientRect();
    return { row: Number(r.dataset.row), top: b.top - vp.top, bottom: b.bottom - vp.top, height: b.height };
  });
});

// The phone layout of the packet list (#698): two-line rows in the Summary layout, the Info text on screen without
// a sideways scroll, the first row in the top half of the screen, folded controls that never overflow, correct
// virtual scrolling with the taller rows, keyboard navigation and the inspector. Also the folded state of Help (#586).
async function checkPhoneLayout(browser, base) {
  const page = await browser.newPage({ viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true });
  try {
    await page.goto(base);
    await page.setInputFiles("#file", join(root, "web/examples/varied.pcap"));
    await page.waitForFunction(() => document.getElementById("displayed").textContent === "531 of 531 displayed"
      && document.querySelector("#grid.two-line #rows .r .c")?.textContent);
    const layout = await page.evaluate(() => {
      const vp = document.getElementById("viewport"), box = vp.getBoundingClientRect();
      const row = document.querySelector("#rows .r"), info = row.children[6], src = row.children[2], dst = row.children[3];
      const i = info.getBoundingClientRect(), r = row.getBoundingClientRect();
      const overflow = [...document.querySelectorAll("header .mast, #session, #analysis, #tabs, #filter-bar > *, #grid, #head, footer")]
        .filter((e) => e.offsetWidth && e.scrollWidth > e.clientWidth + 1).map((e) => e.id || e.className || e.tagName);
      return {
        info: info.textContent, infoLeft: i.left - box.left, infoRight: i.right - box.right, infoTop: i.top - r.top, infoWidth: i.width,
        cut: info.scrollWidth > info.clientWidth, addr: src.textContent + " " + getComputedStyle(dst, "::before").content + dst.textContent,
        scroll: [vp.scrollWidth, vp.clientWidth], page: [document.documentElement.scrollWidth, document.documentElement.clientWidth],
        rowTop: r.top, rowHeight: r.height, screen: innerHeight, overflow,
        hidden: ["clear-filter", "apply-filter", "highlight", "colors"].filter((id) => !document.getElementById(id).offsetWidth),
      };
    });
    assert.equal(layout.info, "42230 → 8080 [SYN]", "Info of the first row");
    assert.ok(layout.infoLeft >= 0 && layout.infoRight <= 0 && layout.infoWidth > 100 && !layout.cut, `Info is off screen: ${JSON.stringify(layout)}`);
    assert.ok(layout.infoTop >= 15, "Info is on the second line of the row");
    assert.equal(layout.addr, '127.0.0.1 "→ "127.0.0.1');
    assert.ok(layout.scroll[0] <= layout.scroll[1], `the packet list scrolls sideways: ${layout.scroll}`);
    assert.equal(layout.page[0], layout.page[1], "the page scrolls sideways");
    assert.ok(layout.rowTop < layout.screen / 2, `the first packet row starts at ${layout.rowTop}px of ${layout.screen}px`);
    assert.equal(layout.rowHeight, 40, "a two-line row is twice the compact row height");
    assert.deepEqual(layout.overflow, [], "controls overflow their box");
    assert.deepEqual(layout.hidden, ["clear-filter", "apply-filter", "highlight", "colors"], "folded behind More");
    await fits(page, "two-line rows");

    // "More" shows the folded controls on lines of their own and hides them again; nothing overflows either way.
    await page.tap("#tools-toggle");
    assert.equal(await page.getAttribute("#tools-toggle", "aria-expanded"), "true");
    for (const sel of ["#clear-filter", "#apply-filter", "#highlight", "#view > summary", "#downloads > summary", "#colors"]) {
      assert.ok(await visible(page, sel), sel + " shown by More");
    }
    const lines = await page.evaluate(() => {
      const y = (id) => Math.round(document.getElementById(id).getBoundingClientRect().top);
      return { filter: y("filter"), more: y("tools-toggle"), clear: y("clear-filter") };
    });
    assert.ok(Math.abs(lines.filter - lines.more) <= 2 && lines.clear > lines.more + 20, `More's line: ${JSON.stringify(lines)}`);
    await fits(page, "More open");
    await page.tap("#view > summary");
    assert.equal(await page.$eval("#view", (e) => e.open), true);
    await page.tap("#tools-toggle");
    assert.equal(await page.$eval("#view", (e) => e.open), false, "hiding the tools closes View");
    assert.ok(!(await visible(page, "#clear-filter")), "More hides the tools again");
    assert.equal(await page.getAttribute("#tools-toggle", "aria-expanded"), "false");

    // Virtual scrolling with two-line rows: every scroll position shows the right rows, up to the last one.
    const vh = await page.$eval("#viewport", (e) => e.clientHeight);
    for (const first of [100, 250, 400]) {
      await page.$eval("#viewport", (e, top) => { e.scrollTop = top; }, first * 40);
      await page.waitForFunction((n) => [...document.querySelectorAll("#rows .r")].some((r) => r.dataset.row === String(n) && r.firstChild.textContent === String(n + 1)), first);
      const top = (await rowBoxes(page)).find((b) => Math.abs(b.top) < 1);
      assert.equal(top?.row, first, `row at the top after scrolling to row ${first}`);
    }
    await page.$eval("#viewport", (e) => { e.scrollTop = e.scrollHeight; });
    await page.waitForFunction(() => document.querySelector("#rows .r:last-child .c")?.textContent === "531");
    const last = (await rowBoxes(page)).at(-1);
    assert.equal(last.row, 530);
    assert.ok(Math.abs(last.bottom - vh) <= 1, `the last row ends at ${last.bottom}px, the list at ${vh}px`);

    // Keyboard and inspector: Enter opens the first row in view, arrows move and keep the selected row on screen.
    await page.$eval("#viewport", (e) => { e.scrollTop = 0; });
    await page.waitForFunction(() => document.querySelector("#rows .r .c")?.textContent === "1");
    await page.focus("#viewport");
    await page.keyboard.press("Enter");
    await page.waitForFunction(() => document.getElementById("details-title").textContent === "Frame 1" && document.querySelector("#fields details"));
    for (let i = 0; i < 25; i++) await page.keyboard.press("ArrowDown");
    await page.waitForFunction(() => document.getElementById("details-title").textContent === "Frame 26"
      && document.querySelector("#rows .r.selected")?.dataset.row === "25");
    const shown = await page.evaluate(() => {
      const vp = document.getElementById("viewport").getBoundingClientRect(), r = document.querySelector("#rows .r.selected").getBoundingClientRect();
      return [r.top - vp.top, r.bottom - vp.bottom, document.querySelector("#rows .r.selected").dataset.row];
    });
    assert.ok(shown[0] >= -1 && shown[1] <= 1 && shown[2] === "25", `the selected row is off screen: ${shown}`);
    await page.tap("#hide-details");
    assert.ok(await page.isHidden("#details"));

    // A tap opens a row in the inspector too.
    await page.tap("#rows .r:nth-child(3)");
    await page.waitForFunction(() => /^Frame \d+$/.test(document.getElementById("details-title").textContent) && !document.getElementById("details").hidden);
    await page.keyboard.press("Escape");

    // Help opens and closes by each way while the tools are folded (#586).
    await checkHelp(page);

    // Comfortable density: two lines of 30 px, the first row stays where it was.
    await page.$eval("#viewport", (e) => { e.scrollTop = 120 * 40; });
    await page.waitForFunction(() => [...document.querySelectorAll("#rows .r")].some((r) => r.dataset.row === "120"));
    await page.tap("#tools-toggle");
    await page.tap("#view > summary");
    await page.tap("#columns summary");
    await page.selectOption("#density", "30");
    await page.waitForFunction(() => document.querySelector("#rows .r").getBoundingClientRect().height === 60);
    // The row is drawn in the next animation frame; it must come to the top, not elsewhere.
    await page.waitForFunction(() => {
      const vp = document.getElementById("viewport").getBoundingClientRect().top;
      return [...document.querySelectorAll("#rows .r")].some((r) => r.dataset.row === "120" && Math.abs(r.getBoundingClientRect().top - vp) < 1);
    }, null, { timeout: 5000 }).catch(() => {});
    assert.equal((await rowBoxes(page)).find((b) => Math.abs(b.top) < 1)?.row, 120, "density change keeps the first row");
    await page.selectOption("#density", "20");

    // Other layouts keep the wide table, which scrolls sideways inside the packet list; Summary comes back to two lines.
    await page.selectOption("#preset", "all");
    await page.waitForSelector("#grid:not(.summary):not(.two-line) .r");
    assert.ok(await page.$eval("#viewport", (e) => e.scrollWidth > e.clientWidth), "the wide table scrolls inside the list");
    assert.equal((await rowBoxes(page))[0].height, 20);
    await fits(page, "all fields at phone width");
    await page.selectOption("#preset", "summary");
    await page.waitForSelector("#grid.summary.two-line .r");
    await page.tap("#tools-toggle");

    // Wider than a phone: the table of columns comes back, unchanged, and the tools are not folded.
    await page.setViewportSize({ width: 700, height: 844 });
    await page.waitForSelector("#grid.summary:not(.two-line) .r");
    assert.equal((await rowBoxes(page))[0].height, 20);
    assert.ok(await visible(page, "#clear-filter") && !(await visible(page, "#tools-toggle")), "the toolbar at 700px");
    assert.equal(await page.$$eval("#headrow .h", (h) => h.filter((e) => e.offsetWidth).length), 7);
    // And small phones: still no sideways scroll and the Info text on screen.
    for (const width of [360, 320]) {
      await page.setViewportSize({ width, height: 640 });
      await page.waitForSelector("#grid.two-line .r");
      const m = await page.evaluate(() => {
        const vp = document.getElementById("viewport"), i = document.querySelector("#rows .r").children[6].getBoundingClientRect();
        return { right: i.right - vp.getBoundingClientRect().right, scroll: vp.scrollWidth - vp.clientWidth, page: document.documentElement.scrollWidth - innerWidth,
          top: document.querySelector("#rows .r").getBoundingClientRect().top, h: innerHeight };
      });
      assert.ok(m.right <= 0 && m.scroll <= 0 && m.page <= 0 && m.top < m.h / 2, `${width}px: ${JSON.stringify(m)}`);
    }
    console.log("[mobile] 390px two-line rows, folded controls, scrolling, keyboard, inspector and help ok");
  } finally {
    await page.close();
  }
}

export async function checkMobile(browser, base) {
  await checkPhoneLayout(browser, base);
  const page = await browser.newPage({ viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true });
  try {
    const file = join(root, "corpus/synthetic/arp_icmp.pcap");
    const expected = execFileSync(join(root, "target/release/oxishark"), ["table", file, "-o", "ip.defragment:TRUE"], { encoding: "utf8" })
      .split("\n").filter(Boolean).slice(1).map(line => line.split("\t"));
    await page.goto(base);
    await fits(page, "empty");
    await checkExampleGroups(page, 1);
    await checkOpening(page);
    for (const id of ["first-example", "file", "keep", "status", "storage", "close", "forget", "stored", "reopen"]) {
      assert.ok(await page.locator("#files #" + id).evaluate(el =>
        !!(el.compareDocumentPosition(document.querySelector("#filter")) & Node.DOCUMENT_POSITION_FOLLOWING)), id);
    }
    assert.equal(await page.isChecked("#keep"), false);
    await page.check("#keep");
    await page.setInputFiles("#file", { name: "capture-" + "x".repeat(90) + ".pcap", mimeType: "application/octet-stream", buffer: readFileSync(file) });
    await page.waitForSelector("#grid.summary .r");
    // At phone width Clear, Apply, Highlight, View, Export and the row colors sit behind "More" (#698).
    assert.ok(await page.isHidden("#view > summary"), "View is folded behind More");
    await page.tap("#tools-toggle");
    await page.tap("#view > summary");
    await page.tap("#columns summary");
    await page.selectOption("#preset", "all");
    await page.waitForSelector("#grid:not(.summary) .r");
    await page.tap("#columns summary");
    await page.tap("#view > summary");
    await checkRows(page, expected);
    assert.equal(await page.locator("#rows .ICMP").count(), 2);
    // The legend swatches stay small; the tap target is an invisible hit area of at least 44 px wide and 32 px
    // high around each one (rows of chips touch each other), and chips wrap instead of overflowing (#231, #325).
    const chips = await page.locator("#legend .chip").evaluateAll(bs => bs.map(b => {
      const r = b.getBoundingClientRect();
      const hit = getComputedStyle(b, "::after");
      const [w, h] = [parseFloat(hit.width), parseFloat(hit.height)];
      // Probe the corners of the hit area: the point must resolve to this very chip.
      const probes = [[-1, -1], [1, -1], [-1, 1], [1, 1]].map(([dx, dy]) => {
        const x = r.left + r.width / 2 + dx * (w / 2 - 1), y = r.top + r.height / 2 + dy * (h / 2 - 1);
        return document.elementFromPoint(x, y)?.closest(".chip") === b;
      });
      return { name: b.dataset.chip, w, h, visualHeight: r.height, probes };
    }));
    assert.equal(chips.length, 7);
    for (const c of chips) {
      assert.ok(c.w >= 44 && c.h >= 32, `chip ${c.name} hit area is ${c.w}x${c.h}`);
      assert.ok(c.visualHeight <= 24, `chip ${c.name} swatch is ${c.visualHeight}px high`);
      assert.deepEqual(c.probes, [true, true, true, true], `chip ${c.name}: the corners of its hit area do not reach it`);
    }
    await fits(page, "legend");
    await checkButtons(page);
    await checkLabel(page);
    await checkHelp(page);
    await checkScheme(page, "390px");
    await page.tap('#legend [data-chip="ICMP"]');
    await page.waitForFunction(() => /done:/.test(document.getElementById("progress").textContent) && document.getElementById("range").textContent.endsWith(" of 2"));
    assert.equal(await page.locator("#rows .ICMP").count(), 2);
    await page.tap('#legend [data-chip="ICMP"]');
    await page.waitForFunction(n => document.querySelectorAll("#rows .r").length === n, expected.length);
    // Coloring rules (#233): Highlight and the editor are tap targets of at least 44x44 px, nothing overflows,
    // and the rule's color replaces the built-in one on the rows it matches.
    await page.tap("#view > summary");
    await page.tap("#rules summary");
    await page.fill("#filter", "icmp || icmpv6");
    await page.press("#filter", "Escape"); // the suggestion list would sit over the button
    await page.tap("#highlight");
    await page.waitForSelector("#rules-list .rule");
    await page.fill("#filter", "");
    await page.waitForFunction(n => document.querySelectorAll("#rows .r").length === n, expected.length);
    await page.waitForFunction(() => document.querySelectorAll("#rows .u0").length === 2 && document.querySelectorAll("#rows .ICMP").length === 0);
    const targets = await page.locator("#highlight, #highlight-color, #rules summary, #rules-list input[type=text], #rules-list select, #rules-list button, #rules-list .rule-on")
      .evaluateAll(els => els.map(e => { const r = e.getBoundingClientRect(); return [e.id || e.className || e.tagName, r.width, r.height]; }));
    assert.ok(targets.length >= 8, "rules controls: " + targets.length);
    // Highlight and its color are toolbar controls at the toolbar height (#586); the others are 44 px high.
    for (const [name, w, h] of targets) {
      const toolbar = name === "highlight" || name === "highlight-color";
      assert.ok(w >= (name === "highlight" ? 36 : 44) && h >= (toolbar ? 34 : 44), `rules control ${name} is ${w}x${h}`);
    }
    await fits(page, "coloring rules");
    await page.tap("#rules-list .del");
    await page.waitForFunction(() => document.querySelectorAll("#rules-list .rule").length === 0 && document.querySelectorAll("#rows .ICMP").length === 2);
    await fits(page, "no rules");
    // Columns and time format (#225): the controls are tap targets of at least 44x44 px, nothing overflows, and
    // the short list leaves only its columns in the table.
    await page.tap("#columns summary");
    await page.tap("#columns-compact");
    await page.waitForFunction(() => document.querySelectorAll("#headrow .h").length > 0 && document.querySelectorAll("#headrow .h").length < 20 && document.getElementById("columns-count").textContent !== "all");
    await page.fill("#column-search", "ip.ttl");
    await page.tap('#column-results li[data-field="ip.ttl"] button.add');
    await page.waitForSelector('#column-list .column[data-field="ip.ttl"]');
    const colTargets = await page.locator("#columns summary, #columns-compact, #columns-reset, #time-format, #column-search, #column-results button, #column-list button")
      .evaluateAll(els => els.filter(e => !e.disabled).map(e => { const r = e.getBoundingClientRect(); return [e.id || e.className || e.tagName, r.width, r.height]; }));
    assert.ok(colTargets.length >= 8, "column controls: " + colTargets.length);
    for (const [name, w, h] of colTargets) assert.ok(w >= 44 && h >= 44, `column control ${name} is ${w}x${h}`);
    await fits(page, "columns");
    await page.tap("#columns-reset");
    await page.waitForFunction(() => document.getElementById("columns-count").textContent === "all");
    await fits(page, "all columns");
    await page.reload();
    await page.waitForSelector("#reopen-last");
    await fits(page, "stored capture");
    await page.click("#reopen-last");
    await page.tap("#tools-toggle"); // the row colors switch is folded behind More again after the reload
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
