// #1052: measure the same fresh Summary view before and after toolbar changes.
import assert from "node:assert/strict";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

// Runs in the page. The list renders overscan rows and a partial last row.
// Count only populated packets that fit vertically inside both clipping boxes.
function measure() {
  const viewport = document.getElementById("viewport");
  const start = viewport.getBoundingClientRect().top + viewport.clientTop;
  const top = Math.max(0, start);
  const bottom = Math.min(innerHeight, start + viewport.clientHeight);
  const rows = Array.from(viewport.querySelectorAll("#rows .r"), row => ({
    frame: row.firstElementChild.textContent,
    box: row.getBoundingClientRect(),
  })).filter(({ frame, box }) => frame && box.height > 0 && box.top >= top && box.bottom <= bottom);
  return {
    firstFrame: rows[0]?.frame,
    firstRowTop: rows[0]?.box.top,
    rowHeight: rows[0]?.box.height,
    fullRows: rows.length,
    listHeight: Math.max(0, bottom - top),
    inspectorHeight: document.getElementById("panes").getBoundingClientRect().height,
    pageOverflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
  };
}

// Chromium baseline, #1058 at 7cb824633, job 160989108168. Both delivery
// modes gave the same results. Compare actual rows, not just toolbar height.
const baseline = {
  1280: { top: 221.1875, packets: 23, inspector: 10 },
  1366: { top: 221.1875, packets: 25, inspector: 11 },
  390: { top: 246.78125, packets: 13, inspector: 6 },
};

function compareWorkspace(width, state, metrics) {
  const before = baseline[width];
  return {
    pixelsSaved: before.top - metrics.firstRowTop,
    rowsGained: metrics.fullRows - before[state],
  };
}

// Start both choices in one task, before the previous worker can acknowledge close.
// The last choice must own the name, packets and filter, with no orphan worker.
async function checkReplacement(page, closeFirst) {
  await page.locator("#open-more").press("Enter");
  const started = [];
  const record = worker => started.push(worker.url());
  page.on("worker", record);
  try {
    const loading = await page.evaluate(async close => {
      const first = close ? "#close" : '[data-example="retransmission.pcap"]';
      document.querySelector(first).click();
      document.querySelector('[data-example="nxdomain.pcap"]').click();
      await Promise.resolve();
      return {
        name: document.getElementById("capture-name").textContent,
        status: document.getElementById("status").textContent,
        gridHidden: !document.getElementById("grid").getClientRects().length,
      };
    }, closeFirst);
    assert.equal(loading.name, "nxdomain.pcap");
    assert.match(loading.status, /reading nxdomain\.pcap/);
    assert.ok(loading.gridHidden);
    await page.waitForFunction(() => document.getElementById("displayed").textContent === "16 of 16 displayed"
      && document.querySelector("#rows .r .c")?.textContent === "1");
    assert.equal(await page.textContent("#capture-name"), "nxdomain.pcap");
    assert.equal(await page.inputValue("#filter"), "");
    await page.fill("#filter", "dns.flags.rcode == 3");
    await page.press("#filter", "Enter");
    await page.waitForFunction(() => document.getElementById("displayed").textContent === "3 of 16 displayed"
      && [...document.querySelectorAll("#rows .r")].map(row => row.firstChild.textContent).join(",") === "4,8,16");
    assert.equal(started.length, 1, "only the last choice should start a worker");
  } finally {
    page.off("worker", record);
  }
}

// Enter the chooser from each menu with a packet selected. One Escape should
// return to Open / Samples, even when another menu was previously open.
async function checkChooserFocus(page, mobile) {
  const chooser = page.locator("#open-more");
  if (mobile) await page.locator("#tools-toggle").press("Enter");
  for (const [toggle, panel] of [
    ["#guide > summary", "#guide > div"],
    ["#view > summary", "#settings"],
    ["#downloads > summary", "#export-options"],
    ["#help-toggle", "#filter-help"],
  ]) {
    if (!mobile && toggle === "#view > summary") {
      await page.locator(toggle).hover();
      assert.equal(await page.locator(toggle).evaluate(el => getComputedStyle(el).borderTopLeftRadius), "8px", "View keeps its corners on hover");
    }
    await page.locator(toggle).press("Enter");
    assert.ok(await page.isVisible(panel), toggle);
    if (panel === "#settings" || panel === "#export-options") {
      const [button, field] = panel === "#settings" ? ["#layout-reset", "#layout-name"] : ["#export", "#export-format"];
      for (const [selector, radius] of [[button, "6px"], [field, "4px"]]) {
        const style = await page.locator(selector).evaluate(el => {
          const css = getComputedStyle(el);
          return [css.borderTopLeftRadius, css.fontFamily, css.minHeight];
        });
        assert.equal(style[0], radius, selector);
        assert.match(style[1], /system-ui/, selector);
        if (mobile) assert.ok(parseFloat(style[2]) >= 44, selector);
      }
    }
    await chooser.press("Enter");
    assert.equal(await chooser.getAttribute("aria-expanded"), "true");
    assert.equal(await page.evaluate(() => document.activeElement.id), "pick");
    assert.ok(await page.isHidden(panel), panel);
    await page.keyboard.press("Escape");
    assert.equal(await page.evaluate(() => document.activeElement.id), "open-more");
    assert.equal(await chooser.getAttribute("aria-expanded"), "false");
    assert.ok(await page.isHidden("#welcome"));
    assert.ok(await page.isVisible("#details"));
    assert.equal(await page.textContent("#details-title"), "Frame 1");
  }
  if (mobile) await page.locator("#tools-toggle").press("Enter");
}

// The chooser is shared by the empty and active workspace. The shared picker
// advertises supported inputs and limits; file content routes to each viewer.
async function checkInputChoices(page) {
  assert.match(await page.textContent("#welcome h2"), /packet capture or logs/);
  assert.match(await page.textContent("#welcome .intro"), /Zeek\/OxiWatch logs and Suricata EVE events.*files stay on this device/);
  assert.equal(await page.textContent("#capture-formats"), "PCAP or PCAPNG, optionally compressed with gzip, LZ4 or Zstandard.");
  assert.equal(await page.textContent("#capture-limits"), "Up to 8,388,608 frames; 3 GiB uncompressed without browser storage.");
  assert.equal(await page.locator("#pick").getAttribute("aria-describedby"), "input-selection capture-formats capture-limits log-formats log-limits eve-formats eve-limits");
  assert.ok(await page.isVisible("#dropzone #pick"));
  assert.ok(await page.$eval("#file", el => el.multiple && !el.accept));
  assert.match(await page.textContent(".keep"), /local copy of the capture/);
  assert.equal(await page.locator("#pick").textContent(), "Open files");
  assert.equal(await page.isVisible("#open-folder"), await page.$eval("#input-folder", el => "webkitdirectory" in el));
  assert.match(await page.textContent("#log-formats"), /Uncompressed UTF-8 TSV \(\.log\).*No capture required; logs stay in memory/);
  assert.match(await page.textContent("#log-limits"), /1–16 files · 8 MiB each · 16 MiB and 50,000 rows total/);
  assert.match(await page.textContent("#eve-formats"), /Uncompressed UTF-8 JSON Lines \(eve\.json\).*other events show common fields and selected HTTP\/TLS\/DNS, flow and anomaly metadata.*No capture required; events stay in memory/);
  assert.match(await page.textContent("#eve-limits"), /One file · 8 MiB · 20,000 lines · 64 KiB per line/);
  assert.equal(await page.locator("#dropzone #open-logs, #dropzone #open-eve").count(), 0);
  assert.equal(await page.$eval("#welcome", el => el.scrollWidth - el.clientWidth), 0);
  const choose = async (name, buffer) => {
    const pending = page.waitForEvent("filechooser");
    await page.locator("#pick").press("Enter");
    await (await pending).setFiles({ name, mimeType: "application/octet-stream", buffer });
  };
  await choose("renamed", Buffer.from(["#separator \\x09", "#set_separator\t,", "#empty_field\t(empty)", "#unset_field\t-", "#path\tdns", "#fields\tcustom\tts", "#types\tstring\ttime", "test\t1.0"].join("\n")));
  await page.waitForSelector("#logs-body tr");
  assert.ok(await page.isVisible("#logs"));
  assert.ok(await page.isVisible("#logs-choose"));
  assert.ok(await page.$eval("#logs-input", el => el.multiple));
  assert.equal(await page.isVisible("#logs-choose-folder"), await page.$eval("#logs-folder", el => "webkitdirectory" in el));
  assert.equal(await page.evaluate(() => document.activeElement.id), "logs-choose");
  await page.keyboard.press("Escape");
  await page.waitForSelector("#logs", { state: "hidden" });
  assert.equal(await page.evaluate(() => document.activeElement.id), "pick");
  await choose("renamed", Buffer.from('{"event_type":"dns"}'));
  await page.waitForSelector("#eve-body tr");
  assert.ok(await page.isVisible("#eve"));
  assert.ok(await page.isVisible("#eve-choose"));
  assert.ok(await page.$eval("#eve-file", el => !el.multiple));
  assert.equal(await page.evaluate(() => document.activeElement.id), "eve-choose");
  await page.keyboard.press("Escape");
  await page.waitForSelector("#eve", { state: "hidden" });
  assert.equal(await page.evaluate(() => document.activeElement.id), "pick");
}

export async function checkWorkspace(browser, server, root, shotDir) {
  const base = `http://127.0.0.1:${server.address().port}/`;
  const results = [];
  const standalone = pathToFileURL(join(root, "web/pkg/oxishark.html")).href;
  for (const [width, height] of [[1280, 720], [1366, 768], [390, 844]]) {
    for (const offline of [false, true]) {
      const mode = offline ? "standalone" : "served";
      const mobile = width === 390;
      const page = await browser.newPage({
        viewport: { width, height }, deviceScaleFactor: 1, isMobile: mobile, hasTouch: mobile, offline,
      });
      const requests = [];
      const record = request => requests.push(request.url);
      try {
        await page.goto(offline ? standalone : base);
        await page.waitForFunction(() => !document.getElementById("offline").hidden);
        // Start after service worker installation. Page events alone omit
        // worker-owned requests, and CSP can block a fetch before dispatch.
        await page.evaluate(() => {
          window.blockedDirectives = [];
          document.addEventListener("securitypolicyviolation", event => {
            window.blockedDirectives.push(event.effectiveDirective);
          });
        });
        server.on("request", record);
        page.context().on("request", request => {
          if (!request.url().startsWith("blob:")) requests.push(request.url());
        });
        assert.ok(await page.isHidden("#grid"));
        await checkInputChoices(page);
        assert.ok(await page.isHidden("#grid"));
        await page.locator('[data-example="varied.pcap"]').press("Enter");
        await page.waitForFunction(() => document.getElementById("displayed").textContent === "531 of 531 displayed"
          && document.querySelector("#grid.summary #rows .r .c")?.textContent === "1");
        assert.ok(await page.isHidden("#welcome"));
        assert.equal(await page.inputValue("#filter"), "");

        for (const state of ["packets", "inspector"]) {
          if (state === "inspector") {
            await page.locator("#viewport").press("Enter");
            await page.waitForSelector("#fields button", { state: "attached" });
            assert.equal(await page.textContent("#details-title"), "Frame 1");
          }
          // Let the inspector resize and the virtual list redraw before the snapshot.
          await page.evaluate(() => new Promise(done => requestAnimationFrame(() => requestAnimationFrame(() => done()))));
          const metrics = await page.evaluate(measure);
          const name = `workspace-${mode}-${width}x${height}-${state}`;
          const delta = compareWorkspace(width, state, metrics);
          console.log(`[${name}] ${JSON.stringify({ ...metrics, ...delta })}`);
          results.push({ mode, width, height, state, ...metrics, ...delta });
          if (shotDir) await page.screenshot({ path: join(shotDir, name + ".png") });
          assert.equal(metrics.pageOverflow, 0, name);
          assert.equal(metrics.rowHeight, mobile ? 40 : 20, name);
          const gain = mobile ? 0 : state === "packets" ? 2 : 1;
          assert.ok(delta.rowsGained >= gain, `${name}: expected at least ${gain} more full rows`);
          assert.equal(metrics.firstFrame, "1", name);
          assert.equal(metrics.inspectorHeight > 0, state === "inspector", name);
        }

        // Browsing samples and backing out must preserve the open inspection.
        assert.match(await page.textContent("#open-more"), /Open.*Samples/);
        await page.locator("#open-more").press("Enter");
        assert.ok(await page.isVisible("#pick"));
        assert.equal(await page.evaluate(() => document.activeElement.id), "pick");
        assert.ok(await page.$eval("#welcome", el => el.clientHeight <= innerHeight / 2 && el.scrollHeight > el.clientHeight));
        await checkInputChoices(page);
        assert.equal(await page.locator("#open-more").getAttribute("aria-expanded"), "true");
        await page.keyboard.press("Escape");
        assert.equal(await page.evaluate(() => document.activeElement.id), "open-more");
        assert.ok(await page.isHidden("#welcome"));
        assert.ok(await page.isVisible("#details"));
        assert.equal(await page.textContent("#details-title"), "Frame 1");
        await checkChooserFocus(page, mobile);
        await page.locator("#viewport").press("Escape");
        assert.ok(await page.isHidden("#details"));

        await page.fill("#filter", "frame.number <= 2");
        await page.press("#filter", "Enter");
        await page.waitForFunction(() => document.getElementById("displayed").textContent === "2 of 531 displayed");
        await page.locator("#open-more").press("Enter");
        await page.keyboard.press("Escape");
        assert.equal(await page.inputValue("#filter"), "frame.number <= 2");
        assert.equal(await page.textContent("#displayed"), "2 of 531 displayed");

        await checkReplacement(page, false);
        await checkReplacement(page, true);

        // A picked file can have a much longer name than a built-in example.
        await page.locator("#close").press("Enter");
        await page.waitForSelector("#pick");
        if (!offline) await page.check("#keep");
        const name = "long-capture-name-".repeat(8) + ".pcap";
        await page.setInputFiles("#file", {
          name, mimeType: "application/octet-stream", buffer: readFileSync(join(root, "web/examples/varied.pcap")),
        });
        await page.waitForSelector("#grid.summary #rows .r .c");
        assert.equal(await page.textContent("#capture-name"), name);
        assert.equal((await page.evaluate(measure)).pageOverflow, 0, name);
        await page.locator("#storage-info summary").press("Enter");
        assert.ok(await page.isVisible("#storage"));
        assert.equal((await page.evaluate(measure)).pageOverflow, 0, name);
        await page.keyboard.press("Escape");
        assert.ok(await page.isHidden("#storage"));
        assert.ok(await page.locator("#storage-info > summary:focus").count());
        if (!offline) {
          await page.waitForSelector("#stored-list .open-stored", { state: "attached" });
          assert.ok(await page.isHidden("#stored"));
          await page.locator("#open-more").press("Enter");
          assert.ok(await page.isVisible("#stored-list .open-stored"));
          await page.keyboard.press("Escape");
          assert.ok(await page.isHidden("#stored"));
          // Closing reads the list again. It has not changed, so its buttons and the focus on them stay.
          await page.$eval("#stored-list .open-stored", button => { button.before = true; });
          await page.locator("#close").press("Enter");
          await page.waitForSelector("#reopen-last");
          assert.ok(await page.$eval("#stored-list .open-stored", button => button.before));
          await page.locator("#stored-list .open-stored").press("Enter");
          await page.waitForFunction(() => document.getElementById("status").textContent.includes("frames restored"));
          assert.ok(await page.isHidden("#stored"));
          assert.ok(await page.isVisible("#forget"));
          await page.locator("#forget").press("Enter");
          await page.waitForSelector("#pick");
        }
        // Opening errors and non-fatal read warnings must remain visible.
        await page.setInputFiles("#file", {
          name: "unreadable.pcap", mimeType: "application/octet-stream", buffer: Buffer.alloc(64, 255),
        });
        await page.waitForFunction(() => document.getElementById("input-status").textContent.includes("Unrecognized"));
        assert.ok(await page.isVisible("#input-status"));
        // Standalone still has the long-name capture open. Classification
        // errors must preserve it; the served case already closed via Forget.
        if (offline) {
          assert.ok(await page.isVisible("#grid"));
          assert.equal(await page.textContent("#capture-name"), name);
          assert.equal(await page.textContent("#displayed"), "531 of 531 displayed");
        } else {
          assert.ok(await page.isHidden("#grid"));
          await page.uncheck("#keep");
        }
        await page.setInputFiles("#file", {
          name: "partial.pcap", mimeType: "application/octet-stream",
          buffer: readFileSync(join(root, "corpus/synthetic/dns_basic.pcap")).subarray(0, -1),
        });
        // Wait for the replacement warning, not rows from the still-open
        // previous capture while asynchronous content classification runs.
        await page.waitForFunction(() => document.getElementById("status").textContent.includes("last complete frame: 1"));
        await page.waitForSelector("#grid.summary #rows .r .c");
        assert.ok(await page.isVisible("#status"));
        assert.match(await page.textContent("#status"), /last complete frame: 1/);
        assert.equal((await page.evaluate(measure)).pageOverflow, 0, "partial capture");
        assert.deepEqual(await page.evaluate(() => window.blockedDirectives), []);
        assert.deepEqual(requests, []);
      } finally {
        server.off("request", record);
        await page.close();
      }
    }
  }
  if (shotDir) writeFileSync(join(shotDir, "workspace.json"), JSON.stringify(results, null, 2) + "\n");
}
