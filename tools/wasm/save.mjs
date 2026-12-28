// "Save as a capture file" (issue #226): save with and without a filter in every format and compare the
// downloaded bytes with `oxishark -r file -Y filter -w out -F format` (byte-identical), then read the
// result back with `oxishark table`. Shared by browser.mjs (Chromium) and webkit.mjs (WebKit).
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { clickDownload } from "./download.mjs";

const EXT = { pcapng: "pcapng", pcap: "pcap", nsecpcap: "pcap" };
const FILTERS = ["", "tcp", "frame.number > 3 and not icmp", "udp.port in {53, 9}", "frame.number == 0"];

/** Frame count and bytes of what the CLI writes for `filter`/`format`. */
function cliSave(cli, file, filter, format, dir, n) {
  const out = join(dir, `cli-${n}.${EXT[format]}`);
  execFileSync(cli, ["-r", file, ...(filter ? ["-Y", filter] : []), "-F", format, "-w", out], { stdio: "ignore" });
  const frames = execFileSync(cli, ["-r", file, "-T", "fields", "-e", "frame.number", ...(filter ? ["-Y", filter] : [])],
    { encoding: "utf8", maxBuffer: 1 << 28 }).split("\n").filter(Boolean).length;
  return { out, bytes: readFileSync(out), frames };
}

/** Clears the filter, then sets `filter`; resolves when the scan is done and the Save button knows its size. */
async function selectFilter(page, filter, frames, total) {
  await page.fill("#filter", "");
  await page.waitForFunction((t) => {
    const b = document.getElementById("save");
    return !b.disabled && document.getElementById("progress").textContent === "" &&
      b.textContent.startsWith(`Save ${t.toLocaleString("en-US")} frames`);
  }, total, { timeout: 30000 });
  if (!filter) return;
  await page.fill("#filter", filter);
  // The suggestion list can cover Save when the toolbar wraps (WebKit).
  if (await page.isVisible("#choices")) await page.press("#filter", "Escape");
  await page.waitForFunction(([n]) => {
    const b = document.getElementById("save");
    return !b.disabled && /done:/.test(document.getElementById("progress").textContent) &&
      b.textContent.startsWith(`Save ${n.toLocaleString("en-US")} frames`);
  }, [frames], { timeout: 30000 });
}

/** The temporary files of saves left in the browser's private storage. */
const temps = (page) => page.evaluate(async () => {
  try {
    const dir = await (await navigator.storage.getDirectory()).getDirectoryHandle("oxishark-save");
    const names = [];
    for await (const name of dir.keys()) names.push(name);
    return names;
  } catch { return []; }
});

/**
 * Saves `file` (a classic pcap open in `page`) in every format with every filter and compares with the CLI.
 * `picker`: "stub" gives the page a showSaveFilePicker that collects the bytes, "none" removes it (a
 * download is expected), "native" leaves the browser's own (WebKit has none).
 */
export async function checkSave(page, { cli, file, tag, picker = "none", formats = Object.keys(EXT), filters = FILTERS, total, review = false }) {
  if (await page.isHidden("#save")) await page.click("#downloads > summary");
  const dir = mkdtempSync(join(tmpdir(), "oxishark-save-"));
  if (picker === "stub") {
    await page.evaluate(() => {
      window.showSaveFilePicker = async ({ suggestedName }) => ({
        name: suggestedName,
        createWritable: async () => {
          const chunks = [];
          return new WritableStream({ write: (c) => { chunks.push(c); }, close: () => { window.__picked = chunks; } });
        },
      });
    });
  } else if (picker === "none") {
    await page.evaluate(() => { window.showSaveFilePicker = undefined; });
  }
  let n = 0;
  for (const format of formats) {
    await page.selectOption("#save-format", format);
    for (const filter of filters) {
      const want = cliSave(cli, file, filter, format, dir, n++);
      await page.selectOption("#save-scope", filter ? "filtered" : "all");
      await selectFilter(page, filter, filter ? want.frames : total, total);
      assert.equal(want.frames, filter ? want.frames : total, "CLI frame count");
      const label = await page.textContent("#save");
      const size = Number(await page.getAttribute("#save", "data-bytes"));
      assert.equal(size, want.bytes.length, `[${tag}] ${format} "${filter}": the size shown before saving`);
      if (review && format === "pcapng" && filter) {
        await page.click("#share-review > summary");
        await page.click("#review-start");
        await page.waitForFunction((count) => document.getElementById("review-status").textContent
          .startsWith(`${count} selected · ${count} inspected · 0 skipped.`), want.frames);
        assert.deepEqual(await page.locator("#review-evidence button").allTextContents(), ["#4", "#4"]);
        await page.click("#share-review > summary");
      }
      let got;
      const hasPicker = await page.evaluate(() => typeof window.showSaveFilePicker === "function");
      if (hasPicker) {
        await page.evaluate(() => { window.__picked = null; });
        await page.click("#save");
        await page.waitForFunction(() => window.__picked !== null || /Save failed|cancelled/.test(document.getElementById("save-progress").textContent), null, { timeout: 60000 });
        const chunks = await page.evaluate(() => (window.__picked ?? []).map((c) => Array.from(c)));
        got = Buffer.concat(chunks.map((c) => Buffer.from(c)));
      } else {
        const state = () => page.evaluate(() => ({
          progress: document.getElementById("save-progress").textContent,
          disabled: document.getElementById("save").disabled,
          label: document.getElementById("save").textContent,
        }));
        const before = await state();
        let dl;
        try {
          dl = await clickDownload(page, "#save", 60000);
        } catch (e) {
          // Report what the page shows, so a failure on a slow runner says why no download arrived.
          const after = await state();
          throw new Error(`[${tag}] ${format} "${filter}": no download (${e.message.split("\n")[0]}); before ${JSON.stringify(before)}, after ${JSON.stringify(after)}`);
        }
        assert.equal(dl.suggestedFilename(), `oxishark.${EXT[format]}`);
        got = readFileSync(await dl.path());
        await dl.delete();
      }
      await page.waitForFunction(() => /^Saved /.test(document.getElementById("save-progress").textContent), null, { timeout: 10000 });
      const msg = await page.textContent("#save-progress");
      assert.ok(msg.includes(`Saved ${want.frames.toLocaleString("en-US")} frames`), `[${tag}] ${msg}`);
      assert.ok(got.equals(want.bytes), `[${tag}] ${format} "${filter}" (${label}): ${got.length} bytes differ from the CLI's ${want.bytes.length}`);
      // The saved file reads back as a capture of the same frames.
      const saved = join(dir, `got-${n}.${EXT[format]}`);
      writeFileSync(saved, got);
      const rows = execFileSync(cli, ["table", saved, "-o", "ip.defragment:TRUE"], { encoding: "utf8", maxBuffer: 1 << 28 }).split("\n").filter(Boolean);
      assert.equal(rows.length - 1, want.frames, `[${tag}] oxishark table reads ${rows.length - 1} frames back`);
      console.log(`[${tag}] save ${format} "${filter || "all frames"}": ${want.frames} frames, ${got.length} bytes, same as -w`);
    }
  }
  if (picker === "stub") assert.deepEqual(await temps(page), [], `[${tag}] temporary file left after saving through the picker`);
  await page.click("#dismiss-export");
}

/** Cancelling a running save leaves no file and no download; the page says so. */
export async function checkSaveCancel(page, tag) {
  if (await page.isHidden("#save")) await page.click("#downloads > summary");
  await page.selectOption("#save-format", "pcapng");
  // A format change disables Save while the worker computes the new size.
  // The synchronous click pair below bypasses Playwright's actionability checks.
  await page.waitForFunction(() => !document.getElementById("save").disabled);
  await page.evaluate(() => { window.showSaveFilePicker = undefined; });
  await page.evaluate(() => {
    document.getElementById("save").click();
    const cancel = document.getElementById("cancel-save");
    if (cancel.hidden) throw new Error("save did not start");
    cancel.click();
  });
  await page.waitForFunction(() => /cancelled/.test(document.getElementById("save-progress").textContent), null, { timeout: 30000 });
  assert.deepEqual(await temps(page), [], `[${tag}] temporary file left after cancelling`);
  console.log(`[${tag}] save cancelled: no file left`);
  await page.click("#dismiss-export");
}

/** With almost no storage the page refuses with a clear message instead of failing in the middle. */
export async function checkSaveStorage(page, tag) {
  if (await page.isHidden("#save")) await page.click("#downloads > summary");
  await page.waitForFunction(() => !document.getElementById("save").disabled, null, { timeout: 30000 });
  await page.evaluate(() => { window.showSaveFilePicker = undefined; });
  await page.click("#save");
  await page.waitForFunction(() => /Save failed/.test(document.getElementById("save-progress").textContent), null, { timeout: 30000 });
  const msg = await page.textContent("#save-progress");
  assert.match(msg, /not enough browser storage/, `[${tag}] ${msg}`);
  console.log(`[${tag}] ${msg}`);
  await page.click("#dismiss-export");
}
