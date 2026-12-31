import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { clickDownload } from "./download.mjs";
import { inspectSelection } from "../../web/share-review.mjs";

// Exercise both budgets without needing a large capture or a timer race.
export async function checkReviewLimits() {
  const indices = Uint32Array.from({ length: 64 }, (_, i) => i * 2);
  let calls = 0;
  const session = {
    locate: (ids) => Array.from(ids).flatMap((id) => [id, 1]),
    share_indicators: (id, bytes) => {
      calls++;
      assert.equal(bytes, id);
      return id ? 4 : 20;
    },
  };
  const scan = (current) => inspectSelection(indices, session, (offset) => offset, async () => {}, current);
  assert.equal(await scan(() => false), null);
  assert.equal(calls, 32);
  const all = await scan(() => true);
  assert.equal(all.inspected, 64);
  assert.equal(all.truncated, 1);
  assert.deepEqual(all.groups[2], { count: 64, frames: [1, 3, 5, 7, 9] });
  // Every bit has its own line; bit 4 is no field.
  for (const [line, bit] of [1, 2, 4, 8, 32, 64, 128, 256].entries()) {
    const one = await inspectSelection(new Uint32Array(1), {
      locate: () => [0, 1], share_indicators: () => bit | 16,
    }, () => 0, async () => {}, () => true);
    assert.deepEqual(one.groups.map(({ count }) => count), one.groups.map((_, i) => Number(i === line)));
    assert.equal(one.truncated, 1);
  }
  session.locate = (ids) => Array.from(ids).flatMap((id) => [id, 4 * 1024 * 1024]);
  assert.equal((await scan(() => true)).inspected, 2);
  await assert.rejects(inspectSelection(new Uint32Array(4097), session));
  session.locate = () => [];
  await assert.rejects(scan(() => true));
}

// Called inside the hosted, offline and standalone request monitors on small.pcap.
// Only frame 4 has HTTP request fields. The following save checks compare bytes.
export async function checkShareReview(page, setFilter) {
  const open = async () => {
    if (await page.isHidden("#save")) await page.click("#downloads > summary");
    if (await page.isHidden("#review-start")) await page.click("#share-review > summary");
    await page.waitForSelector("#review-start:enabled");
  };
  const run = async (count) => {
    await open();
    await page.click("#review-start");
    await page.waitForFunction((n) => document.getElementById("review-status").textContent
      .startsWith(`${n} selected · ${n} inspected · 0 skipped.`), count);
    const text = await page.textContent("#share-review");
    assert.doesNotMatch(text, /example\.com|index\.html/);
    return page.textContent("#review-evidence");
  };
  await setFilter(page, "frame.number == 1", 1, 30000, "1");
  await open();
  await page.selectOption("#save-scope", "filtered");
  assert.equal(await run(1), "");
  assert.match(await page.textContent("#review-status"), /No listed indicators/);
  await page.selectOption("#save-scope", "all");
  assert.equal(await page.textContent("#review-status"), "");
  const all = await run(5);
  assert.match(all, /http\.host/);
  assert.match(all, /http\.request\.uri/);
  assert.deepEqual(await page.locator("#review-evidence button").allTextContents(), ["#4", "#4"]);
  await page.locator("#review-evidence button").first().press("Enter");
  assert.equal(await page.inputValue("#filter"), "frame.number == 4");
  await page.waitForFunction(() => document.querySelector("#rows .r")?.firstChild.textContent === "4");
  await open();
  await page.selectOption("#save-scope", "filtered");
  assert.equal(await page.textContent("#review-evidence"), "");
  assert.equal(await run(1), all);
  await setFilter(page, "frame.number == 1", 1, 30000, "1");
  await open();
  assert.equal(await page.textContent("#review-status"), "");
  await page.evaluate(() => {
    document.getElementById("review-start").click();
    document.getElementById("review-cancel").click();
  });
  assert.equal(await page.textContent("#review-status"), "Review cancelled.");
  assert.equal(await run(1), "");
  await page.click("#share-review > summary");
}

// Run under the same network and CSP monitors as the rest of checkPrivacy.
export async function checkReviewEvidence(page, openFile, setFilter) {
  const example = name => new URL(`../../web/examples/${name}.pcap`, import.meta.url);
  async function review(count) {
    await page.click("#downloads > summary");
    if (await page.isHidden("#review-start")) await page.click("#share-review > summary");
    await page.selectOption("#save-format", "pcap");
    await page.click("#review-start");
    await page.waitForFunction(n => document.getElementById("review-status").textContent
      .startsWith(`${n} selected · ${n} inspected · 0 skipped.`), count);
    return page.textContent("#review-status");
  }

  // Frame 7 completes the request, but the URI and host are in earlier segments.
  await openFile(page, fileURLToPath(example("reassembly")));
  await setFilter(page, "http.request.method && frame.number == 7", 1, 30000, "7");
  assert.match(await review(1), /No listed indicators/);
  assert.equal(await page.textContent("#review-evidence"), "");
  assert.match(await page.textContent("#share-review"), /split/);
  assert.ok(!/summary\.html|example\.com/.test(await page.textContent("#share-review")), "split HTTP value in review");

  // Make one selected packet shorter than its wire length and cut off the
  // final record separately. Neither condition should hide the DNS findings.
  const dns = readFileSync(example("nxdomain"));
  assert.equal(dns.readUInt32LE(), 0xa1b2c3d4);
  const records = [];
  for (let pos = 24; pos < dns.length;) {
    const end = pos + 16 + dns.readUInt32LE(pos + 8);
    records.push(dns.subarray(pos, end));
    pos = end;
  }
  records[3].writeUInt32LE(records[3].readUInt32LE(8) + 1, 12);
  await openFile(page, { name: "partial.pcap", mimeType: "application/octet-stream", buffer: dns.subarray(0, -1) });
  await setFilter(page, "frame.number == 4 || frame.number == 8", 2, 30000, "4");
  const status = await review(2);
  assert.match(status, /history incomplete/);
  assert.match(status, /1 truncated frame/);
  const groups = page.locator("#review-evidence > div");
  assert.equal(await groups.count(), 2);
  for (const [i, field] of ["dns.qry.name", "dns.resp.name"].entries()) {
    const group = groups.nth(i);
    assert.ok((await group.textContent()).includes(field), field);
    assert.deepEqual(await group.locator("button").allTextContents(), ["#4", "#8"]);
  }

  await page.evaluate(() => { window.showSaveFilePicker = undefined; });
  const download = await clickDownload(page, "#save", 30000);
  const saved = readFileSync(await download.path());
  assert.equal(saved.readUInt32LE(), 0xa1b2c3d4);
  // Compare record headers and payloads without printing any bytes on failure.
  assert.ok(saved.subarray(24).equals(Buffer.concat([records[3], records[7]])), "saved DNS records differ");
  const leaked = await page.evaluate(() => {
    const values = ["share-review", "status", "save-progress"].map(id => document.getElementById(id).textContent);
    return /wwww|nosuchhost|example\.com|hostmaster/.test([...values, location.href, JSON.stringify(localStorage)].join("\n"));
  });
  assert.equal(leaked, false, "DNS name in review, diagnostics, URL or local storage");
  await page.click("#share-review > summary");
  await page.selectOption("#save-format", "pcapng");
  await page.click("#dismiss-export");
}
