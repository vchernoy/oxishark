import assert from "node:assert/strict";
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
