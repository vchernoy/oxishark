import assert from "node:assert/strict";

// Run against the deployed copy, including the real Markdown headings, CSP
// and stamped script. This page has its own browser context.
export async function checkTopicSearch(browser, page, docsBase) {
  const index = new URL("topic-index.html", docsBase).href;
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto(index);
  const input = page.locator("#topic-query");
  await input.waitFor({ state: "visible" });
  const script = await page.locator("script[src]").getAttribute("src");
  assert.equal(script, "../docs-search.js?v=0123456789ab");
  const visible = page.locator("main section:visible");
  const count = await visible.count();
  assert.ok(count > 0);

  // A loaded index must keep working offline. The guides themselves are
  // separate pages, so reconnect before following a result.
  const requests = [];
  const record = request => requests.push(request.url());
  page.on("request", record);
  await page.context().setOffline(true);
  try {
    for (const [query, guide] of [
      ["-Y", "cli-reference"], ["tcp.stream", "tcp-history"], ["NXDOMAIN", "oxiwatch"],
      ["privacy", "privacy"], ["incomplete analysis", "tcp-history"],
    ]) {
      await input.fill(query);
      const matches = await visible.count();
      assert.ok(matches > 0 && matches < count, query);
      assert.ok(await visible.locator(`h2 a[href="${guide}.html"]`).isVisible(), query);
      assert.equal(await page.textContent("#topic-status"), matches === 1 ? "1 matching guide" : matches + " matching guides");
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), query);
      await input.press("Tab");
      assert.ok(await visible.locator("h2 a").first().evaluate(link => link === document.activeElement), query);
    }
    const timestamps = page.locator('a[href="cli-reference.html#relative-timestamps"]');
    const output = page.locator('a[href="cli-reference.html#psml-summary-xml"]');
    await input.fill("-t");
    assert.ok(await timestamps.isVisible());
    assert.ok(await output.isHidden());
    await input.fill("-T");
    assert.ok(await output.isVisible());
    assert.ok(await timestamps.isHidden());
    await input.fill("-2");
    assert.ok(await page.locator('a[href="cli-reference.html#two-pass-read-filters"]').isVisible());

    await input.fill("no-such-topic-974");
    assert.equal(await visible.count(), 0);
    assert.match(await page.textContent("#topic-status"), /^No matches/);
    await input.press("Escape");
    assert.equal(await input.inputValue(), "");
    assert.equal(await visible.count(), count);
    assert.equal(await page.textContent("#topic-status"), "");
    assert.equal(page.url(), index);
    assert.deepEqual(requests, []);
  } finally {
    page.off("request", record);
    await page.context().setOffline(false);
  }

  const plain = await browser.newPage({ javaScriptEnabled: false });
  try {
    await plain.goto(index);
    assert.ok(await plain.isHidden("#topic-search"));
    assert.equal(await plain.locator("main section:visible").count(), count);
    const link = plain.locator('main li a[href^="tcp-history.html#"]').first();
    const target = new URL(await link.getAttribute("href"), index);
    await link.press("Enter");
    await plain.waitForURL(target.href);
    assert.ok(await plain.locator("main :target").isVisible());
  } finally {
    await plain.close();
  }
}
