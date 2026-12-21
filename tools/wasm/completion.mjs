import assert from "node:assert/strict";

export async function checkCompletion(page, tsv, matches) {
  const box = page.locator("#filter");
  const options = () => page.locator("#choices").getByRole("option").allTextContents();
  await box.fill("tc");
  assert.equal((await options())[0], "tcp");
  assert.ok((await options()).includes("tcp.port"));
  await box.press("ArrowDown");
  await box.press("Tab");
  assert.equal(await box.inputValue(), "tcp.port ");
  await box.press("ArrowDown");
  assert.ok((await options()).includes("in { … }"));
  assert.ok(!(await options()).includes("matches"));
  await box.press("Enter");
  assert.equal(await box.inputValue(), "tcp.port == ");
  await box.fill("tcp.flags.syn == ");
  assert.deepEqual(await options(), ["true", "false"]);
  await box.press("Escape");
  assert.equal(await box.getAttribute("aria-expanded"), "false");
  await box.fill("tcp and ip.addr == ");
  assert.ok((await options()).includes(tsv[1][tsv[0].indexOf("ip.src")]));
  const prefix = 'http.host == "é" and ';
  await box.fill(prefix + "bad.field");
  await page.waitForSelector("#error-position:not([hidden])", { timeout: 3000 });
  assert.equal(await page.textContent("#error-position"), prefix);
  assert.equal(await page.locator("#filter-msg button").count(), 0);
  await box.fill(prefix + "TCP.port == 443");
  const repair = page.locator("#filter-msg button").first();
  await repair.waitFor();
  assert.equal(await repair.textContent(), "tcp.port");
  await repair.click();
  assert.equal(await box.inputValue(), prefix + "tcp.port == 443");
  await box.fill("ip.scr");
  await repair.press("Enter");
  assert.equal(await box.inputValue(), "ip.src");

  const toggle = page.locator("#help-toggle");
  const panel = page.locator("#filter-help");
  assert.ok(await panel.isHidden());
  await toggle.press("Enter");
  assert.ok(await panel.isVisible());
  const examples = await panel.locator("button").all();
  assert.equal(examples.length, 8);
  for (const example of examples) {
    const expr = await example.textContent();
    assert.ok(matches(expr), expr);
    await example.click();
    assert.equal(await box.inputValue(), expr);
  }
  await box.fill("");
  await page.reload();
  await page.click("#first-example");
  await page.waitForSelector("#rows .r");
  await panel.waitFor();
  await toggle.click();
  assert.ok(await panel.isHidden());
}
