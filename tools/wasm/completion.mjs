import assert from "node:assert/strict";

export async function checkCompletion(page, tsv) {
  const box = page.locator("#filter");
  const options = () => page.getByRole("option").allTextContents();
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
  await box.fill("");
}
