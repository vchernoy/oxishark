// Checks of the user coloring rules (issue #233), shared by the Chromium and WebKit runs.
//  - checkRules: in the page, with a capture open: the Highlight button makes rules; the rows that carry a
//    rule's color are exactly the rows `oxishark -Y '<expr>'` selects (minus those of rules above it: the first
//    matching rule wins, and user rules win over the built-in colors and the Warning color); chips, counts and
//    taps; on/off, order, delete, edit; invalid expressions (message and "did you mean" as the filter box, nothing
//    saved); the cap; the rules survive a reload; nothing but local GETs leaves the page.
//  - checkRulesBig: on a large capture the counts are a stepwise pass that a change of the rules cancels, and
//    the display filter keeps working meanwhile.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { openCapture } from "./stats-helpers.mjs";

const root = resolve(fileURLToPath(import.meta.url), "../../..");
const { CHIPS, classify } = await import(pathToFileURL(join(root, "web/legend.mjs")).href);
const { MAX_RULES, PALETTE, STORAGE_KEY } = await import(pathToFileURL(join(root, "web/rules.mjs")).href);
const cli = join(root, "target/release/oxishark");

const table = (file) => execFileSync(cli, ["table", file, "-o", "ip.defragment:TRUE"], { encoding: "utf8", maxBuffer: 1 << 28 })
  .split("\n").filter(Boolean).map((l) => l.split("\t"));
/** Frame numbers passing `-Y filter` (strings), or null if the CLI rejects it. */
function matches(file, filter) {
  try {
    return execFileSync(cli, ["-r", file, "-T", "fields", "-e", "frame.number", "-Y", filter],
      { encoding: "utf8", maxBuffer: 1 << 28, stdio: ["ignore", "pipe", "ignore"] }).split("\n").filter(Boolean);
  } catch { return null; }
}

/** Frame number -> built-in color class (absent: none), from the table cells. */
function builtinColors(file) {
  const [head, ...rows] = table(file);
  const field = Object.fromEntries(head.map((n, i) => [n, i]));
  return new Map(rows.map((cells) => [cells[0], classify(cells, field).color]).filter(([, c]) => c));
}

const BUILTIN = new Set(CHIPS.map((c) => c.name));

/** The color class every frame should carry when `order` (top first: {expr, color}) is on. */
function expectedClass(n, order, sets, builtin) {
  for (const r of order) if (sets.get(r.expr).has(n)) return `u${r.color}`;
  return builtin.get(n) ?? null;
}

/** Scrolls through the whole table and returns frame number -> [user class, builtin class] as drawn. */
async function paint(page, frames) {
  const out = new Map();
  // A change of the rules clears the fetched rows and draws again on the next frame: let that happen first.
  await page.evaluate(() => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done))));
  const h = await page.$eval("#viewport", (e) => e.clientHeight);
  const step = Math.max(40, h - 100);
  for (let top = 0; ; top += step) {
    await page.$eval("#viewport", (e, t) => { e.scrollTop = t; }, top);
    // One atomic look at rows that are drawn for this scroll position (not left over from the previous one) and
    // have their cells (the table redraws on its own as rows arrive).
    const rows = await (await page.waitForFunction(([count]) => {
      const vp = document.getElementById("viewport");
      const rs = [...document.querySelectorAll("#rows .r")];
      if (!rs.length || rs.some((r) => r.firstChild.textContent === "")) return false;
      const first = Number(rs[0].dataset.row), last = Number(rs.at(-1).dataset.row);
      if (first > Math.ceil(vp.scrollTop / 20) || last < Math.min(count - 1, Math.floor((vp.scrollTop + vp.clientHeight) / 20) - 1)) return false;
      return rs.map((r) => [r.children[0].textContent, [...r.classList], r.dataset.protocol ?? ""]);
    }, [frames], { timeout: 20000 })).jsonValue();
    for (const [n, cls, protocol] of rows) out.set(n, { user: cls.filter((c) => /^u\d$/.test(c)), builtin: cls.filter((c) => c !== "r" && c !== "odd" && c !== "selected" && !/^u\d$/.test(c)), protocol });
    const max = await page.$eval("#viewport", (e) => e.scrollHeight - e.clientHeight);
    if (top >= max) break;
  }
  await page.$eval("#viewport", (e) => { e.scrollTop = 0; });
  assert.equal(out.size, frames, "not every row was seen while scrolling: " + [...out.keys()].filter((k) => !(Number(k) >= 1 && Number(k) <= frames)).join(","));
  return out;
}

/** Every row carries exactly the class the rules (and, failing them, the built-in colors) give it. */
async function rowsAre(page, file, order, sets, builtin, tag, what) {
  const frames = table(file).length - 1;
  const seen = await paint(page, frames);
  for (const [n, row] of seen) {
    const want = expectedClass(n, order, sets, builtin);
    if (want?.startsWith("u")) {
      assert.deepEqual(row.user, [want], `[${tag}] ${what}: frame ${n} user color`);
      assert.deepEqual(row.builtin, [], `[${tag}] ${what}: frame ${n} keeps a built-in color under a rule`);
    } else {
      assert.deepEqual(row.user, [], `[${tag}] ${what}: frame ${n} has a rule color`);
      assert.deepEqual(row.builtin, want ? [want] : [], `[${tag}] ${what}: frame ${n} built-in color`);
    }
    // The protocol gutter does not depend on the color.
    if (builtin.has(n)) assert.ok(row.protocol, `[${tag}] ${what}: frame ${n} lost its protocol badge`);
  }
}

const listed = (page) => page.$$eval("#rules-list .rule", (rs) => rs.map((r) => ({
  name: r.querySelector(".name").value, expr: r.querySelector(".expr").value, color: Number(r.querySelector(".color").value), on: r.querySelector(".on").checked,
})));
const ruleChips = (page) => page.$$eval("#legend .chip.rule", (bs) => bs.map((b) => ({ rule: Number(b.dataset.rule), filter: b.dataset.filter, count: b.dataset.count, text: b.querySelector(".label").textContent })));
const stored = (page) => page.evaluate((k) => localStorage.getItem(k), STORAGE_KEY);

async function showsAll(page, want, blank) {
  await page.waitForFunction(([w, b]) => {
    const t = document.getElementById("range").textContent;
    const n = t.includes(" of ") ? Number(t.split(" of ")[1]) : 0;
    return n === w && (b || /done:/.test(document.getElementById("progress").textContent));
  }, [want, blank], { timeout: 30000 });
}

/** Types `text` in the filter box, picks `color` and presses Highlight; waits for the new rule or the error. */
async function highlight(page, text, color) {
  const before = (await listed(page)).length;
  await page.selectOption("#highlight-color", String(color));
  await page.fill("#filter", text);
  await page.click("#highlight");
  await page.waitForFunction((n) => document.querySelectorAll("#rules-list .rule").length > n || !document.getElementById("rules-msg").hidden, before, { timeout: 15000 });
}

/** Clears the filter box and waits for the whole capture to show. */
async function clearFilter(page, frames) {
  await page.fill("#filter", "");
  await showsAll(page, frames, true);
}

/** Opens the capture in this layout of the table and unfolds the rules editor. */
async function pick(page, file, layout, timeout = 30000) {
  await openCapture(page, file, timeout);
  await page.evaluate(() => { for (const id of ["view", "columns"]) document.getElementById(id).open = true; });
  await page.selectOption("#preset", layout);
  // The worker applies it: the first rows in this layout are the sign that it did.
  const grid = layout === "summary" ? "#grid.summary" : "#grid:not(.summary)";
  await page.waitForSelector(`${grid} #rows .r`, { state: "attached", timeout });
  await page.evaluate(() => { document.getElementById("columns").open = false; document.getElementById("rules").open = true; });
}

const countsDone = (page, n) => page.waitForFunction((k) => {
  const bs = [...document.querySelectorAll("#legend .chip.rule")];
  return bs.length === k && bs.every((b) => b.dataset.count !== "");
}, n, { timeout: 30000 });

/**
 * In the layout that a visitor gets. The one with every field ("all") draws about 1,150 cells for a row, and this check
 * scrolls through the whole table nine times: that is for a small capture (#1201).
 */
export async function checkRules(page, file, tag, layout = "summary") {
  const foreign = [];
  const onRequest = (r) => { if (!(r.method() === "GET" && /^(http:\/\/127\.0\.0\.1|blob:)/.test(r.url()))) foreign.push(`${r.method()} ${r.url()}`); };
  page.on("request", onRequest);
  const frames = table(file).length - 1;
  const builtin = builtinColors(file);
  // Rules, in the order they are made (each new one goes to the top).
  const candidates = ["ip", "tcp", "dns", "udp", "icmp", "http.request.method", "tcp.analysis.flags", "arp.opcode == 1", "arp.opcode == 2", "ipv6", "icmpv6.type == 135"];
  const made = candidates.filter((e) => (matches(file, e) ?? []).length > 0).slice(0, 3).map((expr, i) => ({ expr, color: [7, 5, 3][i] }));
  assert.ok(made.length >= 2, `[${tag}] the capture has too few protocols for the rules check`);
  const sets = new Map(candidates.map((e) => [e, new Set(matches(file, e) ?? [])]));
  await page.evaluate((k) => localStorage.removeItem(k), STORAGE_KEY);
  await page.reload();
  await pick(page, file, layout);
  assert.equal((await listed(page)).length, 0);
  assert.equal((await ruleChips(page)).length, 0);
  assert.ok(await page.$eval("#highlight", (b) => !b.disabled), "Highlight is enabled once a capture is open");

  for (const r of made) await highlight(page, r.expr, r.color);
  await clearFilter(page, frames);
  let order = made.slice().reverse();
  assert.deepEqual((await listed(page)).map((r) => [r.expr, r.color, r.on]), order.map((r) => [r.expr, r.color, true]));
  assert.equal(await page.textContent("#rules-count"), String(order.length));
  await rowsAre(page, file, order, sets, builtin, tag, "rules made");
  // A rule's color beats the Warning color and the protocol color: the rows of the top rule have no built-in class (checked above).

  // Chips: one per rule, counting the frames the expression matches (the filter's own result), tap = that filter.
  await countsDone(page, order.length);
  const chips = await ruleChips(page);
  assert.deepEqual(chips.map((c) => c.filter), order.map((r) => `(${r.expr})`));
  chips.forEach((c, k) => assert.equal(c.count, String(sets.get(order[k].expr).size), `[${tag}] count of rule ${order[k].expr}`));
  for (const [k, r] of order.entries()) {
    await page.click(`#legend [data-chip="rule:${k}"]`);
    await showsAll(page, sets.get(r.expr).size, false);
    assert.equal(await page.inputValue("#filter"), `(${r.expr})`);
    assert.equal(await page.getAttribute(`#legend [data-chip="rule:${k}"]`, "aria-pressed"), "true");
    await page.click(`#legend [data-chip="rule:${k}"]`);
    await showsAll(page, frames, true);
    assert.equal(await page.inputValue("#filter"), "");
  }

  // Off: the rows fall back to the next rule or the built-in colors; its chip goes away; back on restores it.
  await page.uncheck("#rules-list .rule:nth-child(1) .on");
  await page.waitForFunction(() => document.querySelectorAll("#legend .chip.rule").length === document.querySelectorAll("#rules-list .rule").length - 1);
  await rowsAre(page, file, order.slice(1), sets, builtin, tag, "top rule off");
  await page.check("#rules-list .rule:nth-child(1) .on");
  await countsDone(page, order.length);
  await rowsAre(page, file, order, sets, builtin, tag, "top rule on again");
  // Order: the bottom rule moved to the top wins; moved down again it loses.
  await page.click(`#rules-list .rule:nth-child(${order.length}) .up`);
  await page.waitForFunction((e) => document.querySelector("#rules-list .rule:nth-child(" + (document.querySelectorAll("#rules-list .rule").length - 1) + ") .expr").value === e, order.at(-1).expr);
  const swapped = order.slice(0, -2).concat([order.at(-1), order.at(-2)]);
  await rowsAre(page, file, swapped, sets, builtin, tag, "moved up");
  await page.click(`#rules-list .rule:nth-child(${order.length - 1}) .down`);
  await rowsAre(page, file, order, sets, builtin, tag, "moved down");
  // Color and name: only the class (and the chip label) change.
  await page.selectOption("#rules-list .rule:nth-child(1) .color", "0");
  order = order.map((r, i) => (i === 0 ? { ...r, color: 0 } : r));
  await rowsAre(page, file, order, sets, builtin, tag, "color changed");
  await page.fill("#rules-list .rule:nth-child(1) .name", "Mine");
  await page.press("#rules-list .rule:nth-child(1) .name", "Tab");
  assert.equal((await ruleChips(page))[0].text, "Mine");
  // Edit an expression: a bad one is refused with the filter box's message and keeps the old rule; a good one is applied.
  const e0 = order[0].expr;
  await page.fill("#rules-list .rule:nth-child(1) .expr", "nosuch.field == 1");
  await page.press("#rules-list .rule:nth-child(1) .expr", "Tab");
  await page.waitForSelector("#rules-list .rule:nth-child(1) .rule-err:not([hidden])");
  assert.match(await page.textContent("#rules-list .rule:nth-child(1) .rule-err"), /not saved/);
  assert.equal(JSON.parse(await stored(page)).rules[0].filter, e0, "the saved rule is unchanged after a bad edit");
  const other = order.find((r) => r.expr !== e0 && r.expr !== "ip")?.expr ?? "udp";
  await page.fill("#rules-list .rule:nth-child(1) .expr", other);
  await page.press("#rules-list .rule:nth-child(1) .expr", "Tab");
  await page.waitForFunction((e) => JSON.parse(localStorage.getItem("oxishark.rules")).rules[0].filter === e, other);
  const sets2 = new Map(sets);
  sets2.set(other, new Set(matches(file, other) ?? []));
  order = order.map((r, i) => (i === 0 ? { ...r, expr: other } : r));
  await rowsAre(page, file, order, sets2, builtin, tag, "expression edited");

  // Invalid expressions: the filter box's message and hints; nothing is saved.
  const savedBefore = await stored(page);
  const n = (await listed(page)).length;
  for (const bad of ["nosuch.field == 1", "ip.addr ==", "tcp.srcprt == 80"]) {
    assert.equal(matches(file, bad), null, `the CLI accepts "${bad}"`);
    await highlight(page, bad, 2);
    assert.ok(await page.$eval("#rules-msg", (e) => !e.hidden), `[${tag}] no error for "${bad}"`);
    const text = await page.textContent("#rules-msg");
    const box = await page.textContent("#filter-msg"); // what the filter box says about the same text
    assert.ok(text.startsWith(box.split(". ")[0]), `[${tag}] rule error "${text}" differs from the filter box "${box}"`);
    const hints = await page.$$eval("#rules-msg button", (bs) => bs.map((b) => b.textContent));
    assert.deepEqual(hints, await page.$$eval("#filter-msg button", (bs) => bs.map((b) => b.textContent)), "the same did-you-mean names");
    assert.equal((await listed(page)).length, n);
    assert.equal(await stored(page), savedBefore, "an invalid rule was saved");
  }
  assert.ok((await page.$$eval("#rules-msg button", (bs) => bs.length)) > 0, "tcp.srcprt: no did-you-mean names");
  await page.fill("#filter", "");
  await page.click("#highlight");
  assert.match(await page.textContent("#rules-msg"), /Type a display filter/);
  await clearFilter(page, frames);

  // The rules survive a reload (read-only while nothing is open) and color the same rows when the capture is open again.
  await page.reload();
  assert.deepEqual((await listed(page)).map((r) => [r.expr, r.color, r.on]), order.map((r) => [r.expr, r.color, true]));
  assert.ok(await page.$eval("#highlight", (b) => b.disabled), "Highlight needs an open capture");
  await pick(page, file, layout);
  await countsDone(page, order.length);
  await rowsAre(page, file, order, sets2, builtin, tag, "after reload");
  assert.deepEqual((await ruleChips(page)).map((c) => c.count), order.map((r) => String(sets2.get(r.expr).size)));

  // The cap.
  const many = Array.from({ length: MAX_RULES }, (_, i) => ({ name: `r${i}`, filter: i % 2 ? "udp" : "tcp", color: i % PALETTE.length, on: false }));
  await page.evaluate(([k, v]) => localStorage.setItem(k, v), [STORAGE_KEY, JSON.stringify({ v: 1, rules: many })]);
  await page.reload();
  await pick(page, file, layout);
  assert.equal((await listed(page)).length, MAX_RULES);
  await highlight(page, "tcp", 1);
  assert.match(await page.textContent("#rules-msg"), new RegExp(`At most ${MAX_RULES}`));
  assert.equal((await listed(page)).length, MAX_RULES);

  // Delete them all: the storage is empty again and the built-in colors are back.
  await page.evaluate((k) => localStorage.removeItem(k), STORAGE_KEY);
  await page.reload();
  await pick(page, file, layout);
  await highlight(page, made[0].expr, 4);
  await clearFilter(page, frames);
  await page.click("#rules-list .rule:nth-child(1) .del");
  await page.waitForFunction(() => document.querySelectorAll("#rules-list .rule").length === 0);
  assert.equal(await stored(page), null);
  assert.equal((await ruleChips(page)).length, 0);
  await rowsAre(page, file, [], sets2, builtin, tag, "all rules deleted");
  page.off("request", onRequest);
  assert.deepEqual(foreign, [], `[${tag}] requests left the page`);
  console.log(`[${tag}] rules in the layout ${layout}: ${made.map((r) => `${r.expr} ${sets.get(r.expr).size}`).join(", ")}; colors, precedence, chips, counts, edit, invalid, reload, cap and no network as -Y`);
}

/** A large capture: the counts of the chips are a cancelable pass; the display filter works while it runs. */
export async function checkRulesBig(page, file, tag) {
  const frames = table(file).length - 1;
  await page.evaluate((k) => localStorage.removeItem(k), STORAGE_KEY);
  await page.reload();
  await pick(page, file, "all", 120000);
  await page.evaluate(() => {
    window.__rgaps = [];
    let t = performance.now();
    const tick = (now) => { window.__rgaps.push(now - t); t = now; requestAnimationFrame(tick); };
    requestAnimationFrame(tick);
  });
  // A rule, then at once another one in its place: only the last one's count may arrive.
  await highlight(page, "tcp", 5);
  await page.click("#rules-list .rule:nth-child(1) .del");
  await page.waitForFunction(() => document.querySelectorAll("#rules-list .rule").length === 0);
  await highlight(page, "udp or dns", 3);
  // While the pass runs, a display filter is answered.
  const want = matches(file, "icmp");
  await page.fill("#filter", "icmp");
  await showsAll(page, want.length, false);
  await page.fill("#filter", "");
  await showsAll(page, frames, true);
  await countsDone(page, 1);
  const chips = await ruleChips(page);
  assert.equal(chips.length, 1);
  assert.equal(chips[0].count, String(matches(file, "udp or dns").length));
  assert.equal(await page.$$eval("#rules-list .rule", (rs) => rs.length), 1);
  // Toggled off and on again while counting: the same final count.
  await page.uncheck("#rules-list .rule:nth-child(1) .on");
  await page.check("#rules-list .rule:nth-child(1) .on");
  await countsDone(page, 1);
  assert.equal((await ruleChips(page))[0].count, String(matches(file, "udp or dns").length));
  const longest = Math.max(...(await page.evaluate(() => window.__rgaps)));
  assert.ok(longest < 2000, `[${tag}] the page stalled for ${longest.toFixed(0)} ms while counting rules`);
  await page.click("#rules-list .rule:nth-child(1) .del");
  console.log(`[${tag}] rules on ${frames} frames: stepwise count replaced by a newer rule, filter answered meanwhile, longest frame gap ${longest.toFixed(0)} ms`);
}
