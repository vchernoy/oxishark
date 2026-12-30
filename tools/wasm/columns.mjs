// Checks of the custom columns and the time format (issue #225), shared by the Chromium and WebKit runs.
// For several column lists and every time format, the rows the page draws, its JSON and CSV exports equal
// the CLI cell by cell: `oxishark -r <file> -T fields -e <field>...` for the fields, and the time line of
// `-x --hexdump time -t <format>` for the time column. Also: the column menu (search, add, remove, reorder,
// short list, reset), the details panel's action, persistence in localStorage and the limit of 32 columns.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { csvLine } from "../../web/csv.mjs";
import { download } from "./export.mjs";
import { checkSave } from "./save.mjs";
import { openCapture } from "./stats-helpers.mjs";
import { epochNs, formatUtc, parseUtc, referenceTime, summary } from "../../web/summary.mjs";

const root = resolve(fileURLToPath(import.meta.url), "../../..");
const { CHIPS, classify } = await import(pathToFileURL(join(root, "web/legend.mjs")).href);
const { COMPACT, MAX_COLUMNS, STORAGE_KEY, TIME_FIELD, TIME_FORMATS } = await import(pathToFileURL(join(root, "web/columns.mjs")).href);
const cli = join(root, "target/release/oxishark");
const BUILTIN = new Set(CHIPS.map((c) => c.name));

const run = (args) => execFileSync(cli, args, { encoding: "utf8", maxBuffer: 1 << 28 });
const table = (file) => run(["table", file, "-o", "ip.defragment:TRUE"]).split("\n").filter(Boolean).map((l) => l.split("\t"));

/** The cells of every frame for `names`, as `-T fields` prints them (repeated values joined with `|`). */
function cliCells(file, names) {
  const out = run(["-r", file, "-T", "fields", "-E", "separator=/t", "-E", "aggregator=|", ...names.flatMap((n) => ["-e", n])]);
  const lines = out.split("\n");
  lines.pop(); // the newline after the last row
  return lines.map((l) => l.split("\t"));
}

/** The time text of every frame in format `cli` (the `-t` argument), from the hexdump's time lines. */
function cliTimes(file, mode, filter = "") {
  const lines = run(["-r", file, "-x", "--hexdump", "time", "-t", mode, ...(filter ? ["-Y", filter] : [])]).split("\n");
  lines.pop(); // the newline after the last line
  const out = [];
  for (let i = 0; i < lines.length;) {
    out.push(lines[i++]); // the time line (empty for the first frame of a delta)
    while (i < lines.length && /^[0-9a-f]{4,}  /.test(lines[i])) i++;
    i++; // the blank line that ends the frame
    if (i >= lines.length) break;
  }
  return out;
}

const headers = (page) => page.$$eval("#headrow .h", (hs) => hs.map((h) => h.title));
const listed = (page) => page.$$eval("#column-list .column", (ls) => ls.map((l) => l.dataset.field));

// The select changes before the worker accepts the layout. headerIs ignores
// time suffixes, so the previous rows can still satisfy it during this round trip.
async function selectTime(page, value) {
  const { cli } = TIME_FORMATS.find(f => f.value === value);
  const title = cli ? `${TIME_FIELD} (-t ${cli})` : TIME_FIELD;
  await page.selectOption("#time-format", value);
  await page.waitForFunction(([format, heading]) =>
    document.getElementById("time-format").value === format &&
    [...document.querySelectorAll("#headrow .h")].some(h => h.title === heading),
    [value, title]);
}

/** Waits until the table header is `names` (time column suffixes dropped) and the rows have their cells. */
async function headerIs(page, names, timeout = 15000) {
  await page.waitForFunction((want) => {
    const hs = [...document.querySelectorAll("#headrow .h")].map((h) => h.title.replace(/ \(-t .*\)$/, ""));
    const rows = [...document.querySelectorAll("#rows .r")];
    return hs.length === want.length && hs.every((h, i) => h === want[i]) &&
      rows.length > 0 && rows.every((r) => r.children.length === want.length && r.firstChild.textContent !== "");
  }, names, { timeout }).catch(async (e) => {
    const seen = await page.evaluate(() => ({ h: [...document.querySelectorAll("#headrow .h")].map((x) => x.title), r: [...document.querySelectorAll("#rows .r")].slice(0, 2).map((r) => [...r.children].map((c) => c.textContent)), s: document.getElementById("columns-status").textContent }));
    throw new Error(`header is not ${names}: ${JSON.stringify(seen)}\n${e.message}`);
  });
}

/** The drawn rows: [row index, cells, classes]. */
const drawn = (page) => page.$$eval("#rows .r", (rs) => rs.map((r) => [Number(r.dataset.row), [...r.children].map((c) => c.textContent), [...r.classList]]));

/** The built-in color class of every frame (from the default table), to see the coloring survive any list. */
function colorOf(file) {
  const [head, ...rows] = table(file);
  const field = Object.fromEntries(head.map((n, i) => [n, i]));
  return rows.map((cells) => classify(cells, field).color);
}

/** The first rows and, after scrolling, the last rows equal `want` (all frames' cells) and are colored as `colors`. */
async function rowsAre(page, want, colors, what) {
  for (const end of [false, true]) {
    await page.$eval("#viewport", (e, bottom) => { e.scrollTop = bottom ? e.scrollHeight : 0; }, end);
    await page.waitForFunction((last) => {
      const rs = [...document.querySelectorAll("#rows .r")];
      return rs.length > 0 && rs.every((r) => r.firstChild.textContent !== "") && (!last || Number(rs.at(-1).dataset.row) >= last);
    }, end ? want.length - 1 : 0, { timeout: 15000 });
    // The cells are drawn from the cache a frame later than the scroll: look until they settle.
    let rows;
    for (let tries = 0; tries < 20; tries++) {
      rows = await drawn(page);
      if (rows.every(([i, cells]) => cells.join("\t") === want[i].join("\t"))) break;
      await page.waitForTimeout(100);
    }
    for (const [i, cells, classes] of rows) {
      assert.deepEqual(cells, want[i], `${what}: row ${i}`);
      const cls = classes.filter((c) => BUILTIN.has(c));
      assert.deepEqual(cls, colors[i] ? [colors[i]] : [], `${what}: row ${i} color`);
    }
  }
}

async function pick(page, file) {
  await openCapture(page, file, 30000);
  await page.evaluate(() => { document.getElementById("view").open = true; document.getElementById("columns").open = true; });
}

/** Adds `name` through the search box and its "Add" button. */
async function addThroughSearch(page, name) {
  await page.fill("#column-search", name);
  await page.click(`#column-results li[data-field="${name}"] button.add`);
}

export async function checkColumns(page, file, tag) {
  const foreign = [];
  const onRequest = (r) => { if (!(r.method() === "GET" && /^(http:\/\/127\.0\.0\.1|blob:)/.test(r.url()))) foreign.push(`${r.method()} ${r.url()}`); };
  page.on("request", onRequest);
  await page.evaluate((k) => { localStorage.removeItem(k); localStorage.removeItem("oxishark.rules"); }, STORAGE_KEY);
  await page.reload();
  await pick(page, file);
  const defaults = table(file);
  const colors = colorOf(file);
  const frames = defaults.length - 1;

  // Default: every column, and no saved choice.
  assert.equal(await page.textContent("#columns-count"), "all");
  assert.deepEqual(await headers(page), defaults[0]);
  assert.equal(await page.evaluate((k) => localStorage.getItem(k), STORAGE_KEY), null);
  await rowsAre(page, defaults.slice(1), colors, `[${tag}] default`);

  // The short list.
  await page.click("#columns-compact");
  const short = COMPACT;
  await headerIs(page, short);
  assert.deepEqual(await listed(page), short);
  assert.equal(await page.textContent("#columns-count"), String(short.length));
  let want = cliCells(file, short);
  await rowsAre(page, want, colors, `[${tag}] short list`);

  // Search, add (also an endpoint selector), reorder, remove.
  await page.fill("#column-search", "http.host");
  assert.ok((await page.$$eval("#column-results li", (ls) => ls.map((l) => l.dataset.field))).includes("http.host"));
  await addThroughSearch(page, "http.host");
  await addThroughSearch(page, "ip.addr");
  await addThroughSearch(page, "tcp.flags");
  let names = [...short, "http.host", "ip.addr", "tcp.flags"];
  await headerIs(page, names);
  assert.deepEqual(await listed(page), names);
  await page.fill("#column-search", "ip.addr");
  assert.equal(await page.getAttribute('#column-results li[data-field="ip.addr"] button', "disabled"), "", "a shown field cannot be added twice");
  want = cliCells(file, names);
  await rowsAre(page, want, colors, `[${tag}] added`);
  await page.click(`#column-list .column[data-field="ip.addr"] .up`);
  names = [...short, "http.host", "ip.addr", "tcp.flags"];
  names.splice(names.indexOf("ip.addr") - 1, 2, "ip.addr", "http.host");
  await headerIs(page, names);
  await page.click(`#column-list .column[data-field="frame.len"] .del`);
  names = names.filter((n) => n !== "frame.len");
  await headerIs(page, names);
  want = cliCells(file, names);
  await rowsAre(page, want, colors, `[${tag}] reordered and removed`);

  // The exports use the same columns and cells.
  const objects = JSON.parse(await download(page, "json"));
  assert.equal(objects.length, frames);
  assert.deepEqual(Object.keys(objects[0]), names);
  assert.deepEqual(objects.map((o) => names.map((n) => o[n])), want, `[${tag}] JSON export`);
  assert.equal(await download(page, "csv"), [csvLine(names), ...want.map(csvLine)].join(""), `[${tag}] CSV export`);

  // Time formats: the page's time column equals the CLI's time line of every frame, in the table and the exports.
  await page.click("#columns-reset");
  await headerIs(page, defaults[0]);
  assert.equal(await page.textContent("#columns-count"), "all");
  await page.click("#columns-compact");
  await headerIs(page, COMPACT);
  const withTime = COMPACT;
  assert.ok(withTime.includes(TIME_FIELD));
  const t = withTime.indexOf(TIME_FIELD);
  const base = cliCells(file, withTime);
  for (const f of TIME_FORMATS) {
    await selectTime(page, f.value);
    const times = f.cli ? cliTimes(file, f.cli) : base.map((r) => r[t]);
    assert.equal(times.length, frames, `[${tag}] -t ${f.cli}: ${times.length} time lines for ${frames} frames`);
    want = base.map((r, i) => r.map((c, k) => (k === t ? times[i] : c)));
    await headerIs(page, withTime);
    await rowsAre(page, want, colors, `[${tag}] time ${f.value}`);
    const json = JSON.parse(await download(page, "json"));
    assert.deepEqual(json.map((o) => o[TIME_FIELD]), times, `[${tag}] JSON export, time ${f.value}`);
    assert.equal(await download(page, "csv"), [csvLine(withTime), ...want.map(csvLine)].join(""), `[${tag}] CSV export, time ${f.value}`);
  }
  // A filter changes the predecessor even if the row was already cached.
  // Exercise the first and last viewport and cross export batch boundaries.
  if (frames > 2) {
    await selectTime(page, "dd");
    for (const skip of [2, 1, 0]) {
      const filter = skip ? `frame.number != ${skip}` : "";
      await page.fill("#filter", filter);
      const count = frames - Number(Boolean(skip));
      await page.waitForFunction(([n, first]) => document.getElementById("range").textContent.endsWith(` of ${n}`) &&
        document.querySelector("#rows .r")?.firstChild.textContent === String(first), [count, skip === 1 ? 2 : 1]);
      const times = cliTimes(file, "dd", filter);
      const keep = (_, i) => i + 1 !== skip;
      const filtered = base.filter(keep).map((r, i) => r.map((c, j) => j === t ? times[i] : c));
      await rowsAre(page, filtered, colors.filter(keep), `[${tag}] dd ${filter}`);
      assert.deepEqual(JSON.parse(await download(page, "json")).map((o) => o[TIME_FIELD]), times);
      assert.equal(await download(page, "csv"), [csvLine(withTime), ...filtered.map(csvLine)].join(""));
    }
  }
  // The time format also applies to the default (every field) table.
  await page.click("#columns-reset");
  await headerIs(page, defaults[0]);
  await selectTime(page, "r");
  const rel = cliTimes(file, "r");
  await headerIs(page, defaults[0]);
  const k = defaults[0].indexOf(TIME_FIELD);
  await rowsAre(page, defaults.slice(1).map((r, i) => r.map((c, j) => (j === k ? rel[i] : c))), colors, `[${tag}] default columns, relative time`);

  // Saved in this browser, restored on the next visit; Reset clears it.
  await page.click("#columns-compact");
  await headerIs(page, COMPACT);
  await selectTime(page, "ud");
  await headerIs(page, COMPACT);
  const saved = JSON.parse(await page.evaluate((key) => localStorage.getItem(key), STORAGE_KEY));
  assert.deepEqual(saved, { v: 1, columns: COMPACT, time: "ud" });
  await page.reload();
  assert.equal(await page.textContent("#columns-count"), String(COMPACT.length), "the choice is shown before a capture is open");
  assert.ok(await page.$eval("#columns-compact", (b) => b.disabled), "the menu needs an open capture");
  await pick(page, file);
  await headerIs(page, COMPACT);
  assert.equal(await page.inputValue("#time-format"), "ud");
  const ud = cliTimes(file, "ud");
  await rowsAre(page, cliCells(file, COMPACT).map((r, i) => r.map((c, j) => (j === t ? ud[i] : c))), colors, `[${tag}] after reload`);

  // The details panel adds a column.
  await page.click("#view > summary");
  await page.click("#rows .r");
  // ip.ttl when the first frame has it (captures without IP, such as ARP or neighbor discovery, offer another field)
  await page.waitForSelector("#fields .addcol");
  const offered = await page.$$eval("#fields .addcol", (bs) => bs.map((b) => b.getAttribute("aria-label").replace(/^Add | as a column$/g, "")));
  const added = offered.includes("ip.ttl") ? "ip.ttl" : offered.find((n) => !COMPACT.includes(n));
  await page.click(`#fields .addcol[aria-label="Add ${added} as a column"]`);
  names = [...COMPACT, added];
  await headerIs(page, names);
  assert.equal(await page.textContent("#columns-count"), String(names.length));
  await page.click("#hide-details");

  // The limit.
  const many = ["frame.number", ...table(file)[0].filter((n) => n !== "frame.number").slice(0, 40)];
  await page.evaluate(([key, v]) => localStorage.setItem(key, v), [STORAGE_KEY, JSON.stringify({ v: 1, columns: many, time: "raw" })]);
  await page.reload();
  await pick(page, file);
  assert.equal((await listed(page)).length, MAX_COLUMNS);
  const extra = table(file)[0].find((n) => !many.slice(0, MAX_COLUMNS).includes(n));
  await addThroughSearch(page, extra);
  assert.match(await page.textContent("#columns-status"), new RegExp(`At most ${MAX_COLUMNS}`));
  assert.equal((await listed(page)).length, MAX_COLUMNS);

  // Reset: every field again, nothing saved, the cells as `oxishark table`.
  await page.click("#columns-reset");
  await headerIs(page, defaults[0]);
  assert.equal(await page.evaluate((key) => localStorage.getItem(key), STORAGE_KEY), null);
  await rowsAre(page, defaults.slice(1), colors, `[${tag}] reset`);
  page.off("request", onRequest);
  assert.deepEqual(foreign, [], `[${tag}] requests left the page`);
  console.log(`[${tag}] columns: short list, search, add, reorder, remove, ${TIME_FORMATS.length} time formats, exports, reload, details action, limit ${MAX_COLUMNS} and reset as -T fields and -t`);
}

async function alignClock(page, target) {
  await page.press("#clock > summary", "Enter");
  await page.fill("#clock-target", target);
  await page.press("#clock-target", "Enter");
}

// Same event captured on two clocks. Changing the browser's local zone must
// not change either the UTC target or the offset inferred from each file.
async function checkClockAlignment(browser, base) {
  for (const [shift, timezoneId] of [[0, "America/Los_Angeles"], [3, "Asia/Tokyo"]]) {
    const buffer = readFileSync(join(root, "web/examples/nxdomain.pcap"));
    assert.equal(buffer.readUInt32LE(0), 0xa1b2c3d4);
    for (let pos = 24; pos < buffer.length; pos += 16 + buffer.readUInt32LE(pos + 8)) {
      buffer.writeUInt32LE(buffer.readUInt32LE(pos) + shift, pos);
    }
    const page = await browser.newPage({ timezoneId, viewport: { width: 390, height: 844 } });
    try {
      await page.goto(base);
      const name = `clock-${shift}.pcap`;
      await page.setInputFiles("#file", { name, mimeType: "application/octet-stream", buffer });
      await page.click('#grid.two-line [data-row="3"] .c');
      await page.waitForSelector("#set-reference:enabled");
      await page.press("#set-reference", "Enter");
      await page.click("#hide-details");
      const target = "2023-11-14T22:13:21.027000000Z";
      await alignClock(page, target);
      await page.waitForSelector("#grid.aligned");
      const label = await page.textContent("#reference-label");
      assert.ok(label.includes(name) && label.includes(`frame 4 · epoch ${1700000001 + shift}.027000000`));
      assert.ok(label.includes(shift ? "offset -3 s" : "offset 0 s") && label.includes(target));
      const time = "#rows .r .c:nth-child(2)";
      await page.waitForFunction(([selector, value]) => document.querySelectorAll(selector)[3]?.textContent === value, [time, target]);
      assert.deepEqual(await page.$$eval(time, cells => cells.slice(2, 5).map(c => c.textContent)),
        ["2023-11-14T22:13:21.012000000Z", target, "2023-11-14T22:13:22.027000000Z"]);
      assert.ok(await page.$eval("#time-reference", e => e.scrollWidth <= e.clientWidth));
      assert.ok(await page.$eval("#viewport", e => e.scrollWidth <= e.clientWidth));
      await alignClock(page, "2023-02-29T00:00:00Z");
      assert.match(await page.textContent("#clock-error"), /UTC/);
      assert.equal(await page.textContent("#reference-label"), label);
      await page.press("#relative-clock", "Enter");
      await page.waitForFunction(selector => document.querySelector(selector)?.textContent === "-1.027 s", time);
      await page.press("#reset-reference", "Enter");
      await page.waitForFunction(selector => document.querySelector(selector)?.textContent === "0.000000", time);
    } finally {
      await page.close();
    }
  }
}

// The display offset must work even if the layout formats or omits the raw epoch.
async function checkLayoutReference(browser, base) {
  const page = await browser.newPage({ viewport: { width: 1280, height: 800 } });
  const errors = [];
  page.on("pageerror", e => errors.push(String(e)));
  const names = ["frame.number", TIME_FIELD];
  const prefs = { v: 1, columns: names, time: "raw" };
  const widths = () => page.$$eval("#headrow .h", hs => hs.map(h => h.style.width));
  const offsets = expected => page.waitForFunction(want => {
    const rows = document.querySelectorAll("#grid:not(.summary) #rows .r");
    return document.querySelector("#headrow .h")?.textContent === "Time from reference" &&
      want.every(([i, value]) => rows[i]?.firstChild.textContent === value);
  }, expected);
  const filtered = [[0, "-0.03 s"], [1, "+0.05 s"]];
  try {
    await page.addInitScript(([key, value]) => localStorage.setItem(key, JSON.stringify(value)), [STORAGE_KEY, prefs]);
    await page.goto(base);
    await page.click('[data-example="reassembly.pcap"]');
    await headerIs(page, names);
    const before = await widths();
    await page.press("#viewport", "Enter");
    for (let i = 0; i < 3; i++) await page.press("#viewport", "ArrowDown");
    await page.waitForSelector("#set-reference:enabled");
    await page.press("#set-reference", "Enter");
    await page.click("#hide-details");
    await offsets([[0, "-0.03 s"], [3, "0 s"], [4, "+0.01 s"], [8, "+0.05 s"]]);
    assert.deepEqual((await drawn(page))[3][1], ["0 s", "4", "1700000000.030000000"]);
    assert.deepEqual((await widths()).slice(1), before);
    await page.fill("#filter", "frame.number == 1 || frame.number == 9");
    await offsets(filtered);
    await alignClock(page, "1970-01-01T00:00:00.000000001Z");
    await page.waitForFunction(() => document.querySelector("#rows .r .c")?.textContent === "1969-12-31T23:59:59.970000001Z");
    assert.equal(await page.textContent("#headrow .h"), "Aligned UTC");
    const raw = [["1", "1700000000.000000000"], ["9", "1700000000.080000000"]];
    assert.equal(await download(page, "csv"), [csvLine(names), ...raw.map(csvLine)].join(""));
    assert.deepEqual(JSON.parse(await download(page, "json")),
      raw.map(([number, epoch]) => ({ "frame.number": number, [TIME_FIELD]: epoch })));

    await page.click("#view > summary");
    await page.click("#columns summary");
    await page.selectOption("#preset", "summary");
    await page.waitForFunction(() => document.querySelector("#grid.summary #rows .r .c:nth-child(2)")?.textContent === "1969-12-31T23:59:59.970000001Z");
    await page.press("#relative-clock", "Enter");
    await page.waitForFunction(() => document.querySelector("#grid.summary #rows .r .c:nth-child(2)")?.textContent === "-0.03 s");
    assert.equal(await page.textContent("#headrow .h:nth-child(2)"), "Δt");
    await page.selectOption("#preset", "all");
    await offsets(filtered);
    await page.selectOption("#preset", "custom");
    await headerIs(page, ["Signed time from frame 4", ...names]);
    await offsets(filtered);
    await page.click("#view > summary");
    await page.press("#reset-reference", "Enter");
    await headerIs(page, names);
    assert.deepEqual((await drawn(page)).map(row => row[1]), raw);
    assert.deepEqual(await widths(), before);
    assert.deepEqual(await page.evaluate(key => JSON.parse(localStorage.getItem(key)), STORAGE_KEY), prefs);

    // Start again without an absolute column. Cached relative text is not an epoch.
    await page.click("#view > summary");
    await selectTime(page, "r");
    await page.click("#view > summary");
    await page.click("#rows .r:first-child .c:first-child");
    await page.waitForSelector("#set-reference:enabled");
    await page.press("#set-reference", "Enter");
    await page.click("#hide-details");
    await offsets([[0, "0 s"], [1, "+0.08 s"]]);
    await page.click("#view > summary");
    await page.click(`#column-list .column[data-field="${TIME_FIELD}"] .del`);
    await headerIs(page, ["Signed time from frame 1", "frame.number"]);
    await offsets([[0, "0 s"], [1, "+0.08 s"]]);
    await page.click("#view > summary");
    await page.setViewportSize({ width: 390, height: 844 });
    assert.ok(await page.$eval("#headrow .h", h => h.getBoundingClientRect().right <= innerWidth));
    await page.press("#reset-reference", "Enter");
    await headerIs(page, ["frame.number"]);
    assert.deepEqual(errors, []);
  } finally {
    await page.close();
  }
}

async function checkTimeReference(browser, base) {
  const page = await browser.newPage({ viewport: { width: 1280, height: 800 } });
  const errors = [];
  page.on("pageerror", e => errors.push(String(e)));
  const times = expected => page.waitForFunction(want => {
    const cells = document.querySelectorAll("#grid.summary #rows .r .c:nth-child(2)");
    return want.every((t, i) => cells[i]?.textContent === t);
  }, expected);
  const anchor = async index => {
    await page.click(`#rows [data-row="${index}"] .c:first-child`);
    await page.waitForSelector("#set-reference:enabled");
    await page.press("#set-reference", "Enter");
    await page.click("#hide-details");
  };
  // The oracle checks these same CLI saves against TShark (tools/oracle/save.py).
  const cases = JSON.parse(readFileSync(join(root, "tools/oracle/time_reference.json"), "utf8"));
  const checkReferenceExport = async (name, total, displayedTimes) => {
    const { filter, epochs } = cases[name];
    await checkSave(page, {
      cli, file: join(root, "web/examples", name), tag: `reference ${name}`, total,
      formats: ["pcap", "pcapng"], filters: [filter],
    });
    await times(displayedTimes);
    assert.equal(await page.textContent("#displayed"), `${epochs.length} of ${total} displayed`);
    const rows = JSON.parse(await download(page, "json"));
    assert.deepEqual(rows.map(r => r[TIME_FIELD]), epochs);
  };
  try {
    await page.goto(base);
    await page.click('[data-example="nxdomain.pcap"]');
    await times(["0.000000", "0.012000"]);
    await page.press("#viewport", "Enter");
    for (let i = 0; i < 3; i++) await page.press("#viewport", "ArrowDown");
    await page.waitForSelector("#set-reference:enabled");
    await page.press("#set-reference", "Enter");
    await times(["-1.027 s", "-1.015 s", "-0.015 s", "0 s", "+1 s"]);
    assert.match(await page.textContent("#reference-label"), /frame 4 .*1700000001\.027000000/);
    await page.click("#hide-details");

    await page.click("#view > summary");
    await page.click("#columns summary");
    await page.selectOption("#preset", "all");
    await page.waitForSelector("#grid:not(.summary) #rows .r");
    await page.selectOption("#preset", "summary");
    await times(["-1.027 s"]);
    await page.click("#view > summary");

    await checkReferenceExport("nxdomain.pcap", 16, ["-1.027 s", "-1.015 s"]);
    await alignClock(page, "2026-01-01T00:00:00Z");
    await checkReferenceExport("nxdomain.pcap", 16, ["2025-12-31T23:59:58.973000000Z", "2025-12-31T23:59:58.985000000Z"]);
    await page.press("#reset-reference", "Enter");
    await times(["0.000000", "0.012000"]);
    await anchor(1);
    await times(["-0.012 s", "0 s"]);
    await alignClock(page, "1970-01-01T00:00:00Z");

    await openCapture(page, join(root, "web/examples/retransmission.pcap"));
    await times(["0.000000", "0.020000"]);
    assert.ok(await page.isHidden("#time-reference"));
    await page.setViewportSize({ width: 390, height: 844 });
    await page.waitForSelector("#grid.two-line");
    await anchor(5);
    await times(["-0.0565 s", "-0.0365 s", "-0.0165 s", "-0.0155 s", "-0.0005 s", "0 s", "+0.0005 s"]);
    assert.ok(await page.$eval("#time-reference", e => e.scrollWidth <= e.clientWidth));
    assert.ok(await page.$eval("#viewport", e => e.scrollWidth <= e.clientWidth));
    await page.click("#reset-reference");
    await times(["0.000000", "0.020000"]);

    // Keep packets on both sides of frame 6 while the reference itself is filtered out.
    await page.setViewportSize({ width: 1280, height: 800 });
    await page.waitForSelector("#grid:not(.two-line)");
    await anchor(5);
    await times(["-0.0565 s"]);
    await checkReferenceExport("retransmission.pcap", 23, ["-0.0565 s", "+0.0243 s", "+0.3168 s"]);
    assert.deepEqual(errors, []);
  } finally {
    await page.close();
  }
}

/** The times count from the first frame that has one: a pcapng Simple Packet Block has none (#1300). */
async function checkUntimed(browser, base) {
  const block = (type, ...words) => {
    const size = 4 * words.length + 12;
    const out = Buffer.alloc(size);
    [type, size, ...words, size].forEach((word, i) => out.writeUInt32LE(word, 4 * i));
    return out;
  };
  const simple = block(3, 1, 0);
  const at = us => block(6, 0, Math.floor(us / 2 ** 32), us % 2 ** 32, 1, 1, 0);
  const buffer = Buffer.concat([block(0x0a0d0d0a, 0x1a2b3c4d, 1, 0xffffffff, 0xffffffff), block(1, 1, 0),
    simple, at(1700000000250000), at(1700000001500000), simple]);
  const page = await browser.newPage();
  try {
    await page.goto(base);
    await page.setInputFiles("#file", { name: "untimed.pcapng", mimeType: "application/octet-stream", buffer });
    const time = "#grid.summary #rows .r .c:nth-child(2)";
    // (the rows are there before their text)
    await page.waitForFunction(selector => {
      const cells = [...document.querySelectorAll(selector)];
      return cells.length === 4 && cells.every(c => c.textContent);
    }, time);
    assert.deepEqual(await page.$$eval(time, cells => cells.map(c => c.textContent)), ["—", "0.000000", "1.250000", "—"]);
    await page.fill("#filter", "frame.time_epoch");
    await page.waitForFunction(() => document.querySelector("#displayed").textContent === "2 of 4 displayed");
  } finally {
    await page.close();
  }
}

/** Fresh profile: the summary is a projection of the table, not a new export schema. */
export async function checkSummary(browser, base) {
  const origin = epochNs("1700000000.000000001");
  // In frame order, time can go backwards or repeat.
  const epochs = ["1700000780.000000001", "1700000000.000000000", "1700000000.000000001",
    "1700000000.000000002", "", "invalid"];
  assert.deepEqual(epochs.map(t => referenceTime(t, origin)),
    ["+13 min", "-0.000000001 s", "0 s", "+0.000000001 s", "—", "—"]);
  const zero = "0.000000000";
  const project = timed => summary(Object.assign([zero], { timed }), { [TIME_FIELD]: 0 }, zero, 6,
    { reference: { ns: epochNs(zero) } })[1];
  assert.equal(project(true), "0 s");
  assert.equal(project(false), "—");
  for (const invalid of ["2026-02-29T12:00:00Z", "2026-01-01T24:00:00Z", "2026-01-01T00:00:00.1234567890Z",
    "2026-01-01T00:00:00", "2026-01-01T00:00:00+03:00", "08:00:00"]) assert.equal(parseUtc(invalid), null);
  assert.equal(parseUtc("1970-01-01T00:00:00Z"), 0n);
  assert.equal(formatUtc(parseUtc("2000-02-29T00:00:00.1Z")), "2000-02-29T00:00:00.100000000Z");
  assert.equal(referenceTime("", origin, 0n), "—");
  assert.equal(referenceTime(zero, 0n, -1n), "1969-12-31T23:59:59.999999999Z");
  await checkClockAlignment(browser, base);
  await checkUntimed(browser, base);
  await checkTimeReference(browser, base);
  await checkLayoutReference(browser, base);
  const page = await browser.newPage({ viewport: { width: 1280, height: 720 } });
  const errors = [];
  page.on("pageerror", e => errors.push(String(e)));
  try {
    await page.goto(base);
    await page.click("#first-example");
    await page.waitForSelector("#grid.summary .HTTP");
    const row = page.locator("#rows .HTTP").first();
    const request = ["4", "0.030000", "10.0.0.5", "93.184.216.34", "HTTP", "119", "GET /index.html"];
    assert.deepEqual(await row.locator(".c").allTextContents(), request);
    assert.match(await row.locator(".c").nth(5).getAttribute("title"), /Wire: 119 bytes, captured: 119/);
    assert.ok(await page.$eval("#viewport", e => e.scrollWidth <= e.clientWidth));
    await page.fill("#filter", 'http.request.method == "GET"');
    await page.waitForFunction(() => document.querySelector("#displayed").textContent === "1 of 5 displayed");
    assert.deepEqual(await row.locator(".c").allTextContents(), request);
    const tableRows = table(join(root, "web/examples/small.pcap"));
    const obj = Object.fromEntries(tableRows[0].map((name, i) => [name, tableRows[4][i]]));
    assert.deepEqual(JSON.parse(await download(page, "json")), [obj]);
    assert.equal(await download(page, "csv"), csvLine(tableRows[0]) + csvLine(tableRows[4]));
    await page.click("#close");
    await page.click('[data-example="varied.pcap"]');
    await page.waitForSelector("#grid.summary .TCP");
    assert.ok(await page.$eval("#viewport", e => e.clientHeight >= 15 * 20));
    await page.$eval("#viewport", e => { e.scrollTop = 2000; });
    // Scrolling renders placeholders before the worker supplies the new window.
    await page.waitForFunction(() => document.querySelector('#rows [data-row="104"] .c')?.textContent === "105");
    await page.click('#rows [data-row="104"] .c:first-child');
    await page.waitForSelector('#rows .selected[data-row="104"]');
    const position = () => page.$eval("#viewport", e => [e.scrollTop, document.querySelector(".r.selected")?.dataset.row]);
    const before = await position();
    assert.equal(before[1], "104");
    await page.click("#view > summary");
    await page.click("#columns summary");
    assert.deepEqual(await position(), before);
    await page.selectOption("#preset", "custom");
    await headerIs(page, COMPACT);
    await selectTime(page, "ud");
    for (const view of ["summary", "all", "custom"]) {
      await page.selectOption("#preset", view);
      await page.waitForFunction(v => document.querySelector("#columns-count").textContent === v, view === "custom" ? String(COMPACT.length) : view);
    }
    await headerIs(page, COMPACT);
    assert.equal(await page.inputValue("#time-format"), "ud");
    assert.deepEqual(errors, []);
    console.log("[summary] HTTP exchange, time origin, raw exports, visible rows, selection and saved columns ok");
  } finally {
    await page.close();
  }
}
