// Checks of the clickable row-color legend (issue #231), shared by the Chromium and WebKit runs.
//  - chipFiltersMatchColors: for a capture, the rows `oxishark -Y '<chip filter>'` selects are exactly
//    the rows whose color class (`classify` of web/legend.mjs applied to `oxishark table`) is the chip's;
//  - checkLegend: in the page, tapping a chip shows those rows, a second tap clears, chips compose with
//    `||`, follow typed text, and the counts equal the CLI's.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const root = resolve(fileURLToPath(import.meta.url), "../../..");
const { CHIPS, WARNING, classify, isActive, operands, toggle } = await import(pathToFileURL(join(root, "web/legend.mjs")).href);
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

/** Frame numbers by color class, from the table cells. */
export function colorSets(file) {
  const [head, ...rows] = table(file);
  const field = Object.fromEntries(head.map((n, i) => [n, i]));
  const sets = Object.fromEntries(CHIPS.map((c) => [c.name, []]));
  for (const cells of rows) {
    const { color } = classify(cells, field);
    if (color) sets[color].push(cells[field["frame.number"]]);
  }
  return sets;
}

/** Every chip filter selects exactly the rows of its color (the CLI, so also what the page computes). */
export function chipFiltersMatchColors(file) {
  const sets = colorSets(file);
  for (const chip of CHIPS) {
    const got = matches(file, chip.filter);
    assert.ok(got, `the CLI rejects the filter of chip ${chip.name}: ${chip.filter}`);
    assert.deepEqual(got, sets[chip.name], `${file}: chip ${chip.name} filter differs from the ${chip.name} rows`);
  }
  return Object.fromEntries(Object.entries(sets).map(([k, v]) => [k, v.length]));
}

/** The pure helpers: splitting at top-level `||`, toggling, activity. */
export function checkComposition() {
  const [dns, arp] = [CHIPS[0].filter, CHIPS[4].filter];
  assert.equal(CHIPS[0].name, "DNS");
  assert.equal(CHIPS[4].name, "ARP");
  assert.equal(toggle("", dns), dns);
  assert.equal(toggle(dns, dns), "");
  assert.equal(toggle(dns, arp), `${dns} || ${arp}`);
  assert.equal(toggle(`${dns} || ${arp}`, dns), arp);
  assert.equal(toggle(`tcp || ${arp}`, arp), "tcp");
  assert.equal(toggle("udp", arp), `udp || ${arp}`);
  assert.ok(isActive(`udp || ${arp}`, arp) && !isActive("udp", arp) && !isActive(`${arp} && udp`, arp));
  assert.deepEqual(operands('a == "x || y" || b in {1, 2}').map((o) => o.text), ['a == "x || y"', "b in {1, 2}"]);
  assert.deepEqual(operands("(a || b) || c").map((o) => o.text), ["(a || b)", "c"]);
  assert.deepEqual(operands("  "), []);
  assert.ok(CHIPS.at(-1).filter === `(${WARNING})`);
}

const countOf = (page, name) => page.$eval(`#legend [data-chip="${name}"]`, (b) => b.dataset.count);
const pressed = (page) => page.$$eval("#legend .chip", (bs) => bs.filter((b) => b.getAttribute("aria-pressed") === "true").map((b) => b.dataset.chip));

/** Waits until the table shows `want` frames and the scan is done (or no filter). */
async function shows(page, want, text) {
  await page.waitForFunction(([w, blank]) => {
    const t = document.getElementById("range").textContent;
    const n = t.includes(" of ") ? Number(t.split(" of ")[1]) : 0;
    return n === w && (blank || /done:/.test(document.getElementById("progress").textContent));
  }, [want, text === ""], { timeout: 30000 });
}

/** First rows drawn: frame numbers and color classes. */
const drawn = async (page) => {
  await page.waitForFunction(() => [...document.querySelectorAll("#rows .r")].every((r) => r.firstChild.textContent !== ""), null, { timeout: 10000 });
  return page.$$eval("#rows .r", (rs) => rs.map((r) => ({ n: r.children[0].textContent, cls: [...r.classList] })));
};

/**
 * Readable text (WCAG AA, 4.5:1) on the legend chips and the statistics tabs in both color schemes.
 * Disabled controls are exempt (WCAG 1.4.3), so only enabled tabs are measured. The legend swatches
 * must also stay small: the touch target comes from an invisible hit area, not from a bigger swatch.
 */
export async function checkContrast(page, tag) {
  const scheme0 = await page.evaluate(() => matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
  try {
    for (const colorScheme of ["light", "dark"]) {
      await page.emulateMedia({ colorScheme });
      await page.waitForFunction(want => getComputedStyle(document.documentElement).colorScheme === want, colorScheme);
      const items = await page.evaluate(() => {
        const lum = (rgb) => rgb.match(/[\d.]+/g).slice(0, 3).reduce((sum, n, i) => {
          const v = Number(n) / 255;
          return sum + [0.2126, 0.7152, 0.0722][i] * (v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4);
        }, 0);
        const measure = (kind) => (el) => {
          const { color, backgroundColor } = getComputedStyle(el);
          if (backgroundColor.endsWith(", 0)") || backgroundColor === "transparent") throw Error(`${kind} ${el.textContent}: translucent background`);
          const [a, b] = [lum(color), lum(backgroundColor)];
          return { kind, text: el.textContent.trim().slice(0, 20), color, backgroundColor, ratio: (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05), height: el.getBoundingClientRect().height };
        };
        return [
          ...[...document.querySelectorAll("#legend .chip")].map(measure("legend")),
          ...[...document.querySelectorAll("#tabs [role=tab]")].filter((t) => !t.disabled).map(measure("tab")),
        ];
      });
      const legend = items.filter((i) => i.kind === "legend"), tabs = items.filter((i) => i.kind === "tab");
      assert.equal(legend.length, 7, `[${tag}] ${colorScheme}: legend chips`);
      assert.ok(tabs.length >= 1, `[${tag}] ${colorScheme}: no enabled tab to measure`);
      for (const i of items) {
        assert.ok(i.ratio >= 4.5, `[${tag}] ${colorScheme}: ${i.kind} "${i.text}" contrast ${i.ratio.toFixed(2)} (${i.color} on ${i.backgroundColor})`);
      }
      for (const i of legend) assert.ok(i.height <= 24, `[${tag}] legend swatch "${i.text}" is ${i.height}px high, it must stay small`);
    }
  } finally {
    await page.emulateMedia({ colorScheme: scheme0 });
  }
  console.log(`[${tag}] contrast: legend labels and tab labels >= 4.5:1 in light and dark`);
}

export async function checkLegend(page, file, tag) {
  const sets = colorSets(file);
  const frames = table(file).length - 1;
  // Counts: whole capture, from the worker, equal to the CLI.
  await page.waitForFunction(() => [...document.querySelectorAll("#legend .chip")].every((b) => b.dataset.count !== ""), null, { timeout: 30000 });
  for (const chip of CHIPS) {
    assert.equal(await countOf(page, chip.name), String(sets[chip.name].length), `[${tag}] count of ${chip.name}`);
    const shown = await page.$eval(`#legend [data-chip="${chip.name}"] .n`, (n) => n.textContent);
    assert.equal(shown, sets[chip.name].length.toLocaleString("en-US"));
  }
  assert.deepEqual(await pressed(page), []);
  // Tap: the rows of that color, nothing else; a second tap clears the filter.
  for (const chip of CHIPS) {
    const want = sets[chip.name];
    await page.click(`#legend [data-chip="${chip.name}"]`);
    await shows(page, want.length, chip.filter);
    assert.equal(await page.inputValue("#filter"), chip.filter);
    assert.deepEqual(await pressed(page), [chip.name]);
    const rows = await drawn(page);
    assert.deepEqual(rows.map((r) => r.n), want.slice(0, rows.length), `[${tag}] chip ${chip.name}: rows`);
    for (const r of rows) assert.ok(r.cls.includes(chip.name), `[${tag}] chip ${chip.name}: row ${r.n} has ${r.cls}`);
    await page.click(`#legend [data-chip="${chip.name}"]`);
    await shows(page, frames, "");
    assert.equal(await page.inputValue("#filter"), "");
    assert.deepEqual(await pressed(page), []);
  }
  // Counts do not follow the table's filter.
  await page.fill("#filter", "frame.number == 1");
  await shows(page, 1, "x");
  for (const chip of CHIPS) assert.equal(await countOf(page, chip.name), String(sets[chip.name].length));
  await page.fill("#filter", "");
  await shows(page, frames, "");
  // Several chips: added with ||, each removable on its own.
  const [a, b] = CHIPS.filter((c) => sets[c.name].length).slice(0, 2);
  if (b) {
    await page.click(`#legend [data-chip="${a.name}"]`);
    await page.click(`#legend [data-chip="${b.name}"]`);
    const union = [...new Set([...sets[a.name], ...sets[b.name]])].sort((x, y) => x - y);
    await shows(page, union.length, a.filter);
    assert.equal(await page.inputValue("#filter"), `${a.filter} || ${b.filter}`);
    assert.deepEqual((await pressed(page)).sort(), [a.name, b.name].sort());
    const rows = await drawn(page);
    assert.deepEqual(rows.map((r) => r.n), union.slice(0, rows.length).map(String));
    await page.click(`#legend [data-chip="${a.name}"]`);
    await shows(page, sets[b.name].length, b.filter);
    assert.equal(await page.inputValue("#filter"), b.filter);
    assert.deepEqual(await pressed(page), [b.name]);
    await page.click(`#legend [data-chip="${b.name}"]`);
    await shows(page, frames, "");
  }
  // Typing by hand: a chip is pressed only when its filter is exactly one operand.
  await page.fill("#filter", "tcp");
  await shows(page, matches(file, "tcp").length, "tcp");
  assert.deepEqual(await pressed(page), []);
  const last = CHIPS[2];
  await page.fill("#filter", `tcp || ${last.filter}`);
  await shows(page, new Set([...matches(file, "tcp"), ...sets[last.name]]).size, "x");
  assert.deepEqual(await pressed(page), [last.name]);
  await page.fill("#filter", "");
  await shows(page, frames, "");
  console.log(`[${tag}] legend: ${CHIPS.map((c) => `${c.name} ${sets[c.name].length}`).join(", ")}; tap, untap, ||, typed text and counts as the CLI`);
}
