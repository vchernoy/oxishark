// Page color scheme check (owner feedback on #325): the page must be consistent in each scheme.
//  - light: the canvas is light and the legend chips, colored rows and tabs are pastel (light fill, dark text);
//  - dark: the canvas is dark and those are dark fills with light text;
//  - never a dark fill on a light canvas or a light fill on a dark one (the dark palette used to apply on a
//    light page because the page declared no color-scheme and no canvas color of its own).
// Shared by the Chromium and WebKit runs, on desktop and on a 390 px phone viewport.
import assert from "node:assert/strict";

// The light palette is the one the page always had (macOS and desktop light mode): it must not change.
const hex = (h) => `rgb(${[1, 3, 5].map((i) => parseInt(h.slice(i, i + 2), 16)).join(", ")})`;
const LIGHT = Object.fromEntries(Object.entries({
  DNS: "#e4deff", HTTP: "#d3f3d5", TCP: "#d7ecff", UDP: "#cef4f0", ARP: "#ffedbf", ICMP: "#ffdfc7", Warning: "#ffcdd6",
  u0: "#fff3a3", u1: "#ffd8a8", u2: "#ffc2c2", u3: "#ffcfe8", u4: "#e0d0ff", u5: "#c4dcff", u6: "#b8f0f4", u7: "#c6f0c2", u8: "#e2f3a8", u9: "#dcdfe4",
}).map(([k, v]) => [k, hex(v)]));
const LIGHT_TEXT = "rgb(34, 34, 34)";

/** Measures, in the current scheme, the canvas and every chip, row and enabled tab. */
function measure() {
  const rgb = (c) => c.match(/[\d.]+/g).map(Number);
  const lum = (c) => rgb(c).slice(0, 3).reduce((sum, n, i) => {
    const v = n / 255;
    return sum + [0.2126, 0.7152, 0.0722][i] * (v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4);
  }, 0);
  const item = (kind) => (el) => {
    const { color, backgroundColor } = getComputedStyle(el);
    const alpha = rgb(backgroundColor)[3] ?? 1;
    // A row without a fill of its own shows the page canvas.
    const fill = alpha === 0 ? lum(getComputedStyle(document.body).backgroundColor) : lum(backgroundColor);
    return { kind, text: el.textContent.trim().slice(0, 16) || el.className, alpha, fill, ink: lum(color), cls: el.className, bg: backgroundColor, fg: color, selected: el.getAttribute("aria-selected") === "true" };
  };
  const canvas = getComputedStyle(document.body).backgroundColor;
  return {
    scheme: matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light",
    canvas: { alpha: rgb(canvas)[3] ?? 1, lum: lum(canvas), ink: lum(getComputedStyle(document.body).color) },
    items: [
      ...[...document.querySelectorAll("#legend .chip")].map(item("chip")),
      ...[...document.querySelectorAll("#rows .r")].map(item("row")),
      ...[...document.querySelectorAll("#tabs [role=tab]")].filter((t) => !t.disabled).map(item("tab")),
    ],
  };
}

/** No button on screen has the browser's own look, and buttons and hints are readable in both schemes (#1421). */
export async function checkButtons(page, tag) {
  try {
    for (const colorScheme of ["light", "dark"]) {
      await page.emulateMedia({ colorScheme });
      await page.waitForFunction(want => getComputedStyle(document.documentElement).colorScheme === want, colorScheme);
      const bad = await page.evaluate(() => {
        const lum = (c) => c.match(/[\d.]+/g).slice(0, 3).map(Number).reduce((sum, n, i) => {
          const v = n / 255;
          return sum + [0.2126, 0.7152, 0.0722][i] * (v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4);
        }, 0);
        const ground = (n) => { // the first fill behind the text
          for (; n; n = n.parentElement) {
            const c = getComputedStyle(n).backgroundColor;
            if (!/, 0\)$|transparent/.test(c)) return c;
          }
          return "rgb(255, 255, 255)";
        };
        return [...document.querySelectorAll("button, #stats .hint")].filter((b) => b.getClientRects().length && !b.closest("th")).flatMap((b) => {
          const { borderTopStyle, color } = getComputedStyle(b);
          const name = (b.id || b.className) + ": " + b.textContent.trim().slice(0, 30);
          if (borderTopStyle === "outset") return [name + ": the browser's own border"];
          const [a, z] = [lum(color), lum(ground(b))];
          const ratio = (Math.max(a, z) + 0.05) / (Math.min(a, z) + 0.05);
          return !b.disabled && ratio < 4.5 ? [`${name}: contrast ${ratio.toFixed(1)}`] : [];
        });
      });
      assert.deepEqual(bad, [], `[${tag}] ${colorScheme}: buttons`);
    }
  } finally {
    await page.emulateMedia({ colorScheme: null });
  }
}

export async function checkScheme(page, tag) {
  const scheme0 = await page.evaluate(() => matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
  const seen = {};
  try {
    for (const colorScheme of ["light", "dark"]) {
      await page.emulateMedia({ colorScheme });
      await page.waitForFunction(want => getComputedStyle(document.documentElement).colorScheme === want, colorScheme);
      const m = await page.evaluate(measure);
      assert.equal(m.scheme, colorScheme);
      const at = `[${tag}] ${colorScheme}`;
      assert.equal(m.canvas.alpha, 1, `${at}: the page has no explicit background`);
      const light = colorScheme === "light";
      if (light) assert.ok(m.canvas.lum > 0.8 && m.canvas.ink < 0.1, `${at}: page ${m.canvas.lum.toFixed(2)} / text ${m.canvas.ink.toFixed(2)}`);
      else assert.ok(m.canvas.lum < 0.05 && m.canvas.ink > 0.8, `${at}: page ${m.canvas.lum.toFixed(2)} / text ${m.canvas.ink.toFixed(2)}`);
      for (const kind of ["chip", "row", "tab"]) assert.ok(m.items.some((i) => i.kind === kind), `${at}: no ${kind} measured`);
      assert.ok(m.items.some((i) => i.kind === "row" && /\b(TCP|HTTP|DNS|UDP|ARP|ICMP|Warning|u\d)\b/.test(i.cls)), `${at}: no colored row measured`);
      for (const i of m.items) {
        const ratio = (Math.max(i.fill, i.ink) + 0.05) / (Math.min(i.fill, i.ink) + 0.05);
        assert.ok(ratio >= 4.5, at + " " + i.kind + " contrast " + ratio);
        assert.ok(i.alpha === 1 || (i.alpha === 0 && i.kind === "row"), `${at}: ${i.kind} "${i.text}" has a translucent fill`);
        if (light) {
          assert.equal(i.fg, LIGHT_TEXT, `${at}: ${i.kind} "${i.text}" text color changed`);
          if (i.kind === "tab") assert.equal(i.bg, i.selected ? "rgb(255, 255, 255)" : "rgb(243, 244, 246)", `${at}: tab "${i.text}" fill changed`);
          const name = i.cls.split(/\s+/).find((c) => c in LIGHT);
          if (i.kind !== "tab" && name) assert.equal(i.bg, LIGHT[name], `${at}: ${i.kind} ${name} fill changed`);
          // Pastel: a light fill with dark text, never darker than the page by much.
          const ok = i.fill >= 0.55 && i.ink <= 0.15;
          assert.ok(ok, `${at}: ${i.kind} "${i.text}" is not pastel (fill luminance ${i.fill.toFixed(2)}, text ${i.ink.toFixed(2)}) on a light page`);
        } else {
          const ok = i.fill <= 0.15 && i.ink >= 0.7;
          assert.ok(ok, `${at}: ${i.kind} "${i.text}" is not a dark fill with light text (fill ${i.fill.toFixed(2)}, text ${i.ink.toFixed(2)}) on a dark page`);
        }
      }
      // An explicit preference overrides the OS without changing any packet data.
      const opposite = light ? "dark" : "light";
      await page.emulateMedia({ colorScheme: opposite });
      await page.waitForFunction(want => getComputedStyle(document.documentElement).colorScheme === want, opposite);
      await page.click("#guide > summary");
      await page.selectOption("#theme", colorScheme);
      const explicit = await page.evaluate(measure);
      assert.equal(explicit.scheme, opposite);
      assert.deepEqual(explicit.canvas, m.canvas);
      assert.deepEqual(explicit.items, m.items);
      await page.selectOption("#theme", "system");
      await page.click("#guide > summary");
      seen[colorScheme] = `${m.items.length} items, ${m.items.filter((i) => i.kind === "row").length} rows`;
    }
  } finally {
    await page.emulateMedia({ colorScheme: scheme0 });
  }
  console.log(`[${tag}] scheme: pastel chips/rows/tabs on a light page, dark ones on a dark page (${seen.light}; ${seen.dark})`);
}
