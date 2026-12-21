// User coloring rules (issue #233): the data model, shared by the page and the browser checks in
// tools/wasm. A rule is {name, filter, color, on}: a display filter and a palette index. The first
// enabled rule that a frame passes colors its row, ahead of the built-in protocol colors and the
// Warning color; a rule never hides a row. The rules live only in this browser (localStorage).

/** The most rules the page keeps: each one costs a filter evaluation per row drawn and a count pass. */
export const MAX_RULES = 20;

/** The palette (index = the CSS class `u<index>` in style.css, light and dark variants). */
export const PALETTE = ["Yellow", "Orange", "Red", "Pink", "Purple", "Blue", "Cyan", "Green", "Lime", "Gray"];

/** The localStorage key of the saved rules. */
export const STORAGE_KEY = "oxishark.rules";

/** The longest rule name and filter text kept. */
export const MAX_NAME = 60;
export const MAX_FILTER = 2000;

/** The legend chip filter of a rule: parenthesized so `||` composes it with other chips (as legend.mjs does). */
export const ruleFilter = (rule) => `(${rule.filter.trim()})`;

/** A default name for a rule made from filter text. */
export const defaultName = (filter) => {
  const t = filter.trim().replace(/\s+/g, " ");
  return t.length > 30 ? `${t.slice(0, 29)}…` : t;
};

/** The palette index to propose next: the first color no rule uses yet, else cycling. */
export function nextColor(rules) {
  const used = new Set(rules.map((r) => r.color));
  const free = PALETTE.findIndex((_, i) => !used.has(i));
  return free >= 0 ? free : rules.length % PALETTE.length;
}

/** Cleans a value read from storage (or imported): only well-formed rules survive, at most MAX_RULES. */
export function sanitize(value) {
  const list = Array.isArray(value?.rules) ? value.rules : [];
  const out = [];
  for (const r of list) {
    if (out.length >= MAX_RULES) break;
    if (!r || typeof r.filter !== "string" || !r.filter.trim() || r.filter.length > MAX_FILTER) continue;
    if (/[\r\n]/.test(r.filter)) continue;
    const color = Number.isInteger(r.color) && r.color >= 0 && r.color < PALETTE.length ? r.color : 0;
    out.push({
      name: String(typeof r.name === "string" ? r.name : "").slice(0, MAX_NAME) || defaultName(r.filter),
      filter: r.filter.trim(),
      color,
      on: r.on !== false,
    });
  }
  return out;
}

/** Reads the saved rules ([] when none or storage is unavailable). */
export function load(storage) {
  try {
    return sanitize(JSON.parse(storage.getItem(STORAGE_KEY) ?? "null"));
  } catch {
    return [];
  }
}

/** Saves the rules; false when the browser refuses (the rules then last until the page is closed). */
export function save(storage, rules) {
  try {
    if (rules.length) storage.setItem(STORAGE_KEY, JSON.stringify({ v: 1, rules }));
    else storage.removeItem(STORAGE_KEY);
    return true;
  } catch {
    return false;
  }
}

/** The worker's message for a rule list: one filter per line, and which are on. */
export const toWorker = (rules) => ({ text: rules.map((r) => r.filter.trim()).join("\n"), enabled: Uint8Array.from(rules, (r) => (r.on ? 1 : 0)) });
