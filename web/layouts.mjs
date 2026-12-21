// Named snapshots are independent of the last-used columns and of stored captures.
import { sanitize } from "./columns.mjs";

const KEY = "oxishark.layouts.v1";
const phone = matchMedia("(max-width: 740px)");

export function setupLayouts({ $, storage, columnsUi, sizes, resizeInspector, applyWidths, density }) {
  const layouts = new Map();
  const list = $("layout-list");
  const name = $("layout-name");
  const rows = $("density");
  const status = $("layout-status");
  const fields = $("field-pane");
  const bytes = $("bytes");

  function clean(raw) {
    return {
      ...sanitize(raw),
      summary: raw?.summary === true,
      widths: Array.isArray(raw?.widths) ? raw.widths.filter(pair => Array.isArray(pair)
        && pair.length === 2 && typeof pair[0] === "string" && pair[0].length <= 100
        && Number.isFinite(pair[1]) && pair[1] >= 40 && pair[1] <= 10000) : [],
      height: raw?.height === 30 ? 30 : 20,
      split: Number.isFinite(raw?.split) ? raw.split : 52,
      fields: raw?.fields !== false,
      bytes: raw?.bytes !== false,
    };
  }

  try {
    const data = JSON.parse(storage.getItem(KEY) ?? "[]");
    if (Array.isArray(data)) for (const entry of data) {
      if (typeof entry?.name === "string" && entry.name.trim() && entry.name.length <= 50)
        layouts.set(entry.name, clean(entry));
    }
  } catch { /* use in-memory layouts */ }

  function render() {
    list.replaceChildren(...Array.from(layouts.keys(), key => new Option(key, key)));
    if (!layouts.size) list.add(new Option("No saved layouts", ""));
  }
  render();

  function save(message) {
    render();
    try {
      if (!layouts.size) storage.removeItem(KEY);
      else storage.setItem(KEY, JSON.stringify(Array.from(layouts, ([name, value]) => ({ name, ...value }))));
      status.textContent = message;
    } catch {
      status.textContent = message + " Only in this tab. Browser storage is unavailable.";
    }
  }

  rows.addEventListener("change", () => density(Number(rows.value)));
  $("layout-save").addEventListener("click", () => {
    const key = name.value.trim();
    if (!key || layouts.has(key)) {
      status.textContent = key ? "Choose an unused layout name." : "Enter a layout name.";
      name.focus();
      return;
    }
    layouts.set(key, clean({
      ...columnsUi.prefs(), summary: columnsUi.summary(), widths: sizes(),
      height: Number(rows.value), split: Number($("split").getAttribute("aria-valuenow")),
      fields: fields.open, bytes: bytes.open,
    }));
    save("Saved " + key + ".");
    list.value = key;
    name.value = "";
  });

  async function restore(layout) {
    const err = await columnsUi.restore(layout);
    if (err) {
      status.textContent = err;
      return;
    }
    applyWidths(layout.widths);
    rows.value = String(layout.height);
    density(layout.height);
    resizeInspector(layout.split);
    fields.open = layout.fields || !layout.bytes;
    bytes.open = layout.bytes && !(phone.matches && fields.open);
    status.textContent = "Layout applied.";
  }

  $("layout-load").addEventListener("click", () => {
    const layout = layouts.get(list.value);
    if (layout) restore(layout);
    else status.textContent = "Save a layout first.";
  });
  $("layout-reset").addEventListener("click", () => restore(clean({ summary: true })));
  $("layout-delete").addEventListener("click", () => {
    if (layouts.delete(list.value)) save("Layout deleted.");
  });
}
