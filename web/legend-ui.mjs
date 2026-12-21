// The clickable legend above the table (issue #231): one button per row color. Tapping a chip
// puts its filter into the filter box (see legend.mjs for the exact filters and how several chips
// compose with `||`); the filter box stays the single source of truth, so typing by hand works and
// the chips follow what is typed. Counts come from the worker (whole capture, not the current filter).
import { CHIPS, countText, isActive, toggle } from "./legend.mjs";

/**
 * Builds the chips inside `legend`. `input` is the filter box; `apply(text)` sets the filter text
 * and applies it like typing does. Returns {setCounts(list | null), setEnabled(bool), refresh()}.
 */
export function setupLegend(legend, input, apply) {
  legend.replaceChildren();
  const buttons = CHIPS.map((chip) => {
    const b = document.createElement("button");
    b.type = "button";
    b.className = `chip ${chip.name}`;
    b.dataset.chip = chip.name;
    b.dataset.filter = chip.filter;
    b.title = `${chip.title}. Tap to filter by it; tap again to remove it from the filter. Filter: ${chip.filter}`;
    b.setAttribute("aria-pressed", "false");
    const label = Object.assign(document.createElement("span"), { className: "label", textContent: chip.label });
    const n = Object.assign(document.createElement("span"), { className: "n" });
    b.append(label, n);
    b.addEventListener("click", () => apply(toggle(input.value, chip.filter)));
    legend.append(b, " ");
    return b;
  });
  const refresh = () => {
    for (const b of buttons) b.setAttribute("aria-pressed", String(isActive(input.value, b.dataset.filter)));
  };
  input.addEventListener("input", refresh);
  return {
    refresh,
    setEnabled(on) { for (const b of buttons) b.disabled = !on; },
    /** `counts[i]` is the count of chip i or null/undefined (not known yet); null clears all. */
    setCounts(counts) {
      buttons.forEach((b, i) => {
        const c = counts?.[i];
        const n = b.querySelector(".n");
        n.textContent = typeof c === "number" ? countText(c) : "";
        b.dataset.count = typeof c === "number" ? String(c) : "";
      });
    },
  };
}
