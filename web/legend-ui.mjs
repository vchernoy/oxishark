// The clickable legend above the table (issue #231): one button per row color. Tapping a chip
// puts its filter into the filter box (see legend.mjs for the exact filters and how several chips
// compose with `||`); the filter box stays the single source of truth, so typing by hand works and
// the chips follow what is typed. Counts come from the worker (whole capture, not the current filter).
// The user's coloring rules (issue #233, rules.mjs) add chips after the built-in ones: the same
// buttons, filtered by the rule's expression and colored with its palette color.
import { CHIPS, countText, isActive, toggle } from "./legend.mjs";
import { ruleFilter } from "./rules.mjs";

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
  // The chips of the user's rules live in one span so they can be replaced as a whole.
  const userBox = Object.assign(document.createElement("span"), { className: "user" });
  legend.append(userBox);
  let enabled = false;
  const userButtons = () => [...userBox.querySelectorAll("button")];
  const refresh = () => {
    for (const b of [...buttons, ...userButtons()]) b.setAttribute("aria-pressed", String(isActive(input.value, b.dataset.filter)));
  };
  input.addEventListener("input", refresh);
  const showCount = (b, c) => {
    b.querySelector(".n").textContent = typeof c === "number" ? countText(c) : "";
    b.dataset.count = typeof c === "number" ? String(c) : "";
  };
  return {
    refresh,
    setEnabled(on) {
      enabled = on;
      for (const b of [...buttons, ...userButtons()]) b.disabled = !on;
    },
    /** `counts[i]` is the count of chip i or null/undefined (not known yet); null clears all. */
    setCounts(counts) {
      buttons.forEach((b, i) => showCount(b, counts?.[i]));
    },
    /**
     * Shows a chip for each of `rules` ([{index, name, filter, color}]: `index` is the position in the
     * rule list, `filter` the rule's expression). Counts are not known until `setRuleCounts`.
     */
    setRules(rules) {
      userBox.replaceChildren();
      for (const rule of rules) {
        const filter = ruleFilter(rule);
        const b = document.createElement("button");
        b.type = "button";
        b.className = `chip rule u${rule.color}`;
        b.dataset.chip = `rule:${rule.index}`;
        b.dataset.rule = String(rule.index);
        b.dataset.filter = filter;
        b.title = `Your coloring rule "${rule.name}". Tap to filter by it; tap again to remove it from the filter. Filter: ${filter}`;
        b.setAttribute("aria-pressed", "false");
        b.disabled = !enabled;
        const label = Object.assign(document.createElement("span"), { className: "label", textContent: rule.name });
        const n = Object.assign(document.createElement("span"), { className: "n" });
        b.append(label, n);
        b.addEventListener("click", () => apply(toggle(input.value, filter)));
        userBox.append(b, " ");
      }
      refresh();
    },
    /** `counts[k]` is the number of frames matching rule k (null while it is counted); null clears all. */
    setRuleCounts(counts) {
      for (const b of userButtons()) showCount(b, counts?.[Number(b.dataset.rule)]);
    },
  };
}
