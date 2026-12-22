// Problems tab: an expert-info style summary. The worker counts, in one pass, the frames each group's
// display filter matches among those that pass the page's filter (crates/oxishark-wasm/src/session/
// problems.rs); this module draws the groups found, most severe first, and a click on a group puts
// its filter (with the page's, when there is one) in the filter box. Nothing runs at import time.

/** Expert levels as tshark names them, with the badge tone of the page (style.css `.state`). */
export const SEVERITIES = { Error: "bad", Warning: "warn", Note: "info" };

/** The filter a click on a group applies: the group's own, within the page's filter. */
export function groupFilter(group, pageFilter) {
  const page = pageFilter.trim();
  return page ? `(${page}) && (${group.filter})` : group.filter;
}

/** The nodes of the tab for a result `data` (`kind: "problems"`). */
export function drawProblems(data, { el, filter, select }) {
  const found = data.groups.filter((g) => g.count > 0);
  const none = data.groups.filter((g) => g.count === 0);
  const tbody = el("tbody");
  for (const g of found) {
    const expression = groupFilter(g, filter);
    const tr = el("tr", { tabIndex: 0, title: `Show packets: ${expression}` });
    tr.dataset.filter = expression;
    tr.dataset.group = g.id;
    const badge = el("span", { className: `state ${SEVERITIES[g.severity] ?? "info"}`, textContent: g.severity });
    tr.append(
      el("td", {}, badge),
      el("td", {}, el("strong", { textContent: g.label }), el("br"), el("small", { textContent: g.summary })),
      el("td", { className: "num", textContent: g.count.toLocaleString("en-US") }),
      el("td", {}, el("code", { textContent: g.filter })));
    tbody.append(tr);
  }
  tbody.addEventListener("click", (e) => { const r = e.target.closest("tr"); if (r) select(r.dataset.filter); });
  tbody.addEventListener("keydown", (e) => {
    const r = e.target.closest("tr");
    if (r && e.key === "Enter") { select(r.dataset.filter); e.preventDefault(); }
  });
  const head = el("thead", {}, el("tr", {}, ...["Severity", "Problem", "Frames", "Display filter"].map((t) => el("th", { scope: "col", textContent: t }))));
  const caption = el("caption", { textContent: found.length ? "Click a problem to show its frames." : "No problems found." });
  const table = el("table", { className: "stats problems", id: "stats-table" }, caption, head, tbody);
  const nodes = [el("div", { className: "scroll", tabIndex: 0, role: "region", "aria-label": "Problems" }, table)];
  if (none.length) {
    const list = el("ul", { id: "problems-clean" });
    for (const g of none) {
      const li = el("li", {}, `${g.label}: `, el("code", { textContent: g.filter }));
      li.dataset.filter = groupFilter(g, filter);
      li.dataset.group = g.id;
      list.append(li);
    }
    nodes.push(el("details", {}, el("summary", { textContent: `${none.length} checks found no frames` }), list));
  }
  return nodes;
}
