// "More statistics" tab: the CLI's other `-z` statistics (dns,tree, icmp,srt, hosts and the
// IPv4/IPv6 trees). The worker runs the CLI's own code (crates/oxishark-wasm/src/session/
// more_stats.rs) and returns the text `oxishark -r <capture> -q -z <statistic>` prints; this module
// lists the statistics, turns a stats_tree text into table rows and draws the result with a download
// of the text. Nothing here touches the page at import time (tools/wasm/more-stats.mjs imports it).

/** [spec, label, whether the display filter applies (as `-z <spec>,<filter>`)]. */
export const MORE_STATS = [
  ["plen,tree", "Packet lengths (plen,tree)", true],
  ["ptype,tree", "IPv4 protocol types (ptype,tree)", false],
  ["ipv6_ptype,tree", "IPv6 protocol types (ipv6_ptype,tree)", false],
  ["ip_hosts,tree", "IPv4 addresses (ip_hosts,tree)", true],
  ["ipv6_hosts,tree", "IPv6 addresses (ipv6_hosts,tree)", true],
  ["ip_srcdst,tree", "IPv4 sources and destinations (ip_srcdst,tree)", true],
  ["ipv6_srcdst,tree", "IPv6 sources and destinations (ipv6_srcdst,tree)", true],
  ["dests,tree", "IPv4 destinations and ports (dests,tree)", true],
  ["ipv6_dests,tree", "IPv6 destinations and ports (ipv6_dests,tree)", true],
  ["ip_ttl,tree", "IPv4 TTLs (ip_ttl,tree)", true],
  ["ipv6_hop,tree", "IPv6 hop limits (ipv6_hop,tree)", true],
  ["icmp,srt", "ICMP echo response times (icmp,srt)", true],
  ["icmpv6,srt", "ICMPv6 echo response times (icmpv6,srt)", true],
  ["dns,tree", "DNS (dns,tree)", true],
  ["hosts", "Host names from DNS answers (hosts)", false],
];

/** The spec sent to the worker: `hosts` carries the capture's name for its header line. */
export function moreSpec(stat, captureName) {
  return stat === "hosts" ? `hosts;${captureName}` : stat;
}

/** The command line that prints the same text. */
export function moreCommand(stat, captureName, filter) {
  const quote = (s) => (/^[\w.,:/@=+-]+$/.test(s) ? s : `'${s.replace(/'/g, "'\\''")}'`);
  const applies = MORE_STATS.find(([s]) => s === stat)?.[2];
  const z = applies && filter ? `${stat},${filter}` : stat;
  return `oxishark -r ${quote(captureName || "capture.pcap")} -q ${stat === "hosts" ? "-N d " : ""}-z ${quote(z)}`;
}

/**
 * A stats_tree text (`-z plen,tree` and the like) as `{title, columns, rows: [{level, cells}]}`:
 * the header line gives where each column starts, the leading spaces of a topic its level. `null`
 * when the text is not such a tree.
 */
export function parseTree(text) {
  const lines = text.split("\n");
  const at = lines.findIndex((l) => l.startsWith("Topic / Item"));
  if (at < 1 || !/^-+$/.test(lines[at + 1] ?? "")) return null;
  const header = lines[at];
  const starts = [];
  const columns = [];
  for (const m of header.matchAll(/\S+(?: \S+)*/g)) {
    starts.push(m.index);
    columns.push(m[0]);
  }
  const rows = [];
  for (let i = at + 2; i < lines.length && lines[i] !== "" && !/^-+$/.test(lines[i]); i++) {
    const line = lines[i];
    const level = line.length - line.trimStart().length;
    const cells = starts.map((s, k) => line.slice(s, starts[k + 1] ?? line.length).trim());
    rows.push({ level, cells });
  }
  return { title: lines[at - 1].replace(/:$/, ""), columns, rows };
}

/** The `address<TAB>name` lines of a `-z hosts` text. */
export function parseHosts(text) {
  return text.split("\n").filter((l) => l && !l.startsWith("#")).map((l) => l.split("\t"));
}

/**
 * The nodes of the tab for a result `data` (`kind: "text"`): a download of the CLI text, a table
 * where the text is a tree or a host list, and the text itself. `select(filter)` shows packets.
 */
export function drawMore(data, { el, captureName, filter, select }) {
  const command = moreCommand(data.stat, captureName, data.filtered ? filter : "");
  const download = el("button", { type: "button", id: "more-download", textContent: "Download text", title: `The text of ${command}` });
  download.addEventListener("click", () => {
    const url = URL.createObjectURL(new Blob([data.text], { type: "text/plain" }));
    const a = el("a", { href: url, download: `${data.stat.replace(/,/g, "-")}.txt` });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  });
  const hint = el("span", { className: "hint" }, "The same text as ", el("code", { textContent: command }), ".");
  const nodes = [el("p", { className: "bar" }, download, " ", hint)];
  const tree = parseTree(data.text);
  const label = MORE_STATS.find(([s]) => s === data.stat)?.[1] ?? data.stat;
  if (tree) {
    const tbody = el("tbody");
    for (const { level, cells } of tree.rows) {
      const [topic, ...rest] = cells;
      tbody.append(el("tr", {},
        el("th", { scope: "row", textContent: "  ".repeat(Math.min(level, 16)) + topic, "aria-label": `${topic}, level ${level + 1}` }),
        ...rest.map((c) => el("td", { className: "num", textContent: c }))));
    }
    const head = el("thead", {}, el("tr", {}, ...tree.columns.map((c) => el("th", { scope: "col", textContent: c }))));
    const table = el("table", { className: "stats hierarchy", id: "stats-table" }, el("caption", { textContent: tree.title }), head, tbody);
    nodes.push(el("div", { className: "scroll", tabIndex: 0, role: "region", "aria-label": label }, table));
  } else if (data.stat === "hosts") {
    const hosts = parseHosts(data.text);
    const tbody = el("tbody");
    for (const [address, name] of hosts) {
      const expression = address.includes(":") ? `ipv6.addr == ${address} || dns.aaaa == ${address}` : `ip.addr == ${address} || dns.a == ${address}`;
      const tr = el("tr", { tabIndex: 0, title: `Show packets: ${expression}` }, el("td", { textContent: address }), el("td", { textContent: name }));
      tr.dataset.filter = expression;
      tbody.append(tr);
    }
    tbody.addEventListener("click", (e) => { const r = e.target.closest("tr"); if (r) select(r.dataset.filter); });
    tbody.addEventListener("keydown", (e) => {
      const r = e.target.closest("tr");
      if (r && e.key === "Enter") { select(r.dataset.filter); e.preventDefault(); }
    });
    const head = el("thead", {}, el("tr", {}, el("th", { scope: "col", textContent: "Address" }), el("th", { scope: "col", textContent: "Name" })));
    const table = el("table", { className: "stats", id: "stats-table" }, el("caption", { textContent: hosts.length ? "Names from the DNS answers in the capture" : "No DNS answers with addresses in the capture" }), head, tbody);
    nodes.push(el("div", { className: "scroll", tabIndex: 0, role: "region", "aria-label": label }, table));
  }
  const pre = el("pre", { className: "cli", id: "more-text", textContent: data.text });
  const text = el("div", { className: "scroll", tabIndex: 0, role: "region", "aria-label": `${label}: CLI text` }, pre);
  nodes.push(tree || data.stat === "hosts" ? el("details", {}, el("summary", { textContent: "CLI text" }), text) : text);
  return nodes;
}
