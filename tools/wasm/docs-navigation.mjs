// Task-based guide index; unclassified top-level Markdown files remain linked.
const GROUPS = [
  ["Open a capture", ["wasm", "privacy", "live-input"]],
  ["Investigate a symptom", ["guide-nxdomain", "guide-tls-sni", "summary", "tcp-history", "name-resolution"]],
  ["Automate a query", ["guide-json", "cli-reference", "migration", "agents", "mcp"]],
  ["Use logs and rules", ["oxiwatch"]],
  ["Check compatibility and performance", ["compatibility", "protocol-coverage", "dns-compatibility",
    "tshark-behaviour", "tshark-versions", "testing", "blind-checks", "private-holdout",
    "benchmarks", "speed-history", "profiling"]],
  ["Build and release", ["releasing"]],
];

export const escape = text => text.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll('"', "&quot;");

export function navigation(guides) {
  const remaining = new Map(guides);
  const groups = GROUPS.map(([title, names]) => [title, names.flatMap(name => {
    const output = name + ".html";
    if (!remaining.has(output)) return [];
    const guide = [output, remaining.get(output)];
    remaining.delete(output);
    return [guide];
  })]);
  // New guides remain available without an update to the task map.
  if (remaining.size) groups.push(["More guides", [...remaining]]);
  return groups.filter(([, links]) => links.length).map(([title, links]) =>
    `<h3>${title}</h3><ul>\n${links.map(([output, label]) =>
      `<li><a href="${escape(output)}">${escape(label)}</a></li>`).join("\n")}\n</ul>`).join("\n");
}
