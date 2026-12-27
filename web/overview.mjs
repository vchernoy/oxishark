// Compact whole-input diagnosis. Native capture facts, Problems groups and compact connection/
// notice results are the only sources; a bounded sample or missing pass does not mean zero.
const count = (value) => Number.isSafeInteger(value) && value >= 0 ? value.toLocaleString("en-US") : null;
const integer = (value) => typeof value === "string" && /^\d+$/.test(value) ? BigInt(value) : null;
const bytes = (value) => integer(value)?.toLocaleString("en-US") ?? null;
const duration = (value) => {
  const ns = integer(value);
  if (ns === null) return null;
  const fraction = String(ns % 1000000000n).padStart(9, "0").replace(/0+$/, "");
  return String(ns / 1000000000n) + (fraction ? "." + fraction : "") + " s";
};
const unavailable = "Unavailable";
const pending = "Counting…";

/** Capture facts use the whole read, including records outside the current display filter. */
export function captureMetrics(facts = {}) {
  const timed = count(facts.timed_frames);
  const total = count(facts.total);
  const span = duration(facts.span_ns);
  return [
    { id: "frames", label: "Frames read", value: total ?? unavailable, detail: "Complete records read from the input.", partial: Boolean(facts.warning), action: { tab: "packets", filter: "" } },
    { id: "captured-bytes", label: "Captured bytes", value: bytes(facts.captured_bytes) ?? unavailable, detail: "Sum of captured lengths; excludes file headers and uncaptured bytes.", partial: Boolean(facts.warning) },
    { id: "duration", label: "Observed duration", value: span ?? unavailable, detail: timed !== null && total !== null
      ? "Elapsed from earliest to latest valid timestamp (" + timed + " of " + total + " timed frames)." : "Elapsed from earliest to latest valid timestamp.",
      partial: Boolean(facts.warning) || timed !== total },
  ];
}

const groupIds = [
  ["retransmission", "TCP retransmissions"],
  ["fast-retransmission", "TCP fast retransmissions"],
  ["spurious-retransmission", "TCP spurious retransmissions"],
  ["nxdomain", "DNS NXDOMAIN"],
  ["servfail", "DNS SERVFAIL"],
  ["dns-error", "Other DNS errors"],
  ["http-4xx", "HTTP 4xx"],
  ["http-5xx", "HTTP 5xx"],
];

export function analysisMetrics(data, { busy = false, incomplete = false, profile = {} } = {}) {
  const absent = (result) => result || !busy ? unavailable : pending;
  const groups = data?.problems?.ok && data.problems.kind === "problems" ? data.problems.groups : null;
  const problems = groupIds.map(([id, label]) => {
    const group = Array.isArray(groups) ? groups.find((g) => g.id === id) : null;
    const value = count(group?.count);
    return { id, label, value: value ?? absent(data?.problems),
      detail: value !== null ? "Distinct matching frames; TCP checks can overlap." : data?.problems?.message || "No completed count for this check.",
      partial: incomplete && value !== null,
      action: value !== null && typeof group.filter === "string" && group.filter ? { tab: "packets", filter: group.filter } : null };
  });
  const conn = data?.connections;
  const connected = conn?.ok ? count(conn.connections) : null;
  const failed = conn?.ok ? count(conn.failed_attempts) : null;
  const tcp = conn?.ok ? count(conn.tcp_connections) : null;
  const result = data?.notices;
  const notices = result?.ok ? count(result.count) : null;
  const active = Array.isArray(result?.builtin) ? result.builtin.filter((r) => r.on).length : null;
  const profileLabel = active === null ? "Current Alert rule profile" : active + " built-in (" +
    (result.builtin.filter((r) => r.on).map((r) => r.name).join(", ") || "none") + "), " +
    (profile.examples ?? 0) + " example selected" + (profile.custom?.trim() ? ", My rules" : "");
  const link = { tab: "connections" };
  return [
    { id: "connections", label: "Connections", value: connected ?? absent(conn),
      detail: connected !== null ? "Rows of OxiWatch conn.log; includes non-TCP connections." : conn?.message || "No completed Connections pass.",
      partial: incomplete && connected !== null, action: connected !== null ? link : null },
    { id: "failed", label: "Failed TCP attempts", value: failed ?? absent(conn),
      detail: failed !== null && tcp !== null ? tcp + " TCP connections; states S0, REJ, RSTOS0 (not proof of network loss)." : conn?.message || "No completed Connections pass.",
      partial: incomplete && failed !== null, action: failed !== null ? link : null },
    ...problems,
    { id: "notices", label: "Notices", value: notices ?? absent(result || (conn && !conn.ok)),
      detail: notices !== null
        ? "Notice rows, not packets. Rules: " + profileLabel + "." + (result.remark ? " " + result.remark : "")
        : profileLabel + ". " + (result?.message || conn?.message || "No completed rules evaluation."),
      partial: notices !== null && (incomplete || Boolean(result.remark)),
      action: { tab: "alerts" } },
  ];
}

/** Presentation-only cards; every action names an existing view or an exact native filter. */
export function drawOverview(facts, data, { el, busy, incomplete, profile, follow }) {
  const cards = (metrics) => {
    const grid = el("div", { className: "overview-grid" });
    for (const m of metrics) {
      const card = el("div", { className: "overview-card" });
      card.dataset.metric = m.id;
      card.dataset.value = m.value;
      card.append(el("strong", { textContent: m.label }), el("span", { className: "overview-value", textContent: m.value }));
      if (m.partial && m.value !== unavailable && m.value !== pending) card.append(el("small", { className: "err", textContent: "Observed (incomplete)" }));
      card.append(el("small", { textContent: m.detail }));
      if (m.action) {
        const button = el("button", { type: "button", textContent: m.action.tab === "packets" ? "Show frames" : m.action.tab === "alerts" ? "Open Alerts" : "Open Connections",
          "aria-label": "Show evidence for " + m.label });
        button.addEventListener("click", () => follow(m.action));
        card.append(button);
      }
      grid.append(card);
    }
    return grid;
  };
  return [
    el("h3", { textContent: "Capture" }),
    cards(captureMetrics(facts)),
    el("h3", { textContent: "First diagnosis" }),
    el("p", { className: "hint", textContent: "Counts use the whole input. Protocol error and retransmission checks count frames, not messages or proven network failures. Connections and notices use the same native analysis as their tabs." }),
    cards(analysisMetrics(data, { busy, incomplete, profile })),
  ];
}
