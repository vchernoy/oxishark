// The row-color legend (issue #231): which class a row gets, and the exact display filter of each chip.
// One definition serves the page (labelRow, the clickable chips, the worker's counts) and the browser
// checks in tools/wasm, which apply `classify` to `oxishark table` rows and compare the result with
// `oxishark -Y '<chip filter>'`.
//
// Decision: chip filters equal the colors exactly (not the plain protocol), so a tap lists the rows
// of the color that was tapped. A plain `tcp` filter would also list HTTP, DNS-over-TCP and warning
// rows, which have other colors. The filters mirror the precedence of `classify`: a warning wins over
// any protocol, then ARP, ICMP (icmp or icmpv6), DNS, HTTP, TCP, UDP. Each filter tests the same
// fields the table cells show (arp.opcode, icmp.type, ...), not the protocol name, because `http`
// also matches frames without a request line or a status code. HTTP needs a TCP port: over UDP the same
// fields are SSDP (#1243), which keeps the UDP color and chip and is named in the Protocol column.

/** Truncated by the capture, or flagged by TCP analysis (the Warning color, first in precedence). */
export const WARNING = "tcp.analysis.flags || frame.cap_len < frame.len";

/** Presence tests that give a protocol class, in order of precedence. */
const PROTOCOLS = [
  ["ARP", "arp.opcode"],
  ["ICMP", "icmp.type || icmpv6.type"],
  ["DNS", "dns.id"],
  ["HTTP", "tcp.srcport && (http.request.method || http.response.code)"],
  ["TCP", "tcp.srcport"],
  ["UDP", "udp.srcport"],
];

/** The chips in legend order: {name, label, title, filter}. Filters are parenthesized so `||` composes them. */
export const CHIPS = [
  ...["DNS", "HTTP", "TCP", "UDP", "ARP", "ICMP"].map((name) => {
    const at = PROTOCOLS.findIndex(([n]) => n === name);
    const parts = [`!(${WARNING})`];
    for (const [, test] of PROTOCOLS.slice(0, at)) parts.push(`!(${test})`);
    parts.push(PROTOCOLS[at][1].includes("||") ? `(${PROTOCOLS[at][1]})` : PROTOCOLS[at][1]);
    return { name, label: name, title: `Rows colored ${name}: ${name} frames that are not warnings or a protocol with higher precedence`, filter: `(${parts.join(" && ")})` };
  }),
  { name: "Warning", label: "! Truncated or flagged by TCP analysis", title: "Rows colored as warnings: truncated by the capture or flagged by TCP analysis", filter: `(${WARNING})` },
];

/**
 * The color class and badge of a row from its cells; `field` maps a column name to its index.
 * The protocol gutter is independent of field cells. Prefer the outer ICMP packet over quoted
 * headers and prefer application fields over their transport.
 */
export function classify(cells, field) {
  const has = (name) => cells[field[name]];
  const proto = has("arp.opcode") ? "ARP"
    : has("icmp.type") || has("icmpv6.type") ? "ICMP"
    : has("dns.id") ? "DNS"
    : has("tcp.srcport") && (has("http.request.method") || has("http.response.code")) ? "HTTP"
    : has("tcp.srcport") ? "TCP"
    : has("udp.srcport") ? "UDP" : "";
  const warning = Boolean(has("tcp.analysis.flags")) ||
    Number(cells[field["frame.cap_len"]]) < Number(cells[field["frame.len"]]);
  return { proto, warning, color: warning ? "Warning" : proto };
}

/**
 * Splits a display filter at its top-level `||` (not inside parentheses, quotes or `{...}`).
 * Returns [{text, start, end}] of the trimmed operands, or null for an empty filter.
 */
export function operands(text) {
  const out = [];
  let depth = 0, quote = "", from = 0;
  const push = (end) => {
    const raw = text.slice(from, end);
    const lead = raw.length - raw.trimStart().length;
    const body = raw.trim();
    if (body) out.push({ text: body, start: from + lead, end: from + lead + body.length });
  };
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quote) {
      if (c === "\\") i++;
      else if (c === quote) quote = "";
    } else if (c === '"' || c === "'") quote = c;
    else if (c === "(" || c === "{" || c === "[") depth++;
    else if (c === ")" || c === "}" || c === "]") depth--;
    else if (depth === 0 && c === "|" && text[i + 1] === "|") {
      push(i);
      from = i + 2;
      i++;
    }
  }
  push(text.length);
  return out;
}

/** True when `filter` is exactly one of the `||` operands of `text`. */
export const isActive = (text, filter) => operands(text).some((o) => o.text === filter);

/**
 * The filter text after tapping a chip: empty text -> the chip's filter; a text holding it -> the
 * text without that operand; else the chip's filter appended with `||`.
 */
export function toggle(text, filter) {
  const ops = operands(text);
  if (!ops.some((o) => o.text === filter)) return ops.length ? `${text.trim()} || ${filter}` : filter;
  return ops.filter((o) => o.text !== filter).map((o) => o.text).join(" || ");
}

/** `1240` -> `1,240`. */
export const countText = (n) => n.toLocaleString("en-US");
