// Presentation only. Keep raw cells for export, completion and packet coloring.
export const headings = ["No.", "Time", "Source", "Destination", "Protocol", "Length", "Info"];
export const sizes = [80, 146, 194, 194, 100, 80, 340];

const types = new Map([[1, "A"], [2, "NS"], [5, "CNAME"], [12, "PTR"], [15, "MX"], [16, "TXT"], [28, "AAAA"], [33, "SRV"]]);
// The response codes in the words of the CLI's Info column (crates/oxishark-core/src/info/dns.rs).
const rcodes = ["", "Format error", "Server failure", "No such name", "Not implemented", "Refused", "Name exists",
  "RRset exists", "RRset does not exist", "Not authoritative", "Name out of zone", "DSO-Type not implemented"];
// mDNS and LLMNR fill the DNS fields (#1249).
const dnsPorts = { 53: "DNS", 5353: "MDNS", 5355: "LLMNR" };
const flags = ["FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR", "NS"];
const dash = "—";

// Subtract before formatting. Epoch seconds as floating point lose nanoseconds.
export function relative(value, first, digits) {
  if (!value || !first) return dash;
  const ns = s => BigInt(s.replace(".", ""));
  const delta = ns(value) - ns(first);
  const abs = delta < 0n ? -delta : delta;
  const frac = String(abs % 1000000000n).padStart(9, "0").slice(0, digits);
  return (delta < 0n ? "-" : "") + String(abs / 1000000000n) + (frac ? "." + frac : "");
}

// Raw frame.time_epoch is integral seconds followed by nine decimal places.
export function epochNs(value) {
  return typeof value === "string" && /^\d{1,20}\.\d{9}$/.test(value) ? BigInt(value.replace(".", "")) : null;
}

// Only accept a complete UTC date and time. Round-trip the whole seconds to
// reject normalized dates (e.g. February 30) and keep fractions out of Date.
export function parseUtc(value) {
  const match = /^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?Z$/.exec(value);
  if (!match) return null;
  const date = new Date(match[1] + "Z");
  if (!Number.isFinite(date.getTime()) || date.toISOString().slice(0, 19) !== match[1]) return null;
  return BigInt(date.getTime()) * 1000000n + BigInt((match[2] ?? "").padEnd(9, "0"));
}

export function formatUtc(ns) {
  // Floor to the preceding second even for times just before 1970.
  const fraction = ((ns % 1000000000n) + 1000000000n) % 1000000000n;
  const date = new Date(Number((ns - fraction) / 1000000n));
  if (!Number.isFinite(date.getTime()) || date.getUTCFullYear() < 0 || date.getUTCFullYear() > 9999) return dash;
  return date.toISOString().slice(0, 19) + "." + String(fraction).padStart(9, "0") + "Z";
}

export function referenceTime(value, origin, offset) {
  const ns = epochNs(value);
  if (ns === null) return dash;
  if (offset !== undefined) return formatUtc(ns + offset);
  return signedTime(ns - origin);
}

export function signedTime(delta) {
  if (delta === 0n) return "0 s";
  const sign = delta < 0n ? "-" : "+";
  const abs = delta < 0n ? -delta : delta;
  if (abs % 60000000000n === 0n) return sign + String(abs / 60000000000n) + " min";
  const fraction = String(abs % 1000000000n).padStart(9, "0").replace(/0+$/, "");
  return sign + String(abs / 1000000000n) + (fraction ? "." + fraction : "") + " s";
}

// Without the "Resolve names" setting (names-ui.mjs) every value is shown as it is.
const NUMERIC = { mac: () => undefined, host: () => undefined, port: (_, value) => value };

/** A DNS message: what was asked, and first the error if the answer has one (#1244). */
function dns(get) {
  // One frame can hold several messages: their flags are joined with "|".
  const answers = (get("dns.flags") || "").split("|").map(Number).filter((f) => f & 0x8000);
  const errors = new Set(answers.map((f) => f & 15).filter(Boolean).map((code) => rcodes[code] || `Unknown error (${code})`));
  const type = get("dns.qry.type");
  const question = [types.get(Number(type)) || type, get("dns.qry.name")].filter(Boolean).join(" ");
  if (errors.size) return [...errors, question].filter(Boolean).join(" · ");
  return get("dns.qry.name") ? (answers.length ? "Response " : "") + question : "";
}

/** The name of a DNS row, as the CLI: by the innermost UDP ports, and by the lower one if both are known. */
function dnsName(get) {
  const ports = ["udp.srcport", "udp.dstport"].map((name) => Number((get(name) || "").split("|").at(-1)));
  return dnsPorts[Math.min(...ports.filter((port) => dnsPorts[port]))] ?? "DNS";
}

function info(get, names) {
  if (get("http.response.code")) return "HTTP " + get("http.response.code");
  if (get("http.request.method")) return [get("http.request.method"), get("http.request.uri")].join(" ").trim();
  const message = dns(get);
  if (message) return message;
  if (get("arp.opcode")) return [get("arp.src.proto_ipv4"), get("arp.dst.proto_ipv4")].filter(Boolean).join(" → ");
  for (const p of ["icmp", "icmpv6"]) if (get(p + ".type")) return "Type " + get(p + ".type");
  for (const p of ["tcp", "udp"]) {
    if (!get(p + ".srcport")) continue;
    const bits = Number(get("tcp.flags"));
    const set = flags.filter((_, i) => bits & (1 << i));
    const port = (value) => names.port(p, value);
    return port(get(p + ".srcport")) + " → " + (port(get(p + ".dstport")) || dash) + (set.length ? " [" + set.join(", ") + "]" : "");
  }
  return dash;
}

export function summary(cells, field, first, digits, { proto, warning, names = NUMERIC, reference = null }) {
  const get = name => cells[field[name]];
  // A repeated field (a tunnel, a quoted packet) is joined with "|": name each value.
  const each = (v, find) => (v ? v.split("|").map((x) => find(x) || x).join("|") : v);
  const host = (name) => each(get(name), names.host);
  const mac = (name) => each(get(name), names.mac);
  // HTTP over UDP is SSDP (#1243). NTP and SSDP rows keep the UDP color and chip.
  const ssdp = proto === "UDP" && (get("http.request.method") || get("http.response.code"));
  const protocol = get("ntp.flags") ? "NTP" : ssdp ? "SSDP" : proto === "DNS" ? dnsName(get) : proto || (get("ipv6.src") ? "IPv6" : get("ip.src") ? "IPv4" : dash);
  return [
    get("frame.number"),
    reference ? referenceTime(cells.timed ? get("frame.time_epoch") : "", reference.ns, reference.offset)
      : relative(get("frame.time_epoch"), first, digits),
    host("ip.src") || host("ipv6.src") || mac("eth.src") || mac("wlan.sa") || mac("wlan.ta") || mac("sll.src.eth") || dash,
    host("ip.dst") || host("ipv6.dst") || mac("eth.dst") || mac("wlan.da") || mac("wlan.ra") || dash,
    (warning ? "! " : "") + protocol, get("frame.len") || dash, info(get, names) || dash,
  ];
}
