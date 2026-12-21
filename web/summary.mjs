// Presentation only. Keep raw cells for export, completion and packet coloring.
export const headings = ["No.", "Time", "Source", "Destination", "Protocol", "Length", "Info"];
export const sizes = [80, 146, 194, 194, 100, 80, 340];

const types = new Map([[1, "A"], [2, "NS"], [5, "CNAME"], [12, "PTR"], [15, "MX"], [16, "TXT"], [28, "AAAA"], [33, "SRV"]]);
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

function info(get) {
  if (get("http.response.code")) return "HTTP " + get("http.response.code");
  if (get("http.request.method")) return [get("http.request.method"), get("http.request.uri")].join(" ").trim();
  if (get("dns.qry.name")) {
    const type = get("dns.qry.type");
    return [Number(get("dns.flags")) & 0x8000 ? "Response" : "", types.get(Number(type)) || type, get("dns.qry.name")].filter(Boolean).join(" ");
  }
  if (get("arp.opcode")) return [get("arp.src.proto_ipv4"), get("arp.dst.proto_ipv4")].filter(Boolean).join(" → ");
  for (const p of ["icmp", "icmpv6"]) if (get(p + ".type")) return "Type " + get(p + ".type");
  for (const p of ["tcp", "udp"]) {
    if (!get(p + ".srcport")) continue;
    const bits = Number(get("tcp.flags"));
    const set = flags.filter((_, i) => bits & (1 << i));
    return get(p + ".srcport") + " → " + (get(p + ".dstport") || dash) + (set.length ? " [" + set.join(", ") + "]" : "");
  }
  return dash;
}

export function summary(cells, field, first, digits, { proto, warning }) {
  const get = name => cells[field[name]];
  const protocol = get("ntp.flags") ? "NTP" : proto || (get("ipv6.src") ? "IPv6" : get("ip.src") ? "IPv4" : dash);
  return [
    get("frame.number"), relative(get("frame.time_epoch"), first, digits),
    get("ip.src") || get("ipv6.src") || get("eth.src") || get("wlan.sa") || get("wlan.ta") || get("sll.src.eth") || dash,
    get("ip.dst") || get("ipv6.dst") || get("eth.dst") || get("wlan.da") || get("wlan.ra") || dash,
    (warning ? "! " : "") + protocol, get("frame.len") || dash, info(get) || dash,
  ];
}
