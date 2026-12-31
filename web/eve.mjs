// A display projection of external EVE records, never a packet or rule result.
// Do not retain payloads, paths or flow_id (which can exceed JS integer precision).
export const MAX_EVE_BYTES = 8 * 1024 * 1024;
export const EVE_COLUMNS = ["Line", "Event", "Timestamp", "Severity", "Signature ID", "Signature",
  "Category", "Action", "Protocol", "Source", "Source port", "Destination", "Destination port", "GID", "Revision",
  "HTTP method", "HTTP status", "HTTP protocol", "TLS version", "DNS message", "DNS query types", "DNS RCODE",
  "Flow state", "Flow reason", "Packets to server", "Packets to client", "Bytes to server", "Bytes to client",
  "Anomaly type", "Anomaly event", "Anomaly layer", "Anomaly app protocol", "Anomaly code"];

function check(ok) {
  if (!ok) throw new Error("Invalid EVE field");
}

function string(value) {
  if (value == null) return null;
  check(typeof value === "string" && value.length <= 1024);
  return value;
}

function integer(value, max = 0xffffffff) {
  if (value == null) return null;
  check(Number.isSafeInteger(value) && value >= 0 && value <= max);
  return value;
}

// Preserve the original timestamp for display. Sort at nanosecond precision,
// accepting Z and offsets with or without a colon. Never assume local time.
function instant(value) {
  if (value == null) return null;
  const match = /^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?(Z|[+-]\d\d:?\d\d)$/.exec(value);
  check(match);
  const [, seconds, fraction = "", zone] = match;
  const utc = new Date(seconds + "Z");
  check(utc.toISOString().slice(0, 19) === seconds);
  const ms = Date.parse(seconds + zone.replace(/([+-]\d\d)(\d\d)$/, "$1:$2"));
  check(Number.isFinite(ms));
  return BigInt(ms) * 1000000n + BigInt(fraction.padEnd(9, "0"));
}

// Reject duplicate JSON properties, including escaped spellings, before the
// last value can masquerade as the only one. Bound depth before the reviver.
function record(text) {
  let quoted = false, depth = 0, members = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quoted && c === "\\") i++;
    else if (c === '"') quoted = !quoted;
    else if (!quoted) {
      if (c === "{" || c === "[") check(++depth <= 32);
      if (c === "}" || c === "]") depth--;
      if (c === ":") check(++members <= 1024);
    }
  }
  const event = JSON.parse(text, (_, value) => {
    if (value && typeof value === "object" && !Array.isArray(value)) members -= Object.keys(value).length;
    return value;
  });
  // A positive remainder after parsing means at least one key was repeated.
  // This count cannot tell whether the overwritten field was displayed.
  if (members !== 0) return null;
  check(string(event?.event_type));
  const flowCounters = event.event_type === "flow" && event.flow != null ?
    unsignedTokens(text, "flow", FLOW_COUNTERS) : null;
  if (event.event_type === "anomaly" && event.anomaly?.code != null) unsignedTokens(text, "anomaly", ANOMALY_CODES);
  return { event, flowCounters };
}

// JSON.parse can round a fractional literal or an underflow into a safe
// integer. Sensor counters and event codes are unsigned decimal integer tokens; validate
// their original spelling in the already parsed, duplicate-free record.
// Only selected direct members of the native event object are relevant, even
// when property names are escaped or nested metadata uses the same keys.
const FLOW_COUNTERS = new Set(["pkts_toserver", "pkts_toclient", "bytes_toserver", "bytes_toclient"]);
const ANOMALY_CODES = new Set(["code"]);
function unsignedTokens(text, kind, fields) {
  const tokens = new Map();
  let depth = 0, inEvent = false, previous, key;
  for (const [token] of text.matchAll(/"(?:[^"\\]|\\[\s\S])*"|[\[\]{}:,]|[^\s\[\]{}:,"]+/g)) {
    if (token === ":") {
      key = depth === 1 || (inEvent && depth === 2) ? JSON.parse(previous) : null;
      continue;
    }
    if (inEvent && depth === 2 && fields.has(key)) {
      check(token === "null" || /^(?:0|[1-9]\d*)$/.test(token));
      tokens.set(key, token);
    }
    if (token === "{") {
      if (depth === 1 && key === kind) inEvent = true;
      depth++;
    } else if (token === "[") depth++;
    else if (token === "}" || token === "]") {
      if (depth === 2) inEvent = false;
      depth--;
    }
    key = null;
    previous = token;
  }
  return tokens;
}

const MAX_FLOW_COUNTER = "18446744073709551615";
function flowCounter(token) {
  if (token == null || token === "null") return null;
  // Bound the original decimal token before any numeric conversion. Keep
  // safe integers as numbers, and larger uint64 values as exact display text.
  check(token.length < MAX_FLOW_COUNTER.length ||
    (token.length === MAX_FLOW_COUNTER.length && token <= MAX_FLOW_COUNTER));
  const value = Number(token);
  return Number.isSafeInteger(value) ? value : token;
}

// The selected optional fields belong only to their own event type. In
// particular, nested protocol metadata on an alert does not turn that alert
// into a transaction. Missing extended fields are normal, not zero or guesses.
function eventObject(event, kind) {
  if (event.event_type !== kind || event[kind] == null) return {};
  const value = event[kind];
  check(typeof value === "object" && !Array.isArray(value));
  return value;
}

// Suricata 7 logs one top-level rrtype; Suricata 8's v3 format logs an
// array of queries. Never derive query types from answers or grouped RDATA.
// A versionless old answer may describe an answer RR, not the query.
// Do not guess that it is v2, or fall back to rrtype for v3.
function dnsQueryTypes(dns) {
  if (dns.version === 2 || (dns.version == null && dns.type === "query")) return string(dns.rrtype);
  if (dns.version !== 3 && !(dns.version == null && (dns.type === "request" || dns.type === "response"))) return null;
  if (dns.queries == null) return null;
  check(Array.isArray(dns.queries));
  const types = dns.queries.map(query => {
    check(query && typeof query === "object" && !Array.isArray(query));
    return string(query.rrtype);
  });
  // Preserve order and repetition. Do not present an incomplete list as complete.
  return types.length && types.every(type => type !== null) ? string(types.join(", ")) : null;
}

function project(line, { event, flowCounters }) {
  const stamp = string(event.timestamp);
  const time = instant(stamp);
  const alert = event.event_type === "alert";
  const a = alert ? event.alert : {};
  if (alert) check(a && typeof a === "object" && !Array.isArray(a));
  const http = eventObject(event, "http"), tls = eventObject(event, "tls"), dns = eventObject(event, "dns");
  const flow = eventObject(event, "flow"), anomaly = eventObject(event, "anomaly");
  const cells = [line, event.event_type, stamp, integer(a.severity), integer(a.signature_id),
    string(a.signature), string(a.category), string(a.action), string(event.proto),
    string(event.src_ip), integer(event.src_port, 65535), string(event.dest_ip),
    integer(event.dest_port, 65535), integer(a.gid), integer(a.rev),
    string(http.http_method), integer(http.status, 999), string(http.protocol), string(tls.version),
    string(dns.type), dnsQueryTypes(dns), string(dns.rcode),
    // Keep exact sensor direction and totals as logged, without adding the
    // bypassed subset or using the rounded JSON.parse numbers.
    string(flow.state), string(flow.reason),
    flowCounter(flowCounters?.get("pkts_toserver")), flowCounter(flowCounters?.get("pkts_toclient")),
    flowCounter(flowCounters?.get("bytes_toserver")), flowCounter(flowCounters?.get("bytes_toclient")),
    // Sensor anomaly labels are not OxiWatch rule names or severities.
    string(anomaly.type), string(anomaly.event), string(anomaly.layer), string(anomaly.app_proto),
    integer(anomaly.code, Number.MAX_SAFE_INTEGER)];
  return { cells, time, kind: alert ? "alert" : "other" };
}

export function readEve(bytes) {
  if (!bytes.length || bytes.length > MAX_EVE_BYTES) throw new Error("Choose a nonempty file up to 8 MiB.");
  const decoder = new TextDecoder("utf-8", { fatal: true });
  const rows = [];
  let alerts = 0, invalid = 0, oversized = 0, duplicateLines = 0;
  for (let start = 0; start < bytes.length;) {
    const newline = bytes.indexOf(10, start);
    // The byte budget excludes the LF or CRLF delimiter.
    const stop = newline < 0 ? bytes.length : newline;
    const end = newline > start && bytes[newline - 1] === 13 ? newline - 1 : stop;
    const line = rows.length + 1;
    if (line > 20000) throw new Error("More than 20,000 lines. No events loaded.");
    const tooLong = end - start > 65536;
    let row, label = "Invalid line";
    if (tooLong) {
      oversized++;
      label = "Invalid line (over 64 KiB)";
    } else {
      try {
        const parsed = record(decoder.decode(bytes.subarray(start, end)));
        if (parsed === null) {
          duplicateLines++;
          label = "Invalid line (duplicate key)";
        } else {
          row = project(line, parsed);
        }
      } catch {
        // Never echo a JSON diagnostic containing raw data.
      }
    }
    if (!row) {
      invalid++;
      const cells = Array(EVE_COLUMNS.length).fill(null);
      cells[0] = line;
      cells[1] = label;
      row = { cells, time: null, kind: "invalid" };
    }
    if (row.kind === "alert") alerts++;
    rows.push(row);
    start = stop + 1;
  }
  return { rows, alerts, invalid, oversized, duplicateLines };
}

export function selectEve(rows, { query, kind, column, direction }) {
  const needle = query.toLowerCase();
  const selected = rows.filter(row => (!kind || row.kind === kind) &&
    (!needle || row.cells.some(cell => cell != null && String(cell).toLowerCase().includes(needle))));
  const flowCounterColumn = column >= EVE_COLUMNS.indexOf("Packets to server") &&
    column <= EVE_COLUMNS.indexOf("Bytes to client");
  const key = row => {
    if (column === 2) return row.time;
    const value = row.cells[column];
    // Compare mixed safe numbers and decimal strings as exact integers.
    return flowCounterColumn && value !== null ? BigInt(value) : value;
  };
  return selected.sort((left, right) => {
    const a = key(left), b = key(right);
    if (a === b) return 0; // stable ties in source order
    if (a === null || b === null) return a === null ? 1 : -1;
    return (a < b ? -1 : 1) * direction;
  });
}
