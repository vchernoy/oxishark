import assert from "node:assert/strict";
import test from "node:test";
import { EVE_COLUMNS, MAX_EVE_BYTES, readEve, selectEve } from "../../web/eve.mjs";

const read = lines => readEve(Buffer.from(lines.join("\r\n") + "\n"));
const alert = (timestamp, severity = 2) => JSON.stringify({
  event_type: "alert", timestamp, src_ip: "2001:db8::1", dest_ip: "192.0.2.1", dest_port: 0, proto: "TCP",
  alert: { severity, gid: 1, signature_id: 4294967295, rev: 3, signature: "Example", category: "Test", action: "allowed" },
  payload: "PRIVATE", pcap_filename: "PRIVATE", pcap_cnt: 135, flow_id: 123,
});

test("only projected EVE fields survive, without packet or flow identity", () => {
  const { rows, alerts, invalid } = read([alert(null), '{"event_type":"dns"}', '{"event_type":"new_type"}']);
  assert.deepEqual([alerts, invalid, rows.length], [1, 0, 3]);
  assert.deepEqual(rows[0].cells, [1, "alert", null, 2, 4294967295, "Example", "Test", "allowed",
    "TCP", "2001:db8::1", null, "192.0.2.1", 0, 1, 3, null, null, null, null, null, null, null,
    null, null, null, null, null, null, null, null, null, null, null]);
  assert.equal(rows[2].cells[1], "new_type");
  assert.equal(rows[0].cells.length, EVE_COLUMNS.length);
  assert.doesNotMatch(JSON.stringify(rows), /PRIVATE|135|123/);
});

test("numeric and absolute timestamp sorts preserve nanoseconds, stable ties and source lines", () => {
  const { rows } = read([alert("2026-01-01T01:00:00.000000002+0100", 10), "bad",
    alert("2026-01-01T00:00:00.000000001Z"), alert("2025-12-31T16:00:00.000000001-08:00")]);
  const order = (column, direction, query = "", kind = "") =>
    selectEve(rows, { column, direction, query, kind }).map(row => row.cells[0]);
  assert.deepEqual(order(2, 1), [3, 4, 1, 2]);
  assert.deepEqual(order(2, -1), [1, 3, 4, 2]);
  assert.deepEqual(order(3, 1, "eXAmple"), [3, 4, 1]);
  assert.deepEqual(order(0, 1, "", "alert"), [1, 3, 4]);
  assert.deepEqual(order(0, 1, "PRIVATE"), []);
  assert.deepEqual(order(0, 1), [1, 2, 3, 4]);
});

test("invalid and truncated lines remain visible without leaking JSON diagnostics", () => {
  const bad = ["", "{PRIVATE", "null", "[]", "{}", '{"event_type":"alert"}',
    '{"event_type":"alert","alert":[]}', '{"event_type":"alert","alert":{"severity":"1"}}',
    '{"event_type":"dns","src_port":65536}', alert("2025-02-29T00:00:00Z"), alert("2025-01-01T00:00:00"),
    alert(null, -1), alert(null, 1.2), alert(null).replace("4294967295", "9007199254740993"),
    '{"event_type":"dns","src_ip":"' + "x".repeat(1025) + '"}',
    '{"event_type":"dns","details":' + "[".repeat(33) + "]".repeat(33) + "}"];
  const bytes = Buffer.concat([Buffer.from(bad.join("\n") + "\n"), Buffer.from([255, 10]), Buffer.from(alert(null))]);
  const { rows, invalid, alerts } = readEve(bytes);
  assert.equal(invalid, bad.length + 1);
  assert.equal(alerts, 1);
  assert.ok(rows.slice(0, -1).every((row, i) => row.cells[0] === i + 1 && row.cells[1] === "Invalid line"));
  assert.doesNotMatch(JSON.stringify(rows), /PRIVATE/);
});

test("duplicate keys invalidate one whole line without exposing keys or either value", () => {
  const lines = [
    '{"event_type":"alert","alert":{},"event_\\u0074ype":"dns"}',
    '{"event_type":"alert","alert":{"signature":"PRIVATE1","signature":"PRIVATE2"}}',
    '{"event_type":"alert","alert":{},"ignored":[{"PRIVATE":1,"PRIVATE":2,"x":3,"x":4}]}',
    '{"event_type":"smb","data":{"__proto__":{},"__proto__":null}}',
    '{"event_type":"dns","data":[{"x":1},{"x":2}],"x":"a:b"}',
    '{"event_type":"dns","x":1,"x":2,',
    alert(null),
  ];
  const { rows, alerts, invalid, duplicateLines } = read(lines);
  assert.deepEqual([alerts, invalid, duplicateLines], [1, 5, 4]);
  const matches = selectEve(rows, { column: 0, direction: 1, query: "duplicate key", kind: "invalid" });
  assert.deepEqual(matches.map(row => row.cells[0]), [1, 2, 3, 4]);
  for (const row of matches) {
    assert.equal(row.cells[1], "Invalid line (duplicate key)");
    assert.ok(row.cells.slice(2).every(cell => cell === null));
  }
  assert.equal(rows[4].kind, "other");
  assert.equal(rows[5].cells[1], "Invalid line");
  assert.doesNotMatch(JSON.stringify(rows), /PRIVATE|__proto__/);
});

test("oversized first, middle and final lines retain positions without decoding or projecting them", t => {
  const large = alert(null).replace("Example", "PRIVATE").padEnd(65537);
  const bytes = Buffer.from([large, alert(null), large, '{"event_type":"dns"}', large].join("\n"));
  // The oversized lines are valid alert JSON. Do not even pass their bytes to the decoder.
  const decode = t.mock.method(TextDecoder.prototype, "decode");
  const { rows, alerts, invalid, oversized } = readEve(bytes);
  assert.deepEqual(decode.mock.calls.map(call => call.arguments[0].length),
    [alert(null).length, '{"event_type":"dns"}'.length]);
  assert.deepEqual([rows.length, alerts, invalid, oversized], [5, 1, 3, 3]);
  const bad = selectEve(rows, { column: 0, direction: 1, query: "", kind: "invalid" });
  assert.deepEqual(bad.map(row => row.cells[0]), [1, 3, 5]);
  for (const row of bad) {
    assert.match(row.cells[1], /over 64 KiB/);
    assert.ok(row.cells.slice(2).every(cell => cell === null));
  }
  assert.doesNotMatch(JSON.stringify(rows), /PRIVATE/);
  assert.deepEqual(rows.map(row => row.kind), ["invalid", "alert", "invalid", "other", "invalid"]);
});

test("the line limit counts UTF-8 bytes without LF or CRLF and preserves strict JSON checks", () => {
  const exact = alert(null).padEnd(65536);
  const over = exact.replace("Example", "Éxample");
  const duplicate = '{"event_type":"dns","nested":{"x":1,"x":2}}';
  const many = JSON.stringify({ event_type: "dns", ...Object.fromEntries(Array.from({ length: 1024 }, (_, i) => [i, i])) });
  const { rows, alerts, invalid, oversized, duplicateLines } = read([exact, over, duplicate, many, exact]);
  assert.deepEqual([alerts, invalid, oversized, duplicateLines], [2, 3, 1, 1]);
  assert.deepEqual(rows.map(row => row.cells[1]),
    ["alert", "Invalid line (over 64 KiB)", "Invalid line (duplicate key)", "Invalid line", "alert"]);
});

test("file and line count limits still reject the batch without a partial prefix", () => {
  assert.throws(() => readEve(Buffer.alloc(0)), /nonempty/);
  const full = Buffer.alloc(MAX_EVE_BYTES, 32);
  full.write(alert(null) + "\n");
  assert.equal(readEve(full).oversized, 1);
  assert.throws(() => readEve(Buffer.concat([full, Buffer.from("\n")])), /8 MiB/);
  const lines = Array(20000).fill('{"event_type":"dns"}');
  lines[0] = " ".repeat(65537);
  assert.equal(read(lines).rows.length, 20000);
  assert.throws(() => read([...lines, alert(null)]), /20,000/);
});


test("HTTP and TLS metadata is optional, typed, and limited to the event's own projection", () => {
  const { rows, alerts, invalid } = read([
    JSON.stringify({ event_type: "http", proto: "TCP", http: {
      http_method: "GET", status: 503, protocol: "HTTP/1.1", url: "PRIVATE_URL", cookie: "PRIVATE_COOKIE",
    }, tls: { version: "PRIVATE_WRONG_TYPE" } }),
    JSON.stringify({ event_type: "http", http: { http_method: "POST", status: 204, protocol: "HTTP/2" } }),
    JSON.stringify({ event_type: "tls", tls: { version: "TLS 1.3", sni: "PRIVATE_SNI", subject: "PRIVATE_CERT" },
      http: { http_method: "PRIVATE_WRONG_TYPE" } }),
    JSON.stringify({ event_type: "alert", alert: { signature: "Example alert" }, http: { status: 202 },
      tls: { version: "PRIVATE_WRONG_TYPE" } }),
    '{"event_type":"http"}', '{"event_type":"tls","tls":{}}', '{"event_type":"dns","http":{"status":404}}',
    '{"event_type":"http","http":{"status":0}}',
  ]);
  assert.deepEqual([alerts, invalid], [1, 0]);
  assert.deepEqual(rows.map(row => row.cells.slice(EVE_COLUMNS.indexOf("HTTP method"), EVE_COLUMNS.indexOf("DNS message"))), [
    ["GET", 503, "HTTP/1.1", null], ["POST", 204, "HTTP/2", null], [null, null, null, "TLS 1.3"],
    [null, null, null, null], [null, null, null, null], [null, null, null, null],
    [null, null, null, null], [null, 0, null, null],
  ]);
  const order = (query, column, direction = 1, kind = "") =>
    selectEve(rows, { query, column: EVE_COLUMNS.indexOf(column), direction, kind }).map(row => row.cells[0]);
  assert.deepEqual(order("", "HTTP status"), [8, 2, 1, 3, 4, 5, 6, 7]);
  assert.deepEqual(order("", "HTTP status", -1), [1, 2, 8, 3, 4, 5, 6, 7]);
  assert.deepEqual(order("tls 1.3", "Line", 1, "other"), [3]);
  assert.deepEqual(order("http/2", "Line"), [2]);
  assert.deepEqual(order("PRIVATE", "Line"), []);
  assert.doesNotMatch(JSON.stringify(rows), /PRIVATE/);
});

test("malformed projected HTTP/TLS values retain invalid line provenance, not raw contents", () => {
  const malformed = [
    '{"event_type":"http","http":[]}', '{"event_type":"tls","tls":"PRIVATE"}',
    '{"event_type":"http","http":{"status":"503"}}', '{"event_type":"http","http":{"status":1000}}',
    '{"event_type":"http","http":{"status":-1}}', '{"event_type":"http","http":{"status":2.5}}',
    '{"event_type":"http","http":{"http_method":{}}}', '{"event_type":"tls","tls":{"version":42}}',
    JSON.stringify({ event_type: "tls", tls: { version: "PRIVATE".padEnd(1025, "x") } }),
  ];
  const { rows, invalid } = read([...malformed, alert(null)]);
  assert.equal(invalid, malformed.length);
  assert.ok(rows.slice(0, -1).every((row, i) =>
    row.cells[0] === i + 1 && row.kind === "invalid" && row.cells.slice(2).every(c => c === null)));
  assert.equal(rows.at(-1).kind, "alert");
  assert.doesNotMatch(JSON.stringify(rows), /PRIVATE/);
});

test("DNS v2/v3 message and query metadata retain recorded values and source endpoints", () => {
  const lines = [
    { event_type: "dns", dns: { type: "query", rrname: "PRIVATE_NAME", rrtype: "A" } },
    { event_type: "dns", src_ip: "192.0.2.10", dest_ip: "192.0.2.53", dns: {
      version: 2, type: "answer", rrtype: "AAAA", rcode: "NXDOMAIN",
      answers: [{ rrname: "PRIVATE_NAME", rrtype: "CNAME", rdata: "PRIVATE_ANSWER" }],
    } },
    { event_type: "dns", dns: {
      version: 3, type: "request", rcode: "NOERROR",
      queries: [{ rrname: "PRIVATE_NAME", rrtype: "MX" }, { rrtype: "A" }, { rrtype: "MX" }],
    } },
    { event_type: "dns", src_ip: "192.0.2.53", dest_ip: "192.0.2.10", dns: {
      version: 3, type: "response", queries: [{ rrtype: "AAAA" }], rcode: "NXDOMAIN",
    } },
    { event_type: "dns", dns: { version: 3, type: "response", rrtype: "PRIVATE_OLD_FIELD",
      answers: [{ rrtype: "PRIVATE_ANSWER" }] } },
    { event_type: "dns", dns: { version: 3, type: "request", queries: [{ rrtype: "A" }, {}] } },
    { event_type: "dns", dns: { version: 3, queries: [] } },
    { event_type: "dns" },
    { event_type: "alert", alert: { signature: "External alert" }, dns: { type: "PRIVATE_WRONG_TYPE", queries: false } },
    { event_type: "http", http: { status: 204 }, dns: { type: "PRIVATE_WRONG_TYPE" } },
  ];
  const { rows, alerts, invalid } = read(lines.map(event => JSON.stringify(event)));
  assert.deepEqual([alerts, invalid], [1, 0]);
  assert.deepEqual(EVE_COLUMNS.slice(19, 22), ["DNS message", "DNS query types", "DNS RCODE"]);
  assert.deepEqual(rows.map(row => row.cells.slice(19, 22)), [
    ["query", "A", null], ["answer", "AAAA", "NXDOMAIN"], ["request", "MX, A, MX", "NOERROR"],
    ["response", "AAAA", "NXDOMAIN"], ["response", null, null], ["request", null, null],
    [null, null, null], [null, null, null], [null, null, null], [null, null, null],
  ]);
  assert.deepEqual([rows[1], rows[3]].map(row => [row.cells[9], row.cells[11]]),
    [["192.0.2.10", "192.0.2.53"], ["192.0.2.53", "192.0.2.10"]]);
  const order = (query, column, direction = 1, kind = "") =>
    selectEve(rows, { query, column: EVE_COLUMNS.indexOf(column), direction, kind }).map(row => row.cells[0]);
  assert.deepEqual(order("nxdomain", "Line", 1, "other"), [2, 4]);
  assert.deepEqual(order("mx, a, mx", "Line"), [3]);
  assert.deepEqual(order("", "DNS RCODE"), [3, 2, 4, 1, 5, 6, 7, 8, 9, 10]);
  assert.deepEqual(order("", "DNS RCODE", -1), [2, 4, 3, 1, 5, 6, 7, 8, 9, 10]);
  assert.deepEqual(order("PRIVATE", "Line"), []);
  assert.doesNotMatch(JSON.stringify(rows), /PRIVATE/);
});

test("malformed DNS projections are invalid, retain source lines and never echo raw records", () => {
  const bad = [
    { dns: [] }, { dns: { type: 2 } }, { dns: { rcode: ["PRIVATE"] } }, { dns: { type: "query", rrtype: {} } },
    { dns: { version: 3, queries: "PRIVATE" } }, { dns: { type: "response", queries: [null] } },
    { dns: { type: "request", queries: [[]] } }, { dns: { version: 3, queries: [{}, { rrtype: 3 }] } },
    { dns: { version: 3, queries: [{ rrtype: "x".repeat(512) }, { rrtype: "x".repeat(512) }] } },
    { dns: { type: "PRIVATE".padEnd(1025, "x") } },
  ].map(event => JSON.stringify({ event_type: "dns", ...event }));
  const { rows, invalid } = read([...bad, '{"event_type":"dns"}', alert(null)]);
  assert.equal(invalid, bad.length);
  assert.ok(rows.slice(0, -2).every((row, i) =>
    row.cells[0] === i + 1 && row.kind === "invalid" && row.cells.slice(2).every(c => c === null)));
  assert.deepEqual(rows.slice(-2).map(row => row.kind), ["other", "alert"]);
  assert.doesNotMatch(JSON.stringify(rows), /PRIVATE/);
});

test("legacy answers and unsupported versions do not guess query types from answer data", () => {
  const { rows, invalid } = read([
    { type: "answer", rrtype: "CNAME", rdata: "PRIVATE_RDATA", rcode: "NOERROR" },
    { version: 2, type: "answer", answers: [{ rrtype: "CNAME" }] },
    { version: 4, type: "response", queries: [{ rrtype: "A" }], rrtype: "A" },
    { type: "request", queries: [{ rrtype: "TXT" }] },
  ].map(dns => JSON.stringify({ event_type: "dns", dns })));
  assert.equal(invalid, 0);
  assert.deepEqual(rows.map(row => row.cells.slice(19, 22)), [
    ["answer", null, "NOERROR"], ["answer", null, null], ["response", null, null], ["request", "TXT", null],
  ]);
  assert.doesNotMatch(JSON.stringify(rows), /PRIVATE/);
});

test("native flow metadata preserves directional totals, zero and missing values", () => {
  const { rows, alerts, invalid } = read([
    JSON.stringify({ event_type: "flow", src_ip: "192.0.2.1", dest_ip: "192.0.2.2",
      flow_id: 123456, flow: { state: "closed", reason: "timeout", pkts_toserver: 2, pkts_toclient: 0,
        bytes_toserver: 4294967296, bytes_toclient: 0, bypassed: { bytes_toserver: 12345 }, extra: "PRIVATE_FLOW" } }),
    JSON.stringify({ event_type: "flow", flow: { state: "established", reason: "shutdown",
      pkts_toserver: 10, pkts_toclient: 3, bytes_toserver: Number.MAX_SAFE_INTEGER, bytes_toclient: 100 } }),
    '{"event_type":"flow","flow":{"pkts_toserver":2,"bytes_toserver":0}}',
    '{"event_type":"flow","flow":{}}', '{"event_type":"flow"}',
    '{"event_type":"alert","alert":{},"flow":{"state":"PRIVATE_WRONG_TYPE","bytes_toserver":"PRIVATE"}}',
    '{"event_type":"dns","flow":{"state":"PRIVATE_WRONG_TYPE"}}',
  ]);
  assert.deepEqual([alerts, invalid, rows.length], [1, 0, 7]);
  assert.deepEqual(EVE_COLUMNS.slice(22, 28), ["Flow state", "Flow reason", "Packets to server", "Packets to client",
    "Bytes to server", "Bytes to client"]);
  assert.deepEqual(rows.map(row => row.cells.slice(22, 28)), [
    ["closed", "timeout", 2, 0, 4294967296, 0],
    ["established", "shutdown", 10, 3, Number.MAX_SAFE_INTEGER, 100],
    [null, null, 2, null, 0, null],
    ...Array.from({ length: 4 }, () => Array(6).fill(null)),
  ]);
  assert.deepEqual([rows[0].cells[9], rows[0].cells[11]], ["192.0.2.1", "192.0.2.2"]);
  const order = (column, direction = 1, query = "", kind = "") =>
    selectEve(rows, { column: EVE_COLUMNS.indexOf(column), direction, query, kind }).map(row => row.cells[0]);
  assert.deepEqual(order("Packets to server"), [1, 3, 2, 4, 5, 6, 7]);
  assert.deepEqual(order("Packets to server", -1), [2, 1, 3, 4, 5, 6, 7]);
  assert.deepEqual(order("Bytes to server"), [3, 1, 2, 4, 5, 6, 7]);
  assert.deepEqual(order("Bytes to server", -1), [2, 1, 3, 4, 5, 6, 7]);
  assert.deepEqual(order("Line", 1, "shutdown", "other"), [2]);
  assert.deepEqual(order("Line", 1, "PRIVATE"), []);
  assert.doesNotMatch(JSON.stringify(rows), /PRIVATE|123456|12345/);
});

test("flow counters preserve exact unsigned 64-bit totals and numeric sorting", () => {
  const keys = ["pkts_toserver", "pkts_toclient", "bytes_toserver", "bytes_toclient"];
  const values = ["18446744073709551615", "9007199254740993", "10", "9007199254740992",
    "0", "9007199254740991", "9007199254740993", "10000000000000000", "null", "2"];
  const lines = values.map(value => '{"event_type":"flow","flow":{' +
    keys.map(key => JSON.stringify(key) + ":" + value).join(",") + "}}");
  const { rows, invalid } = read([...lines, '{"event_type":"flow"}', '{"event_type":"alert","alert":{}}']);
  assert.equal(invalid, 0);
  const expected = ["18446744073709551615", "9007199254740993", 10, "9007199254740992",
    0, Number.MAX_SAFE_INTEGER, "9007199254740993", "10000000000000000", null, 2, null, null];
  for (let column = 24; column <= 27; column++) {
    assert.deepEqual(rows.map(row => row.cells[column]), expected);
    const order = (direction, query = "") =>
      selectEve(rows, { column, direction, query, kind: "" }).map(row => row.cells[0]);
    assert.deepEqual(order(1), [5, 10, 3, 6, 4, 2, 7, 8, 1, 9, 11, 12]);
    assert.deepEqual(order(-1), [1, 8, 2, 7, 4, 6, 3, 10, 5, 9, 11, 12]);
    assert.deepEqual(order(1, "9007199254740993"), [2, 7]);
    assert.deepEqual(order(1, "18446744073709551615"), [1]);
  }
});

test("malformed flow projections and out-of-range counters preserve invalid source lines", () => {
  const bad = [
    '{"event_type":"flow","flow":[]}',
    '{"event_type":"flow","flow":{"state":"closed","reason":7}}',
    '{"event_type":"flow","flow":{"state":{}}}',
    '{"event_type":"flow","flow":{"pkts_toserver":"2"}}',
    '{"event_type":"flow","flow":{"pkts_toclient":-1}}',
    '{"event_type":"flow","flow":{"bytes_toserver":1.5}}',
    '{"event_type":"flow","flow":{"bytes_toclient":18446744073709551616}}',
    '{"event_type":"flow","flow":{"bytes_toserver":100000000000000000000}}',
    '{"event_type":"flow","flow":{"pkts_toserver":' + "9".repeat(10000) + '}}',
    '{"event_type":"flow","flow":{"bytes_toserver":9007199254740991.1}}',
    '{"event_type":"flow","flow":{"bytes_toserver":1.0000000000000001}}',
    '{"event_type":"flow","flow":{"bytes_toserver":-1e-400}}',
    '{"event_type":"flow","flow":{"bytes_toserver":1e-400}}',
    '{"event_type":"flow","flow":{"bytes_toserver":1e3}}',
    '{"event_type":"flow","flow":{"bytes_toserver":1.0}}',
    '{"event_type":"flow","flow":{"bytes_toserver":-0}}',
    JSON.stringify({ event_type: "flow", flow: { state: "PRIVATE".padEnd(1025, "x") } }),
  ];
  const { rows, invalid } = read([...bad, '{"event_type":"flow","flow":{"bytes_toserver":null}}', alert(null)]);
  assert.equal(invalid, bad.length);
  assert.ok(rows.slice(0, -2).every((row, i) =>
    row.cells[0] === i + 1 && row.kind === "invalid" && row.cells.slice(2).every(c => c === null)));
  assert.deepEqual(rows.slice(-2).map(row => row.kind), ["other", "alert"]);
  assert.doesNotMatch(JSON.stringify(rows), /PRIVATE|18446744073709551616|100000000000000000000|9999999999/);
});

test("raw counter token checks apply only to direct native flow members, including escaped keys", () => {
  const { rows, invalid } = read([
    '{"event_type":"flow","fl\\u006fw":{"bytes_to\\u0073erver":18446744073709551615,"extra":{"bytes_toserver":1.1}}}',
    '{"event_type":"flow","fl\\u006fw":{"bytes_to\\u0073erver":9007199254740991.1}}',
    '{"event_type":"flow","flow":{"extra":"\\\"bytes_toserver\\\":1.1","nested":[{"pkts_toserver":1e-400}],"pkts_toserver":0}}',
    '{"event_type":"flow","outside":{"flow":{"bytes_toserver":0.1}},"flow":{"bytes_toserver":null}}',
    '{"event_type":"flow","flow":{"extra":[{}],"bytes_toserver":1.1}}',
    '{"event_type":"flow","flow":{"bytes_toserver":1},"outside":{"bytes_toserver":1.1}}',
    '{"event_type":"alert","alert":{},"flow":{"bytes_toserver":1.1}}',
  ]);
  assert.equal(invalid, 2);
  assert.deepEqual(rows.map(row => row.kind), ["other", "invalid", "other", "other", "invalid", "other", "alert"]);
  assert.deepEqual(rows.map(row => [row.cells[24], row.cells[26]]),
    [[null, "18446744073709551615"], [null, null], [0, null], [null, null], [null, null], [null, 1], [null, null]]);
});

test("native anomaly details are separate from external alerts and preserve missing values", () => {
  const { rows, alerts, invalid } = read([
    JSON.stringify({ event_type: "anomaly", src_ip: "192.0.2.1", dest_ip: "192.0.2.2",
      anomaly: { type: "decode", event: "decoder.example", extra: "PRIVATE_ANOMALY" },
      packet: "PRIVATE_PACKET", packethdr: "PRIVATE_HEADER", pcap_cnt: 7654321, flow_id: 7654322 }),
    '{"event_type":"anomaly","anomaly":{"type":"stream","event":"stream.example"}}',
    '{"event_type":"anomaly","anomaly":{"type":"applayer","event":"EXAMPLE_APPLICATION_EVENT","layer":"proto_parser","app_proto":"http"}}',
    '{"event_type":"anomaly","anomaly":{"type":"unknown","code":10}}',
    '{"event_type":"anomaly","anomaly":{"type":"unknown","code":2}}',
    '{"event_type":"anomaly","anomaly":{"type":"unknown","code":0}}',
    '{"event_type":"anomaly","anomaly":{"type":"unknown","code":2}}',
    '{"event_type":"anomaly","anomaly":{"type":"future_type","event":"future.example"}}',
    '{"event_type":"anomaly","anomaly":{}}',
    '{"event_type":"anomaly"}',
    '{"event_type":"alert","alert":{},"anomaly":{"type":"PRIVATE_WRONG_TYPE","code":"PRIVATE"}}',
    '{"event_type":"flow","flow":{"bytes_toserver":9},"anomaly":{"type":"PRIVATE_WRONG_TYPE","code":1.2}}',
  ]);
  assert.deepEqual([alerts, invalid, rows.length], [1, 0, 12]);
  assert.deepEqual(EVE_COLUMNS.slice(28), ["Anomaly type", "Anomaly event", "Anomaly layer", "Anomaly app protocol", "Anomaly code"]);
  assert.deepEqual(rows.map(row => row.cells.slice(28)), [
    ["decode", "decoder.example", null, null, null],
    ["stream", "stream.example", null, null, null],
    ["applayer", "EXAMPLE_APPLICATION_EVENT", "proto_parser", "http", null],
    ["unknown", null, null, null, 10],
    ["unknown", null, null, null, 2],
    ["unknown", null, null, null, 0],
    ["unknown", null, null, null, 2],
    ["future_type", "future.example", null, null, null],
    ...Array.from({ length: 4 }, () => Array(5).fill(null)),
  ]);
  assert.deepEqual([rows[0].cells[9], rows[0].cells[11]], ["192.0.2.1", "192.0.2.2"]);
  assert.deepEqual(rows.map(row => row.kind), [...Array(10).fill("other"), "alert", "other"]);
  const order = (column, direction = 1, query = "", kind = "") =>
    selectEve(rows, { column: EVE_COLUMNS.indexOf(column), direction, query, kind }).map(row => row.cells[0]);
  assert.deepEqual(order("Anomaly code"), [6, 5, 7, 4, 1, 2, 3, 8, 9, 10, 11, 12]);
  assert.deepEqual(order("Anomaly code", -1), [4, 5, 7, 6, 1, 2, 3, 8, 9, 10, 11, 12]);
  assert.deepEqual(order("Line", 1, "PROTO_PARSER", "other"), [3]);
  assert.deepEqual(order("Line", 1, "unknown", "alert"), []);
  assert.deepEqual(order("Line", 1, "PRIVATE"), []);
  assert.doesNotMatch(JSON.stringify(rows), /PRIVATE|765432[12]/);
});

test("malformed anomaly projections retain invalid source lines without exposing raw data", () => {
  const bad = [
    '{"event_type":"anomaly","anomaly":[]}',
    '{"event_type":"anomaly","anomaly":{"type":1}}',
    '{"event_type":"anomaly","anomaly":{"event":{}}}',
    '{"event_type":"anomaly","anomaly":{"layer":["PRIVATE"]}}',
    '{"event_type":"anomaly","anomaly":{"app_proto":false}}',
    '{"event_type":"anomaly","anomaly":{"code":"10"}}',
    '{"event_type":"anomaly","anomaly":{"code":-1}}',
    '{"event_type":"anomaly","anomaly":{"code":9007199254740993}}',
    '{"event_type":"anomaly","anomaly":{"code":9007199254740991.1}}',
    '{"event_type":"anomaly","anomaly":{"code":1.0000000000000001}}',
    '{"event_type":"anomaly","anomaly":{"code":-1e-400}}',
    '{"event_type":"anomaly","anomaly":{"code":1e3}}',
    '{"event_type":"anomaly","anomaly":{"code":-0}}',
    '{"event_type":"anomaly","anomaly":{"code":1,"co\\u0064e":2}}',
    JSON.stringify({ event_type: "anomaly", anomaly: { event: "PRIVATE".padEnd(1025, "x") } }),
  ];
  const { rows, invalid, duplicateLines } = read([...bad, '{"event_type":"anomaly","anomaly":{"code":null}}', alert(null)]);
  assert.equal(invalid, bad.length);
  assert.equal(duplicateLines, 1);
  assert.ok(rows.slice(0, -2).every((row, i) =>
    row.cells[0] === i + 1 && row.kind === "invalid" && row.cells.slice(2).every(c => c === null)));
  assert.deepEqual(rows.slice(-2).map(row => row.kind), ["other", "alert"]);
  assert.doesNotMatch(JSON.stringify(rows), /PRIVATE|900719925474099[123]/);
});

test("anomaly code token checks isolate the native object, including escaped keys", () => {
  const { rows, invalid } = read([
    '{"event_type":"anomaly","an\\u006fmaly":{"co\\u0064e":9007199254740991,"extra":{"code":1.2}}}',
    '{"event_type":"anomaly","an\\u006fmaly":{"co\\u0064e":1.0000000000000001}}',
    '{"event_type":"anomaly","anomaly":{"extra":"\\\"code\\\":1.1","nested":[{"code":1e-400}],"code":0}}',
    '{"event_type":"anomaly","outside":{"anomaly":{"code":0.1}},"anomaly":{"code":null}}',
    '{"event_type":"anomaly","anomaly":{"extra":[{}],"code":1.1}}',
    '{"event_type":"anomaly","anomaly":{"code":1},"outside":{"code":1.1}}',
    '{"event_type":"anomaly","anomaly":{"code":2},"flow":{"bytes_toserver":1.1}}',
    '{"event_type":"flow","flow":{"bytes_toserver":3},"anomaly":{"code":1.1}}',
  ]);
  assert.equal(invalid, 2);
  assert.deepEqual(rows.map(row => row.kind), ["other", "invalid", "other", "other", "invalid", "other", "other", "other"]);
  assert.deepEqual(rows.map(row => row.cells[32]), [Number.MAX_SAFE_INTEGER, null, 0, null, null, 1, 2, null]);
});
