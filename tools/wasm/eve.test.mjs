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
    "TCP", "2001:db8::1", null, "192.0.2.1", 0, 1, 3]);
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
    '{"event_type":"alert","alert":{},"event_\\u0074ype":"dns"}',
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

test("file, line and count limits reject the batch without a partial prefix", () => {
  assert.throws(() => readEve(Buffer.alloc(0)), /nonempty/);
  assert.throws(() => readEve(Buffer.alloc(MAX_EVE_BYTES + 1)), /8 MiB/);
  assert.throws(() => read([alert(null), " ".repeat(65537)]), /Line 2/);
  assert.equal(readEve(Buffer.from(alert(null).padEnd(65536))).alerts, 1);
  const full = Array(20000).fill('{"event_type":"dns"}');
  assert.equal(read(full).rows.length, 20000);
  assert.throws(() => read([...full, alert(null)]), /20,000/);
});
