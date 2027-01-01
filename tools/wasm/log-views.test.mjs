// Run directly with node tools/wasm/log-views.test.mjs or as part of check.mjs.
import assert from "node:assert/strict";
import { connectionView, logView, noticeView, HISTORY_COL, NOTE_COL, STATE_COL } from "../../web/log-views.mjs";

// Raw log cells stay available in source order for details and downloads.
// A missing numeric cell must sort before a real zero, not as text.
{
  const log = {
    fields: ["ts", "query", "port", "count", "delta", "score", "offset"],
    types: ["time", "string", "port", "count", "interval", "double", "int"],
    rows: [["10.25", "001", "53", "0", "-", "0.125", "-2"], ["2", "-", "-", "12", "0", "-", "3"]],
  };
  const view = logView(log);
  assert.equal(view.columns, log.fields);
  assert.equal(view.rows, log.rows);
  assert.deepEqual(view.keys, [
    [10.25, null, 53, 0, -Infinity, 0.125, -2],
    [2, null, -Infinity, 12, 0, -Infinity, 3],
  ]);
}

// Shuffled notice fields, extra column and distinct notice counts vs contributing rows.
{
  const view = noticeView({
    fields: ["dst", "msg", "note", "uid", "n", "src", "ts", "p", "sub"],
    rows: [
      ["192.0.2.2", "A", "DNS", "x", "3", "192.0.2.1", "10.5", "53", "-"],
      ["-", "B", "Other", "y", "-", "-", "2", "-", "detail"],
    ],
    triggers: [6, 1],
  });
  assert.deepEqual(view.columns, ["Time", "Alert", "Message", "Detail", "Source", "Destination", "Port", "Count", "Rows"]);
  assert.equal(view.columns[NOTE_COL], "Alert");
  // With the first frame's time, the column counts from it; the sort keys stay epoch times.
  const since = noticeView({ fields: ["ts", "note", "msg", "sub", "src", "dst", "p", "n"], rows: [["1767268801.250000", "A", "-", "-", "-", "-", "-", "-"], ["-", "B", "-", "-", "-", "-", "-", "-"]], triggers: [1, 1] }, "1767268800.000000000");
  assert.equal(since.columns[0], "Time (s)");
  assert.deepEqual(since.rows.map((r) => r[0]), ["1.250000", "-"]);
  assert.deepEqual(since.keys.map((k) => k[0]), [1767268801.25, -Infinity]);
  // A capture can start at the epoch: that is a start. Only an empty one is none.
  const early = (epoch) => noticeView({ fields: ["ts", "note"], rows: [["1.5", "A"]], triggers: [1] }, epoch);
  assert.deepEqual([early("0.000000000").columns[0], early("0.000000000").rows[0][0]], ["Time (s)", "1.500000"]);
  assert.deepEqual([early("").columns[0], early("").rows[0][0]], ["Time", "1.5"]);
  assert.deepEqual(view.rows, [
    ["10.5", "DNS", "A", "-", "192.0.2.1", "192.0.2.2", "53", "3", "6"],
    ["2", "Other", "B", "detail", "-", "-", "-", "-", "1"],
  ]);
  assert.deepEqual(view.keys, [
    [10.5, null, null, null, null, null, 53, 3, 6],
    [2, null, null, null, null, null, -Infinity, -Infinity, 1],
  ]);
}

// conn.log uses positional fields. Keep IP byte counts distinct from packet counts.
{
  const data = { rows: [
    ["100.125", "x", "2001:db8::1", "80", "192.0.2.1", "1234", "tcp", "http", "0.5", "70", "30",
      "SF", "-", "-", "-", "ShA", "4", "230", "2", "110"],
    ["101.50", "y", "192.0.2.1", "8", "192.0.2.2", "0", "icmp", "-", "-", "-", "-",
      "OTH", "-", "-", "-", "-", "1", "84", "0", "0"],
  ] };
  const view = connectionView(data, "100");
  assert.deepEqual(view.columns, ["Start (s)", "Originator", "Responder", "Proto", "Service", "Duration (s)",
    "Bytes →", "Bytes ←", "Packets →", "Packets ←", "State", "History"]);
  assert.deepEqual(view.rows, [
    ["0.125000", "[2001:db8::1]:80", "192.0.2.1:1234", "tcp", "http", "0.5", "70", "30", "4", "2", "SF", "ShA"],
    ["1.500000", "192.0.2.1", "192.0.2.2", "icmp (type 8/0)", "-", "-", "-", "-", "1", "0", "OTH", "-"],
  ]);
  assert.deepEqual(view.keys, [
    [0.125, null, null, null, null, 0.5, 70, 30, 4, 2, null, null],
    [1.5, null, null, null, null, 0, 0, 0, 1, 0, null, null],
  ]);
  assert.equal(view.columns[STATE_COL], "State");
  assert.equal(view.columns[HISTORY_COL], "History");
  assert.equal(connectionView(data, "0.000000000").rows[1][0], "101.500000");
  const absolute = connectionView(data, "");
  assert.equal(absolute.rows[1][0], "101.50");
  assert.equal(absolute.keys[1][0], 101.5);
}
