// Project worker results into display cells and sort keys without touching the DOM.
// Keep source row order so selections and evidence still address the original records.

// Connections tab (conn.log). Cells come from Rust in the order of Zeek's #fields line.
const F = { ts: 0, orig_h: 2, orig_p: 3, resp_h: 4, resp_p: 5, proto: 6, service: 7, duration: 8, orig_bytes: 9, resp_bytes: 10, state: 11, history: 15, orig_pkts: 16, resp_pkts: 18 };
const CONN_COLUMNS = ["Start (s)", "Originator", "Responder", "Proto", "Service", "Duration (s)", "Bytes →", "Bytes ←", "Packets →", "Packets ←", "State", "History"];
export const STATE_COL = 10;
export const HISTORY_COL = 11;

const hostPort = (h, p, proto) => (proto === "tcp" || proto === "udp" ? (h.includes(":") ? `[${h}]:${p}` : `${h}:${p}`) : h);

const NUMERIC = new Set(["count", "int", "port", "time", "interval", "double"]);

/**
 * The table shown for a protocol log of a conn result (`data.logs[i]`): Zeek's columns and cells,
 * sort keys for the numeric columns (an unset `-` sorts first).
 */
export function logView(log) {
  const numeric = log.types.map((t) => NUMERIC.has(t));
  const keys = log.rows.map((r) => r.map((v, c) => (numeric[c] ? (v === "-" ? -Infinity : Number(v)) : null)));
  return { columns: log.fields, rows: log.rows, keys };
}

/** Columns of the Alerts table: [title, notice.log column, numeric]. */
const NOTICE_COLUMNS = [["Time", "ts", true], ["Alert", "note", false], ["Message", "msg", false], ["Detail", "sub", false],
  ["Source", "src", false], ["Destination", "dst", false], ["Port", "p", true], ["Count", "n", true]];
export const NOTE_COL = NOTICE_COLUMNS.findIndex(([, name]) => name === "note");

/** The table shown for an Alerts result: the chosen notice.log columns and the rows counted. */
export function noticeView(data) {
  const at = NOTICE_COLUMNS.map(([, name]) => data.fields.indexOf(name));
  const rows = data.rows.map((r, i) => [...at.map((c) => r[c]), String(data.triggers[i])]);
  const keys = rows.map((r) => r.map((v, c) => (c === at.length || NOTICE_COLUMNS[c]?.[2] ? (v === "-" ? -Infinity : Number(v)) : null)));
  return { columns: [...NOTICE_COLUMNS.map(([t]) => t), "Rows"], rows, keys };
}

/** The table shown for a conn result: columns, display rows and sort keys (null: sort as text). */
export function connectionView(data, epoch) {
  const origin = Number(epoch) || 0;
  const n = (v) => (v === "-" ? null : Number(v));
  const rows = [];
  const keys = [];
  for (const c of data.rows) {
    const start = Number(c[F.ts]) - origin;
    const kind = c[F.proto] === "icmp" ? ` (type ${c[F.orig_p]}/${c[F.resp_p]})` : "";
    rows.push([
      origin ? start.toFixed(6) : c[F.ts],
      hostPort(c[F.orig_h], c[F.orig_p], c[F.proto]),
      hostPort(c[F.resp_h], c[F.resp_p], c[F.proto]),
      c[F.proto] + kind, c[F.service], c[F.duration], c[F.orig_bytes], c[F.resp_bytes],
      c[F.orig_pkts], c[F.resp_pkts], c[F.state], c[F.history],
    ]);
    keys.push([
      origin ? start : Number(c[F.ts]), null, null, null, null, n(c[F.duration]) ?? 0,
      n(c[F.orig_bytes]) ?? 0, n(c[F.resp_bytes]) ?? 0, n(c[F.orig_pkts]), n(c[F.resp_pkts]), null, null,
    ]);
  }
  return { columns: CONN_COLUMNS, rows, keys };
}
