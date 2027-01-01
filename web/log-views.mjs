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

/** The time of the first frame as a number, or null without one. A capture can start at the epoch: 0 is a time. */
const startOf = (epoch) => (epoch === undefined || epoch === null || epoch === "" || !Number.isFinite(Number(epoch)) ? null : Number(epoch));

/** Seconds from the start of the capture, as Connections and the packet list show them; without a start, the epoch time. */
const sinceStart = (ts, origin) => (origin !== null && ts !== "-" ? (Number(ts) - origin).toFixed(6) : ts);

/**
 * The table shown for an Alerts result: the chosen notice.log columns and the rows counted. The time
 * counts from `epoch`, the first frame's; the sort keys and the downloaded log keep the epoch time.
 */
export function noticeView(data, epoch) {
  const origin = startOf(epoch);
  const at = NOTICE_COLUMNS.map(([, name]) => data.fields.indexOf(name));
  const rows = data.rows.map((r, i) => [...at.map((c) => r[c]), String(data.triggers[i])]);
  const keys = rows.map((r) => r.map((v, c) => (c === at.length || NOTICE_COLUMNS[c]?.[2] ? (v === "-" ? -Infinity : Number(v)) : null)));
  for (const r of rows) r[0] = sinceStart(r[0], origin);
  return { columns: [origin === null ? "Time" : "Time (s)", ...NOTICE_COLUMNS.slice(1).map(([t]) => t), "Rows"], rows, keys };
}

/** The table shown for a conn result: columns, display rows and sort keys (null: sort as text). */
export function connectionView(data, epoch) {
  const origin = startOf(epoch);
  const n = (v) => (v === "-" ? null : Number(v));
  const rows = [];
  const keys = [];
  for (const c of data.rows) {
    const start = Number(c[F.ts]) - (origin ?? 0);
    const kind = c[F.proto] === "icmp" ? ` (type ${c[F.orig_p]}/${c[F.resp_p]})` : "";
    rows.push([
      sinceStart(c[F.ts], origin),
      hostPort(c[F.orig_h], c[F.orig_p], c[F.proto]),
      hostPort(c[F.resp_h], c[F.resp_p], c[F.proto]),
      c[F.proto] + kind, c[F.service], c[F.duration], c[F.orig_bytes], c[F.resp_bytes],
      c[F.orig_pkts], c[F.resp_pkts], c[F.state], c[F.history],
    ]);
    keys.push([
      start, null, null, null, null, n(c[F.duration]) ?? 0,
      n(c[F.orig_bytes]) ?? 0, n(c[F.resp_bytes]) ?? 0, n(c[F.orig_pkts]), n(c[F.resp_pkts]), null, null,
    ]);
  }
  return { columns: CONN_COLUMNS, rows, keys };
}
