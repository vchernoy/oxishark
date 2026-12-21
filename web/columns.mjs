// The table's columns and time format (issue #225): the data model shared by the page and the browser
// checks in tools/wasm. The Summary view projects the full table. All fields has every column (what `oxishark table` prints) and the raw
// `frame.time_epoch`. The visitor can show any supported field instead (what `-T fields -e <field>` takes),
// in any order, and read the time column in one of the CLI's `-t` formats. The choice is a preference of this
// browser only (localStorage), never capture data.

/** The most columns of a custom list (the Wasm module enforces the same limit). */
export const MAX_COLUMNS = 32;

/** localStorage key of the saved choice. */
export const STORAGE_KEY = "oxishark.columns";

/** The time formats: the Wasm `set_time_format` argument, the CLI's `-t` argument it follows, and the label. */
export const TIME_FORMATS = [
  { value: "raw", cli: null, label: "Epoch seconds, nine digits (default)" },
  { value: "e", cli: "e", label: "Epoch seconds with the capture's precision" },
  { value: "r", cli: "r", label: "Relative to the first frame" },
  { value: "d", cli: "d", label: "Since the previous frame" },
  { value: "dd", cli: "dd", label: "Since the previous displayed frame" },
  { value: "a", cli: "a", label: "Local time of day" },
  { value: "ad", cli: "ad", label: "Local date and time" },
  { value: "adoy", cli: "adoy", label: "Local year/day of the year and time" },
  { value: "u", cli: "u", label: "UTC time of day" },
  { value: "ud", cli: "ud", label: "UTC date and time" },
  { value: "udoy", cli: "udoy", label: "UTC year/day of the year and time" },
];

/** A short list that suits a phone and most questions: who talked to whom, when, and how much. */
export const COMPACT = [
  "frame.number", "frame.time_epoch", "frame.len", "eth.src", "eth.dst", "ip.src", "ip.dst", "ipv6.src", "ipv6.dst",
  "tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport",
];

/** The time column's field. */
export const TIME_FIELD = "frame.time_epoch";

/** Cleans a saved value: {columns: string[] (1..MAX_COLUMNS, no repeats) or null for the default, time}. */
export function sanitize(value) {
  const list = Array.isArray(value?.columns) ? value.columns : null;
  const seen = new Set();
  const columns = list === null ? null : list.filter((n) => typeof n === "string" && n && n.length < 100 && !seen.has(n) && seen.add(n)).slice(0, MAX_COLUMNS);
  return {
    columns: columns?.length ? columns : null,
    time: TIME_FORMATS.some((f) => f.value === value?.time) ? value.time : "raw",
  };
}

/** Reads the saved choice (the default when none or storage is unavailable). */
export function load(storage) {
  try {
    return sanitize(JSON.parse(storage.getItem(STORAGE_KEY) ?? "null"));
  } catch {
    return sanitize(null);
  }
}

/** Saves the choice; the default is stored as nothing. False when the browser refuses. */
export function save(storage, prefs) {
  try {
    if (prefs.columns === null && prefs.time === "raw") storage.removeItem(STORAGE_KEY);
    else storage.setItem(STORAGE_KEY, JSON.stringify({ v: 1, ...prefs }));
    return true;
  } catch {
    return false;
  }
}

/** Fields whose name contains every word of `query` (any case), prefix matches first, at most `limit`. */
export function search(available, query, limit = 40) {
  const words = query.toLowerCase().split(/\s+/).filter(Boolean);
  if (!words.length) return [];
  const hits = available.filter((n) => words.every((w) => n.toLowerCase().includes(w)));
  const first = words[0];
  return [...hits.filter((n) => n.toLowerCase().startsWith(first)), ...hits.filter((n) => !n.toLowerCase().startsWith(first))].slice(0, limit);
}
