// #969, first slice: prepare a terminal command from an already-applied packet
// export snapshot, not from the filter editor. No I/O, clipboard or execution.
// Intentionally limited to raw-time custom fields and the CLI's TSV field
// output; browser CSV/JSON use different serialization (see app.js).
import { MAX_COLUMNS, TIME_FIELD, TIME_FORMATS } from "./columns.mjs";

// Quote *every* argument, even a flag. Single quotes plus the close/escaped
// quote/reopen pattern work in POSIX sh, Bash and Zsh without expansion.
// A single-line preview must not contain control characters or bidi controls.
const unsafe = /[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]/u;
function quote(arg) {
  return "'" + arg.replaceAll("'", "'\\''") + "'";
}
const refused = reason => ({ ok: false, reason });
const fieldName = /^[a-zA-Z_][a-zA-Z0-9_.-]*$/;
const LOCAL_CAPTURE = "CAPTURE.pcap";

// The caller must supply the last successfully applied filter and the visible
// prefix of the worker's applied column list, not the currently edited inputs
// or the hidden coloring fields. availableFields is the worker's field catalog.
// A snapshot is eligible only after its complete packet scan has finished.
// No TShark variant until its common subset is separately verified.
export function buildPacketCommand(snapshot) {
  const { scope, complete, layout, columns, availableFields, appliedFilter, time, output, shell, cli } = snapshot ?? {};
  if (scope !== "packets") return refused("Only the packet view is supported; connection, alert and log scopes differ.");
  if (complete !== true) return refused("Wait for the packet scan to finish.");
  if (layout !== "custom") return refused("Choose custom fields; the summary and all-fields layouts are not supported yet.");
  if (!Array.isArray(columns) || columns.length === 0 || columns.length > MAX_COLUMNS ||
      !Array.isArray(availableFields)) return refused("An applied custom column list and field catalog are required.");
  const allowed = new Set(availableFields);
  if (new Set(columns).size !== columns.length || columns.some(name =>
    typeof name !== "string" || !fieldName.test(name) || !allowed.has(name))) {
    return refused("The applied list contains a duplicate or unsupported field.");
  }
  if (!TIME_FORMATS.some(format => format.value === time) ||
      (time !== "raw" && columns.includes(TIME_FIELD))) {
    return refused("Formatted time is not supported in selected-field output yet; use raw epoch time.");
  }
  if (output !== "tsv") {
    return refused("Only CLI TSV field output is supported; browser CSV and JSON have different serialization.");
  }
  if (cli !== "oxishark") return refused("Only oxishark is supported; the common TShark subset is not verified yet.");
  if (shell !== "posix") return refused("Only POSIX sh (including Bash and Zsh) is supported.");
  if (typeof appliedFilter !== "string" || unsafe.test(appliedFilter)) {
    return refused("The applied filter must be a single line without control characters.");
  }

  const argv = [
    "oxishark", "-r", LOCAL_CAPTURE,
    ...(appliedFilter.trim() ? ["-Y", appliedFilter] : []),
    "-T", "fields", "-E", "header=y", "-E", "separator=/t",
    "-E", "occurrence=a", "-E", "aggregator=|", "-E", "quote=n",
    ...columns.flatMap(name => ["-e", name]),
  ];
  return {
    ok: true,
    argv,
    command: argv.map(quote).join(" "),
    note: "Replace the local CAPTURE.pcap placeholder with your capture path (shell-quoted). Use the same oxishark build and settings. This selects raw fields as TSV, not a byte-for-byte browser CSV or JSON export.",
  };
}
