// #969: prepare a terminal command from an already-applied packet
// export snapshot, not from the filter editor. No I/O, clipboard or execution.
// The CLI's -T fields output has its own escaping and header conventions.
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

// Reference-only subset: tools/oracle/packet_command.py verifies these exact
// query shapes on the committed synthetic captures using TShark 4.6.4.
// Matching this allowlist is not a parity guarantee on other capture data.
export const TSHARK_REFERENCE_VERSION = "4.6.4";
const REFERENCE_QUERIES = [
  ["dns.flags.rcode == 3", ["dns.qry.name", "frame.number"]],
  ["http.request.method", ["http.request.uri", "frame.number", "http.request.method"]],
  ["http.request.method", ["frame.number", "tcp.segment", "http.request.method"]],
];

// The caller must supply the last successfully applied filter and the visible
// prefix of the worker's applied column list, not the currently edited inputs
// or the hidden coloring fields. availableFields is the worker's field catalog.
// A snapshot is eligible only after its complete packet scan has finished.
export function buildPacketCommand(snapshot) {
  const { scope, complete, layout, columns, availableFields, appliedFilter, time, output, shell, cli, referenceVersion } = snapshot ?? {};
  if (scope !== "packets") {
    const reason = "Only the packet view is supported; connection, alert and log scopes differ.";
    if (["connections", "alerts", "filtered-log"].includes(scope)) {
      return refused(reason + " Use the log's own reproduction guidance when available. " +
        "A display filter alone does not restrict CLI logs; for matching frames, save the filtered capture first.");
    }
    return refused(reason);
  }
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
  const csv = output === "csv";
  if (!csv && output !== "tsv") {
    return refused("Choose TSV or quoted CSV for CLI field output.");
  }
  if (cli !== "oxishark" && cli !== "tshark") return refused("Choose oxishark or the verified TShark reference subset.");
  if (shell !== "posix") return refused("Only POSIX sh (including Bash and Zsh) is supported.");
  if (typeof appliedFilter !== "string" || unsafe.test(appliedFilter)) {
    return refused("The applied filter must be a single line without control characters.");
  }

  const reference = cli === "tshark";
  if (reference) {
    if (referenceVersion !== TSHARK_REFERENCE_VERSION) {
      return refused(`Select the verified TShark ${TSHARK_REFERENCE_VERSION} reference version explicitly.`);
    }
    if (output !== "tsv" || time !== "raw") {
      return refused("The TShark reference subset only supports raw TSV.");
    }
    if (!REFERENCE_QUERIES.some(([filter, fields]) =>
      appliedFilter === filter && fields.length === columns.length &&
      fields.every((field, i) => field === columns[i]))) {
      const queries = REFERENCE_QUERIES.map(([filter, fields]) => `${filter} → ${fields.join(", ")}`).join("; ");
      return refused(`This exact filter and ordered field list are outside the verified TShark reference subset. ` +
        `Use raw TSV with one of these exact filter → ordered fields combinations: ${queries}. ` +
        "Verified on the committed DNS and split HTTP fixtures only; other captures, settings or versions may differ.");
    }
  }

  const argv = [
    cli, ...(reference ? ["-n"] : []), "-r", LOCAL_CAPTURE,
    ...(appliedFilter.trim() ? ["-Y", appliedFilter] : []),
    "-T", "fields", "-E", "header=y", "-E", csv ? "separator=," : "separator=/t",
    "-E", "occurrence=a", "-E", "aggregator=|", "-E", csv ? "quote=d" : "quote=n",
    ...columns.flatMap(name => ["-e", name]),
  ];
  return {
    ok: true,
    argv,
    command: argv.map(quote).join(" "),
    note: reference ? `Replace CAPTURE.pcap with your shell-quoted local path. Verified reference: TShark ${TSHARK_REFERENCE_VERSION} (check your local version with tshark --version). Name resolution is disabled. ` +
      "Only the exact query shapes on the committed DNS and split HTTP fixtures were verified; results on other captures, settings or versions may differ. Not a byte-for-byte browser CSV or JSON export." :
      "Replace CAPTURE.pcap with your shell-quoted local path. Use the same oxishark build and settings. " +
      (csv ? "Use the default 4.6 compatibility profile for doubled quotes. CLI CSV uses its own escaping and line endings. " +
        "For the browser file, use Download table." :
        "This selects raw fields as TSV, not a byte-for-byte browser CSV or JSON export."),
  };
}
