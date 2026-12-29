import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { test } from "node:test";
import { buildPacketCommand } from "../../web/packet-command.mjs";

const snapshot = {
  scope: "packets", complete: true, layout: "custom", cli: "oxishark",
  output: "tsv", shell: "posix", time: "raw",
  appliedFilter: "dns.flags.rcode == 3",
  columns: ["dns.qry.name", "frame.number"],
  availableFields: ["frame.number", "frame.time_epoch", "dns.qry.name", "http.request.method", "http.request.uri"],
};

test("preserve only the applied filter and ordered export columns", () => {
  const result = buildPacketCommand({ ...snapshot, editorFilter: "invalid (" });
  assert.equal(result.ok, true);
  assert.deepEqual(result.argv, [
    "oxishark", "-r", "CAPTURE.pcap", "-Y", snapshot.appliedFilter,
    "-T", "fields", "-E", "header=y", "-E", "separator=/t", "-E", "occurrence=a",
    "-E", "aggregator=|", "-E", "quote=n", "-e", "dns.qry.name", "-e", "frame.number",
  ]);
  assert.match(result.note, /not a byte-for-byte browser CSV or JSON export/);
  assert.equal(buildPacketCommand({ ...snapshot, appliedFilter: "   " }).argv.includes("-Y"), false);
  assert.equal(buildPacketCommand({ ...snapshot, time: "r" }).ok, true); // no time column
});

test("quoted CLI CSV changes only the separator and quoting options", () => {
  const result = buildPacketCommand({ ...snapshot, output: "csv", editorFilter: "dns &&" });
  assert.equal(result.ok, true);
  assert.deepEqual(result.argv, [
    "oxishark", "-r", "CAPTURE.pcap", "-Y", snapshot.appliedFilter,
    "-T", "fields", "-E", "header=y", "-E", "separator=,", "-E", "occurrence=a",
    "-E", "aggregator=|", "-E", "quote=d", "-e", "dns.qry.name", "-e", "frame.number",
  ]);
  assert.match(result.note, /4\.6/);
  assert.equal(buildPacketCommand({ ...snapshot, output: "csv", scope: "filtered-log" }).ok, false);
});

test("refuse partial/non-packet scans, unsupported fields, layouts, formats and shells", () => {
  for (const change of [
    { scope: "alerts" }, { scope: "connections" }, { scope: "filtered-log" },
    { complete: false }, { layout: "summary" }, { layout: "all" },
    { columns: [] }, { columns: Array.from({ length: 33 }, (_, i) => String(i)) },
    { columns: ["frame.number", "frame.number"] },
    { columns: ["bad.field"] }, { columns: ["-r"], availableFields: ["-r"] },
    { availableFields: null }, { time: "bogus" },
    { columns: ["frame.time_epoch"], time: "dd" }, { output: "json" }, { output: "csv,quote=n" },
    { shell: "powershell" }, { cli: "tshark" }, { appliedFilter: null },
    { appliedFilter: "dns\nhttp" }, { appliedFilter: "dns\u0000" },
    { appliedFilter: "dns\u202e" },
  ]) {
    const result = buildPacketCommand({ ...snapshot, ...change });
    assert.equal(result.ok, false, JSON.stringify(change));
    assert.equal(typeof result.reason, "string");
    assert.equal("command" in result, false);
  }
});

test("POSIX quoting survives spaces, shell punctuation and Unicode as literal argv", () => {
  const filters = [
    "http.host == \"a b\"", "dns.qry.name == \"a'b\"", "tcp contains '; | & > < * ? [x] \\'",
    "$HOME $(printf harmless) `printf harmless`", "quoted ' and \" and \\",
    "résumé.example", "-n", "lead and trail ",
  ];
  for (const output of ["tsv", "csv"]) for (const filter of filters) {
    const result = buildPacketCommand({ ...snapshot, output, appliedFilter: filter });
    assert.equal(result.ok, true);
    for (const shell of ["/bin/sh", "/bin/bash", "/usr/bin/zsh"].filter(existsSync)) {
      // Test only synthetic strings and the harmless printf builtin: the
      // generated executable name is itself an argument, never executed.
      const out = execFileSync(shell, ["-c", "printf '%s\\0' " + result.command]);
      const actual = out.toString("utf8").split("\0");
      assert.equal(actual.pop(), "");
      assert.deepEqual(actual, result.argv, shell);
    }
  }
});

// CI has the actual CLI and these committed synthetic captures; no user data.
// Replace the placeholder in the test argv only, never execute a shell command.
test("native selected field rows match the DNS and split HTTP fixtures", {
  skip: process.env.OXISHARK_PACKET_COMMAND_CLI !== "1",
}, () => {
  const cases = [
    {
      file: "web/examples/nxdomain.pcap", filter: "dns.flags.rcode == 3",
      columns: ["dns.qry.name", "frame.number"],
      rows: [
        "dns.qry.name\tframe.number",
        "wwww.example.com\t4", "nosuchhost.example.org\t8", "_ldap._tcp.example.invalid\t16",
      ],
    },
    {
      file: "web/examples/reassembly.pcap", filter: "http.request.method",
      columns: ["http.request.uri", "frame.number", "http.request.method"],
      rows: [
        "http.request.uri\tframe.number\thttp.request.method",
        "/reports/summary.html\t7\tGET", "/reports/archive\t21\tPOST",
      ],
    },
  ];
  for (const c of cases) {
    const result = buildPacketCommand({ ...snapshot, appliedFilter: c.filter, columns: c.columns });
    assert.equal(result.ok, true);
    const args = result.argv.slice(1);
    assert.equal(args[1], "CAPTURE.pcap");
    args[1] = c.file;
    const out = execFileSync("target/release/oxishark", args, { encoding: "utf8" });
    assert.deepEqual(out, c.rows.join("\n") + "\n", c.file);
  }
});

test("quoted CSV preserves commas, doubles embedded quotes and leaves absent fields blank", {
  skip: process.env.OXISHARK_PACKET_COMMAND_CLI !== "1",
}, () => {
  // Keep the split HTTP request and TCP sequence numbers intact.
  const input = readFileSync("web/examples/reassembly.pcap");
  const at = input.indexOf("summary.html");
  assert.ok(at >= 0);
  assert.equal(input.write('a,"row".html', at), "summary.html".length);
  const result = buildPacketCommand({
    ...snapshot, output: "csv", appliedFilter: "http.request.method",
    columns: ["http.request.uri", "frame.number", "dns.qry.name"],
  });
  assert.ok(result.ok);
  const args = result.argv.slice(1);
  args[1] = "-";
  const out = execFileSync("target/release/oxishark", args, {
    input, encoding: "utf8", env: { ...process.env, OXISHARK_COMPAT: "4.6" },
  });
  assert.equal(out, 'http.request.uri,frame.number,dns.qry.name\n"/reports/a,""row"".html","7",\n"/reports/archive","21",\n');
});
