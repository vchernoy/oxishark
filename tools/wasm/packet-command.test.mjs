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
    { shell: "powershell" }, { cli: "tshark" }, { cli: "other" }, { appliedFilter: null },
    { appliedFilter: "dns\nhttp" }, { appliedFilter: "dns\u0000" },
    { appliedFilter: "dns\u202e" },
  ]) {
    const result = buildPacketCommand({ ...snapshot, ...change });
    assert.equal(result.ok, false, JSON.stringify(change));
    assert.equal(typeof result.reason, "string");
    assert.equal("command" in result, false);
  }
});

test("log scopes refuse both CLI tools and explain the separate matching-frame workflow", () => {
  for (const scope of ["connections", "alerts", "filtered-log"]) {
    for (const cli of ["oxishark", "tshark"]) {
      for (const output of ["tsv", "csv"]) {
        const result = buildPacketCommand({ ...snapshot, scope, cli, output, referenceVersion: "4.6.4",
          appliedFilter: 'dns.qry.name == "private-log-sentinel.example"' });
        assert.equal(result.ok, false);
        assert.equal("command" in result || "argv" in result, false);
        assert.match(result.reason, /log's own reproduction guidance/);
        assert.match(result.reason, /display filter alone does not restrict CLI logs/);
        assert.match(result.reason, /save the filtered capture first/);
        assert.doesNotMatch(result.reason, /private-log-sentinel/);
      }
    }
  }
  assert.doesNotMatch(buildPacketCommand({ ...snapshot, scope: "overview" }).reason, /save the filtered capture/);
});

test("TShark 4.6.4 raw TSV is restricted to the exact reference queries", () => {
  const cases = [
    ["dns.flags.rcode == 3", ["dns.qry.name", "frame.number"]],
    ["http.request.method", ["http.request.uri", "frame.number", "http.request.method"]],
    ["http.request.method", ["frame.number", "tcp.segment", "http.request.method"]],
  ];
  for (const [appliedFilter, columns] of cases) {
    const result = buildPacketCommand({
      ...snapshot, cli: "tshark", referenceVersion: "4.6.4",
      appliedFilter, columns, availableFields: [...snapshot.availableFields, "tcp.segment"],
    });
    assert.equal(result.ok, true);
    assert.deepEqual(result.argv, [
      "tshark", "-n", "-r", "CAPTURE.pcap", "-Y", appliedFilter,
      "-T", "fields", "-E", "header=y", "-E", "separator=/t", "-E", "occurrence=a",
      "-E", "aggregator=|", "-E", "quote=n", ...columns.flatMap(field => ["-e", field]),
    ]);
    assert.equal(result.command, result.argv.map(arg => "'" + arg + "'").join(" "));
    assert.match(result.note, /TShark 4\.6\.4/);
    assert.match(result.note, /other captures, settings or versions may differ/);
  }
});

test("TShark rejects unverified profiles, options and query shapes", () => {
  const reference = { ...snapshot, cli: "tshark", referenceVersion: "4.6.4" };
  for (const change of [
    { referenceVersion: undefined }, { referenceVersion: "4.6" }, { referenceVersion: "4.6.5" },
    { output: "csv" }, { time: "r" }, { appliedFilter: "" },
    { appliedFilter: "dns.flags.rcode == 3 " }, { appliedFilter: "dns.flags.rcode == 0" },
    { columns: ["frame.number", "dns.qry.name"] }, { columns: ["dns.qry.name"] },
    { columns: [...snapshot.columns, "http.request.method"] },
    { availableFields: ["frame.number"] }, { scope: "filtered-log" },
    { complete: false }, { layout: "summary" }, { shell: "powershell" },
  ]) {
    const result = buildPacketCommand({ ...reference, ...change });
    assert.equal(result.ok, false, JSON.stringify(change));
    assert.equal("command" in result, false);
    assert.equal("argv" in result, false);
  }
});

test("unverified TShark queries explain the exact allowlist without echoing private values", () => {
  const result = buildPacketCommand({ ...snapshot, cli: "tshark", referenceVersion: "4.6.4",
    appliedFilter: 'dns.qry.name == "private-sentinel.example"' });
  assert.equal(result.ok, false);
  assert.equal("argv" in result || "command" in result, false);
  const guide = [
    "dns.flags.rcode == 3 → dns.qry.name, frame.number",
    "http.request.method → http.request.uri, frame.number, http.request.method",
    "http.request.method → frame.number, tcp.segment, http.request.method",
  ];
  assert.ok(result.reason.includes(guide.join("; ")));
  assert.match(result.reason, /raw TSV/);
  assert.match(result.reason, /fixtures only/);
  assert.doesNotMatch(result.reason, /private-sentinel/);
  for (const shape of guide) {
    const [appliedFilter, list] = shape.split(" → ");
    const columns = list.split(", ");
    assert.ok(buildPacketCommand({ ...snapshot, cli: "tshark", referenceVersion: "4.6.4",
      appliedFilter, columns, availableFields: [...snapshot.availableFields, "tcp.segment"] }).ok);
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
