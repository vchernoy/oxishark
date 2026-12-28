// #978. Freeze the pilot's public behavior before changing the registry.
// Keep these expectations independent of fields.txt and any future generator.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join } from "node:path";

const legacy = "tls.handshake.legacy_version";
const uint = "== != < <= > >= in &";
const completion = [
  [legacy, "boolean", "== !="],
  ["vlan.trailer", "string", "== != < <= > >= in contains matches"],
  ["vlan.priority", "integer", uint],
  ["vlan.dei", "boolean", "== !="],
  ["vlan.id", "integer", uint],
  ["vlan.etype", "integer", uint],
  ["vlan.len", "integer", uint],
];
const pilot = name => name === legacy || name.startsWith("vlan.");
const vlan = [
  ["vlan.priority", "FT_UINT16", "vlan", "BASE_DEC", "0xe000"],
  ["vlan.dei", "FT_BOOLEAN", "vlan", "16", "0x1000"],
  ["vlan.id", "FT_UINT16", "vlan", "BASE_DEC", "0xfff"],
  ["vlan.etype", "FT_UINT16", "vlan", "BASE_HEX", "0x0"],
  ["vlan.len", "FT_UINT16", "vlan", "BASE_DEC", "0x0"],
  ["vlan.trailer", "FT_BYTES", "vlan", "", "0x0"],
];

export function checkFieldCatalog(root, cli, Session, vocabulary) {
  function run(args, version = "4.6", input) {
    const output = execFileSync(cli, args, {
      input, encoding: "utf8", env: { ...process.env, OXISHARK_COMPAT: version },
    });
    return output === "" ? [] : output.trimEnd().split(/\r?\n/);
  }

  assert.deepEqual(vocabulary.filter(([name]) => pilot(name)), completion);
  assert.deepEqual(run(["--list-fields"]).filter(pilot), completion.map(([name]) => name));
  assert.deepEqual(run(["--list-output-fields"]).filter(pilot), [
    "vlan.priority", "vlan.dei", "vlan.id", legacy, "vlan.trailer", "vlan.len", "vlan.etype",
  ]);

  const tls = readFileSync(join(root, "web/examples/tls.pcap"));
  function hits(bytes, query, version) {
    return run(["-nr", "-", "-Y", query, "-Tfields", "-eframe.number"], version, bytes).map(Number);
  }
  // The same filter parses in every profile. Only newer profiles report the
  // presence flag and emit it for hellos with the supported_versions extension.
  for (const version of ["4.0", "4.2", "4.4", "4.6"]) {
    const modern = version === "4.4" || version === "4.6";
    const fields = run(["-G", "fields"], version).map(line => line.split("\t"))
      .filter(row => row[0] === "F" && pilot(row[2])).map(row => row.slice(2, 7));
    const flag = [legacy, "FT_NONE", "tls", "", "0x0"];
    assert.deepEqual(fields, modern ? [flag, ...vlan] : vlan, version);
    assert.deepEqual(hits(tls, legacy, version), modern ? [21, 23] : [], version);
  }

  const links = join(root, "corpus/synthetic/link_fields.pcap");
  // Frame 17 has two 802.1Q tags. The outer 802.1ad tag in 18 is separate.
  assert.deepEqual(run(["-nr", links, "-Y", "vlan.id", "-Tfields",
    "-eframe.number", "-evlan.id", "-evlan.priority", "-evlan.dei"]), [
    "16\t100\t5\tTrue", "17\t4095,7\t7,0\tFalse,False", "18\t300\t1\tFalse", "19\t10\t2\tFalse",
  ]);

  function checkCapture(bytes, queries) {
    const s = Session.streaming();
    try {
      s.push(bytes);
      s.finish();
      // Web custom columns use raw projections. Derived bits can still
      // be filtered and printed via -e. The packed TCI is private everywhere.
      const direct = [legacy, "vlan.trailer", "vlan.etype", "vlan.len"];
      const layout = JSON.parse(s.set_columns(direct.join("\n")));
      assert.ok(layout.ok);
      assert.deepEqual(layout.columns.slice(0, layout.visible), direct);
      for (const name of ["vlan.id", "vlan.priority", "vlan.dei", "vlan.tci"]) {
        assert.equal(JSON.parse(s.set_columns(name)).ok, false, name);
      }
      assert.equal(JSON.parse(s.set_filter("vlan.tci")).ok, false);
      for (const [query, expected] of queries) {
        assert.deepEqual(hits(bytes, query), expected, query);
        assert.ok(JSON.parse(s.set_filter(query)).ok, query);
        for (const indexed of [true, false]) {
          s.set_summary(indexed);
          assert.deepEqual(Array.from(s.scan(0, s.frames()), i => i + 1), expected, query);
        }
      }
    } finally {
      s.free();
    }
  }

  const tags = readFileSync(join(root, "web/examples/vlan.pcap"));
  checkCapture(tags, [
    ["vlan.id == 0", [11]],
    ["vlan.priority == 5", [5, 6]],
    ["vlan.etype == 0x0806", [1, 2]],
  ]);
  // Give the first VLAN frame a length instead of an EtherType, leaving
  // two bytes after the payload. Work on a copy of the little-endian pcap.
  const withLength = Buffer.from(tags);
  const first = 24 + 16;
  assert.equal(withLength.readUInt16BE(first + 16), 0x0806);
  assert.equal(withLength.readUInt32LE(24 + 8), 46);
  withLength.writeUInt16BE(26, first + 16);
  checkCapture(withLength, [
    ["vlan.len == 26", [1]],
    ["vlan.trailer", [1]],
    ["vlan.etype == 0x0806", [2]],
  ]);
  checkCapture(readFileSync(links), [
    ["vlan.dei == 1", [16]],
    ["vlan.id == 7", [17]],
    ["vlan.id == 200", []],
    ["vlan.id == 300", [18]],
  ]);
  checkCapture(tls, [[legacy, [21, 23]]]);
}
