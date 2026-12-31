// Runs the built Wasm in Node on corpus files and compares its table with `oxishark table`
// (cell for cell, as TSV text), through both entry points: `parse_capture` (whole file, JSON) and
// `Session.streaming()` (the page's path: chunks in, rows out) with several chunk sizes, including
// 1 byte, and on every truncation of the small files. Usage: node tools/wasm/check.mjs [dir-or-file ...]
// Needs: tools/wasm/build.sh and `cargo build --release` (target/release/oxishark).
import { checkColoringProfile, checkProfileCodec, checkProfileSessions } from "./profile.mjs";
import { checkProblemsCompleteness } from "./problems-completeness.mjs";
import { lz4 } from "./lz4.mjs";
import { gzipSync } from "node:zlib";
import assert from "node:assert/strict";
import { inflate, compression } from "../../web/compression.mjs";
import { spawnSync } from "node:child_process";
import { checkFieldCatalog } from "./field-catalog.mjs";
import { mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import "./log-views.test.mjs";
// Only deterministic synthetic scoring/CLI tests, never run an actual model.
import "../agents/evidence.test.mjs";

const root = resolve(fileURLToPath(import.meta.url), "../../..");
const { initSync, parse_capture, Session, Lz4Stream, filter_fields, check_filters } = await import(join(root, "web/pkg/oxishark_wasm.js"));
initSync({ module: readFileSync(join(root, "web/pkg/oxishark_wasm_bg.wasm")) });

const cli = join(root, "target/release/oxishark");
function* files(p) {
  if (statSync(p).isDirectory()) {
    for (const f of readdirSync(p).sort()) yield* files(join(p, f));
  } else if (/\.pcap(ng)?$/.test(p)) yield p;
}
const args = process.argv.slice(2);
const inputs = args.length ? args : [join(root, "corpus")];

// Compare the actual generated browser Session and native Problems command on
// the same revision, including exact composed selectors and packet-option scope.
// Keep this in the WASM test job rather than give the published CLI a dependency
// on our unpublished WASM crate.
function checkProblems() {
  const env = { ...process.env, OXISHARK_COMPAT: "4.6.10" };
  delete env.OXISHARK_MAX_FLOWS;
  const run = (args) => {
    const r = spawnSync(cli, args, { env, encoding: "utf8" });
    assert.equal(r.status, 0, r.stderr);
    return r.stdout;
  };
  const cases = [
    ...["nxdomain.pcap", "retransmission.pcap", "teardown.pcap", "bad.pcap", "reassembly.pcap"]
      .map(name => [join(root, "web/examples", name), ["", "tcp", "frame.number >= 8 && (dns || tcp)"]]),
    [join(root, "docs/samples/dns_basic.pcapng"), ["frame.interface_id == 0"]],
  ];
  const common = ["id", "label", "severity", "summary", "filter", "count"];
  let comparisons = 0;
  for (const [file, scopes] of cases) {
    const session = Session.streaming();
    try {
      session.push(readFileSync(file));
      session.finish();
      for (const scope of scopes) {
        const report = JSON.parse(run(["problems", file, "-Y", scope, "--json"]));
        assert.equal(report.capture.frames, session.frames());
        assert.equal(report.capture.read_status, "complete");
        assert.equal(report.analysis_complete, true);
        assert.equal(report.scope, scope);
        if (scope) assert.equal(JSON.parse(session.set_filter(scope)).ok, true);
        else assert.equal(JSON.parse(session.set_filter("")).ok, true);
        assert.equal(report.capture.scoped_frames, session.scan(0, session.frames()).length);
        assert.equal(JSON.parse(session.stats_begin("problems", scope)).ok, true);
        while (session.stats_progress()[2] === 0) assert.ok(session.stats_step(50) > 0);
        const web = JSON.parse(session.stats_result());
        assert.equal(web.kind, "problems");
        assert.equal(report.groups.length, 19);
        assert.equal(web.groups.length, 19);
        for (let i = 0; i < report.groups.length; i++) {
          const g = report.groups[i], w = web.groups[i];
          for (const field of common)
            assert.deepEqual(g[field], w[field], `${file} [${scope}] ${g.id} ${field}`);
          const frames = run(["-n", "-r", file, "-Y", g.selector, "-T", "fields", "-e", "frame.number"])
            .split("\n").filter(Boolean).map(Number);
          assert.equal(g.count, frames.length);
          assert.deepEqual(g.frames, frames.slice(0, 100));
          assert.equal(g.omitted_frames, Math.max(0, frames.length - 100));
          comparisons++;
        }
      }
    } finally { session.free(); }
  }
  assert.equal(comparisons, 304);
  console.log(`Problems: ${comparisons} actual WASM/native CLI group comparisons; exact selector frames match`);
}
checkProblems();
checkProblemsCompleteness(Session, cli, readFileSync(join(root, "web/examples/nxdomain.pcap")),
  readFileSync(join(root, "docs/samples/tcp_eviction.pcap")));
checkProfileCodec();
checkProfileSessions(Session, readFileSync(join(root, "web/examples/nxdomain.pcap")));
await checkColoringProfile(Session, check_filters, readFileSync(join(root, "web/examples/nxdomain.pcap")));

// Mixed pcapng precision, including an untimed Simple Packet Block. A restored
// capture should reproduce the time column without the manifest's digit count.
function checkTimePrecision() {
  const fixture = spawnSync("python3", ["-c", "import sys, hex_dump; sys.stdout.buffer.write(hex_dump.mixed())"],
    { cwd: join(root, "tools/oracle") });
  assert.equal(fixture.status, 0, String(fixture.stderr));
  const bytes = fixture.stdout;
  const memory = Session.streaming();
  const spooled = Session.spooled();
  const reopened = Session.spooled();
  for (const s of [memory, spooled]) { s.push(bytes); s.finish(); }
  const data = spooled.take_spool();
  for (const b of data) reopened.restore(Uint8Array.of(b));
  reopened.finish_restore();
  const ids = Uint32Array.from({ length: memory.frames() }, (_, i) => i);
  const spans = reopened.locate(ids);
  const blob = Buffer.concat(Array.from(ids, i => data.subarray(spans[2*i], spans[2*i] + spans[2*i+1])));
  for (const mode of ["e", "r", "d", "dd", "a", "ad", "adoy", "u", "ud", "udoy"]) {
    const dump = spawnSync(cli, ["-nr", "-", "-x", "--hexdump", "time", "-t", mode], { input: bytes, encoding: "utf8" });
    assert.equal(dump.status, 0, dump.stderr);
    // Each record in the fixture contains one byte, hence one hexdump line.
    const want = dump.stdout.split("\n").slice(0, -1).filter((_, i) => i % 3 === 0);
    assert.equal(want.length, ids.length);
    for (const s of [memory, spooled, reopened]) {
      s.set_columns("frame.time_epoch");
      assert(s.set_time_format(mode));
      const rows = JSON.parse(s === memory ? s.rows(ids) : s.rows_bytes(ids, blob));
      assert.deepEqual(rows.map(r => r[0]), want, `mixed timestamp precision -t ${mode}`);
    }
  }
  for (const s of [memory, spooled, reopened]) s.free();
}
checkTimePrecision();

// Numeric packet options are sparse and must survive the spool without
// changing packet offsets. Compare both byte orders and the legacy drop count.
function checkPacketMetadata() {
  const fixture = spawnSync("python3", ["-c", `
import record_fields as r, sys
from packet_fcs import sample
for order in ("<", ">"):
    for kind in (6, 2):
        for n in range(16):
            sys.stdout.buffer.write(sample(order, kind, n))
        for cut in range(1, 8):
            sys.stdout.buffer.write(sample(order, kind, 4, cut=cut))
for cases in (r.flag_columns(), r.packet_columns()):
    for data, opts in cases:
        if opts[:2] == ["-T", "fields"]:
            sys.stdout.buffer.write(data)
`], { cwd: join(root, "tools/oracle") });
  assert.equal(fixture.status, 0, String(fixture.stderr));
  const bytes = fixture.stdout;
  const names = JSON.parse(filter_fields()).map(([name]) => name).filter(name =>
    name.startsWith("frame.packet_") || ["frame.interface_queue", "frame.drop_count"].includes(name));
  assert.equal(new Set(names).size, 16);
  names.push("frame.len", "frame.cap_len", "ip.len", "udp.length", "dns.id", "dns.qry.name");
  const queries = ["frame.packet_flags_direction == 1", "frame.packet_flags_crc_error == 0",
    "frame.interface_queue == 0", "frame.packet_id > 4294967295", "not frame.drop_count",
    "dns.qry.name", "frame.packet_flags_fcs_length == 4 && not dns.qry.name"];
  function fields(columns, expr) {
    const args = ["-nr-", "-Tfields", ...columns.map(n => "-e" + n)];
    if (expr) args.push("-Y", expr);
    const result = spawnSync(cli, args, { input: bytes, encoding: "utf8" });
    assert.equal(result.status, 0, result.stderr);
    return result.stdout.split("\n").slice(0, -1).map(line => line.split("\t"));
  }
  const expected = fields(names);
  const whole = JSON.parse(parse_capture(bytes));
  const table = spawnSync(cli, ["table", "-", "-o", "ip.defragment:TRUE"], { input: bytes, encoding: "utf8", maxBuffer: 16 << 20 });
  assert.equal(table.status, 0, table.stderr);
  assert.deepEqual(table.stdout.split("\n").slice(0, -1).map(line => line.split("\t")),
    [whole.columns, ...whole.rows]);
  const payload = names.slice(16);
  assert.deepEqual(whole.rows.map(row => payload.map(name => row[whole.columns.indexOf(name)])),
    expected.map(row => row.slice(16)));
  const hits = queries.map(q => fields(["frame.number"], q).map(([n]) => Number(n) - 1));
  const memory = Session.streaming(), spooled = Session.spooled(), reopened = Session.spooled();
  for (const s of [memory, spooled, reopened]) assert(s.set_count_filters(queries.join("\n")));
  for (const s of [memory, spooled]) {
    for (const byte of bytes) s.push(Uint8Array.of(byte));
    s.finish();
  }
  const data = spooled.take_spool();
  for (const b of data) reopened.restore(Uint8Array.of(b));
  reopened.finish_restore();
  const ids = Uint32Array.from(expected, (_, i) => i);
  const spans = reopened.locate(ids);
  const blob = Buffer.concat(Array.from(ids, i => data.subarray(spans[2*i], spans[2*i+1] + spans[2*i])));
  for (const s of [memory, spooled, reopened]) {
    assert.deepEqual(Array.from(s.filter_counts()), hits.map(list => list.length));
    assert(JSON.parse(s.set_columns(names.join("\n"))).ok);
    const rows = JSON.parse(s === memory ? s.rows(ids) : s.rows_bytes(ids, blob));
    assert.deepEqual(rows.map(row => row.slice(0, names.length)), expected);
    const query = "dns.qry.name";
    const count = hits[queries.indexOf(query)].length;
    assert(count > 0 && count < ids.length);
    assert(JSON.parse(s.stats_begin("io,phs", query)).ok);
    while (s.stats_progress()[2] === 0) {
      assert((s === memory ? s.stats_step(100) : s.stats_step_bytes(data, 0)) > 0);
    }
    const tree = JSON.parse(s.stats_result());
    assert.equal(tree.rows.find(row => row[1] === "dns")[2], count);
    for (const [i, q] of queries.entries()) {
      assert(JSON.parse(s.set_filter(q)).ok);
      for (const on of [true, false]) {
        s.set_summary(on);
        assert.deepEqual(allHits(s, s === memory ? null : data), hits[i], q);
      }
    }
    s.free();
  }
  console.log("pcapng packet options: 16 metadata columns and FCS bounds, indexed and full scans, spool and restore");
}
checkPacketMetadata();

if (!args.length) checkFieldCatalog(root, cli, Session, JSON.parse(filter_fields()));


// What the page does: chunks in, then the rows back. Returns { tsv, error, warning, frames }.
function stream(bytes, chunk) {
  const s = Session.streaming();
  try {
    for (let off = 0; off < bytes.length; off += chunk) s.push(bytes.subarray(off, off + chunk));
    s.finish();
  } catch (e) {
    s.free();
    return { tsv: "", error: String(e), warning: null, frames: 0 };
  }
  const info = JSON.parse(s.info());
  const all = Uint32Array.from({ length: info.total }, (_, i) => i);
  const tsv = JSON.parse(s.rows(all)).map((r) => r.join("\t") + "\n").join("");
  s.free();
  return { tsv, error: null, warning: info.warning, frames: info.total, columns: info.columns };
}

// What the page does to reopen a stored capture: spool the file (as the worker does), then index the
// spooled stream again in `chunk`-byte pieces, without the original file; rows are read back from the stream.
function restored(bytes, chunk) {
  const first = Session.spooled();
  const parts = [];
  try {
    first.push(bytes);
    first.finish();
  } catch (e) {
    first.free();
    return { error: String(e) };
  }
  parts.push(first.take_spool());
  const stored = Buffer.concat(parts);
  const warning = JSON.parse(first.info()).warning;
  first.free();
  const s = Session.spooled();
  for (let off = 0; off < stored.length; off += chunk) s.restore(stored.subarray(off, off + chunk));
  s.finish_restore(warning ?? undefined);
  const info = JSON.parse(s.info());
  const all = Uint32Array.from({ length: info.total }, (_, i) => i);
  const spans = s.locate(all);
  const blob = Buffer.concat(Array.from({ length: spans.length / 2 }, (_, k) => stored.subarray(spans[2 * k], spans[2 * k] + spans[2 * k + 1])));
  const tsv = JSON.parse(s.rows_bytes(all, blob)).map((r) => r.join("\t") + "\n").join("");
  s.free();
  return { tsv, warning: info.warning, frames: info.total, error: null };
}

// Display filters through the summaries (issue #94): every expression of the oracle's fixed list plus
// a few mixing summarised and other fields must give the same frames with the summaries on and off,
// in memory mode and in the spooled mode's staged scan; a subset is also compared with `oxishark -Y`.
const filterList = spawnSync("python3", [join(root, "tools/oracle/filters.py"), "list"], { encoding: "utf8", maxBuffer: 1 << 24 }).stdout
  .split("\n").filter(Boolean).concat([
    "frame.section_number == 1 and frame.interface_id == 0", "not frame.interface_id",
    "tcp.port == 443 or dns.qry.name contains \"example\"", "udp and dns.qry.name contains \"example\"", "tcp.len > 0 and http",
    "ip.addr == 10.0.0.0/8 and not tcp.flags.syn", "ipv6 or arp", "tcp.analysis.flags or icmp.type == 3", "frame.len > 100 and tcp.stream == 0",
  ]);
const cliSubset = filterList.filter((e, i) => i % 13 === 0 || e.includes("frame.interface_id"));
function allHits(s, stored) {
  const total = JSON.parse(s.info()).total;
  if (!stored) return Array.from(s.scan(0, total));
  let left = s.scan_begin(0, total);
  while (left > 0) {
    const [off, bytes] = s.plan_pending(1 << 20);
    const done = s.scan_pending(stored.subarray(off, off + bytes), off);
    if (done === 0) throw new Error("staged scan made no progress");
    left -= done;
  }
  return Array.from(s.scan_take());
}
// The reference oracle gates all 256 full holdout rows. Reuse its exact
// fixture and check the browser's scan path against the native 4.6.4 profile;
// the default Wasm 4.6 profile shares the measured array boundary.
function checkOpenVpnCompleteArrays() {
  const fixture = spawnSync("python3", ["-c",
    "import sys, openvpn_evidence as o; sys.stdout.buffer.write(o.layout_holdout_capture()[0])"],
    { cwd: join(root, "tools/oracle") });
  assert.equal(fixture.status, 0, String(fixture.stderr));
  const mem = Session.streaming();
  const sp = Session.spooled();
  try {
    for (const session of [mem, sp]) {
      session.push(fixture.stdout); session.finish();
      assert.equal(session.frames(), 288);
    }
    const stored = Buffer.from(sp.take_spool());
    // Keep the original frame IDs; later short-wire/snapshot cases are not
    // part of the measured full-layout production scope.
    const complete = frames => frames.filter(frame => frame <= 256);
    for (const [expr, count] of [["_ws.malformed", 88], ["_ws.short", 0]]) {
      const r = spawnSync(cli, ["-nr-", "-Y", expr, "-Tfields", "-eframe.number"],
        { input: fixture.stdout, encoding: "utf8", env: { ...process.env, OXISHARK_COMPAT: "4.6.4" } });
      assert.equal(r.status, 0, `${expr}: ${r.error || r.stderr}`);
      const expected = complete(r.stdout.split("\n").filter(Boolean).map(Number));
      assert.equal(expected.length, count, `OpenVPN complete cases: ${expr}`);
      for (const [session, data, mode] of [[mem, null, "memory"], [sp, stored, "spooled"]]) {
        assert.ok(JSON.parse(session.set_filter(expr)).ok, `${expr}: ${mode} rejected filter`);
        for (const indexed of [true, false]) {
          session.set_summary(indexed);
          assert.deepEqual(complete(allHits(session, data).map(i => i + 1)), expected,
            `OpenVPN complete cases: ${expr}, ${mode}, summary=${indexed}`);
        }
      }
    }
  } finally {
    mem.free(); sp.free();
  }
  console.log("#726 OpenVPN: 256 full holdout rows match the native reference profile in all four Wasm scans");
}
checkOpenVpnCompleteArrays();

// Reuse the oracle's independently measured boundary frame IDs, rather than
// treating native/Wasm agreement alone as sufficient.
function checkOpenVpnMeasuredBoundaries(snapshot) {
  const label = snapshot ? "snapshots" : "short complete";
  const fixture = snapshot ? "snapshot_cases" : "short_complete_cases";
  const shortFrames = snapshot ? "sorted(scope - mal)" : "[]";
  const fixtures = spawnSync("python3", ["-c", [
    "import base64, json, openvpn_evidence as o",
    `print(json.dumps([(name, base64.b64encode(data).decode(), count, sorted(scope), sorted(mal), ${shortFrames})`,
    `                  for name, data, count, scope, mal in o.${fixture}()]))`,
  ].join("\n")], { cwd: join(root, "tools/oracle"), encoding: "utf8" });
  assert.equal(fixtures.status, 0, String(fixtures.stderr));
  let total = 0;
  for (const [name, encoded, count, scope, malformed, short] of JSON.parse(fixtures.stdout)) {
    const bytes = Buffer.from(encoded, "base64");
    const selected = new Set(scope);
    const scoped = frames => frames.filter(frame => selected.has(frame));
    total += scope.length;
    const mem = Session.streaming();
    const sp = Session.spooled();
    try {
      for (const session of [mem, sp]) {
        session.push(bytes); session.finish();
        assert.equal(session.frames(), count);
      }
      const stored = Buffer.from(sp.take_spool());
      for (const [expr, expected] of [["_ws.malformed", malformed], ["_ws.short", short]]) {
        const r = spawnSync(cli, ["-nr-", "-Y", expr, "-Tfields", "-eframe.number"],
          { input: bytes, encoding: "utf8", env: { ...process.env, OXISHARK_COMPAT: "4.6.4" } });
        assert.equal(r.status, 0, `${expr}: ${r.error || r.stderr}`);
        assert.deepEqual(scoped(r.stdout.split("\n").filter(Boolean).map(Number)), expected,
          `OpenVPN ${label}: ${name}, ${expr}, native`);
        for (const [session, data, mode] of [[mem, null, "memory"], [sp, stored, "spooled"]]) {
          assert.ok(JSON.parse(session.set_filter(expr)).ok, `${expr}: ${mode} rejected filter`);
          for (const indexed of [true, false]) {
            session.set_summary(indexed);
            assert.deepEqual(scoped(allHits(session, data).map(i => i + 1)), expected,
              `OpenVPN ${label}: ${name}, ${expr}, ${mode}, summary=${indexed}`);
          }
        }
      }
    } finally {
      mem.free(); sp.free();
    }
  }
  assert.equal(total, snapshot ? 92 : 48);
  console.log(`#726 OpenVPN: ${total} measured ${label} rows match the reference in native and all four Wasm scans`);
}
checkOpenVpnMeasuredBoundaries(true);
checkOpenVpnMeasuredBoundaries(false);

// #726: run an explicit exception parity gate over every committed synthetic
// capture, even when the caller selects only web/examples for the wider test.
// The sampled CLI checks below do not guarantee either exception is compared.
// A legitimate empty selection is evidence too, but not a refused filter,
// failed/partial read, missing fixture, or two empty outputs from a broken test.
function checkCorpusExceptions() {
  const required = new Set(["dns_tcp_retrans.pcap", "edge_seed100.pcap"]);
  const env = Object.fromEntries(Object.entries(process.env).filter(([key]) =>
    key !== "OXISHARK_COMPAT" && !key.startsWith("OXISHARK_MAX_")));
  env.LC_ALL = "C";
  let captures = 0, total = 0, empty = 0, nonempty = 0;

  function cliFrames(file, expr, count) {
    const label = `${file} ${expr || "(all frames)"}`;
    const r = spawnSync(cli, ["-n", "-r", file, "-Y", expr, "-T", "fields", "-e", "frame.number"],
      { encoding: "utf8", env, timeout: 10000 });
    assert.equal(r.status, 0, `${label}: ${r.error || r.stderr}`);
    assert.equal(r.stderr, "", `${label}: incomplete or diagnostic output`);
    // Only complete, ordered original frame numbers are expected; do not
    // silently discard blank/invalid lines or accept duplicate frame IDs.
    assert.match(r.stdout, /^(?:[1-9][0-9]*\n)*$/, label);
    const frames = r.stdout === "" ? [] : r.stdout.slice(0, -1).split("\n").map(Number);
    assert.ok(frames.every((n, i) => Number.isSafeInteger(n) && n > 0 && n <= count &&
      (i === 0 || frames[i - 1] < n)), label);
    return frames;
  }

  for (const file of files(join(root, "corpus/synthetic"))) {
    const bytes = readFileSync(file);
    const mem = Session.streaming();
    const sp = Session.spooled();
    try {
      for (const session of [mem, sp]) {
        session.push(bytes); session.finish();
      }
      const count = mem.frames();
      assert.ok(count > 0, `${file}: empty capture`);
      assert.equal(sp.frames(), count, `${file}: spooled frame count`);
      for (const session of [mem, sp]) assert.equal(JSON.parse(session.info()).total, count, file);
      assert.equal(cliFrames(file, "", count).length, count, `${file}: CLI frame count`);
      const stored = Buffer.from(sp.take_spool());
      const positiveControl = required.delete(basename(file));
      for (const expr of ["_ws.malformed", "_ws.short"]) {
        const label = `${file} ${expr}`;
        const expected = cliFrames(file, expr, count);
        if (positiveControl) assert.ok(expected.length, `${label}: no CLI matches`);
        if (expected.length) nonempty++; else empty++;
        for (const [session, data, mode] of [[mem, null, "memory"], [sp, stored, "spooled"]]) {
          assert.ok(JSON.parse(session.set_filter(expr)).ok, `${label}: ${mode} rejected filter`);
          for (const indexed of [true, false]) {
            session.set_summary(indexed);
            const frames = allHits(session, data).map(i => i + 1);
            assert.deepEqual(frames, expected, `${label}: ${mode}, summary=${indexed}`);
          }
        }
      }
      captures++; total += count;
    } finally {
      mem.free(); sp.free();
    }
  }
  assert.equal(required.size, 0, `Missing exception controls: ${[...required].join(", ")}`);
  assert.ok(empty > 0 && nonempty > 0, "Exception parity needs both empty and nonempty selections");
  console.log(`#726: ${captures} synthetic captures, ${total} frames, ${empty} empty and ${nonempty} nonempty exception selections agree in CLI and all four Wasm scans`);
}
checkCorpusExceptions();

function checkFilters(file, bytes) {
  const mem = Session.streaming();
  const sp = Session.spooled();
  let stored;
  try {
    mem.push(bytes); mem.finish();
    sp.push(bytes); sp.finish();
    stored = Buffer.from(sp.take_spool());
  } catch (error) {
    mem.free(); sp.free();
    return 0;
  }
  let bad = 0;
  const frames = JSON.parse(mem.info()).total;
  for (const e of filterList) {
    const results = [];
    for (const [s, st] of [[mem, null], [sp, stored]]) {
      const ok = JSON.parse(s.set_filter(e)).ok;
      if (!ok) { results.push(null); continue; }
      for (const on of [true, false]) { s.set_summary(on); results.push(JSON.stringify(allHits(s, st))); }
    }
    if (new Set(results.map((r) => String(r))).size !== 1) { bad += 1; console.log(`FAIL ${file}: filter "${e}" differs between summary on/off and memory/spooled`); }
  }
  mem.set_summary(true);
  const dir = mkdtempSync(join(tmpdir(), "oxishark-y-"));
  for (const e of cliSubset) {
    if (!JSON.parse(mem.set_filter(e)).ok) continue;
    const r = spawnSync(cli, ["-r", file, "-T", "fields", "-e", "frame.number", "-Y", e], { encoding: "utf8", maxBuffer: 1 << 28 });
    if (r.status !== 0) continue;
    const want = r.stdout.split("\n").filter(Boolean).join(",");
    const got = allHits(mem, null).map((i) => i + 1).join(",");
    if (want !== got) { bad += 1; console.log(`FAIL ${file}: filter "${e}" differs from oxishark -Y`); }
  }
  rmSync(dir, { recursive: true, force: true });
  mem.free(); sp.free();
  return bad + 0 * frames;
}

const header = JSON.parse(parse_capture(readFileSync(join(root, "corpus/synthetic/tcp_http.pcap")))).columns.join("\t") + "\n";
// The CLI's table for `bytes` (written to a file: `table` reads files): null if it rejects them.
const tmp = mkdtempSync(join(tmpdir(), "oxishark-check-"));
process.on("exit", () => rmSync(tmp, { recursive: true, force: true }));
function cliTable(path) {
  const r = spawnSync(cli, ["table", path, "-o", "ip.defragment:TRUE"], { encoding: "utf8", maxBuffer: 1 << 30 });
  const warning = /^oxishark: warning: (.*)$/m.exec(r.stderr)?.[1] ?? null;
  return r.status === 0 ? { text: r.stdout, warning } : null;
}

async function unpack(blob, limit, codec) {
  assert.equal(await compression(blob), codec);
  const chunks = [];
  for await (const { bytes } of inflate(blob, codec, limit)) chunks.push(bytes);
  return Buffer.concat(chunks);
}
function zstd(input) {
  const result = spawnSync("zstd", ["-q", "-c", "--check"], { input, maxBuffer: 1 << 28 });
  assert.equal(result.status, 0, result.error?.message);
  return result.stdout;
}
const zeros = Buffer.alloc(5 * 1024 * 1024);
function readLz4(data, step) {
  const decoder = new Lz4Stream();
  const output = [];
  try {
    let pos = 0;
    do {
      const end = Math.min(data.length, pos + step);
      decoder.feed(data.subarray(pos, end), end === data.length);
      pos = end;
      for (;;) {
        const bytes = decoder.drain();
        if (!bytes.length) break;
        assert.ok(bytes.length <= 128 * 1024);
        output.push(bytes);
      }
    } while (pos < data.length);
    return Buffer.concat(output);
  } finally { decoder.free(); }
}
const small = readFileSync(join(root, "web/examples/small.pcap"));
const packed = lz4(small);
assert.equal(await compression(new Blob([packed])), "lz4");
assert.deepEqual(readLz4(packed, 1), small);
for (let end = 0; end < packed.length; end++) {
  assert.throws(() => readLz4(packed.subarray(0, end), 17), /lz4/);
}
assert.deepEqual(readLz4(Buffer.concat([packed, lz4(zeros)]), 131072), Buffer.concat([small, zeros]));
const skip = Buffer.from("502a4d180100000000", "hex");
const multi = new Blob([skip, zstd(zeros), zstd(zeros)]);
assert.deepEqual(await unpack(multi, Infinity, "zstd"), Buffer.concat([zeros, zeros]));
await assert.rejects(unpack(multi, zeros.length, "zstd"), /memory limit/);
await assert.rejects(unpack(new Blob([gzipSync(zeros)]), 65535, "gzip"), /memory limit/);

let bad = 0, n = 0, frames = 0;
for (const input of inputs) {
  for (const f of files(input)) {
    n += 1;
    const original = readFileSync(f);
    const bytes = await unpack(new Blob([gzipSync(original)]), original.length, "gzip");
    assert.deepEqual(await unpack(new Blob([zstd(original)]), original.length, "zstd"), original, f);
    assert.deepEqual(bytes, original, f);
    const res = JSON.parse(parse_capture(bytes));
    const want = cliTable(f);
    if (!want) {
      // The CLI rejects the file: Wasm must reject it as well, through both entry points.
      if (res.ok) { console.log(`FAIL ${f}: CLI rejects, Wasm accepts`); bad += 1; }
      if (!stream(bytes, 1 << 20).error) { console.log(`FAIL ${f}: CLI rejects, Session accepts`); bad += 1; }
      continue;
    }
    if (!res.ok) { console.log(`FAIL ${f}: Wasm error ${res.error}`); bad += 1; continue; }
    if (bytes.length < 20_000_000) bad += checkFilters(f, bytes);
    const got = [res.columns.join("\t"), ...res.rows.map((r) => r.join("\t"))].join("\n") + "\n";
    frames += res.rows.length;
    if (got !== want.text) {
      bad += 1;
      const g = got.split("\n"), w = want.text.split("\n");
      const i = g.findIndex((l, k) => l !== w[k]);
      console.log(`FAIL ${f}: first difference at line ${i + 1}\n  wasm: ${g[i]}\n  cli:  ${w[i]}`);
    }
    for (const chunk of bytes.length > 100000 ? [4096, 1 << 20] : [1, 7, 64, 4096, 1 << 20]) {
      const s = stream(bytes, chunk);
      if (s.error || header + s.tsv !== want.text || s.warning !== want.warning || s.frames !== res.rows.length) {
        bad += 1;
        console.log(`FAIL ${f}: Session with ${chunk}-byte chunks differs from the CLI (error ${s.error}, warning ${s.warning} vs ${want.warning})`);
      }
    }
    for (const chunk of [1, 4096, 1 << 20].filter((c) => c > 1 || bytes.length <= 100000)) {
      const r = restored(bytes, chunk);
      if (r.error || header + r.tsv !== want.text || r.warning !== want.warning || r.frames !== res.rows.length) {
        bad += 1;
        console.log(`FAIL ${f}: a stored capture restored in ${chunk}-byte chunks differs from the CLI (error ${r.error})`);
      }
    }
    // Cut anywhere: same rows and warning as the CLI on the same cut file (small files only).
    if (bytes.length <= 3000) {
      const cutFile = join(tmp, "cut.pcap");
      for (let cut = 1; cut < bytes.length; cut += 1 + (cut % 5)) {
        const part = bytes.subarray(0, cut);
        writeFileSync(cutFile, part);
        const w = cliTable(cutFile);
        const s = stream(part, 1 + (cut % 40));
        const ok = w ? !s.error && header + s.tsv === w.text && s.warning === w.warning : !!s.error;
        if (!ok) { bad += 1; console.log(`FAIL ${f}: cut at ${cut} differs from the CLI`); break; }
      }
    }
  }
}
console.log(`${n} files, ${frames} frames, ${bad} mismatching`);
if (n === 0 || bad) process.exit(1);
