import assert from "node:assert/strict";
import test from "node:test";
import { classifyFile, classifySelection, INPUT_PREFIX_BYTES, MAX_LOG_BYTES } from "../../web/input-kind.mjs";
const bytes = (hex, size = 28, name = "renamed") => new File([Buffer.concat([Buffer.from(hex,"hex"), Buffer.alloc(size-hex.length/2)])], name);
const log = new File(["#separator \\x09\n"], "capture.pcap");
const eve = new File(['{"event_type":"alert"}\n'], "dns.log");
const fake = (prefix, size, reads = []) => ({
  name: "renamed", size,
  slice(start, end) {
    reads.push([start,end]);
    return new Blob([Buffer.from(prefix).subarray(start,end)]);
  },
});
test("capture and compression magic, unrelated names, truncated and empty", async () => {
  for (const magic of ["d4c3b2a1","a1b2c3d4","4d3cb2a1","a1b23c4d","34cdb2a1","a1b2cd34","0a0d0d0a","736e6f6f70000000","1f8b","04224d18","28b52ffd","5f2a4d18"]) {
    assert.deepEqual(await classifyFile(bytes(magic)), {kind:"capture"}, magic);
  }
  for (const magic of ["d4c3b2a1","0a0d0d0a","1f8b","736e6f6f70000000"]) {
    assert.match((await classifyFile(bytes(magic,magic.length/2))).error,/truncated/);
  }
  assert.match((await classifyFile(new File([], "empty"))).error,/Empty/);
});
test("text classification is bounded and discriminates top-level JSON key", async () => {
  assert.equal((await classifyFile(log)).kind,"logs");
  assert.equal((await classifyFile(eve)).kind,"eve");
  for (const line of ['{"event\\u005ftype":"dns"}','{"other":{"x":1},"event_type":"dns"}','broken\n {"event_type":null}','{"event_type":']) {
    assert.equal((await classifyFile(new File([line],"anything"))).kind,"eve",line);
  }
  for (const line of ['{"meta":{"event_type":"dns"}}','{"text":"event_type:foo"}','[\n{"event_type":"dns"}\n]','{"zeek":"dns"}','plain text','not a capture']) {
    assert.ok((await classifyFile(new File([line],"dns.log"))).error,line);
  }
  const seen = [];
  assert.equal((await classifyFile(fake(Buffer.from("d4c3b2a1","hex"), 10 * 2**30, seen))).kind,"capture");
  assert.deepEqual(seen,[[0,8]]);
  seen.length = 0;
  assert.ok((await classifyFile(fake("unknown", 10 * 2**30,seen))).error);
  assert.deepEqual(seen,[[0,8],[0,INPUT_PREFIX_BYTES]]);
});
test("pretty JSON is not confused with independent line-delimited events", async () => {
  for (const source of [
    '{"wrapper":\n{"event_type":"dns"}\n}',
    '{\n "wrapper": [\n {"event_type":"dns"}\n ]\n}',
    '[\n{"event_type":"dns"}\n]',
  ]) {
    assert.match((await classifyFile(new File([source],"renamed"))).error,/not recognized/);
  }
  // A malformed predecessor must not hide independent events. It remains
  // visible as an invalid row in the real EVE reader.
  for (const source of [
    '{"broken":\n{"event_type":"dns"}',
    '{"broken":"unterminated\n{"event_type":"dns"}',
    '{"wrapper":\n{"event_type":"dns"}\n}\n{"event_type":"alert"}',
    'not JSON\n{"event_type":"dns"}',
  ]) {
    assert.equal((await classifyFile(new File([source],"renamed"))).kind,"eve",source);
  }
  // The prefix is incomplete and could still close a pretty outer object.
  const cut = fake('{"wrapper":\n{"event_type":"dns"}', INPUT_PREFIX_BYTES+1);
  assert.match((await classifyFile(cut)).error,/not recognized/);
});
test("selection limits and types are checked before opening anything", async () => {
  const cap = bytes("d4c3b2a1");
  assert.deepEqual(await classifySelection([cap]),{kind:"capture",files:[cap]});
  assert.deepEqual(await classifySelection([log,log]),{kind:"logs",files:[log,log]});
  for (const files of [[cap,eve],[log,cap],[eve,log]]) assert.match((await classifySelection(files)).error,/Mixed/);
  assert.match((await classifySelection([cap,cap])).error,/one capture/);
  assert.match((await classifySelection([eve,eve])).error,/one Suricata/);
  const seen = [];
  assert.match((await classifySelection(Array(17).fill(fake("#separator ",20,seen)))).error,/16 logs/);
  assert.deepEqual(seen,[]);
  assert.match((await classifySelection([fake("#separator ",MAX_LOG_BYTES+1)])).error,/8 MiB/);
  assert.match((await classifySelection(Array(3).fill(fake("#separator ",MAX_LOG_BYTES)))).error,/16 MiB/);
  assert.match((await classifySelection([fake('{"event_type":"dns"}',MAX_LOG_BYTES+1)])).error,/8 MiB/);
  assert.match((await classifySelection([cap,new File(["bad"],"bad")])).error,/File 2/);
  assert.match((await classifySelection([{name:"bad",size:1,slice(){throw Error("private");}}])).error,/Could not read/);
});
test("superseded pending reads never proceed to another prefix or file", async () => {
  let live = true, finish;
  const reads = [];
  const slow = {name:"slow",size:100,slice(start,end) {
    reads.push([start,end]);
    return {arrayBuffer:()=>new Promise(resolve=>{finish=resolve;})};
  }};
  const route = classifySelection([slow,eve],()=>live);
  live = false;
  finish(new Uint8Array(8).buffer);
  assert.equal(await route,null);
  assert.deepEqual(reads,[[0,8]]);
});
