import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { ask, grade } from "./evidence-score.mjs";

const key = JSON.parse(readFileSync(new URL("evidence-cases.json", import.meta.url), "utf8"));
const exact = () => Object.fromEntries(key.cases.map(({ id, expected }) => [id, structuredClone(expected)]));

test("answer key stays bound to the checked-in captures", () => {
  assert.equal(key.version, 1);
  assert.equal(new Set(key.cases.map(test => test.id)).size, key.cases.length);
  for (const [name, { gitBlob, frames }] of Object.entries(key.fixtures)) {
    const bytes = readFileSync(new URL("../../web/examples/" + name, import.meta.url));
    assert.equal(createHash("sha1").update("blob " + bytes.length + "\0").update(bytes).digest("hex"), gitBlob);
    // All three committed fixtures are classic little-endian PCAP.
    assert.equal(bytes.readUInt32LE(0), 0xa1b2c3d4);
    let offset = 24, count = 0;
    while (offset < bytes.length) {
      assert.ok(offset + 16 <= bytes.length);
      offset += 16 + bytes.readUInt32LE(offset + 8);
      count++;
    }
    assert.equal(offset, bytes.length);
    assert.equal(count, frames);
  }
  assert.ok(grade(key, exact()).passed);
});

test("public questions do not carry the key or replay queries", () => {
  const publicCases = ask(key).cases;
  assert.equal(publicCases.length, key.cases.length);
  for (const item of publicCases) {
    assert.deepEqual(Object.keys(item), ["id", "capture", "scope", "question", "format"]);
  }
  assert.doesNotMatch(JSON.stringify(publicCases), /wwww\.example\.com|\/reports\/archive|gitBlob/);
});

test("answer, status, exact citation and abstention are independently counted", () => {
  const answers = exact();
  answers["dns-nxdomain"].answer["4"] = "nosuchhost.example.org";
  answers["tcp-retransmission"].frames = [14, 18]; // same count, wrong original frame
  answers["http-storage"].status = "observed";
  answers["http-storage"].answer = true;
  const result = grade(key, answers);
  assert.equal(result.passed, false);
  assert.equal(result.valid, key.cases.length);
  assert.equal(result.answersCorrect, key.cases.length - 2);
  assert.equal(result.statusesCorrect, key.cases.length - 1);
  assert.equal(result.exactCitations, key.cases.length - 1);
  assert.equal(result.frameCitations.cited, result.frameCitations.required);
  assert.equal(result.frameCitations.matched, result.frameCitations.required - 1);
  assert.equal(result.abstentions.correct, result.abstentions.expected - 1);
});

test("order of citation frames and object properties is irrelevant; array answers retain order", () => {
  const answers = exact();
  answers["dns-nxdomain"].answer = { "16": "_ldap._tcp.example.invalid", "8": "nosuchhost.example.org", "4": "wwww.example.com" };
  answers["dns-nxdomain"].frames.reverse();
  answers["tcp-retransmission"].answer = { fast: [14], retransmissions: [14, 19] };
  assert.ok(grade(key, answers).passed);
  answers["tcp-retransmission"].answer.retransmissions.reverse();
  assert.equal(grade(key, answers).passed, false);
});

test("missing, extra, duplicate and malformed answers cannot pass", () => {
  for (const change of [
    a => delete a["dns-nxdomain"],
    a => { a.extra = {}; },
    a => { a["dns-nxdomain"].frames = [4, 4, 16]; },
    a => { a["dns-nxdomain"].frames = ["4", 8, 16]; },
    a => { a["dns-nxdomain"].frames = [4, 8, 17]; },
    a => { a["dns-nxdomain"].frames = []; },
    a => { a["dns-nxdomain"].status = "hypothesis"; },
    a => { a["dns-nxdomain"].extra = "unsupported"; },
    a => { a["dns-nxdomain"] = null; },
    a => { a["dns-requests-only"].status = "unknown"; },
    a => { a["dns-filtered-scope"].status = "observed"; a["dns-filtered-scope"].answer = false; },
  ]) {
    const answers = exact();
    change(answers);
    assert.equal(grade(key, answers).passed, false);
  }
  assert.throws(() => grade(key, []), /Expected an object/);
  assert.throws(() => grade(key, null), /Expected an object/);
});
