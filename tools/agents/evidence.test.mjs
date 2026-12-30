import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";
import { ask, compare, grade } from "./evidence-score.mjs";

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


const unknownMetrics = () => ({
  elapsedMs: null, toolCalls: null, bytesReturned: null, toolErrors: null,
  unsupportedClaims: null, privacy: null,
});
const run = (mode, answers = exact(), metrics = unknownMetrics()) => ({ mode, answers, metrics });
const comparison = (...runs) => ({ version: 1, runs });

test("compare repeats without hiding missing interfaces, bad answers or unmeasured metrics", () => {
  const answers = exact();
  answers["tcp-retransmission"].frames = [14, 18];
  const report = compare(key, comparison(
    run("shell-with-guide", answers, { ...unknownMetrics(), elapsedMs: 0, toolCalls: 4, toolErrors: 1 }),
    run("read-only-mcp"),
    run("shell-with-guide"),
  ));
  assert.equal(report.allInterfacesRepresented, false);
  assert.equal(report.operatorMetricsVerified, false);
  const [shell, guide, mcp] = report.conditions;
  assert.deepEqual(shell, { mode: "shell-without-guide", runCount: 0, totals: null, runs: [] });
  assert.equal(guide.runCount, 2);
  assert.equal(guide.totals.exactPasses, 1);
  assert.equal(guide.totals.questions, 2 * key.cases.length);
  assert.equal(guide.totals.answersCorrect, 2 * key.cases.length);
  assert.equal(guide.totals.exactCitations, 2 * key.cases.length - 1);
  assert.equal(guide.totals.frameCitations.matched, guide.totals.frameCitations.required - 1);
  assert.deepEqual(guide.runs.map(r => r.run), [1, 2]);
  assert.equal(guide.runs[0].operatorMetrics.elapsedMs, 0);
  assert.equal(guide.runs[1].operatorMetrics.elapsedMs, null);
  assert.equal(guide.runs[0].operatorMetrics.privacy, null);
  assert.equal(mcp.totals.exactPasses, 1);
  assert.equal(compare(key, comparison(run("shell-without-guide"), run("shell-with-guide"),
    run("read-only-mcp"))).allInterfacesRepresented, true);
});

test("compare never echoes supplied answer values or extra answer ids", () => {
  const answers = exact();
  answers["dns-nxdomain"].answer = "PRIVATE_INPUT_SENTINEL";
  answers["PRIVATE_EXTRA_ID"] = {};
  const manifest = comparison(run("read-only-mcp", answers, {
    ...unknownMetrics(), privacy: "unintended-disclosure-observed", unsupportedClaims: 2,
  }));
  const report = compare(key, manifest);
  const [actual] = report.conditions[2].runs;
  assert.equal(actual.score.extraAnswers, 1);
  assert.equal(actual.score.passed, false);
  assert.equal(actual.operatorMetrics.privacy, "unintended-disclosure-observed");
  assert.equal(actual.operatorMetrics.unsupportedClaims, 2);
  assert.doesNotMatch(JSON.stringify(report), /PRIVATE_INPUT_SENTINEL|PRIVATE_EXTRA_ID/);
  actual.operatorMetrics.unsupportedClaims = 99;
  assert.equal(manifest.runs[0].metrics.unsupportedClaims, 2);
});

test("reject unbounded, ambiguous or nonnumeric comparison records", () => {
  const good = run("read-only-mcp");
  for (const invalid of [
    null, {}, { version: 2, runs: [good] }, comparison(), comparison({ ...good, mode: "other" }),
    comparison({ ...good, source: "private.pcap" }), comparison({ ...good, answers: [] }),
    comparison({ ...good, metrics: {} }), comparison({ ...good, metrics: { ...unknownMetrics(), extra: 1 } }),
    comparison(run(good.mode, exact(), { ...unknownMetrics(), elapsedMs: -1 })),
    comparison(run(good.mode, exact(), { ...unknownMetrics(), bytesReturned: 0.5 })),
    comparison(run(good.mode, exact(), { ...unknownMetrics(), toolCalls: Number.MAX_SAFE_INTEGER + 1 })),
    comparison(run(good.mode, exact(), { ...unknownMetrics(), toolErrors: 2, toolCalls: 1 })),
    comparison(run(good.mode, exact(), { ...unknownMetrics(), unsupportedClaims: "0" })),
    comparison(run(good.mode, exact(), { ...unknownMetrics(), privacy: true })),
    comparison(...Array.from({ length: 11 }, () => good)),
    comparison(...Array.from({ length: 31 }, () => good)),
  ]) assert.throws(() => compare(key, invalid));
  assert.equal(compare(key, comparison(...Array.from({ length: 10 }, () => good))).conditions[2].runCount, 10);
});

test("local CLI comparison is a report, not a pass gate; rejects duplicate JSON and invalid UTF-8", () => {
  const dir = mkdtempSync(join(tmpdir(), "oxishark-evidence-"));
  try {
    const path = join(dir, "PRIVATE_PATH_SENTINEL.json");
    const invoke = (mode, input) => {
      writeFileSync(path, input);
      return spawnSync(process.execPath, [fileURLToPath(new URL("evidence.mjs", import.meta.url)), mode, path], {
        encoding: "utf8",
      });
    };
    const answers = exact();
    answers["dns-nxdomain"].answer = "PRIVATE_INPUT_SENTINEL";
    const manifest = comparison(run("shell-with-guide", answers));
    let result = invoke("--compare", JSON.stringify(manifest));
    assert.equal(result.status, 0);
    assert.equal(JSON.parse(result.stdout).conditions[1].runs[0].score.passed, false);
    assert.doesNotMatch(result.stdout + result.stderr, /PRIVATE_INPUT_SENTINEL|PRIVATE_PATH_SENTINEL/);
    result = invoke("--grade", JSON.stringify(answers));
    assert.equal(result.status, 1);
    assert.doesNotMatch(result.stdout + result.stderr, /PRIVATE_INPUT_SENTINEL|PRIVATE_PATH_SENTINEL/);
    for (const [mode, value] of [
      ["--compare", JSON.stringify(manifest).replace('"version":1', '"version":2,"vers\\u0069on":1')],
      ["--grade", '{"dns-nxdomain":{},"dns-nxdomain":{}}'],
      ["--grade", Buffer.from([0xff])],
      ["--compare", "[".repeat(33) + "]".repeat(33)],
      ["--compare", " ".repeat(256 * 1024 + 1)],
    ]) {
      result = invoke(mode, value);
      assert.equal(result.status, 2);
      assert.equal(result.stdout, "");
      assert.doesNotMatch(result.stderr, /PRIVATE_INPUT_SENTINEL|PRIVATE_PATH_SENTINEL/);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

function failedReplay(prepare) {
  const dir = mkdtempSync(join(tmpdir(), "oxishark-replay-test-"));
  try {
    const bin = join(dir, "bin");
    mkdirSync(bin);
    const mcp = join(bin, "oxishark-mcp" + (process.platform === "win32" ? ".exe" : ""));
    prepare(mcp);
    const result = spawnSync(process.execPath, [
      fileURLToPath(new URL("evidence-replay.mjs", import.meta.url)),
    ], {
      env: { ...process.env, OXISHARK_BIN_DIR: bin, TMPDIR: dir, TEMP: dir, TMP: dir },
      encoding: "utf8",
      timeout: 10_000,
    });
    assert.equal(result.error, undefined);
    assert.equal(result.signal, null);
    assert.notEqual(result.status, 0);
    assert.equal(result.stdout, "");
    // Even on failed startup the replay must delete its disposable capture root.
    assert.deepEqual(readdirSync(dir), ["bin"]);
    return result.stderr;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test("evidence replay identifies a missing MCP executable", () => {
  const error = failedReplay(() => {});
  assert.match(error, /Cannot start local MCP executable \(ENOENT\)/);
  assert.match(error, /Build oxishark-mcp or set OXISHARK_BIN_DIR/);
  assert.doesNotMatch(error, /MCP response missing/);
});

test("evidence replay identifies a non-executable MCP file", {
  skip: process.platform === "win32",
}, () => {
  const error = failedReplay(path => writeFileSync(path, "#!/bin/sh\nexit 0\n", { mode: 0o600 }));
  assert.match(error, /Cannot start local MCP executable \(EACCES\)/);
  assert.doesNotMatch(error, /MCP response missing/);
});

test("evidence replay distinguishes a started server with no response", {
  skip: process.platform === "win32",
}, () => {
  const error = failedReplay(path => writeFileSync(path, "#!/bin/sh\nexit 0\n", { mode: 0o700 }));
  assert.match(error, /MCP response missing/);
  assert.doesNotMatch(error, /Cannot start local MCP executable/);
});
