// Local, pre-model replay (#984): the pinned evidence key is independent of
// both interfaces. This is NOT an evaluation of a language model.
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join, resolve } from "node:path";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../../", import.meta.url));
const bin = resolve(process.env.OXISHARK_BIN_DIR ?? join(root, "target/release"));
const executable = name => join(bin, name + (process.platform === "win32" ? ".exe" : ""));
// Reproducible default profile and budgets, not user-specific overrides.
const env = Object.fromEntries(Object.entries(process.env).filter(([key]) =>
  key !== "OXISHARK_COMPAT" && !key.startsWith("OXISHARK_MAX_")));
env.LC_ALL = "C";
const key = JSON.parse(readFileSync(new URL("evidence-cases.json", import.meta.url), "utf8"));

function gitBlob(bytes) {
  return createHash("sha1").update(`blob ${bytes.length}\0`).update(bytes).digest("hex");
}

function cli(capture, query) {
  const result = spawnSync(executable("oxishark"), [
    "-n", "-r", capture, "-Y", query.filter, "-T", "fields", "-E", "aggregator=|",
    ...query.fields.flatMap(field => ["-e", field]),
  ], { env, encoding: "utf8", timeout: 10_000, maxBuffer: 1024 * 1024 });
  assert.equal(result.error, undefined, "CLI must complete");
  assert.equal(result.status, 0, "CLI must exit successfully");
  assert.equal(result.stderr, "", "CLI must not report incomplete input");
  if (result.stdout === "") return [];
  assert.ok(result.stdout.endsWith("\n"), "CLI must return complete TSV rows");
  return result.stdout.slice(0, -1).split("\n").map(row => row.split("\t"));
}

function text(value) {
  if (value === null) return "";
  if (Array.isArray(value)) return value.map(text).join("|");
  if (typeof value === "boolean") return value ? "True" : "False";
  assert.ok(["string", "number"].includes(typeof value), "unexpected cell type");
  return String(value);
}

function observedAnswer(id, rows) {
  switch (id) {
    case "dns-nxdomain":
      assert.ok(rows.every(row => row[2] === 3));
      return Object.fromEntries(rows.map(([frame, name]) => [frame, name]));
    case "dns-other-replies":
      return Object.fromEntries(rows);
    case "dns-requests-only":
      assert.ok(rows.every(row => row[1] === false));
      return rows.map(row => row[0]);
    case "tcp-retransmission":
      return {
        retransmissions: rows.filter(row => text(row[1]) === "1").map(row => row[0]),
        fast: rows.filter(row => text(row[2]) === "1").map(row => row[0]),
      };
    case "http-completions":
      return Object.fromEntries(rows.map(([frame, method, uri, status]) =>
        [frame, method === null ? { status } : { method, uri }]));
    default:
      throw new Error("missing independent projection");
  }
}

function checkPage(answer, fields, frames, remaining, truncated) {
  assert.equal(answer.schema_version, "0");
  assert.equal(answer.complete, true);
  assert.equal(answer.truncated, truncated);
  assert.equal(answer.matched, remaining);
  assert.deepEqual(answer.columns, fields);
  assert.deepEqual(answer.cut_cells ?? [], []);
  assert.deepEqual(answer.text_from_packets ?? [], fields.filter(field =>
    ["dns.qry.name", "http.request.method", "http.request.uri"].includes(field)));
  assert.ok(answer.rows.every(row => Array.isArray(row) && row.length === fields.length));
  assert.deepEqual(answer.rows.map(row => row[0]), frames);
  if (truncated) {
    assert.equal(typeof answer.next_cursor, "string");
    assert.notEqual(answer.next_cursor, "");
  } else {
    assert.equal(answer.next_cursor, null);
  }
}

async function replay(captures) {
  // The entire run has a hard deadline; stdin closes on success. On any
  // failure kill this local process before removing the disposable root.
  const mcp = executable("oxishark-mcp");
  const child = spawn(mcp, ["--root", captures], {
    env, stdio: ["pipe", "pipe", "ignore"], timeout: 30_000, killSignal: "SIGKILL",
  });
  // Distinguish a failed OS spawn from a server that started and then
  // stopped responding. Resolve (rather than reject) until cleanup is armed.
  const started = new Promise(resolve => {
    child.once("spawn", () => resolve(null));
    child.once("error", resolve);
  });
  const exited = new Promise(resolve => {
    child.once("error", error => resolve({ error }));
    child.once("close", (code, signal) => resolve({ code, signal }));
  });
  child.stdin.on("error", () => {}); // A failed child is reported by the response/exit checks.
  const lines = createInterface({ input: child.stdout, crlfDelay: Infinity });
  const replies = lines[Symbol.asyncIterator]();
  let id = 0, requestBytes = 0, responseBytes = 0, shellBytes = 0;
  async function rpc(method, params = {}) {
    const request = JSON.stringify({
      jsonrpc: "2.0", id: ++id, method,
      params: { ...params, _meta: {
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientInfo": { name: "evidence-replay", version: "1" },
        "io.modelcontextprotocol/clientCapabilities": {},
      } },
    }) + "\n";
    requestBytes += Buffer.byteLength(request);
    child.stdin.write(request);
    const { value, done } = await replies.next();
    assert.equal(done, false, "MCP response missing (process exited or timed out)");
    assert.ok(Buffer.byteLength(value) <= 256 * 1024, "oversized MCP response");
    responseBytes += Buffer.byteLength(value) + 1;
    const response = JSON.parse(value);
    assert.equal(response.jsonrpc, "2.0");
    assert.equal(response.id, id);
    assert.equal(response.error, undefined);
    return response.result;
  }
  async function packets(capture, query, options = {}) {
    const result = await rpc("tools/call", { name: "packets",
      arguments: { capture, ...query, count: true, limit: 50, ...options } });
    assert.equal(result.isError, false, "packets tool failed");
    assert.equal(result.content.length, 1);
    assert.equal(result.content[0].type, "text");
    assert.deepEqual(JSON.parse(result.content[0].text), result.structuredContent);
    return result.structuredContent;
  }

  try {
    const startupError = await started;
    if (startupError) {
      throw new Error(
        `Cannot start local MCP executable (${startupError.code ?? "unknown error"}): ${mcp}. ` +
        "Build oxishark-mcp or set OXISHARK_BIN_DIR to the executable directory.",
        { cause: startupError },
      );
    }
    const discovery = await rpc("server/discover");
    assert.deepEqual(discovery.supportedVersions, ["2026-07-28"]);
    const tools = (await rpc("tools/list")).tools;
    assert.deepEqual(tools.map(tool => tool.name).sort(),
      ["list_captures", "log", "packet", "packets", "summary"]);
    assert.ok(tools.every(tool => tool.annotations.readOnlyHint === true));

    let cells = 0, selected = 0, observed = 0, unknown = 0;
    for (const item of key.cases) {
      const { capture, query, expected } = item;
      const answer = await packets(capture, query);
      checkPage(answer, query.fields, expected.frames, expected.frames.length, false);
      const shell = cli(join(captures, capture), query);
      assert.deepEqual(answer.rows.map(row => row.map(text)), shell, `${item.id}: CLI/MCP cells`);
      shellBytes += shell.reduce((sum, row) => sum + Buffer.byteLength(row.join("\t") + "\n"), 0);
      selected += answer.rows.length;
      cells += answer.rows.length * query.fields.length;
      if (expected.status === "observed") {
        assert.deepEqual(observedAnswer(item.id, answer.rows), expected.answer, item.id);
        observed++;
      } else {
        assert.equal(expected.status, "unknown");
        assert.equal(expected.answer, null);
        unknown++; // Context verified, not evidence that a model abstains.
      }
    }
    assert.deepEqual([key.cases.length, selected, cells, observed, unknown], [9, 37, 96, 5, 4]);

    const requestCase = key.cases.find(item => item.id === "dns-requests-only");
    const expected = requestCase.expected.frames;
    let cursor;
    for (let offset = 0; offset < expected.length; offset += 2) {
      const page = await packets(requestCase.capture, requestCase.query,
        { limit: 2, ...(cursor === undefined ? {} : { cursor }) });
      checkPage(page, requestCase.query.fields, expected.slice(offset, offset + 2),
        expected.length - offset, offset + 2 < expected.length);
      cursor = page.next_cursor;
    }

    // Counting all frames detects damage beyond the end of an early page.
    const damaged = await packets("partial.pcap", { filter: "", fields: ["frame.number"] });
    assert.equal(damaged.schema_version, "0");
    assert.equal(damaged.complete, false);
    assert.equal(damaged.next_cursor, null);
    assert.deepEqual(damaged.columns, ["frame.number"]);
    assert.equal(typeof damaged.problem, "string");
    assert.notEqual(damaged.problem, "");
    assert.equal(damaged.matched, 15);
    assert.deepEqual(damaged.rows.map(row => row[0]), Array.from({ length: 15 }, (_, i) => i + 1));
    child.stdin.end();
    assert.deepEqual(await replies.next(), { value: undefined, done: true });
    assert.deepEqual(await exited, { code: 0, signal: null });
    console.log("Pre-model evidence replay: 9/9 frame selections, 96/96 CLI/MCP cells, 5/5 observed projections.");
    console.log("Four unknown questions: context only; no model abstention evaluated. Four pages and partial-input control passed.");
    console.log(`Wire bytes (including discovery, paging and partial controls): sent ${requestBytes}, received ${responseBytes}; nine CLI query stdout bytes ${shellBytes}.`);
  } finally {
    lines.close();
    child.stdin.destroy();
    if (child.pid !== undefined && child.exitCode === null && child.signalCode === null) {
      child.kill("SIGKILL");
    }
    await exited;
  }
}

assert.equal(key.version, 1);
const captures = mkdtempSync(join(tmpdir(), "oxishark-evidence-replay-"));
try {
  assert.deepEqual(Object.keys(key.fixtures).sort(),
    ["nxdomain.pcap", "reassembly.pcap", "retransmission.pcap"]);
  for (const [name, fixture] of Object.entries(key.fixtures)) {
    assert.equal(basename(name), name);
    const bytes = readFileSync(join(root, "web/examples", name));
    assert.equal(gitBlob(bytes), fixture.gitBlob, "fixture identity changed");
    writeFileSync(join(captures, name), bytes);
    if (name === "nxdomain.pcap") writeFileSync(join(captures, "partial.pcap"), bytes.subarray(0, -5));
  }
  await replay(captures);
} finally {
  rmSync(captures, { recursive: true, force: true });
}
