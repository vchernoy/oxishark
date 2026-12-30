// Pure model and actual worker orchestration checks. The fake session proves message lifetime,
// compact result usage and UI state labels, not native packet semantics or a real browser.
// The native tests and overview-ui.mjs cover those separately.
import assert from "node:assert/strict";
import { captureMetrics, analysisMetrics, drawOverview } from "../../web/overview.mjs";
import { createStats } from "../../web/worker-stats.js";
import { setupStats } from "../../web/stats.js";
import { checkOverviewState } from "./overview-state-check.mjs";

const byId = (items, id) => items.find((m) => m.id === id);
const facts = { total: 16, captured_bytes: "1662", timed_frames: 16, span_ns: "7117000000" };
assert.equal(byId(captureMetrics(facts), "frames").value, "16");
assert.equal(byId(captureMetrics(facts), "duration").value, "7.117 s");
assert.equal(byId(captureMetrics(facts), "captured-bytes").value, "1,662");
assert.notEqual(byId(captureMetrics(facts), "captured-bytes").partial, true);
assert.equal(byId(captureMetrics({ ...facts, warning: "short read" }), "captured-bytes").partial, true);
assert.equal(byId(captureMetrics({ ...facts, timed_frames: 7 }), "duration").partial, true);
assert.equal(byId(captureMetrics({ ...facts, span_ns: null, timed_frames: 0 }), "duration").value, "Unavailable");
assert.equal(byId(captureMetrics({ ...facts, span_ns: "0" }), "duration").value, "0 s");
assert.equal(byId(captureMetrics({ captured_bytes: "9007199254740993" }), "captured-bytes").value, "9,007,199,254,740,993");
const group = { id: "nxdomain", count: 1001, filter: "dns.flags.rcode == 3" };
const data = { kind: "overview",
  problems: { ok: true, kind: "problems", groups: [group, { id: "http-5xx", count: 0, filter: "http.response.code >= 500 && http.response.code <= 599" }] },
  connections: { ok: true, connections: 8, tcp_connections: 0, failed_attempts: 0 },
  notices: { ok: true, count: 1, builtin: [{ name: "DNS::NXDOMAIN_Storm", on: true }], remark: "" } };
const rows = analysisMetrics(data, { profile: {} });
assert.equal(byId(rows, "nxdomain").value, "1,001");
assert.equal(byId(rows, "nxdomain").action.filter, group.filter);
assert.equal(byId(rows, "http-5xx").value, "0");
assert.equal(byId(rows, "http-4xx").value, "Unavailable");
assert.equal(byId(rows, "http-4xx").action, null);
assert.equal(byId(rows, "connections").value, "8");
assert.equal(byId(rows, "connections").action.tab, "connections");
assert.equal(byId(rows, "failed").value, "0");
assert.match(byId(rows, "failed").detail, /0 TCP connections/);
assert.equal(byId(rows, "notices").value, "1");
assert.match(byId(rows, "notices").detail, /DNS::NXDOMAIN_Storm/);
assert.equal(byId(analysisMetrics(data, { incomplete: true }), "nxdomain").partial, true);
assert.equal(byId(analysisMetrics({ ...data, notices: { ok: true, count: 0, builtin: [], remark: "missing list" } }), "notices").partial, true);
assert.equal(byId(analysisMetrics({}, { busy: true }), "nxdomain").value, "Counting…");
assert.equal(byId(analysisMetrics({ problems: data.problems }, { busy: true }), "connections").value, "Counting…");
assert.equal(byId(analysisMetrics({ problems: data.problems }, { busy: false }), "connections").value, "Unavailable");
assert.equal(byId(analysisMetrics({ connections: { ok: false, message: "row limit" } }, { busy: false }), "notices").value, "Unavailable");

let called;
function el(tag, props = {}, ...children) {
  return { tag, props, children, dataset: {}, append(...items) { this.children.push(...items); },
    addEventListener(name, cb) { this[name] = cb; } };
}
const drawn = drawOverview(facts, data, { el, busy: false, incomplete: false, profile: {}, follow: (a) => { called = a; } });
const nx = drawn[4].children.find((card) => card.dataset.metric === "nxdomain");
nx.children.find((c) => c.tag === "button").click();
assert.deepEqual(called, { tab: "packets", filter: group.filter });

// Test the real createStats function with an instrumented, deterministic native-session stand-in.
function fixture({ failConn = false, mode = "memory", onPost = () => {} } = {}) {
  const messages = [], calls = [];
  const make = () => {
    let spec = "", done = 0;
    return {
      frames: () => 3,
      stats_begin(s, f) { spec = s; done = 0; calls.push(["begin", s, f]); return '{"ok":true}'; },
      stats_progress() { return [done, 3, failConn && spec.startsWith("conn") ? 2 : done >= 3 ? 1 : 0]; },
      stats_step() { done++; return 1; },
      stats_skip() { return 0; },
      stats_plan() { return [0, 1, 1]; },
      stats_step_bytes() { done++; return 1; },
      stats_error() { return "connection row limit"; },
      stats_result() {
        calls.push(["full-result", spec]);
        if (spec.startsWith("conn")) throw new Error("overview must not serialize conn logs");
        return JSON.stringify(data.problems);
      },
      stats_overview_connections() { calls.push(["compact-connections"]); return JSON.stringify(data.connections); },
      stats_overview_notices(...args) { calls.push(["compact-notices", ...args]); return JSON.stringify(data.notices); },
      stats_cancel() { calls.push(["cancel"]); },
    };
  };
  let session = make();
  let stats;
  stats = createStats({
    session: () => session, mode: () => mode, readSpool: () => {}, buffer: () => new Uint8Array(1),
    stepBytes: 1024, yieldToMessages: async () => {},
    post(m) { messages.push(m); onPost(m, stats, () => { session = make(); }); },
  });
  return { messages, calls, stats };
}
for (const mode of ["memory", "opfs"]) {
  const { messages, calls, stats } = fixture({ mode });
  await stats.run(7, "overview", "tcp", { off: "off", on: "on", custom: "rule", fingerprints: true, lists: [{ name: "hosts", text: "127.0.0.1" }] });
  assert.deepEqual(calls.filter((c) => c[0] === "begin").map((c) => c[2]), ["", ""]);
  assert.equal(calls.filter((c) => c[0] === "begin").length, 2);
  assert.match(calls[2][1], /^conn,\d+,fingerprints$/);
  assert.deepEqual(calls.filter((c) => c[0] === "full-result"), [["full-result", "problems"]]);
  assert.deepEqual(calls.find((c) => c[0] === "compact-notices"), ["compact-notices", "off", "on", "rule", ["hosts"], ["127.0.0.1"]]);
  assert.equal(messages.filter((m) => m.type === "stats-overview-stage").length, 1);
  assert.deepEqual(JSON.parse(messages.at(-1).json), data);
  assert.ok(messages.every((m) => m.id === 7));
  assert.equal(messages.filter((m) => m.type === "stats-progress").at(-1).total, 6);
}
{
  const { messages, calls, stats } = fixture({ failConn: true });
  await stats.run(1, "overview", "");
  const result = JSON.parse(messages.at(-1).json);
  assert.deepEqual(result.problems, data.problems);
  assert.equal(result.connections.ok, false);
  assert.equal(result.connections.message, "connection row limit");
  assert.equal(calls.some((c) => c[0] === "compact-notices"), false);
}
for (const change of ["cancel", "replace"]) {
  const { messages, calls, stats } = fixture({
    onPost(m, runner, replace) {
      if (m.type === "stats-overview-stage") change === "replace" ? replace() : runner.cancel();
    },
  });
  await stats.run(1, "overview", "");
  assert.equal(calls.filter((c) => c[0] === "begin").length, 1);
  assert.equal(messages.some((m) => m.type === "stats-result"), false);
}
{
  const { messages, calls, stats } = fixture();
  await stats.run(2, "problems", "dns");
  assert.deepEqual(calls[0], ["begin", "problems", "dns"]);
  assert.deepEqual(JSON.parse(messages.at(-1).json), data.problems);
  assert.equal(messages.some((m) => m.type === "stats-overview-stage"), false);
}
// Bind a minimal DOM only for the state-machine test; restore the Node globals afterwards.
const savedGlobals = new Map(["document", "localStorage", "ResizeObserver"].map((name) =>
  [name, Object.getOwnPropertyDescriptor(globalThis, name)]));
try {
  await checkOverviewState(assert, (globals) => {
    for (const [name, value] of Object.entries(globals)) {
      Object.defineProperty(globalThis, name, { value, writable: true, configurable: true });
    }
    return setupStats;
  });
} finally {
  for (const [name, descriptor] of savedGlobals) {
    if (descriptor) Object.defineProperty(globalThis, name, descriptor);
    else delete globalThis[name];
  }
}
console.log("Capture overview model, worker lifetime and delayed UI state checks passed");
