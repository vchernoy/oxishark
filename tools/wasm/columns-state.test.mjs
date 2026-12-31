// Exercise the actual columns controller while withholding layout acknowledgements.
import assert from "node:assert/strict";
import test from "node:test";
import { setupColumns } from "../../web/columns-ui.mjs";
import { COMPACT, MAX_COLUMNS, STORAGE_KEY } from "../../web/columns.mjs";

class Element {
  children = [];
  dataset = {};
  listeners = new Map();
  value = "";
  disabled = false;
  append(...children) { this.children.push(...children); }
  replaceChildren(...children) { this.children = children; }
  setAttribute() {}
  addEventListener(type, fn) { this.listeners.set(type, fn); }
  dispatch(type) { return this.listeners.get(type)?.(); }
}

const tick = () => new Promise(resolve => setImmediate(resolve));

function harness(t) {
  const prior = globalThis.document;
  globalThis.document = { createElement: () => new Element(), querySelector: () => null, querySelectorAll: () => [] };
  t.after(() => { globalThis.document = prior; });
  const elements = new Map(), persisted = new Map(), messages = [], changed = [];
  const $ = id => {
    if (!elements.has(id)) elements.set(id, new Element());
    return elements.get(id);
  };
  const storage = { getItem: k => persisted.get(k) ?? null, setItem: (k, v) => persisted.set(k, v), removeItem: k => persisted.delete(k) };
  const ui = setupColumns({ $, storage, send: m => messages.push(m), changed: m => changed.push(m) });
  const acknowledge = (m, ok = true) => ui.applied({ id: m.id, result: { ok, message: "rejected", columns: m.columns.split("\n"), visible: m.columns.split("\n").length }, timeOk: true });
  const next = async () => { await tick(); assert.equal(messages.length, 1, "exactly one in-flight layout"); return messages.shift(); };
  return { ui, $, storage, changed, messages, next, acknowledge };
}

const extras = ["http.host", "ip.addr", "tcp.flags", ...Array.from({ length: MAX_COLUMNS }, (_, i) => "test.field" + i)];
const fields = [...COMPACT, ...extras];
const names = m => m.columns.split("\n");

test("queued adds compose against the last acknowledged layout", async t => {
  const h = harness(t);
  await h.ui.attach(fields);
  const a = h.ui.add("http.host"), b = h.ui.add("ip.addr"), c = h.ui.add("tcp.flags");
  let m = await h.next();
  assert.deepEqual(names(m), [...COMPACT, "http.host"]);
  h.acknowledge(m);
  m = await h.next();
  assert.deepEqual(names(m), [...COMPACT, "http.host", "ip.addr"]);
  h.acknowledge(m);
  m = await h.next();
  assert.deepEqual(names(m), [...COMPACT, "http.host", "ip.addr", "tcp.flags"]);
  h.acknowledge(m);
  await Promise.all([a, b, c]);
  assert.deepEqual(h.ui.prefs().columns, [...COMPACT, ...extras.slice(0, 3)]);
  assert.deepEqual(JSON.parse(h.storage.getItem(STORAGE_KEY)).columns, h.ui.prefs().columns);
});

test("duplicate and limit checks run against accepted columns, not stale clicks", async t => {
  const h = harness(t);
  await h.ui.attach(fields);
  const initial = fields.slice(0, MAX_COLUMNS - 1);
  const restore = h.ui.restore({ columns: initial, time: "raw" });
  h.acknowledge(await h.next());
  await restore;
  const field = fields[MAX_COLUMNS - 1];
  const first = h.ui.add(field), duplicate = h.ui.add(field), overflow = h.ui.add(fields[MAX_COLUMNS]);
  const m = await h.next();
  assert.deepEqual(names(m), [...initial, field]);
  h.acknowledge(m);
  assert.equal(await first, null);
  assert.equal(await duplicate, null);
  assert.match(await overflow, /At most 32 columns/);
  assert.equal(h.messages.length, 0);
  assert.deepEqual(h.ui.prefs().columns, [...initial, field]);
});

test("relative edits preserve the acknowledged list and selected time, including rejection", async t => {
  const h = harness(t);
  await h.ui.attach(fields);
  const initial = { columns: ["frame.number", "http.host", "ip.addr"], time: "raw" };
  const restore = h.ui.restore(initial);
  h.acknowledge(await h.next());
  await restore;
  const list = h.$("column-list");
  const button = (name, cls) => list.children.find(e => e.dataset.field === name).children.find(e => e.className === cls);
  button("ip.addr", "up").dispatch("click");
  button("http.host", "del").dispatch("click");
  h.$("time-format").value = "r";
  h.$("time-format").dispatch("change");
  const a = h.ui.add("tcp.flags");
  let m = await h.next();
  assert.deepEqual(names(m), ["frame.number", "ip.addr", "http.host"]);
  h.acknowledge(m);
  m = await h.next();
  assert.deepEqual(names(m), ["frame.number", "ip.addr"]);
  h.acknowledge(m, false); // a failed removal must not become the new base
  m = await h.next();
  assert.deepEqual(names(m), ["frame.number", "ip.addr", "http.host"]);
  assert.equal(m.time, "r");
  h.acknowledge(m);
  m = await h.next();
  assert.deepEqual(names(m), ["frame.number", "ip.addr", "http.host", "tcp.flags"]);
  assert.equal(m.time, "r");
  h.acknowledge(m);
  await a;
  assert.deepEqual(h.ui.prefs(), { columns: names(m), time: "r" });
});

test("capture change cancels queued edits and ignores a late reply", async t => {
  const h = harness(t);
  await h.ui.attach(fields);
  const a = h.ui.add("http.host"), b = h.ui.add("ip.addr");
  const m = await h.next();
  h.ui.detach();
  await h.ui.attach(fields);
  h.acknowledge(m);
  assert.match(await a, /capture was closed/);
  assert.match(await b, /capture was closed/);
  await tick();
  assert.equal(h.messages.length, 0);
  assert.equal(h.changed.length, 0);
  assert.equal(h.ui.prefs().columns, null);
  assert.equal(h.storage.getItem(STORAGE_KEY), null);
  const later = h.ui.add("tcp.flags");
  const fresh = await h.next();
  assert.deepEqual(names(fresh), [...COMPACT, "tcp.flags"]);
  h.acknowledge(fresh);
  await later;
});

test("reset clears saved custom columns before a queued custom preset reads them", async t => {
  const h = harness(t);
  await h.ui.attach(fields);
  const restore = h.ui.restore({ columns: ["frame.number", "http.host"], time: "r" });
  h.acknowledge(await h.next());
  await restore;
  const reset = h.$("columns-reset").dispatch("click");
  h.$("preset").value = "custom";
  h.$("preset").dispatch("change");
  const first = await h.next();
  assert.equal(first.columns, "");
  h.acknowledge(first);
  const second = await h.next();
  assert.deepEqual(names(second), COMPACT);
  assert.equal(second.time, "raw");
  h.acknowledge(second);
  await reset;
  assert.deepEqual(h.ui.prefs(), { columns: COMPACT, time: "raw" });
  assert.deepEqual(JSON.parse(h.storage.getItem("oxishark.custom")).columns, COMPACT);
});
