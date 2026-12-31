// Run directly with node --test and during the Web build. No capture or worker is needed.
import assert from "node:assert/strict";
import { test } from "node:test";
import { setupRowExport } from "../../web/packet-export.mjs";

function harness(t, initial = {}) {
  const state = {
    count: 0, ids: null, partial: false,
    columns: ["frame.number", "time", "hidden"], visible: 2, timeMode: "raw",
    ...initial,
  };
  const elements = new Map();
  function $(id) {
    if (!elements.has(id)) {
      const events = new Map();
      elements.set(id, {
        hidden: true, disabled: false, textContent: "", value: "",
        addEventListener(type, callback) { events.set(type, callback); },
        click() { events.get("click")(); },
      });
    }
    return elements.get(id);
  }
  const requests = [];
  const downloads = [];
  const revocations = [];
  const timers = [];
  let blob;
  const oldDocument = globalThis.document;
  globalThis.document = {
    createElement(tag) {
      assert.equal(tag, "a");
      return {
        click() { downloads.push({ name: this.download, url: this.href, blob }); },
      };
    },
  };
  t.after(() => {
    if (oldDocument === undefined) delete globalThis.document;
    else globalThis.document = oldDocument;
  });
  t.mock.method(URL, "createObjectURL", value => {
    blob = value;
    return "blob:test-" + (downloads.length + 1);
  });
  t.mock.method(URL, "revokeObjectURL", value => revocations.push(value));
  t.mock.method(globalThis, "setTimeout", (fn, delay) => timers.push({ fn, delay }));
  let seq = 7; // share the viewport's sequence; the export namespace is negative
  const controller = setupRowExport({
    $, selection: () => state, layout: () => state,
    nextRequestId: () => ++seq, send: request => requests.push(request),
  });
  const start = (format = "json") => {
    $("export-format").value = format;
    $("export").click();
  };
  const reply = (request, rows = Array.from(request.indices, i => [String(i + 1), "t" + i, "not exported"])) =>
    controller.receive({ id: request.id, json: JSON.stringify(rows) });
  return { $, state, controller, requests, downloads, revocations, timers, start, reply };
}

test("sparse displayed-delta order, successive batches, partial snapshot and JSON download", async t => {
  const ids = Uint32Array.from({ length: 270 }, (_, i) => 2 + 3 * i);
  const original = ids.slice(0, 259);
  const h = harness(t, { count: original.length, ids, partial: true, timeMode: "dd" });
  h.start();
  assert.equal(h.$("export").disabled, true);
  assert.equal(h.$("cancel-export").hidden, false);
  assert.equal(h.$("export-progress").textContent, "Exporting 0/259 (partial results at export start)");
  // Source indices and the visible count can change while the worker is scanning.
  ids.fill(999);
  h.state.count = 270;
  h.state.partial = false;
  for (const [i, count] of [128, 128, 3].entries()) {
    const req = h.requests[i];
    const start = i * 128;
    assert.equal(req.type, "rows");
    assert.equal(req.id, -8);
    assert.deepEqual(req.indices, original.slice(start, start + count));
    assert.deepEqual(req.previous, Uint32Array.from(req.indices, (_, j) => start + j ? original[start + j - 1] + 1 : 0));
    h.reply(req);
  }
  assert.equal(h.requests.length, 3);
  assert.equal(h.downloads.length, 1);
  assert.equal(h.downloads[0].name, "oxishark.json");
  assert.equal(h.downloads[0].blob.type, "application/json");
  assert.deepEqual(JSON.parse(await h.downloads[0].blob.text()),
    Array.from(original, i => ({ "frame.number": String(i + 1), time: "t" + i })));
  assert.equal(h.$("export-progress").textContent, "Exported 259 rows (partial results at export start)");
  assert.equal(h.$("export").disabled, false);
  assert.equal(h.$("cancel-export").hidden, true);
  assert.equal(h.timers.length, 1);
  assert.equal(h.timers[0].delay, 30000);
  h.timers[0].fn();
  assert.deepEqual(h.revocations, [h.downloads[0].url]);
});

test("all rows and CSV escaping, empty JSON and empty CSV", async t => {
  const h = harness(t, { count: 2, timeMode: "dd" });
  h.start("csv");
  assert.deepEqual(h.requests[0].indices, Uint32Array.of(0, 1));
  assert.equal(h.requests[0].previous, null);
  h.reply(h.requests[0], [["a,b", 'x"y', "hidden"], ["line\nline", "é", "hidden"]]);
  assert.equal(h.downloads[0].name, "oxishark.csv");
  assert.equal(h.downloads[0].blob.type, "text/csv;charset=utf-8");
  assert.equal(await h.downloads[0].blob.text(), 'frame.number,time\r\n"a,b","x""y"\r\n"line\nline",é\r\n');
  h.state.count = 0;
  h.start();
  h.start("csv");
  assert.equal(h.requests.length, 1);
  assert.equal(await h.downloads[1].blob.text(), "[]");
  assert.equal(await h.downloads[2].blob.text(), "frame.number,time\r\n");
  assert.equal(h.$("export-progress").textContent, "Exported 0 rows");
});

test("cancel, worker failure, capture reset and late replies never reach a later job", async t => {
  const h = harness(t, { count: 1, ids: Uint32Array.of(8) });
  h.start();
  const cancelled = h.requests[0];
  h.$("cancel-export").click();
  assert.equal(h.$("export-progress").textContent, "Export cancelled");
  h.reply(cancelled);
  h.start();
  const failed = h.requests[1];
  assert.equal(failed.id, cancelled.id - 1);
  h.controller.fail();
  assert.equal(h.$("export-progress").textContent, "Export failed");
  h.reply(failed);
  h.start();
  const reset = h.requests[2];
  h.controller.reset();
  assert.equal(h.$("export-progress").textContent, "");
  assert.equal(h.$("cancel-export").hidden, true);
  h.state.ids = Uint32Array.of(20);
  h.start();
  const active = h.requests[3];
  h.reply(cancelled);
  h.reply(failed);
  h.reply(reset);
  assert.equal(h.downloads.length, 0);
  assert.equal(h.$("export").disabled, true);
  h.reply(active);
  assert.deepEqual(JSON.parse(await h.downloads[0].blob.text()), [{ "frame.number": "21", time: "t20" }]);
  h.controller.fail(); // unrelated worker error after completion
  h.reply(active);
  assert.equal(h.downloads.length, 1);
  assert.equal(h.$("export-progress").textContent, "Exported 1 rows");
});

test("incomplete rows fail without a download, live layout retained and disabled state restored", async t => {
  const h = harness(t, { count: 1, ids: Uint32Array.of(1) });
  h.start();
  h.$("filter").disabled = true;
  h.reply(h.requests[0], [["short"]]);
  assert.equal(h.downloads.length, 0);
  assert.equal(h.$("export-progress").textContent, "Export failed: Incomplete row");
  assert.equal(h.$("cancel-export").hidden, true);
  assert.equal(h.$("export").disabled, true);
  h.$("filter").disabled = false;
  h.start();
  // Characterize the current behavior, not a new layout snapshot policy.
  h.state.columns = ["changed", "time", "hidden"];
  h.state.visible = 1;
  h.reply(h.requests[1], [["2", "t1", "hidden"]]);
  assert.deepEqual(JSON.parse(await h.downloads[0].blob.text()), [{ changed: "2" }]);
});
