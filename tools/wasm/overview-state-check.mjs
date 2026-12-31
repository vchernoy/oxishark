// Deterministic state-machine regression against setupStats itself. Minimal DOM/message stand-ins
// make the two asynchronous races reproducible independent of worker or browser speed.
// The real-browser checks in overview-ui.mjs exercise the same paths separately.
export async function checkOverviewState(assert, bindSetup) {
  class Element {
    constructor(tag) {
      this.tag = tag;
      this.children = [];
      this.dataset = {};
      this.attributes = new Map();
      this.listeners = new Map();
      this.classList = { toggle() {} };
      this.hidden = false;
    }
    append(...kids) {
      for (const kid of kids) {
        if (kid instanceof Element) kid.parent = this;
        this.children.push(kid);
      }
    }
    replaceChildren(...kids) {
      for (const kid of this.children) if (kid instanceof Element) kid.parent = null;
      this.children = [];
      this.append(...kids);
    }
    remove() {
      if (this.parent) this.parent.children = this.parent.children.filter((c) => c !== this);
      this.parent = null;
    }
    setAttribute(key, value) { this.attributes.set(key, String(value)); }
    getAttribute(key) { return this.attributes.get(key); }
    addEventListener(name, listener) { this.listeners.set(name, listener); }
    dispatch(name) { this.listeners.get(name)?.({ target: this }); }
    find(predicate) {
      if (predicate(this)) return this;
      for (const child of this.children) {
        const found = child instanceof Element && child.find(predicate);
        if (found) return found;
      }
      return null;
    }
  }

  const listed = 'set nets addr from "overview-list.txt"\nrule My::Listed {\n    where id.orig_h in $nets\n    group id.orig_h\n    above 0\n}\n';
  const facts = { total: 16, captured_bytes: "1662", timed_frames: 16, span_ns: "7117000000" };
  const data = (count = 0) => ({ kind: "overview",
    problems: { ok: true, kind: "problems", groups: [{ id: "nxdomain", count: 3, filter: "dns.flags.rcode == 3" }] },
    connections: { ok: true, connections: 8, tcp_connections: 0, failed_attempts: 0 },
    notices: { ok: true, count, builtin: [], remark: count ? "" : "My rules wait for overview-list.txt" } });
  const drain = () => new Promise((resolve) => setTimeout(resolve, 0));
  const engine = { version: "0.3.0", revision: "a".repeat(40) };
  function harness(stamped = false) {
    const ids = Object.fromEntries(["stats", "stats-body", "reset-range", "overview-return", "stats-note",
      "stats-type", "stats-interval", "stats-more-kind", "capture-name", "grid", "details", "stats-type-label",
      "stats-interval-label", "stats-more-label", "stats-scope-label", "stats-scope-choice", "stats-hint",
      "stats-metric-label", "stats-progress", "stats-cancel", "stats-scope",
      "watch-options-profile", "watch-options-file", "watch-options-note", "watch-options-confirm",
      "watch-options-download", "watch-options-apply", "watch-options-export", "watch-options-import",
      "watch-options-cancel"].map((id) => [id, new Element("div")]));
    const tabs = ["packets", "overview", "connections", "alerts", "protocols"].map((name) => {
      const tab = new Element("button");
      tab.dataset.tab = name;
      return tab;
    });
    const doc = {
      body: new Element("body"),
      createElement: (tag) => new Element(tag),
      getElementById: (id) => ids[id] ?? ids["stats-body"].find((e) => e.id === id),
      querySelector: (query) => query === ".build[data-revision]" && stamped ? { dataset: engine } : null,
      querySelectorAll: (query) => query === "#tabs [role=tab]" ? tabs : [],
    };
    const persisted = new Map([["oxishark.alerts.custom", listed]]);
    const storage = { getItem: (k) => persisted.get(k), setItem: (k, v) => persisted.set(k, v) };
    const setup = bindSetup({ document: doc, localStorage: storage, ResizeObserver: class { observe() {} } });
    const sent = [];
    const stats = setup({ $: doc.getElementById, send: (m) => sent.push(m), select() {}, filterText: () => "dns.flags.rcode == 2", firstEpoch: () => "" });
    stats.reset(true, false, facts);
    const latest = (type) => sent.findLast((m) => m.type === type);
    const result = (id, payload) => stats.message({ type: "stats-result", id, json: JSON.stringify(payload), ms: 1 });
    const overviewRequests = () => sent.filter((m) => m.type === "stats" && m.spec === "overview");
    const noticesRequests = () => sent.filter((m) => m.type === "stats-notices");
    function alerts() {
      stats.show("alerts");
      result(latest("stats").id, { kind: "conn", rows: [] });
      stats.message({ type: "stats-notices", id: latest("stats-notices").id,
        json: JSON.stringify({ ok: false, message: "test list picker" }) });
      return doc.getElementById("alert-lists");
    }
    async function pick(name, body = "0.0.0.0/0\n") {
      const input = alerts();
      let started = false, finish;
      const pending = new Promise((resolve) => { finish = resolve; });
      input.files = [{ name, size: body.length, arrayBuffer() { started = true; return pending; } }];
      input.dispatch("change");
      await drain();
      assert.equal(started, true);
      return () => finish(new Uint8Array(Array.from(body, (ch) => ch.charCodeAt(0))));
    }
    function openOverview() {
      stats.show("overview");
      const request = latest("stats");
      assert.equal(request.spec, "overview");
      return request;
    }
    const metric = (id) => ids["stats-body"].find((node) => node.dataset.metric === id);
    return { stats, ids, sent, latest, result, overviewRequests, noticesRequests, alerts, pick, openOverview, metric };
  }

  // The stamped profile controller is part of setupStats too. Test actual
  // integration with the state machine rather than bypassing it in this DOM double.
  {
    const h = harness(true);
    const area = h.ids["watch-options-profile"], input = h.ids["watch-options-file"];
    const confirm = h.ids["watch-options-confirm"], apply = h.ids["watch-options-apply"];
    const scope = h.ids["stats-scope-choice"];
    const bytes = new TextEncoder().encode(JSON.stringify({
      kind: "oxishark-profile", version: 1, engine,
      sections: { watchOptions: { connections: "whole", alerts: "matching", fingerprints: true } },
    }));
    async function stage() {
      input.files = [{ size: bytes.length, arrayBuffer: async () => bytes }];
      input.dispatch("change");
      await drain();
      assert.equal(confirm.hidden, false);
      assert.equal(apply.hidden, false);
    }

    assert.equal(area.hidden, true);
    h.stats.show("connections");
    assert.equal(area.hidden, false);
    assert.equal(scope.value, "matching");
    const old = h.latest("stats");
    await stage();
    apply.dispatch("click");
    assert.equal(confirm.hidden, true);
    assert.equal(scope.value, "whole");
    const next = h.latest("stats");
    assert.notEqual(next.id, old.id);
    assert.match(next.spec, /^conn,\d+,fingerprints$/);
    assert.equal(next.filter, "");
    h.result(old.id, { kind: "conn", rows: [] });
    assert.equal(h.ids["stats-body"].dataset.key, undefined, "retired result must not replace the new pass");
    h.stats.show("alerts");
    assert.equal(scope.value, "matching");
    assert.equal(h.latest("stats").filter, "dns.flags.rcode == 2");

    for (const invalidate of [
      () => h.stats.filterChanged(),
      () => { scope.value = "whole"; scope.dispatch("change"); },
      () => h.stats.show("packets"),
    ]) {
      h.stats.show("alerts");
      await stage();
      invalidate();
      assert.equal(confirm.hidden, true);
      const before = h.sent.length;
      apply.dispatch("click");
      assert.equal(h.sent.length, before, "invalidated preview cannot restart a pass");
    }

    // A read begun on the old capture must not stage options on its replacement.
    h.stats.show("connections");
    let finish;
    input.files = [{ size: bytes.length, arrayBuffer: () => new Promise(resolve => { finish = resolve; }) }];
    input.dispatch("change");
    h.stats.reset(false);
    h.stats.reset(true, false, facts);
    h.stats.show("connections");
    finish(bytes);
    await drain();
    assert.equal(confirm.hidden, true);
    assert.equal(scope.value, "matching");
    h.stats.show("alerts");
    assert.equal(scope.value, "whole");
    h.stats.show("packets");
  }

  // The old implementation emits a notices request against the wrong shared native pass and
  // leaves the missing-list Overview cached forever. The corrected one starts the new profile.
  {
    const h = harness();
    const finish = await h.pick("overview-list.txt");
    const priorNotices = h.noticesRequests().length;
    const request = h.openOverview();
    assert.equal(request.profile.lists.length, 0);
    h.result(request.id, data());
    assert.equal(h.metric("notices").dataset.value, "0");
    finish();
    await drain();
    assert.equal(h.stats.active(), "overview");
    assert.equal(h.overviewRequests().length, 2);
    assert.equal(h.noticesRequests().length, priorNotices);
    const next = h.overviewRequests().at(-1);
    assert.notEqual(next.id, request.id);
    assert.deepEqual(next.profile.lists, [{ name: "overview-list.txt", text: "0.0.0.0/0\n" }]);
    h.result(request.id, data()); // late obsolete result cannot replace the new pending profile
    assert.equal(h.metric("notices").dataset.value, "Counting…");
    h.result(next.id, data(1));
    assert.equal(h.metric("notices").dataset.value, "1");

    // An equal replacement is not a profile change even though it creates a different File
    // and list object. Cached Overview remains valid.
    const same = await h.pick("overview-list.txt");
    h.stats.show("overview"); // reuse the cache
    const before = h.overviewRequests().length;
    const noticeBefore = h.noticesRequests().length;
    same();
    await drain();
    assert.equal(h.overviewRequests().length, before);
    assert.equal(h.noticesRequests().length, noticeBefore);
    assert.equal(h.metric("notices").dataset.value, "1");

    // Showing Packets hides a completed Overview, but cannot leave its evidence controls under
    // an unrelated pending statistics tab.
    h.stats.show("packets");
    h.stats.show("protocols");
    assert.equal(h.latest("stats").spec, "io,phs");
    assert.equal(h.ids.stats.getAttribute("aria-busy"), "true");
    assert.equal(h.metric("nxdomain"), null);
    assert.equal(h.ids["stats-body"].dataset.key, undefined);
  }

  // The same profile change must supersede an Overview that is still counting, not only
  // a cached completed result. A late stage or final result from its prior id stays retired.
  {
    const h = harness();
    const finish = await h.pick("overview-list.txt");
    const old = h.openOverview();
    finish();
    await drain();
    assert.equal(h.overviewRequests().length, 2);
    const current = h.overviewRequests().at(-1);
    h.stats.message({ type: "stats-overview-stage", id: old.id, json: JSON.stringify({ kind: "overview", problems: data().problems }) });
    h.result(old.id, data());
    assert.equal(h.metric("nxdomain").dataset.value, "Counting…");
    h.result(current.id, data(1));
    assert.equal(h.metric("notices").dataset.value, "1");
  }

  // A selected file the active rules do not reference must not restart a valid Overview.
  {
    const h = harness();
    const finish = await h.pick("unused.txt");
    const request = h.openOverview();
    h.result(request.id, data());
    const before = h.overviewRequests().length, noticeBefore = h.noticesRequests().length;
    finish();
    await drain();
    assert.equal(h.overviewRequests().length, before);
    assert.equal(h.noticesRequests().length, noticeBefore);
  }

  // A capture switch fences the old delayed selection before it can change the next capture's
  // rules profile or trigger a pass. The already loaded list files keep their existing lifetime.
  {
    const h = harness();
    const finish = await h.pick("overview-list.txt");
    h.stats.reset(false);
    h.stats.reset(true, false, facts);
    const request = h.openOverview();
    h.result(request.id, data());
    const before = h.overviewRequests().length, noticeBefore = h.noticesRequests().length;
    finish();
    await drain();
    assert.equal(h.overviewRequests().length, before);
    assert.equal(h.noticesRequests().length, noticeBefore);
    h.stats.show("packets");
    h.stats.show("overview");
    assert.equal(h.overviewRequests().length, before, "old capture's list must not invalidate the current cache");
    assert.equal(h.metric("notices").dataset.value, "0");
  }

  // A detached picker from an earlier capture can deliver a late change event too. It must not
  // start reading on behalf of the new capture even if Alerts is again the active tab.
  {
    const h = harness();
    const oldInput = h.alerts();
    h.stats.reset(false);
    h.stats.reset(true, false, facts);
    h.alerts();
    const before = h.noticesRequests().length;
    let read = false;
    oldInput.files = [{ name: "overview-list.txt", size: 1, async arrayBuffer() {
      read = true;
      return new Uint8Array([49]);
    } }];
    oldInput.dispatch("change");
    await drain();
    assert.equal(read, false);
    assert.equal(h.noticesRequests().length, before);
  }

  // Preserve main's final-selection-only Alerts evaluation while keeping the old
  // capture-generation fence. A second queued pick supersedes the first result.
  {
    const h = harness();
    const input = h.alerts();
    let finishFirst, finishSecond, secondStarted = false;
    const first = new Promise((resolve) => { finishFirst = resolve; });
    const second = new Promise((resolve) => { finishSecond = resolve; });
    input.files = [{ name: "overview-list.txt", size: 1, arrayBuffer: () => first }];
    input.dispatch("change");
    await drain();
    input.files = [{ name: "overview-list.txt", size: 1, arrayBuffer() {
      secondStarted = true;
      return second;
    } }];
    input.dispatch("change");
    await drain();
    assert.equal(secondStarted, false);
    const before = h.noticesRequests().length;
    finishFirst(new Uint8Array([49]));
    await drain();
    assert.equal(secondStarted, true);
    assert.equal(h.noticesRequests().length, before);
    finishSecond(new Uint8Array([50]));
    await drain();
    assert.equal(h.noticesRequests().length, before + 1);
    assert.deepEqual(h.noticesRequests().at(-1).lists, [{ name: "overview-list.txt", text: "2" }]);
  }

  // A pending selection in a closed capture cannot suppress Alerts evaluation
  // on the replacement capture, or evaluate the old pick after it finishes.
  {
    const h = harness();
    const finish = await h.pick("overview-list.txt");
    h.stats.reset(false);
    h.stats.reset(true, false, facts);
    const before = h.noticesRequests().length;
    h.alerts();
    assert.equal(h.noticesRequests().length, before + 1);
    finish();
    await drain();
    assert.equal(h.noticesRequests().length, before + 1);
  }

  // Explicit cancellation remains effective when the selected file finishes reading.
  {
    const h = harness();
    const finish = await h.pick("overview-list.txt");
    h.openOverview();
    h.ids["stats-cancel"].dispatch("click");
    finish();
    await drain();
    assert.equal(h.overviewRequests().length, 1);
    assert.match(h.ids["stats-note"].textContent, /Cancelled; rules changed/);
    h.stats.show("overview");
    assert.equal(h.overviewRequests().length, 2);
    assert.equal(h.overviewRequests().at(-1).profile.lists.length, 1);
  }
}
