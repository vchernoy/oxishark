// The coloring rules editor and the "Highlight" button (issue #233; the model is in rules.mjs).
// The rules are saved in this browser only (localStorage). Whether a rule parses is decided by the
// worker's filter parser (`rules-check`), so an invalid expression gets the same message and
// "did you mean" names as the filter box, and is not saved. Colors of the rows come back with the
// rows the page fetches anyway (see worker.js); the counts of the legend chips are counted by the
// worker in small steps and arrive as `rule-counts`.
import { setupRulesProfile } from "./rules-profile.mjs";
import { stageColoringProfile } from "./profile.mjs";
import { MAX_NAME, MAX_RULES, PALETTE, defaultName, load, nextColor, save, toWorker } from "./rules.mjs";

/**
 * `host`: {$, storage, send(message), legend (the object of setupLegend), changed() (the colors of the
 * rows may differ: drop the cached rows and draw again), redraw() (colors only), fix(name, start, end)
 * (replace text in the filter box)}.
 */
export function setupRules(host) {
  const { $ } = host;
  let rules = load(host.storage);
  let connected = false;
  let version = 0; // bumped when the colors the worker returns for a row may change
  let results = []; // the worker's parse results for `rules`, as of the last `rules-set`
  let counts = [];
  let seq = 0;
  let applySeq = 0;
  const waits = new Map();
  let queue = Promise.resolve();
  let profileEpoch = 0, queued = 0;

  const list = $("rules-list");
  const msg = $("rules-msg");
  const status = (text) => { $("rules-status").textContent = text; };
  const profile = setupRulesProfile($, {
    snapshot: () => rules.map(rule => ({ ...rule })),
    check,
    replace: replaceProfile,
  });

  function enqueue(run) {
    const epoch = ++profileEpoch;
    queued++;
    profile.reset(false);
    const job = queue.then(() => run(epoch), () => run(epoch));
    queue = job.catch(() => {});
    return job.finally(() => {
      queued--;
      profile.reset(connected && queued === 0);
    });
  }

  async function replaceProfile(text, engine) {
    const err = await enqueue(async epoch => {
      try {
        const next = await stageColoringProfile(text, engine, check);
        if (!connected || epoch !== profileEpoch) return "Coloring profile not applied: capture or rules changed.";
        rules = next;
        const persisted = save(host.storage, rules);
        render();
        apply();
        return persisted ? null : "Coloring profile applied for this session only: local storage unavailable.";
      } catch (error) {
        return error.message;
      }
    });
    status(err ?? "Coloring profile applied");
  }

  /** Shows the error `e` of the worker's parser in `box`, with the names to try instead of the unknown word. */
  function showError(box, e, fix) {
    box.replaceChildren();
    box.hidden = !e;
    if (!e) return;
    const unsupported = e.kind === "unsupported" ? " (valid syntax, not supported yet)" : "";
    box.textContent = `${e.message.replace(/\.$/, "")}${unsupported}. The rule was not saved.`;
    if (e.suggestions?.length) {
      box.append(" Did you mean ");
      for (const name of e.suggestions) {
        const b = Object.assign(document.createElement("button"), { type: "button", textContent: name });
        b.addEventListener("click", () => fix(name, e.offset, e.offset + e.word.length));
        box.append(b);
      }
      box.append("?");
    }
  }

  /** What the worker needs and what the legend shows, after any change of the list. */
  function renderLegend() {
    const shown = [];
    rules.forEach((r, index) => { if (connected && r.on && results[index]?.ok !== false) shown.push({ ...r, index }); });
    host.legend.setRules(shown);
    host.legend.setRuleCounts(counts);
  }

  function setCountText() {
    for (const li of list.children) {
      const k = Number(li.dataset.index);
      const c = counts[k];
      li.querySelector(".rule-count").textContent = typeof c === "number" ? `${c.toLocaleString("en-US")} frames` : "";
    }
  }

  /** Sends the rules to the worker; the colors of rows already fetched are stale. */
  function apply() {
    version += 1;
    counts = [];
    results = [];
    const id = ++applySeq;
    if (connected) host.send({ type: "rules", id, ...toWorker(rules) });
    renderLegend();
    setCountText();
    host.changed();
  }

  function check(next) {
    if (!connected) return Promise.resolve(null);
    const id = ++seq;
    return new Promise((resolve) => {
      waits.set(id, resolve);
      host.send({ type: "rules-check", id, text: toWorker(next).text });
    });
  }

  /**
   * Replaces the rules by `next` unless rule `changed` (if any) does not parse; returns its error then.
   * `worker` says whether the filters, their on/off state or their order changed (else only names and colors did);
   * `structural` that rules were added, deleted or moved (the editor rows are rebuilt; else they are edited in place,
   * which keeps the keyboard focus where it is).
   */
  function commit(next, { changed = null, worker = true, structural = false } = {}) {
    const run = async () => {
      if (worker) {
        const res = await check(next);
        if (res === null) return { message: "Open a capture first: rules are checked by the filter parser that comes with it." };
        if (changed !== null && !res[changed]?.ok) return res[changed];
      }
      rules = next;
      save(host.storage, rules);
      if (structural) render();
      if (worker) apply();
      else { renderLegend(); host.redraw(); }
      return null;
    };
    return enqueue(run);
  }

  function swatchClass(el, color) {
    el.className = el.className.replace(/\bu\d+\b/g, "").trim() + ` u${color}`;
  }

  function row(rule, k) {
    const li = document.createElement("li");
    li.className = "rule";
    li.dataset.index = String(k);
    const label = (text) => `${text} of rule ${k + 1}`;
    const on = Object.assign(document.createElement("input"), { type: "checkbox", checked: rule.on, className: "on" });
    on.setAttribute("aria-label", label("On or off"));
    const onBox = Object.assign(document.createElement("label"), { className: "rule-on", title: "Use this rule" });
    onBox.append(on);
    const swatch = Object.assign(document.createElement("span"), { className: `swatch u${rule.color}` });
    swatch.setAttribute("aria-hidden", "true");
    const color = Object.assign(document.createElement("select"), { className: "color" });
    color.setAttribute("aria-label", label("Color"));
    PALETTE.forEach((name, i) => color.append(Object.assign(document.createElement("option"), { value: String(i), textContent: name, selected: i === rule.color })));
    const name = Object.assign(document.createElement("input"), { type: "text", className: "name", value: rule.name, maxLength: MAX_NAME, spellcheck: false });
    name.setAttribute("aria-label", label("Name"));
    const expr = Object.assign(document.createElement("input"), { type: "text", className: "expr", value: rule.filter, spellcheck: false, autocomplete: "off" });
    expr.setAttribute("aria-label", label("Display filter"));
    const btn = (cls, text, aria) => {
      const b = Object.assign(document.createElement("button"), { type: "button", className: cls, textContent: text });
      b.setAttribute("aria-label", label(aria));
      return b;
    };
    const up = btn("up", "↑", "Move up");
    const down = btn("down", "↓", "Move down");
    const del = btn("del", "Delete", "Delete");
    up.disabled = k === 0;
    down.disabled = k === rules.length - 1;
    const count = Object.assign(document.createElement("span"), { className: "rule-count" });
    count.setAttribute("aria-live", "off");
    const err = Object.assign(document.createElement("div"), { className: "rule-err err", hidden: true });
    err.setAttribute("role", "alert");
    li.append(onBox, swatch, color, name, expr, up, down, del, count, err);

    const set = (patch) => rules.map((r, i) => (i === k ? { ...r, ...patch } : r));
    on.addEventListener("change", async () => {
      await commit(set({ on: on.checked }));
      status(`Rule ${k + 1} is ${on.checked ? "on" : "off"}`);
    });
    color.addEventListener("change", () => {
      swatchClass(swatch, color.value);
      commit(set({ color: Number(color.value) }), { worker: false });
    });
    name.addEventListener("change", () => commit(set({ name: name.value.trim().slice(0, MAX_NAME) || defaultName(rules[k].filter) }), { worker: false }));
    expr.addEventListener("change", async () => {
      const text = expr.value.trim();
      const e = text ? await commit(set({ filter: text }), { changed: k }) : { message: "A rule needs a display filter" };
      if (!e) {
        expr.value = text;
        showError(err, null);
      } else {
        expr.classList.add("invalid");
        expr.setAttribute("aria-invalid", "true");
        showError(err, e, (n, s, t) => { expr.setRangeText(n, s, t, "end"); expr.dispatchEvent(new Event("change")); });
      }
    });
    expr.addEventListener("input", () => {
      expr.classList.remove("invalid");
      expr.removeAttribute("aria-invalid");
      showError(err, null);
    });
    const move = (by) => {
      const next = rules.slice();
      [next[k], next[k + by]] = [next[k + by], next[k]];
      commit(next, { structural: true });
    };
    up.addEventListener("click", () => move(-1));
    down.addEventListener("click", () => move(1));
    del.addEventListener("click", async () => {
      await commit(rules.filter((_, i) => i !== k), { structural: true });
      status(`Deleted rule ${k + 1}`);
    });
    return li;
  }

  function render() {
    list.replaceChildren(...rules.map(row));
    $("rules-count").textContent = String(rules.length);
    $("rules-empty").hidden = rules.length > 0;
    $("highlight-color").value = String(nextColor(rules));
    swatchClass($("highlight-color"), $("highlight-color").value);
    setBusy();
    setCountText();
  }

  function setBusy() {
    const off = !connected;
    for (const li of list.children) {
      const k = Number(li.dataset.index);
      for (const el of li.querySelectorAll("input, select, button")) el.disabled = off;
      if (!off) {
        li.querySelector(".up").disabled = k === 0;
        li.querySelector(".down").disabled = k === rules.length - 1;
      }
    }
    $("highlight").disabled = off;
    $("highlight-color").disabled = off;
    $("rules-note").hidden = connected;
  }

  PALETTE.forEach((name, i) => $("highlight-color").append(Object.assign(document.createElement("option"), { value: String(i), textContent: name })));

  $("highlight-color").addEventListener("change", e => swatchClass(e.target, e.target.value));
  $("highlight").addEventListener("click", async () => {
    const text = $("filter").value.trim();
    showError(msg, null);
    if (!text) { msg.hidden = false; msg.textContent = "Type a display filter first, then press Highlight."; return; }
    if (rules.length >= MAX_RULES) {
      msg.hidden = false;
      msg.textContent = `At most ${MAX_RULES} coloring rules; delete one first (each rule costs a filter evaluation per row shown and one pass over the capture for its count).`;
      return;
    }
    const rule = { name: defaultName(text), filter: text, color: Number($("highlight-color").value), on: true };
    const e = await commit([rule, ...rules], { changed: 0, structural: true });
    if (e) showError(msg, e, host.fix);
    else status(`Added rule "${rule.name}" at the top`);
  });

  render();
  return {
    /** The saved rules (a copy). */
    rules: () => rules.slice(),
    version: () => version,
    /** Whether the worker should send colors with rows. */
    active: () => connected && rules.some((r) => r.on),
    /** The palette index for the rule number `k` of a row's colors, or -1 when the row has none. */
    colorOf: (k) => (k === undefined || k === 255 ? -1 : rules[k] && rules[k].on && results[k]?.ok !== false ? rules[k].color : -1),
    /** A capture was opened: the worker takes the saved rules. */
    attach() {
      connected = true;
      profileEpoch++;
      profile.reset(queued === 0);
      render();
      apply();
    },
    /** The capture was closed. */
    detach() {
      connected = false;
      profileEpoch++;
      profile.reset(false);
      for (const resolve of waits.values()) resolve(null);
      waits.clear();
      counts = [];
      results = [];
      showError(msg, null);
      render();
      renderLegend();
    },
    checked(m) {
      waits.get(m.id)?.(m.results);
      waits.delete(m.id);
    },
    applied(m) {
      if (m.id !== applySeq) return;
      results = m.results;
      // A saved rule can stop parsing (a field renamed by a newer version): say so on its row.
      list.querySelectorAll(".rule").forEach((li, k) => {
        const e = results[k];
        if (!e || e.ok) return;
        const box = li.querySelector(".rule-err");
        box.hidden = false;
        box.textContent = `${e.message.replace(/\.$/, "")}. This rule does not match anything.`;
      });
      renderLegend();
    },
    counts(m) {
      if (m.id !== applySeq) return;
      counts = m.counts;
      host.legend.setRuleCounts(counts);
      setCountText();
    },
  };
}
