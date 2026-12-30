// The columns menu (issue #225; the model is in columns.mjs): search the supported fields, add, remove and
// reorder columns, pick the time format. The worker applies the choice to the rows (`layout` message) and
// answers with the names of a row's cells; the preference is saved only after it accepted it.
import { setupColumnProfile } from "./column-profile.mjs";
import { COMPACT, MAX_COLUMNS, TIME_FORMATS, load, save, sanitize, search } from "./columns.mjs";

/**
 * `host`: {$, storage, send(message), changed({names, visible, time})}: `changed` is called when the worker has
 * applied a layout (the page then redraws its header and rows).
 */
export function setupColumns(host) {
  const { $ } = host;
  let prefs = load(host.storage);
  // Keep the last custom list independent of the live preset, including pre-preset preferences.
  const key = "oxishark.preset";
  let saved = prefs.columns ? prefs : null;
  let preset = saved ? "custom" : prefs.time !== "raw" ? "all" : "summary";
  try {
    const last = sanitize(JSON.parse(host.storage.getItem("oxishark.custom")));
    if (!saved && last.columns) saved = last;
    if (!prefs.columns && host.storage.getItem(key) === "all") preset = "all";
  } catch { /* session only */ }
  let available = [];
  let connected = false;
  let seq = 0;
  let generation = 0;
  let pending = null; // {id, prefs}: the layout sent and not yet answered
  let queue = Promise.resolve();
  const profile = setupColumnProfile($, next => set(next, "Column profile applied"));
  const status = (text, err = false) => {
    $("columns-status").textContent = text;
    $("columns-status").className = err ? "err" : "";
  };

  TIME_FORMATS.forEach((f) => $("time-format").append(Object.assign(document.createElement("option"), {
    value: f.value, textContent: f.cli ? `${f.label} (-t ${f.cli})` : f.label,
  })));

  /** Sends `next` ({columns, time}) to the worker; resolves with null once applied, else the message. */
  function apply(next) {
    if (!connected) return Promise.resolve("open a capture first");
    const source = generation;
    const run = () => new Promise((resolve) => {
      if (source !== generation) return resolve("the capture was closed");
      const id = ++seq;
      profile.reset();
      pending = { id, next, resolve };
      host.send({ type: "layout", id, columns: (next.columns ?? []).join("\n"), time: next.time });
    });
    const job = queue.then(run, run);
    queue = job.catch(() => {});
    return job;
  }

  function render() {
    profile.reset(connected && !pending ? { ...prefs, summary: preset === "summary" } : null, available);
    const custom = prefs.columns !== null;
    $("columns-count").textContent = custom ? String(prefs.columns.length) : preset;
    $("preset").value = preset;
    $("columns-default").textContent = preset === "summary"
      ? "Summary shows relative time. CSV and JSON export all fields with epoch time. Changing the time format opens All fields."
      : "Every field is a column. Adding one starts from the short list.";
    $("time-format").value = prefs.time;
    $("columns-note").hidden = connected;
    const list = $("column-list");
    list.replaceChildren();
    $("columns-default").hidden = custom;
    if (custom) {
      prefs.columns.forEach((name, k) => {
        const li = document.createElement("li");
        li.className = "column";
        li.dataset.field = name;
        const label = Object.assign(document.createElement("code"), { textContent: name });
        const btn = (cls, text, aria, on) => {
          const b = Object.assign(document.createElement("button"), { type: "button", className: cls, textContent: text, disabled: !connected });
          b.setAttribute("aria-label", `${aria} ${name}`);
          b.addEventListener("click", on);
          return b;
        };
        const up = btn("up", "↑", "Move up", () => move(k, -1));
        const down = btn("down", "↓", "Move down", () => move(k, 1));
        up.disabled ||= k === 0;
        down.disabled ||= k === prefs.columns.length - 1;
        const del = btn("del", "Remove", "Remove column", () => remove(k));
        del.disabled ||= prefs.columns.length === 1;
        li.append(label, up, down, del);
        list.append(li);
      });
    }
    for (const el of document.querySelectorAll("#columns-tools button, #columns-tools select, #columns-tools input")) el.disabled = !connected;
    showResults();
  }

  function showResults() {
    const box = $("column-results");
    box.replaceChildren();
    const q = $("column-search").value;
    const have = new Set(prefs.columns ?? []);
    for (const name of search(available, q)) {
      const li = document.createElement("li");
      li.dataset.field = name;
      const shown = prefs.columns !== null && have.has(name);
      const b = Object.assign(document.createElement("button"), {
        type: "button", className: "add", textContent: shown ? "shown" : "Add", disabled: !connected || shown,
      });
      b.setAttribute("aria-label", `${shown ? "Already a column:" : "Add column"} ${name}`);
      b.addEventListener("click", () => add(name));
      li.append(Object.assign(document.createElement("code"), { textContent: name }), " ", b);
      box.append(li);
    }
  }

  async function set(next, note) {
    const err = await apply(next);
    if (err) status(err, true);
    else status(note);
    render();
    return err;
  }

  async function add(name) {
    if (!available.includes(name)) return status(`${name} is not a field this build can show`, true);
    // From the full default set the first added column starts the short list (the field is there already).
    const base = prefs.columns ?? COMPACT.filter((n) => available.includes(n));
    if (!prefs.columns && base.includes(name)) return set({ ...prefs, columns: base }, "Showing " + name);
    if (base.includes(name)) return status(`${name} is already a column`);
    if (base.length >= MAX_COLUMNS) return status(`At most ${MAX_COLUMNS} columns; remove one first`, true);
    await set({ ...prefs, columns: [...base, name] }, `Added column ${name}`);
  }

  const move = (k, by) => {
    const next = prefs.columns.slice();
    [next[k], next[k + by]] = [next[k + by], next[k]];
    return set({ ...prefs, columns: next }, `Moved ${next[k + by]}`);
  };
  const remove = (k) => set({ ...prefs, columns: prefs.columns.filter((_, i) => i !== k) }, `Removed ${prefs.columns[k]}`);

  $("preset").addEventListener("change", () => {
    const view = $("preset").value;
    if (view === "custom") set(saved ?? { columns: COMPACT.filter(n => available.includes(n)), time: "raw" }, "Custom columns");
    else set({ columns: null, time: "raw", summary: view === "summary" }, "View changed");
  });
  $("column-search").addEventListener("input", showResults);
  $("time-format").addEventListener("change", () => set({ ...prefs, time: $("time-format").value }, "Time format changed"));
  $("columns-compact").addEventListener("click", () => set({ ...prefs, columns: COMPACT.filter((n) => available.includes(n)) }, "Short list of columns"));
  $("columns-reset").addEventListener("click", async () => {
    if (await set({ columns: null, time: "raw" }, "Every field, epoch time")) return;
    saved = null;
    try { host.storage.removeItem("oxishark.custom"); } catch { /* session only */ }
  });
  render();

  return {
    /** The saved choice, as it will be sent when a capture is opened. */
    restore: next => set(next, "Layout applied"),
    summary: () => preset === "summary",
    prefs: () => ({ ...prefs }),
    /** Whether `name` is a column now. */
    has: (name) => prefs.columns === null || prefs.columns.includes(name),
    /** True while the table has every column (the default). */
    isDefault: () => prefs.columns === null,
    /** Adds a column (the details panel's action). */
    add,
    /** A capture was opened: `names` are the fields a column can show; sends the saved layout. */
    attach(names) {
      connected = true;
      available = names;
      render();
      if (prefs.columns === null && prefs.time === "raw") return Promise.resolve(); // a new session starts so
      const source = generation;
      return apply(prefs).then((err) => {
        if (source !== generation) return;
        if (err) { // a saved column this build cannot show: start again from the default
          prefs = { columns: null, time: prefs.time };
          save(host.storage, prefs);
          status(`Saved columns were dropped: ${err}`, true);
          return apply(prefs).then(() => render());
        }
        render();
      });
    },
    /** The capture was closed. */
    detach() {
      generation++;
      connected = false;
      pending?.resolve("the capture was closed");
      pending = null;
      render();
    },
    /** The worker's answer to a `layout` message. */
    applied(m) {
      if (!pending || pending.id !== m.id) return;
      const { next, resolve } = pending;
      pending = null;
      if (!m.result.ok) return resolve(m.result.message);
      if (!m.timeOk) return resolve("the time format is not supported");
      preset = next.columns ? "custom" : next.summary ? "summary" : "all";
      prefs = { columns: next.columns, time: next.time };
      if (prefs.columns) saved = prefs;
      try {
        host.storage.setItem(key, preset);
        if (saved) host.storage.setItem("oxishark.custom", JSON.stringify(saved));
      } catch { /* session only */ }
      save(host.storage, prefs);
      host.changed({ names: m.result.columns, visible: m.result.visible, time: prefs.time });
      resolve(null);
    },
  };
}
