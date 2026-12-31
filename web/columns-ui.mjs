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

  /** Sends a layout or evaluates an edit against the last acknowledged preferences at the head
   * of the queue. A string rejects the edit; null is an already-satisfied edit. */
  function apply(next) {
    if (!connected) return Promise.resolve("open a capture first");
    const source = generation;
    const run = () => new Promise((resolve) => {
      if (source !== generation) return resolve("the capture was closed");
      const choice = typeof next === "function" ? next() : next;
      if (choice === null || typeof choice === "string") return resolve(choice);
      const id = ++seq;
      profile.reset();
      pending = { id, next: choice, resolve };
      host.send({ type: "layout", id, columns: (choice.columns ?? []).join("\n"), time: choice.time });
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
        const up = btn("up", "↑", "Move up", () => move(name, -1));
        const down = btn("down", "↓", "Move down", () => move(name, 1));
        up.disabled ||= k === 0;
        down.disabled ||= k === prefs.columns.length - 1;
        const del = btn("del", "Remove", "Remove column", () => remove(name));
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
    const source = generation;
    const err = await apply(next);
    if (source !== generation) return err ?? "the capture was closed";
    if (err) status(err, true);
    else status(typeof note === "function" ? note() : note);
    render();
    return err;
  }

  function add(name) {
    let note = `Added column ${name}`;
    return set(() => {
      if (!available.includes(name)) return `${name} is not a field this build can show`;
      // From the full default set the first added column starts the short list.
      const base = prefs.columns ?? COMPACT.filter((n) => available.includes(n));
      if (!prefs.columns && base.includes(name)) {
        note = "Showing " + name;
        return { ...prefs, columns: base };
      }
      if (base.includes(name)) {
        note = `${name} is already a column`;
        return null;
      }
      if (base.length >= MAX_COLUMNS) return `At most ${MAX_COLUMNS} columns; remove one first`;
      return { ...prefs, columns: [...base, name] };
    }, () => note);
  }

  const move = (name, by) => set(() => {
    const next = prefs.columns?.slice() ?? [];
    const k = next.indexOf(name);
    if (k < 0 || k + by < 0 || k + by >= next.length) return null;
    [next[k], next[k + by]] = [next[k + by], next[k]];
    return { ...prefs, columns: next };
  }, `Moved ${name}`);
  const remove = (name) => set(() => {
    if (!prefs.columns?.includes(name)) return null;
    if (prefs.columns.length === 1) return "Keep at least one column";
    return { ...prefs, columns: prefs.columns.filter(n => n !== name) };
  }, `Removed ${name}`);

  $("preset").addEventListener("change", () => {
    const view = $("preset").value;
    if (view === "custom") set(() => saved ?? { columns: COMPACT.filter(n => available.includes(n)), time: "raw" }, "Custom columns");
    else set({ columns: null, time: "raw", summary: view === "summary" }, "View changed");
  });
  $("column-search").addEventListener("input", showResults);
  $("time-format").addEventListener("change", () => {
    const time = $("time-format").value;
    set(() => ({ ...prefs, time }), "Time format changed");
  });
  $("columns-compact").addEventListener("click", () => set(() => ({ ...prefs, columns: COMPACT.filter((n) => available.includes(n)) }), "Short list of columns"));
  $("columns-reset").addEventListener("click", () => set(
    { columns: null, time: "raw", clearSaved: true }, "Every field, epoch time"));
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
      if (next.clearSaved) saved = null;
      else if (prefs.columns) saved = prefs;
      try {
        host.storage.setItem(key, preset);
        if (next.clearSaved) host.storage.removeItem("oxishark.custom");
        else if (saved) host.storage.setItem("oxishark.custom", JSON.stringify(saved));
      } catch { /* session only */ }
      save(host.storage, prefs);
      host.changed({ names: m.result.columns, visible: m.result.visible, time: prefs.time });
      resolve(null);
    },
  };
}
