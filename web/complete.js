// Completion is advisory. The Wasm parser remains the authority on validity.
const common = ["tcp", "udp", "ip", "dns", "http", "ip.addr", "tcp.port", "udp.port"];
const logical = ["and", "or"];
const punctuation = /[=!<>&|~]/;
const word = /[\w.:/-]/;

export function setupCompletion(input, list, marker) {
  let fields, names, sources, values;
  let start, end, active, choices;

  function close() {
    list.hidden = true;
    list.replaceChildren();
    input.setAttribute("aria-expanded", "false");
    input.removeAttribute("aria-activedescendant");
  }

  function reset(entries = [], columns = []) {
    close();
    fields = new Map(entries.map(([name, type, ops]) => [name, { type, ops: ops.split(" ").filter(Boolean) }]));
    names = [...new Set([...common.filter(n => fields.has(n)), ...fields.keys(), "not"])];
    values = new Map();
    sources = [];
    for (const group of ["ip.addr", "ipv6.addr", "tcp.port", "udp.port"]) {
      const [proto, suffix] = group.split(".");
      for (const side of ["src", "dst"]) {
        const name = proto + "." + side + (suffix === "port" ? "port" : "");
        const index = columns.indexOf(name);
        if (index >= 0) sources.push({ index, name, group });
      }
    }
    mark();
  }

  // Only use rows already requested for rendering, with a fixed per-field bound.
  function observe(rows) {
    for (const { index, name, group } of sources) {
      for (const key of [name, group]) {
        if (!values.has(key)) values.set(key, new Set());
        const seen = values.get(key);
        for (const row of rows) {
          if (seen.size >= 64) break;
          for (const v of row?.[index]?.split("|") ?? []) {
            if (v && seen.size < 64) seen.add(v);
          }
        }
      }
    }
  }

  function candidates(before) {
    // Quoted strings are single tokens, even when they contain operator names.
    const tokens = before.match(/"(?:\\.|[^"\\])*"?|'(?:\\.|[^'\\])*'?|[\w.:/-]+|[=!<>&|~]+|\S/g) ?? [];
    const prev = tokens.at(-1);
    if (!prev || ["(", "and", "or", "not", "!", "&&", "||"].includes(prev)) return names;
    if (fields.has(prev)) return [...fields.get(prev).ops, ...logical];
    let lhs = tokens.at(-2);
    if (prev === "{" || prev === ",") lhs = tokens[tokens.lastIndexOf("{") - 2];
    else if (!fields.get(lhs)?.ops.includes(prev)) return logical;
    return fields.get(lhs)?.type === "boolean" ? ["true", "false"] : [...(values.get(lhs) ?? [])];
  }

  function select(i) {
    list.children[active]?.setAttribute("aria-selected", "false");
    active = (i + choices.length) % choices.length;
    const el = list.children[active];
    el.setAttribute("aria-selected", "true");
    input.setAttribute("aria-activedescendant", el.id);
    el.scrollIntoView({ block: "nearest" });
  }

  function suggest() {
    close();
    const text = input.value;
    start = end = input.selectionStart;
    if (input.selectionEnd !== start) return;
    const pattern = punctuation.test(text.charAt(start - 1)) ? punctuation : word;
    while (start && pattern.test(text[start - 1])) start--;
    while (end < text.length && pattern.test(text[end])) end++;
    const prefix = text.slice(start, input.selectionStart);
    choices = candidates(text.slice(0, start)).filter(s => s.startsWith(prefix));
    if (!choices.length || (choices.length === 1 && choices[0] === prefix)) return;
    list.replaceChildren(...choices.map((s, i) => {
      const el = document.createElement("div");
      el.id = "choice-" + i;
      el.setAttribute("role", "option");
      el.textContent = s === "in" ? "in { … }" : s;
      el.addEventListener("click", () => accept(i));
      return el;
    }));
    list.hidden = false;
    input.setAttribute("aria-expanded", "true");
    active = -1;
    select(0);
  }

  function accept(i) {
    const s = choices[i];
    const suffix = input.value.slice(end);
    const set = s === "in" && !suffix.trimStart().startsWith("{");
    const insert = set ? "in {  }" : s + (suffix && /^[\s,)}]/.test(suffix) ? "" : " ");
    input.setRangeText(insert, start, end, "end");
    if (set) input.setSelectionRange(start + 5, start + 5);
    input.dispatchEvent(new Event("input", { bubbles: true }));
    close();
  }

  // Mirror only the prefix under the input. Parser offsets count UTF-8 bytes,
  // while input selection and JS strings count UTF-16 code units.
  function mark(offset) {
    marker.hidden = offset == null;
    marker.textContent = marker.hidden ? "" :
      new TextDecoder().decode(new TextEncoder().encode(input.value).subarray(0, offset));
    marker.scrollLeft = input.scrollLeft;
  }

  reset();
  input.addEventListener("scroll", () => { marker.scrollLeft = input.scrollLeft; });
  input.addEventListener("blur", close);
  list.addEventListener("mousedown", e => e.preventDefault());
  input.addEventListener("input", e => {
    if (!e.isComposing && input.value) suggest();
    else close();
  });
  input.addEventListener("click", close);
  input.addEventListener("keydown", e => {
    if (e.isComposing || e.altKey || e.ctrlKey || e.metaKey || e.shiftKey) return;
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      if (list.hidden) suggest();
      else select(active + (e.key === "ArrowDown" ? 1 : -1));
    } else if (!list.hidden && ["Enter", "Tab", "Escape"].includes(e.key)) {
      e.preventDefault();
      if (e.key === "Escape") close();
      else accept(active);
    } else if (["ArrowLeft", "ArrowRight", "Home", "End"].includes(e.key)) close();
  });
  return { reset, observe, mark, close };
}
