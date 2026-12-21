// Keep only the active preview. Each displayed byte has a hex and an ASCII target.
const panel = document.getElementById("bytes");
const dump = document.getElementById("dump");
const status = document.getElementById("byte-status");
const phone = matchMedia("(max-width: 740px)");
const fields = document.getElementById("field-pane");
let active;

// On a phone the two summaries act as switches for a single pane.
function choosePane(target) {
  target.open = true;
  if (phone.matches) (target === fields ? panel : fields).open = false;
}
for (const pane of [fields, panel]) {
  pane.querySelector("summary").addEventListener("click", event => {
    if (!phone.matches) return;
    event.preventDefault();
    choosePane(pane);
  });
}
panel.open = !phone.matches;

export function clearBytes() {
  active = null;
  panel.hidden = true;
  dump.replaceChildren();
  status.textContent = "";
}

function select(range, fromByte) {
  if (active.selected) active.selected.line.classList.remove("mapped");
  active.selected = range;
  dump.querySelectorAll(".marked").forEach(node => node.classList.remove("marked"));
  if (!range) return;
  const { start, length, line } = range;
  line.classList.add("mapped");
  for (let i = start; i < start + length; i++) {
    for (const target of active.cells[i]) target.classList.add("marked");
  }
  if (fromByte) {
    choosePane(fields);
    line.closest("details").open = true;
    line.scrollIntoView({ block: "nearest" });
  } else {
    choosePane(panel);
    active.cells[start][0].scrollIntoView({ block: "nearest", inline: "nearest" });
  }
}

function draw() {
  const width = phone.matches ? 8 : 16;
  const { hex, ascii, cells } = active;
  const nodes = document.createDocumentFragment();
  function cell(i, text) {
    const node = document.createElement("span");
    node.dataset.offset = i;
    node.textContent = text;
    cells[i].push(node);
    nodes.append(node);
  }
  for (let base = 0; base < hex.length; base += width) {
    const end = Math.min(base + width, hex.length);
    nodes.append(base.toString(16).padStart(4, "0") + "  ");
    for (let i = base; i < end; i++) {
      cells[i] = [];
      cell(i, hex[i]);
      nodes.append(" ");
    }
    nodes.append(" ".repeat(2 + 3 * (base + width - end)));
    for (let i = base; i < end; i++) cell(i, ascii[i]);
    nodes.append("\n");
  }
  dump.replaceChildren(nodes);
  if (active.selected) select(active.selected, false);
}

export function showBytes(preview, lines) {
  if (!preview) return;
  const hex = preview.hex.match(/../g) ?? [];
  const ascii = hex.map(pair => {
    const n = parseInt(pair, 16);
    return n >= 32 && n <= 126 ? String.fromCharCode(n) : ".";
  });
  active = { hex, ascii, cells: [], ranges: [] };
  for (const [name, start, length] of preview.ranges) {
    const line = lines.get(name);
    if (!line) continue; // Absent or ambiguous (repeated) field.
    const range = { start, length, line };
    active.ranges.push(range);
    const value = line.querySelector("code");
    value.tabIndex = 0;
    value.setAttribute("role", "button");
    value.title = "Show bytes for " + name;
    value.onclick = () => select(range, false);
    value.onkeydown = e => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        select(range, false);
      }
    };
  }
  active.ranges.sort((a, b) => a.length - b.length);
  document.getElementById("byte-count").textContent = hex.length === preview.length
    ? preview.length + " bytes" : "First " + hex.length + " of " + preview.length + " bytes";
  panel.hidden = false;
  draw();
  dump.scrollTop = dump.scrollLeft = 0;
}

phone.addEventListener("change", () => {
  if (phone.matches) choosePane(fields);
  else fields.open = panel.open = true;
  if (active) draw();
});
dump.addEventListener("click", e => {
  const i = Number(e.target.dataset.offset);
  if (active) select(active.ranges.find(r => i >= r.start && i < r.start + r.length), true);
});
panel.addEventListener("click", async e => {
  const mode = e.target.dataset.copy;
  if (!mode || !active) return;
  const current = active;
  const text = mode === "hex" ? current.hex.join(" ") :
    mode === "ascii" ? current.ascii.join("") : dump.textContent;
  try {
    await navigator.clipboard.writeText(text);
    if (active === current) status.textContent = "Copied";
  } catch {
    if (active === current) status.textContent = "Clipboard unavailable. Select text to copy.";
  }
});
