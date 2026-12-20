// Main thread: file picker, worker plumbing, paged table. Nothing leaves the page.
const PAGE = 500;
const $ = (id) => document.getElementById(id);
const status = (msg, err = false) => {
  $("status").textContent = msg;
  $("status").className = err ? "err" : "";
};

let worker;
let columns = [];
// One tab-joined string per frame (the cells never contain a tab): far smaller than an array of
// cells per row when the capture has millions of frames.
let rows = [];
let shown = [];
let page = 0;

function render() {
  const start = page * PAGE;
  const part = shown.slice(start, start + PAGE);
  const table = $("table");
  table.replaceChildren();
  const head = table.createTHead().insertRow();
  for (const c of columns) head.appendChild(Object.assign(document.createElement("th"), { textContent: c }));
  const body = table.createTBody();
  for (const r of part) {
    const tr = body.insertRow();
    for (const cell of r.split("\t")) tr.insertCell().textContent = cell;
  }
  $("pager").hidden = false;
  $("range").textContent = shown.length
    ? `rows ${start + 1}-${start + part.length} of ${shown.length}` : "no rows";
  $("prev").disabled = page === 0;
  $("next").disabled = start + PAGE >= shown.length;
}

function applyFilter() {
  const q = $("filter").value.toLowerCase();
  shown = q ? rows.filter((r) => r.toLowerCase().includes(q)) : rows;
  page = 0;
  render();
}

function onMessage({ data }) {
  if (data.type === "columns") {
    columns = data.columns;
    rows = [];
    $("filter").disabled = true;
  } else if (data.type === "rows") {
    // Rows arrive in batches while the file is read; the table is drawn at the end.
    for (const line of data.tsv.split("\n")) if (line) rows.push(line);
  } else if (data.type === "progress") {
    status(`reading ${(data.done / 2 ** 20).toFixed(0)} / ${(data.total / 2 ** 20).toFixed(0)} MiB, ` +
      `${data.frames.toLocaleString()} frames`);
  } else if (data.type === "error") {
    status(`error: ${data.message}`, true);
  } else if (data.type === "done") {
    $("filter").disabled = false;
    $("filter").value = "";
    applyFilter();
    status(`${rows.length} frames parsed in ${data.ms.toFixed(0)} ms` + (data.warning ? `; warning: ${data.warning}` : ""));
  }
}

// One path for both a picked file and a built-in example: a Blob goes to a fresh Worker.
function open(blob, name) {
  worker?.terminate();
  worker = new Worker("worker.js", { type: "module" });
  worker.onmessage = onMessage;
  worker.onerror = (e) => status(`worker failed: ${e.message}`, true);
  status(`reading ${name}...`);
  worker.postMessage(blob);
}

$("file").addEventListener("change", (ev) => {
  const file = ev.target.files[0];
  if (file) open(file, file.name);
});

for (const btn of document.querySelectorAll("button[data-example]")) {
  btn.addEventListener("click", async () => {
    const name = btn.dataset.example;
    status(`fetching ${name}...`);
    try {
      const res = await fetch(`examples/${name}`); // same origin, shipped with the page
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      open(await res.blob(), name);
    } catch (e) {
      status(`error: cannot load example ${name}: ${e.message}`, true);
    }
  });
}
$("filter").addEventListener("input", applyFilter);
$("prev").addEventListener("click", () => { page -= 1; render(); });
$("next").addEventListener("click", () => { page += 1; render(); });
