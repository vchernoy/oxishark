// One disposable worker per selection. No capture session, storage or packet
// selection is shared with this dialog, even when opened over an active capture.
export function setupLogs($, workerURL) {
  const dialog = $("logs");
  const input = $("logs-input");
  const picker = $("logs-picker");
  const result = $("logs-result");
  const status = $("logs-status");
  const query = $("logs-query");
  const field = $("logs-field");
  let active = null;
  let request = 0;

  function clear() {
    active?.worker?.terminate();
    active = null;
    input.value = query.value = status.textContent = "";
    result.hidden = true;
    $("logs-schema").open = false;
    for (const id of ["logs-picker", "logs-field", "logs-head", "logs-body", "logs-fields", "logs-count"]) $(id).replaceChildren();
  }

  function close() {
    clear();
    dialog.close();
  }

  function fail(job, message) {
    if (active !== job) return;
    clear();
    status.textContent = "Could not open logs. " + message.slice(0, 300);
  }

  function page(offset) {
    const job = active;
    $("logs-prev").disabled = $("logs-next").disabled = true;
    $("logs-body").replaceChildren();
    $("logs-count").textContent = "Reading…";
    job.worker.postMessage({ type: "logs-page", id: ++request, index: picker.selectedIndex, field: job.field, query: job.query, offset });
  }

  function pick() {
    const index = picker.selectedIndex;
    const log = active.logs[index];
    $("logs-schema").open = false;
    query.value = active.query = "";
    active.field = -1;
    field.replaceChildren(new Option("Entire row"));
    for (const [name] of log.columns) field.add(new Option(name));
    status.textContent = `File ${index + 1}: ${active.names[index]} · ${log.count} rows` +
      (log.closed ? "" : " · Snapshot without #close, possibly incomplete");
    const extra = log.columns.filter(([, , known]) => !known).map(([name]) => name);
    $("logs-fields").textContent = `Missing standard fields: ${log.missing.join(", ") || "none"}. ` +
      `Extra fields shown as text: ${extra.join(", ") || "none"}.`;
    const head = document.createElement("tr");
    for (const [name, type] of [["Source line", "1-based"], ...log.columns]) {
      const th = document.createElement("th");
      th.scope = "col";
      th.textContent = name;
      th.title = type;
      head.append(th);
    }
    $("logs-head").replaceChildren(head);
    page(0);
  }

  function receive(job, data) {
    if (active !== job) return;
    if (data.type === "error") return fail(job, data.message);
    if (data.type === "logs-ready") {
      job.logs = data.logs;
      for (const log of data.logs) picker.add(new Option(log.path + ".log"));
      result.hidden = false;
      pick();
    } else if (data.type === "logs-page" && data.id === request) {
      const end = data.offset + data.rows.length;
      job.offset = data.offset;
      job.end = end;
      $("logs-prev").disabled = data.offset === 0;
      $("logs-next").disabled = end === data.count;
      $("logs-count").textContent = data.count ? `${data.offset + 1}–${end} of ${data.count}` : "0 rows";
      const rows = data.rows.map((cells) => {
        const tr = document.createElement("tr");
        for (const cell of cells) {
          const td = document.createElement("td");
          td.textContent = cell;
          tr.append(td);
        }
        return tr;
      });
      $("logs-body").replaceChildren(...rows);
      $("logs-scroll").scrollTop = $("logs-scroll").scrollLeft = 0;
    }
  }

  async function open(files) {
    clear();
    const limit = 8 * 1024 * 1024;
    const total = files.reduce((sum, file) => sum + file.size, 0);
    if (files.length > 16 || total > 2 * limit || files.some((file) => file.size > limit)) {
      status.textContent = "Select up to 16 logs, 8 MiB each and 16 MiB total.";
      return;
    }
    const job = { names: files.map((file) => file.name), originals: [] };
    active = job;
    status.textContent = "Checking logs…";
    try {
      // WebKit on file: can read a local File here but not inside a blob worker.
      const bytes = new Uint8Array(total);
      let start = 0;
      for (const file of files) {
        const buffer = await file.arrayBuffer();
        if (job !== active) return;
        if (buffer.byteLength !== file.size) throw new Error();
        bytes.set(new Uint8Array(buffer), start);
        job.originals.push(new Blob([buffer], { type: "application/octet-stream" }));
        start += file.size;
      }
      job.worker = new Worker(workerURL);
      job.worker.onerror = () => fail(job, "Worker failed.");
      job.worker.onmessage = ({ data }) => receive(job, data);
      const sizes = Uint32Array.from(files, (file) => file.size);
      job.worker.postMessage({ type: "logs-open", bytes, sizes }, [bytes.buffer]);
    } catch {
      fail(job, "Could not read the selection.");
    }
  }

  $("open-logs").addEventListener("click", () => dialog.showModal());
  $("logs-close").addEventListener("click", close);
  dialog.addEventListener("close", () => { if (!dialog.open) clear(); });
  $("logs-choose").addEventListener("click", () => input.click());
  input.addEventListener("change", () => { if (input.files.length) open([...input.files]); });
  picker.addEventListener("change", pick);
  $("logs-search").addEventListener("submit", (ev) => {
    ev.preventDefault();
    active.query = query.value;
    active.field = field.selectedIndex - 1;
    page(0);
  });
  $("logs-prev").addEventListener("click", () => page(Math.max(0, active.offset - 25)));
  $("logs-next").addEventListener("click", () => page(active.end));
  $("logs-download").addEventListener("click", () => {
    const index = picker.selectedIndex;
    const a = document.createElement("a");
    a.download = active.logs[index].path + ".log";
    a.href = URL.createObjectURL(active.originals[index]);
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 60000);
  });
  return { close };
}
