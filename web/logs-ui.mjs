import { MAX_LOG_FILES, LOG_LIMITS, logSizeError } from "./input-kind.mjs";
import { bindLogExample, dnsLog } from "./log-examples.mjs";

// One disposable worker per selection. No capture session, storage or packet
// selection is shared with this dialog, even when opened over an active capture.
export function setupLogs($, workerURL, selectExample) {
  const dialog = $("logs");
  const input = $("logs-input");
  const folder = $("logs-folder");
  const picker = $("logs-picker");
  const result = $("logs-result");
  const status = $("logs-status");
  const query = $("logs-query");
  const field = $("logs-field");
  let active = null;
  let request = 0;
  let returnFocus = null;

  function clear() {
    active?.worker?.terminate();
    active = null;
    input.value = folder.value = query.value = status.textContent = "";
    result.hidden = true;
    $("logs-schema").open = false;
    for (const id of ["logs-picker", "logs-field", "logs-head", "logs-body", "logs-fields", "logs-count"]) $(id).replaceChildren();
  }

  function show(opener) {
    returnFocus = opener;
    if (!dialog.open) dialog.showModal();
  }

  function restoreFocus(onlyIfUnclaimed = false) {
    const opener = returnFocus;
    returnFocus = null;
    const focused = document.activeElement;
    // Native close events are queued. Do not steal focus from a control
    // the user reached after the modal stopped being active.
    if (onlyIfUnclaimed && focused && focused !== opener
      && focused !== document.body && focused !== document.documentElement
      && !dialog.contains(focused) && focused.getClientRects().length) return;
    if (opener?.getClientRects().length && !opener.closest("[inert]")) opener.focus({ preventScroll: true });
  }

  function close(restore = false) {
    clear();
    if (!restore) returnFocus = null;
    dialog.close();
    if (restore) restoreFocus();
  }

  function fail(job, message) {
    if (active !== job) return;
    clear();
    // The reader numbers files in selection order, which a folder picker need not display.
    const number = /^file (\d+):/.exec(message)?.[1];
    const name = number && job.names[Number(number) - 1];
    status.textContent = "Could not open logs. " + message.slice(0, 300) +
      (name ? " (" + name + ")" : "");
  }

  function page(offset) {
    const job = active;
    $("logs-prev").disabled = $("logs-next").disabled = true;
    $("logs-body").replaceChildren();
    $("logs-count").textContent = "Reading…";
    job.worker.postMessage({ type: "logs-page", id: ++request, index: picker.selectedIndex, offset,
      field: job.field, query: job.query, sort: job.sort, direction: job.direction });
  }

  function pick() {
    const index = picker.selectedIndex;
    const log = active.logs[index];
    $("logs-schema").open = false;
    query.value = active.query = "";
    active.field = -1;
    active.sort = -1;
    active.direction = 1;
    $("logs-scroll").scrollLeft = 0;
    field.replaceChildren(new Option("Entire row"));
    for (const [name] of log.columns) field.add(new Option(name));
    status.textContent = `File ${index + 1}: ${active.names[index]} · ${log.count} rows` +
      (log.flavor === "generic" ? " · Generic external log · Not analyzed or eligible for rules" : "") +
      (log.closed ? "" : " · Snapshot without #close, possibly incomplete");
    const extra = log.columns.filter(([, , known]) => !known).map(([name]) => name);
    $("logs-fields").textContent = log.flavor === "generic"
      ? "Unrecognized schema. All columns are shown as original text."
      : `Missing standard fields: ${log.missing.join(", ") || "none"}. ` +
      `Extra fields shown as text: ${extra.join(", ") || "none"}.`;
    const head = document.createElement("tr");
    const columns = [["Source line", "1-based"], ...log.columns];
    columns.forEach(([name, type], i) => {
      const th = document.createElement("th");
      th.scope = "col";
      const button = document.createElement("button");
      button.type = "button";
      button.textContent = name;
      button.title = `Sort by ${name} (${type})`;
      const column = i - 1;
      if (column === active.sort) th.setAttribute("aria-sort", "ascending");
      button.addEventListener("click", () => {
        active.direction = active.sort === column ? -active.direction : 1;
        active.sort = column;
        head.querySelector("[aria-sort]").removeAttribute("aria-sort");
        th.setAttribute("aria-sort", active.direction === 1 ? "ascending" : "descending");
        page(0);
      });
      th.append(button);
      head.append(th);
    });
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
      $("logs-scroll").scrollTop = 0;
    }
  }

  async function open(source, fromFolder = source === folder) {
    // A directory input can enumerate a whole tree. Bound the snapshot before
    // resetting both pickers, then validate every path before reading any bytes.
    const count = source.files.length;
    if (!count || count > MAX_LOG_FILES) {
      clear();
      status.textContent = count ? LOG_LIMITS : "No files found. Use Choose logs to select individual files.";
      return;
    }
    const files = Array.from(source.files);
    clear();
    const sizeError = logSizeError(files);
    if (sizeError) {
      status.textContent = sizeError;
      return;
    }
    const total = files.reduce((sum, file) => sum + file.size, 0);
    if (fromFolder) {
      const root = files[0].webkitRelativePath?.split("/")[0];
      if (!root || files.some(file => file.webkitRelativePath !== root + "/" + file.name)) {
        status.textContent = "Select a folder without nested files or use Choose logs to select individual files.";
        return;
      }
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

  $("logs-close").addEventListener("click", () => close(true));
  // Handle Escape in the same task as the native cancel request, like
  // the explicit Close button. A delayed close callback must not move
  // focus between the next keyboard action's keydown and keyup.
  dialog.addEventListener("cancel", event => {
    event.preventDefault();
    close(true);
  });
  dialog.addEventListener("close", () => {
    if (!dialog.open) {
      clear();
      restoreFocus(true);
    }
  });
  $("logs-choose").addEventListener("click", () => input.click());
  input.addEventListener("change", () => { if (input.files.length) open(input); });
  if ("webkitdirectory" in folder) {
    $("logs-choose-folder").hidden = $("logs-folder-help").hidden = false;
    $("logs-choose-folder").addEventListener("click", () => folder.click());
    folder.addEventListener("change", () => open(folder));
  }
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
    a.download = active.names[index];
    a.href = URL.createObjectURL(active.originals[index]);
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 60000);
  });
  bindLogExample($, "logs", "dns.log", dnsLog, selectExample);
  return {
    close,
    openFiles(files, opener) { show(opener); void open({ files }); },
    openFolder(files, opener) { show(opener); void open({ files }, true); },
  };
}
