import { bindLogExample, eveLog } from "./log-examples.mjs";
import source from "./pkg/eve.txt";
import { EVE_COLUMNS, MAX_EVE_BYTES } from "./eve.mjs";

export function setupEve($, selectExample) {
  const url = URL.createObjectURL(new Blob([source], { type: "text/javascript" }));
  const dialog = $("eve");
  const input = $("eve-file");
  const status = $("eve-status");
  const result = $("eve-result");
  const body = $("eve-body");
  const query = $("eve-query");
  const kind = $("eve-kind");
  const count = $("eve-count");
  const prev = $("eve-prev"), next = $("eve-next");
  let active, request = 0, returnFocus = null;

  function clear() {
    active?.worker?.terminate();
    active = null;
    result.hidden = true;
    input.value = query.value = status.textContent = count.textContent = "";
    kind.value = "";
    body.replaceChildren();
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

  function page(offset, refresh = false) {
    const view = refresh ? active.view : undefined;
    body.replaceChildren();
    count.textContent = "Reading…";
    prev.disabled = next.disabled = true;
    active.worker.postMessage({ id: ++request, view, offset });
  }

  const headers = EVE_COLUMNS.map((name, column) => {
    const th = document.createElement("th");
    th.scope = "col";
    const button = document.createElement("button");
    button.textContent = name;
    // The CSS sort arrow is visual; keep the button name stable for keyboard
    // and assistive technology. The column header carries the sort state.
    button.setAttribute("aria-label", name);
    button.addEventListener("click", () => {
      const view = active.view;
      headers[view.column].removeAttribute("aria-sort");
      view.direction = view.column === column ? -view.direction : 1;
      view.column = column;
      th.setAttribute("aria-sort", view.direction === 1 ? "ascending" : "descending");
      page(0, true);
    });
    th.append(button);
    return th;
  });
  $("eve-head").append(...headers);

  function receive(job, data) {
    if (active !== job) return;
    if (data.error) return fail(job, data.error);
    if (data.total) {
      const other = data.total - data.alerts - data.invalid;
      const reasons = [];
      if (data.oversized) reasons.push(`${data.oversized} over 64 KiB`);
      if (data.duplicateLines) reasons.push(`${data.duplicateLines} with duplicate keys`);
      const name = document.createElement("bdi");
      name.textContent = job.name;
      status.replaceChildren(name, ` · External alerts: ${data.alerts} · Other events: ${other} · Invalid lines: ${data.invalid}`,
        reasons.length ? ` (${reasons.join(", ")})` : "",
        data.invalid ? ". Incomplete results. Alert counts exclude invalid lines. Choose Invalid lines to see their positions." : "");
      for (const th of headers) th.removeAttribute("aria-sort");
      headers[0].setAttribute("aria-sort", "ascending");
      result.hidden = false;
      return page(0, true);
    }
    if (data.id !== request) return;
    job.offset = data.offset;
    job.end = data.offset + data.page.length;
    prev.disabled = !job.offset;
    next.disabled = job.end === data.count;
    count.textContent = data.count ? `${job.offset + 1}–${job.end} of ${data.count}` : "No matching lines";
    for (const cells of data.page) {
      const row = body.insertRow();
      for (const value of cells) row.insertCell().textContent = value ?? "—";
    }
    $("eve-scroll").scrollTop = 0;
  }

  function fail(job, message) {
    if (active !== job) return;
    clear();
    status.textContent = message;
  }

  async function open(file) {
    if (!file) return;
    clear();
    if (!file.size || file.size > MAX_EVE_BYTES) {
      status.textContent = "Choose a nonempty file up to 8 MiB.";
      return;
    }
    const job = { name: file.name, view: { column: 0, direction: 1, query: "", kind: "" } };
    active = job;
    status.textContent = "Reading EVE events…";
    try {
      // Local files in standalone WebKit must be read outside the blob worker.
      const bytes = new Uint8Array(await file.arrayBuffer());
      if (active !== job) return;
      job.worker = new Worker(url);
      job.worker.onerror = () => fail(job, "Could not inspect EVE events.");
      job.worker.onmessage = ({ data }) => receive(job, data);
      job.worker.postMessage({ bytes }, [bytes.buffer]);
    } catch {
      fail(job, "Could not read EVE file.");
    }
  }
  input.addEventListener("change", () => { void open(input.files[0]); });
  bindLogExample($, "eve", "eve.json", eveLog, selectExample);
  $("eve-choose").addEventListener("click", () => input.click());
  $("eve-close").addEventListener("click", () => close(true));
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
  function find() {
    active.view.query = query.value;
    active.view.kind = kind.value;
    page(0, true);
  }
  kind.addEventListener("change", find);
  $("eve-search").addEventListener("submit", event => {
    event.preventDefault();
    find();
  });
  prev.addEventListener("click", () => page(active.offset - 25));
  next.addEventListener("click", () => page(active.end));
  return { close, openFile(file, opener) { show(opener); void open(file); } };
}
