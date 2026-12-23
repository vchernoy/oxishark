// HTTP objects dialog (issue #704): the bodies carried by the HTTP requests and responses of the
// capture, listed with frame, host, content type, size and file name, with "Save" per object and
// "Save all" as a ZIP. The worker finds them with the code of `oxishark --export-objects
// http,<dir>` (worker-objects.js), so the names and bytes are the CLI's; the files are built in this
// browser and nothing is sent anywhere. The pass reads every frame once per capture; the display
// filter does not apply, as it does not for the CLI.

const ARCHIVE = "http-objects.zip";
const KEEP_MS = 60_000; // how long a download's object URL stays (the browser may still be reading it)

/** `$`: getElementById; `send`: posts to the worker; `select(expression)`: applies a display filter. */
export function setupObjects({ $, send, select }) {
  const dialog = $("objects");
  const body = $("objects-table").tBodies[0];
  let seq = 0;
  let pass = 0; // id of the pass whose list is wanted
  let list = null; // the objects of the finished pass: [frame, host, type, size, name]
  let running = false;
  let open = false; // a capture is open

  function setStatus(text, error = false) {
    $("objects-status").textContent = text;
    $("objects-status").className = error ? "err" : "";
  }

  function download(blob, name) {
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = name;
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), KEEP_MS);
  }

  function start() {
    pass = ++seq;
    running = true;
    list = null;
    body.replaceChildren();
    $("objects-zip").disabled = true;
    $("objects-progress").hidden = false;
    $("objects-progress").value = 0;
    setStatus("Looking for HTTP objects...");
    send({ type: "objects", id: pass });
  }

  function cell(text, className) {
    const td = document.createElement("td");
    td.textContent = text;
    if (className) td.className = className;
    return td;
  }

  function draw(data) {
    const result = JSON.parse(data.json);
    running = false;
    $("objects-progress").hidden = true;
    if (!result.ok) {
      setStatus(result.message, true);
      return;
    }
    list = result.objects;
    const rows = list.map(([frame, host, type, size, name], index) => {
      const tr = document.createElement("tr");
      tr.dataset.index = String(index);
      tr.dataset.size = String(size);
      tr.dataset.name = name;
      const go = document.createElement("button");
      go.type = "button";
      go.className = "link";
      go.textContent = String(frame);
      go.title = `Show frame ${frame} in the packet list`;
      go.addEventListener("click", () => {
        dialog.close();
        select(`frame.number == ${frame}`);
      });
      const number = document.createElement("td");
      number.className = "num";
      number.append(go);
      const save = document.createElement("button");
      save.type = "button";
      save.textContent = "Save";
      save.setAttribute("aria-label", `Save ${name}`);
      save.addEventListener("click", () => send({ type: "objects-file", id: pass, index }));
      const action = document.createElement("td");
      action.append(save);
      tr.append(number, cell(host), cell(type), cell(size.toLocaleString("en-US"), "num"), cell(name, "name"), action);
      return tr;
    });
    body.replaceChildren(...rows);
    $("objects-zip").disabled = list.length === 0;
    const bytes = result.bytes.toLocaleString("en-US");
    const notes = [];
    if (result.cut > 0) notes.push(`${result.cut.toLocaleString("en-US")} more not kept in this browser (use the CLI)`);
    if (result.dropped > 0) notes.push(`${result.dropped.toLocaleString("en-US")} messages too big or too many to export`);
    setStatus(list.length === 0
      ? "No HTTP objects in this capture."
      : `${list.length.toLocaleString("en-US")} objects, ${bytes} bytes in ${data.ms.toFixed(0)} ms` + (notes.length ? `; ${notes.join("; ")}` : ""),
    notes.length > 0);
  }

  $("objects-open").addEventListener("click", () => {
    if (!open) return;
    $("downloads").open = false;
    dialog.showModal();
    if (!list && !running) start();
  });
  $("objects-close").addEventListener("click", () => dialog.close());
  $("objects-zip").addEventListener("click", () => {
    if (!list?.length) return;
    $("objects-zip").disabled = true;
    setStatus(`Packing ${list.length.toLocaleString("en-US")} objects into ${ARCHIVE}...`);
    send({ type: "objects-zip", id: pass });
  });

  return {
    /** A worker message whose type starts with "objects-". */
    message(data) {
      if (data.id !== pass) return;
      if (data.type === "objects-progress") {
        $("objects-progress").value = data.total ? data.done / data.total : 1;
        setStatus(`Looking for HTTP objects... ${data.done.toLocaleString("en-US")} of ${data.total.toLocaleString("en-US")} frames`);
      } else if (data.type === "objects-result") {
        draw(data);
      } else if (data.type === "objects-error") {
        running = false;
        $("objects-progress").hidden = true;
        $("objects-zip").disabled = !list?.length;
        setStatus(data.message, true);
      } else if (data.type === "objects-file") {
        const name = list?.[data.index]?.[4];
        if (name) download(data.blob, name);
      } else if (data.type === "objects-zip") {
        download(data.blob, ARCHIVE);
        $("objects-zip").disabled = false;
        setStatus(`Saved ${data.count.toLocaleString("en-US")} objects as ${ARCHIVE} (${data.blob.size.toLocaleString("en-US")} bytes)`);
      }
    },
    /** A capture was opened (`true`) or closed: the list is for the capture that is open. */
    reset(isOpen) {
      open = isOpen;
      pass = ++seq;
      list = null;
      running = false;
      body.replaceChildren();
      $("objects-zip").disabled = true;
      $("objects-progress").hidden = true;
      setStatus("");
      $("objects-open").disabled = !isOpen;
      if (dialog.open) dialog.close();
    },
  };
}
