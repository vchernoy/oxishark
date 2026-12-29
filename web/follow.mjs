// Follow stream: the payload of one TCP or UDP stream as one text, the two directions in two
// colors, as `oxishark -q -z follow,<proto>,<mode>,<stream>` prints it for a whole stream (the worker runs the same Rust
// code, see worker-follow.js). TCP Connections rows follow only their own frame range. Opened from the packet inspector ("Follow TCP stream") or from a row
// of the Connections and Conversations tables. Everything is built here; app.js and stats.js only
// call `offer`, `clear`, `decorateRow` and `message`.

const MAX_SHOWN = 2 * 1024 * 1024; // characters of text drawn; the download has the whole text
const MODES = [["ascii", "ASCII"], ["hex", "Hex dump"], ["raw", "Raw (hex)"], ["yaml", "YAML"]];

const el = (tag, props = {}, ...kids) => {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k.startsWith("aria-") || k === "for") e.setAttribute(k, v);
    else e[k] = v;
  }
  e.append(...kids);
  return e;
};

const hostPort = (host, port) => (host.includes(":") ? `[${host}]:${port}` : `${host}:${port}`);

/** What to follow for a packet's fields ([layer, name, values] triples of the inspector), or null. */
export function packetTarget(fields) {
  const first = (name) => fields.find(([, n]) => n === name)?.[2]?.[0];
  const stream = first("tcp.stream");
  if (stream !== undefined && /^\d+$/.test(stream)) {
    return { proto: "tcp", spec: `tcp,${stream}`, title: `TCP stream ${stream}` };
  }
  const sport = first("udp.srcport");
  const dport = first("udp.dstport");
  const v6 = first("ipv6.src") !== undefined && first("ip.src") === undefined;
  const src = first(v6 ? "ipv6.src" : "ip.src");
  const dst = first(v6 ? "ipv6.dst" : "ip.dst");
  if (sport && dport && src && dst) {
    const a = hostPort(src, sport);
    const b = hostPort(dst, dport);
    return { proto: "udp", spec: `udp,${a},${b}`, title: `UDP stream ${a} ⇄ ${b}` };
  }
  return null;
}

/** What to follow for a statistics row's display filter (two hosts and two ports), or null.
 * TCP Connections supply a stream number and inclusive frame bounds (null if unknown);
 * Conversations still group by endpoints.
 */
export function rowTarget(selector, tcpTarget) {
  const hosts = [...selector.matchAll(/\bipv?6?\.addr == ([0-9A-Fa-f.:]+)/g)].map((m) => m[1]);
  const ports = [...selector.matchAll(/\b(tcp|udp)\.port == (\d+)/g)];
  if (hosts.length !== 2 || ports.length !== 2 || ports[0][1] !== ports[1][1]) return null;
  const proto = ports[0][1];
  if (proto === "tcp" && tcpTarget !== undefined) {
    // Never guess from ports when a connection's stream could not be identified.
    if (!Array.isArray(tcpTarget) || tcpTarget.length !== 3 || !tcpTarget.every(Number.isSafeInteger)) return null;
    const [stream, first, last] = tcpTarget;
    if (stream < 0 || stream > 0xffffffff || first < 1 || last < first || last > 0xffffffff) return null;
    return { proto, spec: `tcp,${stream}`, frames: [first, last], title: `TCP stream ${stream}, connection frames ${first}–${last}` };
  }
  const a = hostPort(hosts[0], ports[0][2]);
  const b = hostPort(hosts[1], ports[1][2]);
  return { proto, spec: `${proto},${a},${b}`, title: `${proto.toUpperCase()} stream ${a} ⇄ ${b}` };
}

const FLAGS = ["FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR", "AE"];
const EVIDENCE = new Map([
  ["tcp.analysis.duplicate_ack", "Duplicate ACK"],
  ["tcp.analysis.fast_retransmission", "Fast retransmission"],
  ["tcp.analysis.spurious_retransmission", "Spurious retransmission"],
  ["tcp.analysis.retransmission", "Retransmission"],
  ["tcp.analysis.out_of_order", "Out of order"],
  ["tcp.analysis.lost_segment", "Possible gap"],
  ["tcp.analysis.ack_lost_segment", "ACK for unseen data"],
  ["http.request.method", "HTTP request"],
  ["http.response.code", "HTTP response"],
]);

function relativeTime(ns, origin) {
  if (ns === null || origin === null) return "Unknown";
  const delta = BigInt(ns) - BigInt(origin);
  const digits = String(delta < 0n ? -delta : delta).padStart(10, "0");
  return `${delta < 0n ? "−" : ""}${digits.slice(0, -9)}.${digits.slice(-9)}`;
}

function observedFlags(hex) {
  if (!hex) return "Unknown";
  const names = FLAGS.filter((_, bit) => Number(hex) & (1 << bit));
  if (Number(hex) & 0xe00) names.push(hex);
  return names.join(" ") || "None";
}

// A single table serves as the diagram and the keyboard path back to the packets.
// The worker sends segment headers in file order, independent of the payload controls.
function drawSequence(box, sequence, jump) {
  const { rows, count, skipped, partial, incomplete } = sequence;
  const notes = [`Showing ${rows.length} of ${count} TCP segments in capture order, timed from the first shown segment.`];
  if (rows.length < count) notes.push("View truncated.");
  if (skipped) notes.push(`${skipped} selected frames could not be decoded for Follow.`);
  if (partial) notes.push("Capture read was incomplete.");
  if (incomplete) notes.push("Analysis history may be incomplete because state was discarded.");
  if (rows.length && (!rows[0][3] || (Number(rows[0][3]) & 0x12) !== 2)) {
    notes.push("No opening SYN at the start of this selection. It may begin midstream.");
  }
  notes.push("Analysis hints do not prove packet loss.");
  if (rows.length > 1) notes.push("On a frame button, use ↑ and ↓ to move between rows, Home or End for the first or last shown.");
  const body = el("tbody");
  let current;
  const columns = ["Frame", "Seconds from start", "Direction", "Observed flags", "TCP bytes", "Analysis / HTTP"];
  const table = el("table", {},
    el("caption", { textContent: notes.join(" ") }),
    el("thead", {}, el("tr", {}, ...columns.map((textContent) => el("th", { scope: "col", textContent })))), body);
  for (const [frame, peer, ns, flags, length, cut, fields] of rows) {
    const link = el("button", { type: "button", textContent: frame, "aria-label": `Filter to frame ${frame}` });
    if (!current) current = link;
    else link.tabIndex = -1;
    link.addEventListener("click", () => jump(frame));
    const hints = fields
      .filter((name) => name !== "tcp.analysis.retransmission" ||
        !fields.some((field) => field === "tcp.analysis.fast_retransmission" || field === "tcp.analysis.spurious_retransmission"))
      .map((name) => EVIDENCE.get(name)).filter(Boolean);
    const label = ["Node 0 to node 1", "Node 1 to node 0"][peer] ?? "Unknown direction";
    const direction = peer === 0 ? "0 ⟶ 1" : peer === 1 ? "0 ⟵ 1" : "Unknown";
    body.append(el("tr", {},
      el("td", {}, link),
      el("td", {}, relativeTime(ns, rows[0][2])),
      el("td", { className: `peer${peer}`, "aria-label": label }, direction),
      el("td", {}, observedFlags(flags)),
      el("td", {}, cut ? `${length} (frame truncated)` : String(length)),
      el("td", {}, hints.join(", ") || "—")));
  }
  // One Tab stop even for a full page. Move by row, not by frame number.
  body.addEventListener("focusin", ({ target }) => {
    if (target === current) return;
    current.tabIndex = -1;
    current = target;
    current.tabIndex = 0;
  });
  body.addEventListener("keydown", (event) => {
    if (event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
    const row = event.target.closest("tr");
    let next;
    switch (event.key) {
      case "ArrowUp": next = row.previousElementSibling; break;
      case "ArrowDown": next = row.nextElementSibling; break;
      case "Home": next = body.firstElementChild; break;
      case "End": next = body.lastElementChild; break;
      default: return;
    }
    event.preventDefault();
    next?.querySelector("button").focus();
  });
  box.replaceChildren(table);
  box.scrollTop = box.scrollLeft = 0;
}

/**
 * `send(message)` posts to the worker; `select(expression)` sets the display filter and shows the
 * packets (what a click on a statistics row does).
 */
export function setupFollow({ send, select }) {
  let id = 0;
  let target = null; // what the dialog follows
  let result = null; // the parsed follow-text answer shown
  let sequence = null;
  let offered = null; // what the inspector's button would follow

  const button = el("button", { type: "button", id: "follow-stream", hidden: true, textContent: "Follow stream" });
  button.addEventListener("click", () => offered && open(offered));
  const hide = document.getElementById("hide-details");
  hide?.parentElement?.insertBefore(button, hide);

  const mode = el("select", { id: "follow-mode" }, ...MODES.map(([value, text]) => el("option", { value, textContent: text })));
  const peer = el("select", { id: "follow-peer" },
    el("option", { value: "-1", textContent: "Both directions" }),
    el("option", { value: "0", textContent: "Node 0 only" }),
    el("option", { value: "1", textContent: "Node 1 only" }));
  const title = el("h3", { id: "follow-title" });
  const close = el("button", { type: "button", id: "follow-close", textContent: "Close" });
  const filter = el("button", { type: "button", id: "follow-filter", textContent: "Filter on this stream", disabled: true });
  const download = el("button", { type: "button", id: "follow-download", textContent: "Download", disabled: true });
  const state = el("p", { id: "follow-status", role: "status" });
  const nodes = el("p", { id: "follow-nodes", className: "follow-nodes" });
  const text = el("pre", { id: "follow-text", tabIndex: 0, "aria-label": "Stream text" });
  const toggle = el("button", { type: "button", id: "follow-toggle", hidden: true, textContent: "TCP sequence",
    "aria-controls": "follow-sequence", "aria-pressed": "false" });
  const diagram = el("div", { id: "follow-sequence", hidden: true, tabIndex: 0, role: "region",
    "aria-label": "TCP sequence, seconds from the first displayed segment" });
  const dialog = el("dialog", { id: "follow", "aria-labelledby": "follow-title" },
    el("div", { className: "follow-head" }, title, close),
    el("div", { className: "follow-controls" },
      el("label", {}, "Show ", mode), el("label", {}, "Direction ", peer), toggle, filter, download),
    state, nodes, text, diagram);
  document.body.append(dialog);

  function showSequence(active) {
    diagram.hidden = !active;
    text.hidden = state.hidden = active;
    mode.disabled = peer.disabled = active;
    download.disabled = active || !result?.ok;
    toggle.setAttribute("aria-pressed", String(active));
    if (active) {
      drawSequence(diagram, sequence, (frame) => {
        dialog.close();
        select(`frame.number == ${frame}`);
      });
    } else {
      diagram.replaceChildren();
    }
  }

  toggle.addEventListener("click", () => showSequence(diagram.hidden));
  close.addEventListener("click", () => dialog.close());
  dialog.addEventListener("close", () => {
    id += 1; // late answers are for nobody
    send({ type: "follow-cancel" });
    target = null;
    result = sequence = null;
    showSequence(false);
  });
  mode.addEventListener("change", () => askText());
  peer.addEventListener("change", () => askText());
  filter.addEventListener("click", () => {
    const expression = result?.filter;
    if (!expression) return;
    dialog.close();
    select(expression);
  });
  download.addEventListener("click", () => {
    if (target) send({ type: "follow-download", id, mode: mode.value });
  });

  function open(next) {
    target = next;
    result = sequence = null;
    toggle.hidden = true;
    showSequence(false);
    id += 1;
    title.textContent = `Follow ${next.title}`;
    state.textContent = "Reading the capture…";
    nodes.replaceChildren();
    text.replaceChildren();
    delete text.dataset.mode;
    delete text.dataset.peer;
    filter.disabled = download.disabled = true;
    filter.textContent = next.frames ? "Filter on this connection" : "Filter on this stream";
    if (!dialog.open) dialog.showModal();
    send({ type: "follow", id, spec: next.spec, frames: next.frames });
  }

  function askText() {
    if (!target || !result) return;
    send({ type: "follow-text", id, mode: mode.value, peer: Number(peer.value), max: MAX_SHOWN });
  }

  function draw(data) {
    result = data;
    const names = data.nodes ?? [":0", ":0"];
    for (const [i, option] of [...peer.options].slice(1).entries()) {
      option.textContent = `Node ${i} only (${names[i]})`;
    }
    nodes.replaceChildren(
      el("span", { className: "peer0", textContent: `Node 0: ${names[0]}` }), " ",
      el("span", { className: "peer1", textContent: `Node 1: ${names[1]}` }));
    const parts = [document.createTextNode(data.header)];
    for (const [p, frame, chunk] of data.chunks) {
      parts.push(el("span", { className: `peer${p}`, title: `Frame ${frame}`, textContent: chunk }));
    }
    parts.push(document.createTextNode(data.footer));
    text.replaceChildren(...parts);
    filter.disabled = !data.filter;
    toggle.hidden = !sequence;
    download.disabled = !diagram.hidden;
    const notes = [];
    if (!data.nodes) notes.push("No packet of this stream was found.");
    else if (!data.count) notes.push("The stream carries no payload in this direction.");
    if (data.shown < data.count) notes.push(`Showing ${data.shown} of ${data.count} chunks; download for the whole text.`);
    if (data.cut) notes.push("The stream is longer than the browser keeps (32 MiB): the end is missing.");
    state.textContent = notes.join(" ");
  }

  function save(mode, body) {
    const name = `follow-${target?.proto ?? "stream"}-${result?.stream ?? "pair"}.${mode === "yaml" ? "yaml" : "txt"}`;
    const url = URL.createObjectURL(new Blob([body], { type: "text/plain" }));
    const a = el("a", { href: url, download: name });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  return {
    /** The inspector shows a packet: offer to follow its stream. */
    offer(fields) {
      offered = packetTarget(fields);
      button.hidden = !offered;
      if (offered) button.textContent = `Follow ${offered.proto.toUpperCase()} stream`;
    },
    /** The inspector is empty. */
    clear() {
      offered = null;
      button.hidden = true;
    },
    /** Adds a Follow button to a statistics row whose filter names two hosts and two ports. */
    decorateRow(tr, selector, tcpTarget) {
      const row = rowTarget(selector ?? "", tcpTarget);
      const cell = tr.firstElementChild;
      if (!cell) return;
      // A filtered connection can cover more than one stream if the new SYN was hidden.
      // Make the unavailable action explicit, but leave the ordinary row click available.
      if (!row) {
        if (tcpTarget === null && rowTarget(selector ?? "")?.proto === "tcp") {
          const reason = "Follow unavailable: connection contains multiple or unidentified TCP streams. Narrow the filter or follow an individual packet.";
          cell.prepend(el("button", { type: "button", className: "follow-row", disabled: true, title: reason, "aria-label": reason }));
        }
        return;
      }
      // The label is drawn by CSS (::before): the cell's text stays the table's value.
      const b = el("button", { type: "button", className: "follow-row", title: `Follow ${row.title}`, "aria-label": `Follow ${row.title}` });
      b.addEventListener("click", (e) => { e.stopPropagation(); open(row); });
      b.addEventListener("keydown", (e) => e.stopPropagation());
      cell.prepend(b);
    },
    open,
    /** A worker message whose type starts with `follow-`. */
    message(data) {
      if (data.id !== id || !target) return;
      if (data.type === "follow-progress") {
        state.textContent = `Reading the capture… ${Math.floor((100 * data.done) / Math.max(1, data.total))}%`;
      } else if (data.type === "follow-ready") {
        result = {};
        sequence = data.sequence;
        askText();
      } else if (data.type === "follow-text") {
        // An answer for a mode or direction changed since is dropped; the newer one follows.
        if (data.mode !== mode.value || data.peer !== Number(peer.value)) return;
        const parsed = JSON.parse(data.json);
        if (!parsed.ok) {
          state.textContent = parsed.message;
          return;
        }
        draw(parsed);
        text.dataset.mode = data.mode;
        text.dataset.peer = String(data.peer);
      } else if (data.type === "follow-download") {
        save(data.mode, data.text);
      } else if (data.type === "follow-error") {
        state.textContent = `Cannot follow this stream: ${data.message}`;
      }
    },
  };
}
