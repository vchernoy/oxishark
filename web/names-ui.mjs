// The "Resolve names" View setting (#705): MAC vendors, port names and names from the capture's
// DNS answers, like the CLI's -N m, -N t and -N nd. The page keeps the raw cells (export, completion,
// coloring and filters stay numeric); only what the table shows changes. Names come from the worker
// (names-worker.js), which looks them up in the tables built into the Wasm module, so the page asks
// for each value once and draws again when the answers arrive. The choice is a preference kept in
// local storage, never capture data.

const KEY = "oxishark.names";
const KINDS = [
  ["mac", "MAC vendors", "Broadcast, IPv4mcast_fb or VMware_ab:cd:ef instead of the Ethernet address (IEEE listings)"],
  ["ports", "Port names", "http (80) instead of 80 in Info (IANA registry); port columns keep the numbers, as in the CLI"],
  ["dns", "DNS names", "IP addresses named by the DNS answers in this capture (one pass over the frames)"],
];
// In a custom layout the columns that show names are the ones that do in the CLI; the summary's
// Source, Destination and Info read the plain address and port fields.
const MAC = new Set(["eth.src_resolved", "eth.dst_resolved", "eth.addr_resolved"]);
const HOST = new Set(["ip.src_host", "ip.dst_host", "ip.host", "ipv6.src_host", "ipv6.dst_host", "ipv6.host"]);

function load(storage) {
  try {
    const saved = JSON.parse(storage.getItem(KEY) ?? "null");
    if (saved && typeof saved === "object") return { mac: Boolean(saved.mac), ports: Boolean(saved.ports), dns: Boolean(saved.dns) };
  } catch { /* a damaged value: the defaults */ }
  // As in the CLI: MAC names on, the rest off.
  return { mac: true, ports: false, dns: false };
}

/**
 * `$` finds elements by id; `storage` is local storage (or a stand-in); `send` posts to the worker;
 * `changed()` redraws the table.
 */
export function setupNames({ $, storage, send, changed }) {
  let on = load(storage);
  const known = { macs: new Map(), ports: new Map(), hosts: new Map() };
  const pending = { macs: new Set(), ports: new Set(), hosts: new Set() };
  let asked = false;
  let open = false;
  let learned = false;
  let seq = 0;

  const section = document.createElement("details");
  section.id = "names";
  const summary = document.createElement("summary");
  summary.textContent = "Resolve names";
  const note = document.createElement("p");
  note.textContent = "Show names instead of numbers in the table, as oxishark -N does. Filters, exports and coloring keep the numbers. "
    + "The names come from tables in this page and from the DNS answers in the capture; nothing is looked up on the network.";
  section.append(summary, note);
  const boxes = {};
  for (const [kind, label, title] of KINDS) {
    const row = document.createElement("label");
    row.className = "names-option";
    row.title = title;
    const box = document.createElement("input");
    box.type = "checkbox";
    box.id = `names-${kind}`;
    box.checked = on[kind];
    box.addEventListener("change", () => set(kind, box.checked));
    boxes[kind] = box;
    row.append(box, ` ${label}`);
    section.append(row);
  }
  const status = document.createElement("span");
  status.id = "names-status";
  status.setAttribute("role", "status");
  section.append(status);
  const settings = $("settings");
  settings.insertBefore(section, settings.firstElementChild);

  function save() {
    try { storage.setItem(KEY, JSON.stringify(on)); } catch { /* session only */ }
  }

  function learn() {
    if (open && on.dns && !learned) {
      status.textContent = "Reading DNS answers…";
      send({ type: "names-learn" });
    }
  }

  function set(kind, value) {
    on = { ...on, [kind]: value };
    save();
    learn();
    changed();
  }

  function flush() {
    asked = false;
    if (!open) return;
    const take = (set) => { const list = [...set]; set.clear(); return list; };
    const message = { type: "names-lookup", id: ++seq, macs: take(pending.macs), ports: take(pending.ports), hosts: take(pending.hosts) };
    if (message.macs.length || message.ports.length || message.hosts.length) send(message);
  }

  /** The name of `value` in `table`, or undefined (asked of the worker if not known yet). */
  function name(table, value) {
    if (!value || !open) return undefined;
    const got = known[table].get(value);
    if (got !== undefined) return got || undefined;
    if (!pending[table].has(value)) {
      pending[table].add(value);
      if (!asked) { asked = true; queueMicrotask(flush); }
    }
    return undefined;
  }

  const one = (value, find) => (value ?? "").split("|").map((v) => find(v) ?? v).join("|");

  const api = {
    /** A MAC address's name, or undefined. */
    mac: (value) => (on.mac ? name("macs", value) : undefined),
    /** An IP address's name from the capture's DNS answers, or undefined. */
    host: (value) => (on.dns ? name("hosts", value) : undefined),
    /** `http (80)` for a named port, the port itself otherwise. */
    port(proto, value) {
      if (!on.ports || !value) return value;
      const found = name("ports", `${proto}/${value}`);
      return found ? `${found} (${value})` : value;
    },
    /** The cells of a row in a custom layout, with names in the columns that show them. */
    cells(cells, columns) {
      if (!cells || !(on.mac || on.dns)) return cells;
      return columns.map((column, i) => {
        const value = cells[i];
        if (on.mac && MAC.has(column)) return one(value, api.mac);
        if (on.dns && HOST.has(column)) return one(value, api.host);
        return value;
      });
    },
    /** A capture was opened (true) or closed (false). */
    opened(state) {
      open = state;
      learned = false;
      known.hosts.clear();
      pending.hosts.clear();
      status.textContent = "";
      learn();
    },
    /** Handles a names-* message from the worker; false for any other message. */
    message(data) {
      if (data.type === "names-result") {
        for (const table of ["macs", "ports", "hosts"]) {
          for (const [value, found] of Object.entries(data[table] ?? {})) known[table].set(value, found);
        }
        changed();
      } else if (data.type === "names-progress") {
        status.textContent = `Reading DNS answers: ${Math.floor((100 * data.done) / Math.max(1, data.total))}%`;
      } else if (data.type === "names-learned") {
        learned = true;
        known.hosts.clear();
        status.textContent = "DNS answers read.";
        changed();
      } else if (data.type === "names-error") {
        status.textContent = `Could not read the DNS answers: ${data.message}`;
      } else return false;
      return true;
    },
    /** For tests: the current choice. */
    state: () => ({ ...on }),
  };
  return api;
}
