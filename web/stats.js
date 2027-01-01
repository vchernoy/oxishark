// Statistics tabs of the page: Connections (Zeek-style conn.log and the protocol logs dns.log,
// http.log, ..., see docs/oxiwatch.md), Alerts (notice.log of oxiwatch rules on those logs), Conversations,
// Endpoints, Protocols, I/O (packets and bytes over time), Problems (problems.mjs) and More statistics
// (more-stats.mjs).
// The worker counts (the CLI's `-z conv,*`, `-z endpoints,*`, `-z io,stat`, see worker-stats.js); this
// file draws the result: sortable tables, a click on a row sets the display filter, and an inline SVG
// chart (no library, no external request, nothing inline that the CSP forbids).
//
// The display filter of the page applies to every tab, like `-z conv,tcp,<filter>`: changing it
// (or the tab, the type, the interval) cancels a running pass and starts the next one.

import { MORE_STATS, drawMore, moreSpec } from "./more-stats.mjs";
import { drawProblems } from "./problems.mjs";
import { drawOverview } from "./overview.mjs";
import { setupWatchOptionsProfile } from "./watch-options-profile.mjs";
import { epochNs, formatUtc } from "./summary.mjs";
import { connectionView, logView, noticeView, HISTORY_COL, NOTE_COL, STATE_COL } from "./log-views.mjs";

export { connectionView, logView, noticeView };

const SVG = "http://www.w3.org/2000/svg";
const SHOW = 500; // rows drawn at first, and added by each "show more"
const INTERVALS = [["0.1", "0.1 s"], ["0.5", "0.5 s"], ["1", "1 s"], ["5", "5 s"], ["10", "10 s"], ["60", "1 min"], ["0", "whole capture"]];
const TYPES = [["ip", "IPv4"], ["ipv6", "IPv6"], ["tcp", "TCP"], ["udp", "UDP"], ["eth", "Ethernet"]];

const el = (tag, props = {}, ...kids) => {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k.startsWith("aria-")) e.setAttribute(k, v);
    else e[k] = v;
  }
  e.append(...kids);
  return e;
};
const svg = (tag, attrs = {}, ...kids) => {
  const e = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, String(v));
  e.append(...kids);
  return e;
};

/** What each conn_state means, from Zeek's conn.log documentation, and how it is coloured. */
export const STATES = {
  S0: ["warn", "Connection attempt seen, no reply"],
  S1: ["info", "Connection established, not terminated"],
  SF: ["ok", "Normal establishment and termination"],
  REJ: ["bad", "Connection attempt rejected"],
  S2: ["info", "Established, close attempt by the originator seen (no reply from the responder)"],
  S3: ["info", "Established, close attempt by the responder seen (no reply from the originator)"],
  RSTO: ["bad", "Established, the originator aborted (sent a RST)"],
  RSTR: ["bad", "Established, the responder aborted (sent a RST)"],
  RSTOS0: ["bad", "The originator sent a SYN and then a RST; no SYN-ACK from the responder"],
  RSTRH: ["bad", "The responder sent a SYN-ACK and then a RST; no SYN from the originator"],
  SH: ["warn", "The originator sent a SYN and then a FIN; no SYN-ACK from the responder (half open)"],
  SHR: ["warn", "The responder sent a SYN-ACK and then a FIN; no SYN from the originator"],
  OTH: ["info", "No SYN seen, just midstream traffic (or not TCP)"],
};

/** History letters (upper case: originator, lower case: responder). */
export const HISTORY = {
  s: "SYN", h: "SYN-ACK", a: "pure ACK", d: "packet with payload", f: "FIN", r: "RST",
  c: "bad checksum", g: "content gap", t: "retransmitted payload", w: "zero window",
  i: "inconsistent packet (SYN and RST)", q: "multi-flag packet (SYN and FIN, or SYN and RST)", "^": "direction flipped",
};

function stateBadge(state) {
  const [tone, meaning] = STATES[state] ?? ["info", state];
  const b = document.createElement("span");
  b.className = `state ${tone}`;
  b.textContent = state;
  b.title = meaning;
  b.setAttribute("aria-label", `${state}: ${meaning}`);
  return b;
}

function historyChips(history) {
  if (history === "-") return [document.createTextNode("-")];
  return [...history].map((ch) => {
    const lower = ch.toLowerCase();
    const who = ch === "^" ? "" : ch === lower ? "responder: " : "originator: ";
    const s = document.createElement("span");
    s.className = `hist ${ch === "^" ? "flip" : ch === lower ? "resp" : "orig"}`;
    s.textContent = ch;
    s.title = who + (HISTORY[lower] ?? "unknown");
    return s;
  });
}

/** A round upper bound for the axis: 1, 2, 5 times a power of ten. */
export function niceMax(v) {
  if (!(v > 0)) return 1;
  const p = 10 ** Math.floor(Math.log10(v));
  const m = v / p;
  return (m <= 1 ? 1 : m <= 2 ? 2 : m <= 5 ? 5 : 10) * p;
}

/**
 * `setup({ $, send, select })`: `$` is getElementById, `send(message)` posts to the worker (or does
 * nothing without one), `select(filter)` puts a display filter in the page and shows the packets.
 */
export function setupStats({ $, send, select, filterText, firstEpoch, decorate }) {
  const tabs = [...document.querySelectorAll("#tabs [role=tab]")];
  let tab = "packets";
  let seq = 0; // id of the last pass asked for
  let shown = null; // {key, data}: the result on screen
  let stale = true; // what is on screen is not for the current filter / capture
  let open = false; // a capture is open
  let incomplete = false; // warnings or lost state preclude a whole-input CLI comparison
  let sort = { col: -1, dir: 1 };
  let limit = SHOW;
  let metric = "frames";
  let logName = "conn"; // the log the Connections tab shows
  // Which frames the connection pass (Connections tab and Alerts tab) works on: "whole" is every frame of
  // the input, as `oxiwatch -r` and `oxishark --ox-log` do, "matching" only those that pass the display filter.
  // Opening a row replaces the packet list filter. A filter can remove the frames an alert
  // is made of (the replies of an NXDOMAIN storm), so the Alerts tab starts with the whole input.
  const scopes = { connections: "matching", alerts: "whole" };
  const scoped = () => tab === "connections" || tab === "alerts";
  /** The filter text the pass is given: the display filter, or nothing when the whole input is used. */
  const passFilter = () => (tab === "overview" || (scoped() && scopes[tab] === "whole") ? "" : filterText().trim());
  let fingerprints = false; // ssl.log and ssh.log with JA3, JA4 and HASSH (oxiwatch --fingerprints)
  // Alerts: built-in rules turned off (names) and the user's own rules, kept in the browser.
  const stored = (k) => { try { return localStorage.getItem(k) ?? ""; } catch { return ""; } };
  const store = (k, v) => { try { localStorage.setItem(k, v); } catch { /* this visit only */ } };
  let rulesOff = stored("oxishark.alerts.off").split("\n").filter(Boolean);
  let rulesOn = stored("oxishark.alerts.on").split("\n").filter(Boolean); // example rules turned on (keys)
  let customRules = stored("oxishark.alerts.custom");
  /** Files for `set .. from "<file>"` in My rules: {name, text}. They stay in this page. */
  let listFiles = [];
  /** Why picked files were not taken, for the page. */
  let listErrors = [];
  /** The reading of picked files: one pick after the other, so the last one wins. */
  let listReading = Promise.resolve();
  let captureGeneration = 0; // retire asynchronous list reads with the capture that picked them
  let pendingLists = 0;
  /** The text in the My rules box when it differs from the applied one. */
  let draft = null;
  /** The combined alerts that are open, by their cells. */
  const openParts = new Set();
  let libraryOpen = false;
  let noticeSeq = 0; // id of the last notices request
  let timer = 0;
  let captureFacts = {};
  let overviewCache = null;
  let overviewReturn = null;
  // Snapshot the same active rules and list content as Alerts. A custom or example rule can need
  // fingerprint columns; include them in its on-demand pass rather than a third scan.
  const overviewProfile = () => ({
    off: rulesOff.join("\n"), on: rulesOn.join("\n"), examples: rulesOn.length,
    custom: customRules, lists: listFiles.filter((f) => customRules.includes(f.name)),
    fingerprints: fingerprints || Boolean(customRules.trim() || rulesOn.length),
  });
  const sameProfile = (a, b) => Boolean(a && b && a.off === b.off && a.on === b.on &&
    a.custom === b.custom && a.fingerprints === b.fingerprints &&
    a.lists.length === b.lists.length && a.lists.every((f, i) => {
      const g = b.lists[i];
      return f === g || (f.name === g.name && f.text === g.text);
    }));

  const panel = $("stats");
  const body = $("stats-body");
  const resetRange = $("reset-range");
  let range = null;
  resetRange.addEventListener("click", () => {
    if (range) select(range.original);
  });


  const overviewBack = $("overview-return");
  function followOverview(action) {
    overviewReturn ??= { filter: filterText(), connections: scopes.connections, alerts: scopes.alerts, logName };
    overviewBack.hidden = false;
    if (action.tab === "packets") {
      // Overview uses whole-input counts. Temporarily select exactly the counted frames, rather
      // than intersect with the old filter and misleadingly show fewer. Explicit return restores it.
      select(action.filter);
    } else {
      scopes[action.tab] = "whole";
      if (action.tab === "connections") logName = "conn";
      show(action.tab);
    }
  }
  overviewBack.addEventListener("click", () => {
    if (!overviewReturn) return;
    const original = overviewReturn;
    overviewReturn = null;
    overviewBack.hidden = true;
    scopes.connections = original.connections;
    scopes.alerts = original.alerts;
    logName = original.logName;
    if (filterText() !== original.filter) select(original.filter);
    show("overview");
  });

  const note = $("stats-note");
  const watchOptionsProfile = setupWatchOptionsProfile($, {
    snapshot: () => ({ ...scopes, fingerprints }),
    replace(next) {
      if (!open || !scoped() || overviewReturn) return;
      scopes.connections = next.connections;
      scopes.alerts = next.alerts;
      fingerprints = next.fingerprints;
      $("stats-scope-choice").value = scopes[tab];
      overviewCache = null;
      if (tab === "alerts") retireAlerts();
      else {
        shown = null;
        body.replaceChildren();
        delete body.dataset.key;
        $("stats-scope").textContent = "";
      }
      refreshWatchOptionsProfile();
      start();
    },
  });
  function refreshWatchOptionsProfile() {
    watchOptionsProfile.reset(open && scoped() && !overviewReturn);
  }

  // Controls
  const type = $("stats-type");
  for (const [v, label] of TYPES) type.append(el("option", { value: v, textContent: label }));
  const interval = $("stats-interval");
  for (const [v, label] of INTERVALS) interval.append(el("option", { value: v, textContent: label }));
  interval.value = "1";
  const moreKind = $("stats-more-kind");
  for (const [v, label] of MORE_STATS) moreKind.append(el("option", { value: v, textContent: label }));
  const captureName = () => $("capture-name")?.textContent ?? "";

  const spec = () => {
    if (tab === "overview") return "overview";
    if (tab === "connections" || tab === "alerts") return fingerprints ? "conn,fingerprints" : "conn";
    if (tab === "protocols") return "io,phs";
    if (tab === "more") return moreKind.value;
    if (tab === "problems") return "problems";
    if (tab === "io") return `io,stat,${interval.value}`;
    return `${tab === "conversations" ? "conv" : "endpoints"},${type.value}`;
  };

  function show(name) {
    const previous = tab;
    clearTimeout(timer);
    tab = name;
    for (const t of tabs) {
      const on = t.dataset.tab === name;
      t.setAttribute("aria-selected", String(on));
      t.tabIndex = on ? 0 : -1;
    }
    const stats = name !== "packets";
    document.body.classList.toggle("stats-open", stats);
    $("grid").hidden = stats;
    if (stats) $("details").hidden = true;
    panel.hidden = !stats;
    $("stats-type-label").hidden = !(name === "conversations" || name === "endpoints");
    $("stats-interval-label").hidden = name !== "io";
    $("stats-more-label").hidden = name !== "more";
    $("stats-scope-label").hidden = !scoped();
    if (scoped()) $("stats-scope-choice").value = scopes[tab];
    refreshWatchOptionsProfile();
    // The Connections and Alerts tabs say what they do next to their own buttons.
    $("stats-hint").hidden = name === "connections" || name === "alerts" || name === "more" || name === "problems" || name === "overview";
    $("stats-metric-label").hidden = name !== "io";
    if (name === "overview") {
      if (overviewCache && sameProfile(overviewCache.profile, overviewProfile())) {
        seq++;
        noticeSeq++;
        send({ type: "stats-cancel" });
        setBusy(false);
        shown = overviewCache;
        stale = false;
        draw();
      } else if (previous !== name || !shown?.pending) start();
    } else if (stats) {
      if (stale || !shown || shown.key !== key() || (tab === "alerts" && shown.pending)) start();
      else if (!shown.pending) {
        // Connections and Alerts can share an unfiltered pass, but not the
        // meaning of a later filter edit. Use the receiving tab's scope.
        if (scoped()) shown.whole = scopes[tab] === "whole";
        draw();
      }
    } else {
      // A queued final result must not resurrect a cancelled pass after the user opens Packets.
      seq++;
      noticeSeq++;
      send({ type: "stats-cancel" });
      setBusy(false);
      if (shown?.pending) shown = null;
      if (shown?.notices === null) delete shown.notices;
      stale = shown?.whole ? false : shown?.filter !== filterText();
    }
  }

  const key = () => `${spec()}|${passFilter()}`;

  function setBusy(on, done = 0, total = 1) {
    $("stats-progress").hidden = !on;
    $("stats-progress").max = total || 1;
    $("stats-progress").value = done;
    $("stats-cancel").hidden = !on;
    panel.setAttribute("aria-busy", String(on));
  }

  // An alert row can select packets or download a log. Retire those actions
  // together with the old scope, including during the filter debounce.
  function retireAlerts() {
    noticeSeq++;
    libraryOpen = $("alert-library")?.open ?? libraryOpen;
    shown = null;
    body.replaceChildren();
    delete body.dataset.key;
    $("stats-scope").textContent = "";
  }

  function start() {
    clearTimeout(timer);
    if (!open || tab === "packets") return;
    const id = ++seq;
    if (tab === "alerts" || $("alert-library")) retireAlerts();
    else noticeSeq++;
    $("log-cli")?.remove();
    const profile = tab === "overview" ? overviewProfile() : null;
    // Packets may have hidden a completed Overview without replacing shown. Never display
    // that overview (and its evidence buttons) while a different statistic is counting.
    if (!profile && shown?.data.kind === "overview") {
      shown = null;
      delete body.dataset.key;
      body.replaceChildren();
    }
    shown = profile
      ? { key: key(), filter: "", whole: true, data: { kind: "overview" }, pending: true, profile, ms: 0 }
      : shown && { ...shown, pending: true };
    note.textContent = "counting...";
    note.className = "";
    setBusy(true);
    // The connection log carries the page's clock in its #open/#close lines, as Zeek's does.
    const sent = spec().startsWith("conn") ? spec().replace("conn", `conn,${Math.floor(Date.now() / 1000)}`) : tab === "more" ? moreSpec(spec(), captureName()) : spec();
    pendingKey = { id, key: key(), filter: passFilter(), whole: tab === "overview" || (scoped() && scopes[tab] === "whole"), profile };
    if (profile) draw();
    send({ type: "stats", id, spec: sent, filter: passFilter(), ...(profile ? { profile } : {}) });
  }
  let pendingKey = null;

  /** Called when the display filter text changes. */
  function filterChanged() {
    if (scoped()) refreshWatchOptionsProfile();
    if (range && filterText() !== range.expression) {
      range = null;
      resetRange.hidden = true;
    }
    if (tab === "packets") { stale = !shown?.whole; return; }
    if (tab === "overview") { draw_scope(); return; }
    // On the whole input the filter text does not change the pass: nothing to count again.
    if (scoped() && scopes[tab] === "whole") {
      if (tab === "alerts" && !shown && pendingKey?.id === seq && pendingKey.whole && !$("stats-progress").hidden) return;
      stale = shown?.key !== key();
      draw_scope();
      if (!stale) return;
    } else {
      stale = true;
    }
    if (tab === "alerts") {
      // Reject replies already on their way before the new pass starts.
      seq++;
      retireAlerts();
      setBusy(false);
      note.textContent = "Updating alerts…";
    }
    $("log-cli")?.remove();
    clearTimeout(timer);
    timer = setTimeout(start, 250);
  }

  function reset(isOpen, partial = false, facts = {}) {
    captureGeneration++;
    listReading = Promise.resolve(); // a new capture need not wait for the old one's reads
    pendingLists = 0;
    open = isOpen;
    incomplete = partial;
    captureFacts = facts;
    overviewCache = null;
    overviewReturn = null;
    overviewBack.hidden = true;
    clearTimeout(timer);
    libraryOpen = false;
    noticeSeq++;
    range = null;
    resetRange.hidden = true;
    $("stats-scope").textContent = "";
    // A new capture starts with the default scopes again.
    scopes.connections = "matching";
    scopes.alerts = "whole";
    if (scoped()) $("stats-scope-choice").value = scopes[tab];
    refreshWatchOptionsProfile();
    shown = null;
    delete body.dataset.key;
    stale = true;
    seq += 1;
    body.replaceChildren();
    note.textContent = "";
    setBusy(false);
    for (const t of tabs) t.disabled = !isOpen && t.dataset.tab !== "packets";
    if (!isOpen && tab !== "packets") show("packets");
    else if (isOpen && tab !== "packets") start();
  }

  function message(m) {
    if (m.type === "stats-notices") {
      if (m.id !== noticeSeq || shown?.data.kind !== "conn") return;
      const result = JSON.parse(m.json);
      // The worker dropped the pass (another tab ran, or the packet list was shown): count again.
      // Or a rule names a fingerprint column, which this pass does not have.
      if (!result.ok && /no finished/.test(result.message)) {
        const before = fingerprints;
        fingerprints ||= /with fingerprints/.test(result.message);
        if (fingerprints !== before) refreshWatchOptionsProfile();
        start();
        return;
      }
      shown.notices = result;
      if (m.library) {
        const lib = JSON.parse(m.library);
        if (lib.ok) shown.library = libraryOrder(lib.rules);
      }
      if (tab === "alerts") draw();
      return;
    }
    if (m.id !== seq || tab === "packets") return; // a cancelled pass's leftover
    if (m.type === "stats-progress") {
      setBusy(true, m.done, m.total);
      note.textContent = `counting: ${m.done.toLocaleString("en-US")} / ${m.total.toLocaleString("en-US")} ${tab === "overview" ? "frame visits (two passes)" : "frames"}`;
    } else if (m.type === "stats-overview-stage") {
      if (tab !== "overview" || !shown?.pending) return;
      shown.data = JSON.parse(m.json);
      draw();
    } else if (m.type === "stats-error") {
      setBusy(false);
      if (tab === "overview" && shown) {
        shown.pending = false;
        draw();
        note.textContent = m.message;
        note.className = "err";
        return;
      }
      // Only promise a previous result when it is still on screen.
      note.textContent = m.message;
      if (m.kind) note.textContent = shown ? "The filter is not valid; showing the last valid one." : "The filter is not valid.";
      note.className = m.kind ? "" : "err";
      if (!m.kind) body.replaceChildren();
    } else if (m.type === "stats-result") {
      setBusy(false);
      const data = JSON.parse(m.json);
      shown = { key: pendingKey?.key, filter: pendingKey?.filter ?? "", whole: pendingKey?.whole ?? false, profile: pendingKey?.profile, data, ms: m.ms };
      if (data.kind === "overview" && data.problems?.ok && data.connections?.ok && data.notices?.ok) overviewCache = shown;
      stale = false;
      sort = { col: -1, dir: 1 };
      limit = SHOW;
      draw();
    }
  }

  // Drawing
  /** Says which frames the table on screen was made of (and what the display filter does meanwhile). */
  function draw_scope() {
    if (!shown) return;
    if (tab === "overview") {
      const f = filterText().trim();
      $("stats-scope").textContent = "Scope: whole input" + (f ? ' (the display filter "' + f + '" is unchanged; evidence can temporarily replace it)' : "");
    } else if (scoped() && shown.whole) {
      $("stats-scope").textContent = "Scope: whole input" + (filterText().trim() ? " (opening a row replaces the display filter)" : "");
    } else if (scoped()) {
      $("stats-scope").textContent = "Scope: " + (shown.filter.trim() ? `frames matching "${shown.filter.trim()}"` : "whole input (no display filter)");
    } else {
      $("stats-scope").textContent = "Table filter: " + (shown.filter.trim() || "All frames");
    }
  }

  /** Only a finished whole-input pass can be repeated directly. No user text goes into the command. */
  function logCliHint(name) {
    const hint = el("span", { id: "log-cli", className: "hint" });
    if (shown.pending || shown.key !== key()) return hint;
    if (incomplete) {
      hint.textContent = "The capture or analysis may be incomplete. A CLI run could give different results.";
    } else if (shown.filter) {
      hint.textContent = "For matching frames, save the filtered capture first. A display filter alone does not restrict CLI logs.";
    } else if (name === "notice" && (rulesOff.length || rulesOn.length || customRules.trim())) {
      hint.textContent = "To reproduce these alerts, supply the same enabled rules and lists to OxiWatch.";
    } else if (/^[a-z][a-z0-9_]*$/.test(name)) {
      const flags = name === "notice" ? " --rules crates/oxiwatch/rules/builtin.rules"
        : fingerprints && (name === "ssl" || name === "ssh") ? " --fingerprints" : "";
      const command = `oxiwatch -r CAPTURE.pcap${flags} --stdout --log ${name}`;
      hint.append("Run on the whole capture ", el("code", { textContent: command }),
        name === "notice" ? " (replace CAPTURE.pcap and use the built-in rules from the same version of OxiShark)" : " (replace CAPTURE.pcap)");
    }
    return hint;
  }

  const downloadTitle = () => shown.filter
    ? "Download the log for frames matching the display filter"
    : "Download the log for the whole input read by the browser";

  function draw() {
    const { data, ms } = shown;
    libraryOpen = $("alert-library")?.open ?? libraryOpen;
    body.replaceChildren();
    draw_scope();
    body.dataset.key = shown.key ?? ""; // for tests: which pass the table on screen is for
    note.className = "";
    const time = `${ms.toFixed(0)} ms`;
    if (data.kind === "overview") {
      if (!shown.pending) note.textContent = "Whole-input diagnosis in " + time + (incomplete ? "; capture or analysis may be incomplete." : "");
      body.append(...drawOverview(captureFacts, data, { el, busy: Boolean(shown.pending), incomplete,
        profile: shown.profile, follow: followOverview }));
      return;
    }
    if (data.ok === false) {
      note.textContent = data.message;
      note.className = "err";
      return;
    }
    if (data.kind === "problems") {
      const found = data.groups.filter((g) => g.count > 0).length;
      note.textContent = `${found} of ${data.groups.length} checks found frames, counted in ${time}`;
      body.append(...drawProblems(data, { el, filter: shown.filter, select }));
      return;
    }
    if (data.kind === "text") {
      const filter = shown.filter.trim();
      note.textContent = `${data.stat} counted in ${time}` + (filter && !data.filtered ? "; the display filter does not apply to this statistic" : "");
      if (!data.filtered) $("stats-scope").textContent = "Table filter: All frames";
      body.append(...drawMore(data, { el, captureName: captureName(), filter, select }));
      return;
    }
    if (data.kind === "phs") {
      note.textContent = data.rows.length ? `Protocol hierarchy counted in ${time}` : "No matching protocols.";
      drawHierarchy(data);
      return;
    }
    if (data.kind === "conn" && tab === "alerts") {
      drawAlerts(time);
      return;
    }
    if (data.kind === "conn") {
      const log = logName === "conn" ? null : data.logs?.find((l) => l.name === logName);
      if (log) {
        note.textContent = log.rows.length ? `${log.rows.length.toLocaleString("en-US")} rows in ${log.name}.log, ${data.rows.length.toLocaleString("en-US")} connections, found in ${time}` : `No rows in ${log.name}.log.`;
        drawLog(data, log);
      } else {
        logName = "conn";
        note.textContent = data.rows.length ? `${data.rows.length.toLocaleString("en-US")} connections found in ${time}` : "No connections.";
        drawConnections(data);
      }
      return;
    }
    if (data.kind === "io") {
      note.textContent = `${data.intervals.toLocaleString("en-US")} intervals of ${data.interval} s over ${data.duration} s, counted in ${time}`;
      if (data.truncated) {
        note.textContent += `; only the first ${data.rows.length.toLocaleString("en-US")} intervals are shown, choose a larger interval`;
        note.className = "err";
      }
      drawChart(data);
      drawIo(data);
      return;
    }
    note.textContent = `${data.rows.length.toLocaleString("en-US")} ${data.kind === "conv" ? "conversations" : "endpoints"} counted in ${time}`;
    if (data.truncated) {
      note.textContent += `; the table is limited to ${data.rows.length.toLocaleString("en-US")} rows, packets of later ones are not counted (add a display filter to narrow it)`;
      note.className = "err";
    }
    drawTable(data);
  }

  function drawHierarchy(data) {
    const tbody = el("tbody");
    const upto = Math.min(data.rows.length, limit);
    for (const [depth, name, frames, bytes] of data.rows.slice(0, upto)) {
      const label = "  ".repeat(Math.min(depth, 16)) + (depth > 16 ? "..." : "") + name;
      tbody.append(el("tr", {},
        el("th", { scope: "row", textContent: label, "aria-label": `${name}, level ${depth + 1}` }),
        el("td", { className: "num", textContent: frames }),
        el("td", { className: "num", textContent: bytes })));
    }
    const title = "Protocol hierarchy";
    const table = el("table", { className: "stats hierarchy", id: "stats-table" },
      el("caption", { textContent: "Parent counts include their children." }),
      header(["Protocol", "Frames", "Bytes"], false), tbody);
    body.append(el("div", { className: "scroll", tabIndex: 0, role: "region", "aria-label": title }, table),
      more(data.rows.length, upto, drawHierarchy.bind(null, data)) ?? "");
  }

  function order(data) {
    const idx = data.rows.map((_, i) => i);
    if (sort.col >= 0) {
      const c = sort.col;
      idx.sort((a, b) => {
        const ka = data.keys[a][c];
        const kb = data.keys[b][c];
        const d = ka !== null && kb !== null ? ka - kb : data.rows[a][c].localeCompare(data.rows[b][c], "en", { numeric: true });
        return (d || a - b) * sort.dir;
      });
    }
    return idx;
  }

  function header(columns, sortable, textual) {
    const tr = el("tr");
    columns.forEach((name, c) => {
      const th = el("th", { scope: "col" });
      if (sortable) {
        const b = el("button", { type: "button", textContent: name, title: `Sort by ${name}` });
        b.addEventListener("click", () => {
          sort = sort.col === c ? { col: c, dir: -sort.dir } : { col: c, dir: textual[c] ? 1 : -1 };
          limit = SHOW;
          draw();
          body.querySelector(`th:nth-child(${c + 1}) button`)?.focus();
        });
        th.append(b);
        th.setAttribute("aria-sort", sort.col === c ? (sort.dir > 0 ? "ascending" : "descending") : "none");
      } else th.textContent = name;
      tr.append(th);
    });
    return el("thead", {}, tr);
  }

  function more(total, drawn, again) {
    if (drawn >= total) return null;
    const b = el("button", { type: "button", id: "stats-more", textContent: `show ${Math.min(SHOW, total - drawn).toLocaleString("en-US")} more of ${(total - drawn).toLocaleString("en-US")} remaining rows` });
    const all = el("button", { type: "button", id: "stats-all", textContent: "show all" });
    b.addEventListener("click", () => { limit += SHOW; again(); });
    all.addEventListener("click", () => { limit = Infinity; again(); });
    return el("p", { className: "more" }, b, " ", all);
  }

  function drawTable(data) {
    const idx = order(data);
    const tbody = el("tbody");
    const upto = Math.min(idx.length, limit);
    for (let k = 0; k < upto; k++) {
      const i = idx[k];
      const tr = el("tr", { tabIndex: 0, title: `Show packets: ${data.selectors[i]}` });
      tr.dataset.filter = data.selectors[i];
      data.rows[i].forEach((text, c) => {
        const td = el("td", { textContent: text });
        if (data.keys[i][c] !== null) td.className = "num";
        tr.append(td);
      });
      decorate?.(tr, data.selectors[i]); // Follow stream (follow.mjs)
      tbody.append(tr);
    }
    tbody.addEventListener("click", (e) => { const r = e.target.closest("tr"); if (r) select(r.dataset.filter); });
    tbody.addEventListener("keydown", (e) => {
      const r = e.target.closest("tr");
      if (r && e.key === "Enter") { select(r.dataset.filter); e.preventDefault(); }
    });
    const table = el("table", { className: "stats", id: "stats-table" }, el("caption", { textContent: `${data.title}${shown.filter.trim() ? ` (filter: ${shown.filter.trim()})` : ""}` }), header(data.columns, true, data.keys[0]?.map((k) => k === null) ?? []), tbody);
    const wrap = el("div", { className: "scroll", tabIndex: 0, role: "region", "aria-label": data.title }, table);
    body.replaceChildren(wrap, more(idx.length, upto, draw) ?? "");
  }

  function drawConnections(data) {
    const view = connectionView(data, firstEpoch());
    const idx = order(view);
    const tbody = el("tbody");
    const upto = Math.min(idx.length, limit);
    for (let k = 0; k < upto; k++) {
      const i = idx[k];
      const tr = el("tr", { tabIndex: 0, title: `Show packets: ${data.selectors[i]}` });
      tr.dataset.filter = data.selectors[i];
      view.rows[i].forEach((text, c) => {
        const td = el("td");
        if (c === STATE_COL) td.append(stateBadge(text));
        else if (c === HISTORY_COL) td.append(...historyChips(text));
        else td.textContent = text;
        if (view.keys[i][c] !== null) td.className = "num";
        tr.append(td);
      });
      decorate?.(tr, data.selectors[i], data.tcp_targets?.[i] ?? null); // Follow this connection's stream
      tbody.append(tr);
    }
    tbody.addEventListener("click", (e) => {
      if (e.target.closest(".follow-row")) return;
      const r = e.target.closest("tr");
      if (r) select(r.dataset.filter);
    });
    tbody.addEventListener("keydown", (e) => {
      const r = e.target.closest("tr");
      if (r && e.key === "Enter") { select(r.dataset.filter); e.preventDefault(); }
    });
    const title = "Connections (Zeek conn.log)";
    const caption = el("caption", { textContent: `${title}${shown.filter.trim() ? ` (filter: ${shown.filter.trim()})` : ""}` });
    const table = el("table", { className: "stats conn", id: "stats-table" }, caption, header(view.columns, true, view.keys[0]?.map((k) => k === null) ?? []), tbody);
    const wrap = el("div", { className: "scroll", tabIndex: 0, role: "region", "aria-label": title }, table);
    body.replaceChildren(logBar(data, "conn", data.log, data.rows.length, "One row per connection, as Zeek's conn.log (docs/oxiwatch.md). Click a connection to show its packets."), wrap, more(idx.length, upto, draw) ?? "");
  }

  /**
   * The bar above a log: the log picker (conn.log and every protocol log, with its row count), the
   * download of the log's text (what `oxiwatch -r <capture>` writes) and a hint.
   */
  function logBar(data, name, text, count, hint) {
    const picker = el("select", { id: "conn-log" });
    picker.append(el("option", { value: "conn", textContent: `conn.log (${data.rows.length.toLocaleString("en-US")})` }));
    for (const l of data.logs ?? []) {
      picker.append(el("option", { value: l.name, textContent: `${l.name}.log (${l.rows.length.toLocaleString("en-US")})`, disabled: !l.rows.length && l.name !== name }));
    }
    picker.value = name;
    picker.addEventListener("change", () => {
      logName = picker.value;
      sort = { col: -1, dir: 1 };
      limit = SHOW;
      draw();
      $("conn-log")?.focus();
    });
    const download = el("button", { type: "button", id: "conn-download", textContent: `Download ${name}.log`, title: downloadTitle() });
    download.disabled = !count;
    download.addEventListener("click", () => {
      const url = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
      const a = el("a", { href: url, download: `${name}.log` });
      document.body.append(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    });
    const bar = el("p", { className: "bar" }, el("label", {}, "Log ", picker), " ", download, " ");
    if (name === "ssl" || name === "ssh") {
      const box = el("input", { type: "checkbox", id: "conn-fingerprints", checked: fingerprints });
      box.addEventListener("change", () => {
        fingerprints = box.checked;
        refreshWatchOptionsProfile();
        start();
      });
      bar.append(el("label", { title: "Adds the columns that oxiwatch --fingerprints adds; the capture is read again" }, box, name === "ssl" ? " JA3, JA3S and JA4" : " HASSH"), " ");
    }
    bar.append(el("span", { className: "hint", textContent: hint }), logCliHint(name));
    return bar;
  }

  /** A protocol log of the Connections tab (dns.log, http.log, ...) with Zeek's columns. */
  function drawLog(data, log) {
    const view = logView(log);
    const idx = order(view);
    const tbody = el("tbody");
    const upto = Math.min(idx.length, limit);
    for (let k = 0; k < upto; k++) {
      const i = idx[k];
      const tr = el("tr");
      const filter = log.selectors[i];
      if (filter) {
        tr.tabIndex = 0;
        tr.title = `Show packets: ${filter}`;
        tr.dataset.filter = filter;
      }
      view.rows[i].forEach((text, c) => {
        const td = el("td", { textContent: text });
        if (view.keys[i][c] !== null) td.className = "num";
        tr.append(td);
      });
      tbody.append(tr);
    }
    tbody.addEventListener("click", (e) => { const r = e.target.closest("tr"); if (r?.dataset.filter) select(r.dataset.filter); });
    tbody.addEventListener("keydown", (e) => {
      const r = e.target.closest("tr");
      if (r?.dataset.filter && e.key === "Enter") { select(r.dataset.filter); e.preventDefault(); }
    });
    const title = `${log.name}.log (Zeek)`;
    const caption = el("caption", { textContent: `${title}${shown.filter.trim() ? ` (filter: ${shown.filter.trim()})` : ""}` });
    const table = el("table", { className: "stats zeek", id: "stats-table" }, caption, header(view.columns, true, view.keys[0]?.map((k) => k === null) ?? []), tbody);
    const wrap = el("div", { className: "scroll", tabIndex: 0, role: "region", "aria-label": title }, table);
    body.replaceChildren(logBar(data, log.name, log.log, log.rows.length, `One row per ${log.name} event, as Zeek's ${log.name}.log (docs/oxiwatch.md). Click a row to show its connection's packets.`), wrap, more(idx.length, upto, draw) ?? "");
  }

  /** Asks the worker for the notices of the rules that are on (the pass is finished). */
  function askNotices() {
    // Old controls can still be visible while a new pass is pending. Do not ask the worker
    // to evaluate rules until the matching Connections result is active in Alerts.
    if (!open || tab !== "alerts" || shown?.data.kind !== "conn" || shown.pending || shown.key !== key()) return;
    $("log-cli")?.remove();
    // Keep the editors available, but invalidate earlier replies and downloads
    // as soon as a list is picked. Only evaluate the final queued selection.
    const id = ++noticeSeq;
    $("alert-results")?.remove();
    note.className = "";
    note.textContent = pendingLists ? "Reading rule lists…" : "Evaluating rules…";
    // Undefined means a later visit needs to ask, null means a reply is in flight.
    shown.notices = pendingLists ? undefined : null;
    if (pendingLists) return;
    send({ type: "stats-notices", id, off: rulesOff.join("\n"), on: rulesOn.join("\n"), custom: customRules, lists: listFiles.filter((f) => customRules.includes(f.name)), library: !shown.library });
  }

  /**
   * The Alerts tab: a switch per built-in rule, the user's own rules, and notice.log of those rules
   * on the logs of the pass (what `oxiwatch --rules` writes), a click on an alert showing the
   * packets of the connections it counted.
   */
  function drawAlerts(time) {
    if (shown.notices === undefined) return askNotices();
    const result = shown.notices;
    if (!result) {
      note.textContent = "Evaluating rules…";
      return;
    }
    let builtins = 0;
    let examples = 0;
    const scope = shown.filter ? "matching frames" : incomplete ? "analyzed frames" : "the whole input";
    const rules = el("fieldset", { className: "metric rules", id: "alert-rules" }, el("legend", { textContent: "Rules" }));
    for (const r of shown.library ?? []) {
      const builtin = r.source === "built-in";
      const on = builtin ? !rulesOff.includes(r.key) : rulesOn.includes(r.key);
      if (on && builtin) builtins++;
      if (on && !builtin) examples++;
      const box = el("input", { type: "checkbox", checked: on, value: r.key });
      box.addEventListener("change", () => {
        if (builtin) {
          rulesOff = rulesOff.filter((n) => n !== r.key);
          if (!box.checked) rulesOff.push(r.key);
          store("oxishark.alerts.off", rulesOff.join("\n"));
        } else {
          rulesOn = rulesOn.filter((n) => n !== r.key);
          if (box.checked) rulesOn.push(r.key);
          store("oxishark.alerts.on", rulesOn.join("\n"));
        }
        askNotices();
      });
      const edit = el("button", { type: "button", className: "alert-edit", textContent: "Edit", title: "Copy this rule to My rules and change the copy; the original stays as it is" });
      edit.dataset.key = r.key;
      edit.addEventListener("click", () => copyRule(r));
      const count = `${r.alerts.toLocaleString("en-US")} alert${r.alerts === 1 ? "" : "s"}`;
      const over = r.log === "notice"; // counts the alerts of other rules
      const missing = r.needs.filter((n) => !rulesOn.includes(n)).map((n) => n.replace(/^Example::/, ""));
      const hint = over ? (r.reads ? `${count} with all rules on` : "no alerts to combine")
        : r.reads ? `${count} in ${scope}` : `no ${r.log}.log rows in ${scope}`;
      rules.append(el("div", { className: `rule${r.reads ? "" : " idle"}` },
        el("label", { title: r.about }, box, ` ${r.source} / ${r.name}`), " ",
        el("span", { className: "hint alert-count", textContent: incomplete ? `${hint} (possibly incomplete)` : hint }), " ", edit,
        on && missing.length ? el("div", { className: "err alert-needs", textContent: `Needs the example ${missing.join(", ")}, which is off.` }) : "",
        el("div", { className: "hint alert-about", textContent: r.about }),
        el("details", {}, el("summary", { textContent: "Rule definition" }), el("pre", { textContent: r.text }))));
    }
    const text = el("textarea", { id: "alert-custom", rows: 6, spellcheck: false, value: draft ?? customRules, placeholder: "rule My::Many_Rejected {\n    where conn_state == REJ\n    group id.orig_h\n    above 3\n}", "aria-label": "Your rules" });
    const apply = el("button", { type: "button", id: "alert-apply", textContent: "Apply" });
    text.addEventListener("input", () => { draft = text.value; });
    apply.addEventListener("click", () => {
      draft = text.value;
      takeDraft();
      askNotices();
    });
    const own = el("details", { id: "alert-own", open: Boolean((draft ?? customRules).trim()) || listFiles.length > 0 || listErrors.length > 0 || !result.ok },
      el("summary", { textContent: "My rules (the oxiwatch --rules format, docs/oxiwatch.md)" }), mineCards(), text, el("p", { className: "bar" }, apply, " ", listPicker()));
    const profile = shown.library ? `${builtins} built-in, ${examples} example${builtins ? " (built-ins use low thresholds)" : ""}` : "Library unavailable";
    const summary = el("summary", { textContent: `Rules · ${profile}${customRules.trim() ? " + My rules" : ""}` });
    const library = el("details", { id: "alert-library", open: libraryOpen }, summary,
      el("p", { className: "hint", textContent: "Built-in rules use low thresholds for short captures. For busy networks, review the example thresholds before enabling them." }), rules);
    if (!result.ok) {
      note.textContent = result.message;
      note.className = "err";
      body.replaceChildren(library, own);
      return;
    }
    const view = noticeView(result, firstEpoch());
    const ts = result.fields.indexOf("ts");
    note.textContent = result.rows.length ? `${result.rows.length.toLocaleString("en-US")} alerts from ${shown.data.rows.length.toLocaleString("en-US")} connections in ${time}` : "No alerts.";
    if (incomplete) note.textContent += " Capture or analysis may be incomplete.";
    if (result.remark) note.textContent += ` Note: ${result.remark}.`;
    const idx = order(view);
    const tbody = el("tbody");
    const upto = Math.min(idx.length, limit);
    for (let k = 0; k < upto; k++) {
      const i = idx[k];
      const tr = el("tr");
      const filter = result.selectors[i];
      if (filter) {
        tr.tabIndex = 0;
        tr.title = `Show the packets of the ${result.triggers[i]} rows it counted`;
        tr.dataset.filter = filter;
      }
      view.rows[i].forEach((v, c) => tr.append(el("td", { textContent: v, className: view.keys[i][c] !== null ? "num" : "" })));
      const utc = /^\d+\.\d{1,9}$/.test(result.rows[i][ts]) ? epochNs(result.rows[i][ts].replace(/\.\d+/, (f) => f.padEnd(10, "0"))) : null;
      if (utc !== null) tr.children[0].title = formatUtc(utc);
      tbody.append(tr);
      if (result.parts[i]) tr.children[NOTE_COL]?.append(" ", behind(result, view, i, tr));
    }
    tbody.addEventListener("click", (e) => { const r = e.target.closest("tr"); if (r?.dataset.filter && !e.target.closest("button")) select(r.dataset.filter); });
    tbody.addEventListener("keydown", (e) => {
      const r = e.target.closest("tr");
      if (r?.dataset.filter && e.key === "Enter" && !e.target.closest("button")) { select(r.dataset.filter); e.preventDefault(); }
    });
    const title = "Alerts (Zeek notice.log)";
    const caption = el("caption", { textContent: `${title}${shown.filter.trim() ? ` (filter: ${shown.filter.trim()})` : ""}` });
    const table = el("table", { className: "stats zeek", id: "stats-table" }, caption, header(view.columns, true, view.keys[0]?.map((k) => k === null) ?? []), tbody);
    const download = el("button", { type: "button", id: "notice-download", textContent: "Download notice.log", title: downloadTitle() });
    download.disabled = !result.rows.length;
    download.addEventListener("click", () => {
      const url = URL.createObjectURL(new Blob([result.log], { type: "text/plain" }));
      const a = el("a", { href: url, download: "notice.log" });
      document.body.append(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    });
    const bar = el("p", { className: "bar" }, download, " ", el("span", { className: "hint", textContent: "Click an alert to inspect the packets it counted. A rule match alone does not establish an incident." }), logCliHint("notice"));
    const wrap = el("div", { className: "scroll", tabIndex: 0, role: "region", "aria-label": title }, table);
    const results = el("div", { id: "alert-results" }, wrap, more(idx.length, upto, draw) ?? "", bar);
    body.replaceChildren(library, results, own);
  }

  /** The "combined" button of an alert over others or of a sequence: shows what is behind it, under it. */
  function behind(result, view, i, tr) {
    const MOST = 50;
    const button = el("button", { type: "button", className: "alert-parts", textContent: "combined", title: "Show what is behind this alert" });
    const at = (name) => result.fields.indexOf(name);
    const cells = result.rows[i].join("\t");
    const key = `${result.rows.slice(0, i).filter((r) => r[0] === result.rows[i][0] && r.join("\t") === cells).length}\t${cells}`;
    button.setAttribute("aria-label", `combined: what is behind ${result.rows[i][at("note")]} at ${result.rows[i][at("ts")]}, ${result.rows[i][at("msg")]}`);
    let open = [];
    const line = (text, filter) => {
      const row = el("tr", { className: "alert-part" }, el("td", { colSpan: view.columns.length, textContent: text }));
      if (filter) {
        row.tabIndex = 0;
        row.title = "Show its packets";
        row.dataset.filter = filter;
      }
      return row;
    };
    const show = () => {
      for (const r of open) r.remove();
      open = [];
      if (openParts.has(key)) {
        for (const p of result.parts[i]) {
          if (p.alerts) {
            for (const k of p.alerts.slice(0, MOST)) open.push(line(`${result.rows[k][at("note")]}: ${result.rows[k][at("msg")]}`, result.selectors[k]));
            if (p.alerts.length > MOST) open.push(line(`and ${(p.alerts.length - MOST).toLocaleString("en-US")} more alerts`));
          } else {
            open.push(line(`${p.rows.toLocaleString("en-US")} row${p.rows === 1 ? "" : "s"} of ${p.log}.log`, p.selector));
          }
        }
        tr.after(...open);
      }
      button.setAttribute("aria-expanded", String(open.length > 0));
    };
    button.addEventListener("click", () => {
      if (!openParts.delete(key)) openParts.add(key);
      show();
    });
    show();
    return button;
  }

  /** What is in the My rules box becomes the rules, so nothing typed there is lost. */
  function takeDraft() {
    if (draft === null) return;
    customRules = draft;
    draft = null;
    store("oxishark.alerts.custom", customRules);
  }

  /** The text of a list file, under the same conditions as in oxiwatch (`rules/load.rs`). */
  async function listText(file) {
    if (file.size > 64 * 1024 * 1024) throw new Error("the file is larger than 64 MiB");
    const bytes = await file.arrayBuffer();
    try {
      return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    } catch {
      throw new Error("the file is no UTF-8 text");
    }
  }

  /** Picks the files that My rules name in `set .. from "<file>"`; they are read here and go nowhere. */
  function listPicker() {
    const pickerGeneration = captureGeneration;
    const input = el("input", { type: "file", id: "alert-lists", multiple: true });
    const take = async (files, generation) => {
      if (!open || generation !== captureGeneration) return;
      const errors = [];
      const read = await Promise.all(files.map(async (f) => {
        try {
          return { name: f.name, text: await listText(f) };
        } catch (e) {
          errors.push(`${f.name}: ${e.message}`);
          return null;
        }
      }));
      if (!open || generation !== captureGeneration) return;
      const names = new Set(files.map((f) => f.name));
      listFiles = [...listFiles.filter((f) => !names.has(f.name)), ...read.filter(Boolean)];
      listErrors = errors;
      pendingLists--;
      // The user can leave Alerts while files are being read. A completed Overview caches
      // the exact profile it used, and a running one owns an equally immutable snapshot.
      const profile = overviewProfile();
      if (overviewCache && !sameProfile(overviewCache.profile, profile)) overviewCache = null;
      if (tab === "overview" && shown?.data.kind === "overview") {
        if (!sameProfile(shown.profile, profile)) {
          if (shown.cancelled) {
            // Honour an explicit Cancel even when a newly read list changes the profile.
            shown = { ...shown, profile, data: { kind: "overview" }, ms: 0 };
            draw();
            note.textContent = "Cancelled; rules changed. Select Overview to count again.";
          } else start();
        }
        return;
      }
      // A cached Connections result can be reused by Alerts, but its previous notice rows
      // may be from another list selection. Retire those without asking a different active pass.
      if (shown?.data.kind === "conn" && !shown.pending) {
        noticeSeq++;
        delete shown.notices;
        if (!pendingLists && tab === "alerts") askNotices();
      }
    };
    input.addEventListener("change", () => {
      if (!open || tab !== "alerts" || pickerGeneration !== captureGeneration) return;
      const files = [...input.files];
      takeDraft();
      pendingLists++;
      askNotices();
      listReading = listReading.then(() => take(files, pickerGeneration));
    });
    const names = listFiles.map((f) => f.name).join(", ");
    return el("span", {},
      el("label", { title: 'For rules with set <name> <kind> from "<file>". The files stay in this page.' }, "List files ", input),
      names ? el("span", { className: "hint", textContent: ` ${names}` }) : "",
      listErrors.length ? el("span", { className: "err alert-list-errors", textContent: ` ${listErrors.join("; ")}` }) : "");
  }

  /** The rule library, the rules that read this file's logs first (then by alerts, then file order). */
  function libraryOrder(rules) {
    return rules.map((r, i) => ({ r, i })).sort((a, b) => (b.r.reads - a.r.reads) || (b.r.alerts - a.r.alerts) || (a.i - b.i)).map((x) => x.r);
  }

  /** The `rule` blocks of the user's rules text: {name, start, end} (offsets of the text). */
  function ruleBlocks(text) {
    const out = [];
    const re = /^[ \t]*rule[ \t]+([^\s{]+)[^\n]*$/gm;
    let m;
    while ((m = re.exec(text))) {
      let end = m.index + m[0].length;
      if (!/\}\s*$/.test(m[0])) {
        const close = /^[ \t]*\}[ \t]*$/gm;
        close.lastIndex = end;
        const c = close.exec(text);
        end = c ? c.index + c[0].length : text.length;
      }
      out.push({ name: m[1], start: m.index, end });
      re.lastIndex = end;
    }
    return out;
  }

  /** The value after `key` in a rule's text, or null. */
  const ruleValue = (t, key) => new RegExp(`\\b${key}[ \\t]+([^\\s;}]+)`).exec(t)?.[1] ?? null;

  /** My rules were changed by a button or a field: show, keep and run the new text. */
  function mineChanged() {
    const text = document.getElementById("alert-custom");
    if (text) text.value = customRules; // typing goes on in the new text while the worker answers
    store("oxishark.alerts.custom", customRules);
    askNotices();
  }

  /** Change the threshold or the window of the user's `nth` rule called `name`. */
  function setRuleValue(name, nth, key, value) {
    takeDraft();
    const b = ruleBlocks(customRules).filter((r) => r.name === name)[nth];
    if (!b) return mineChanged(); // renamed meanwhile: only the typed text counts
    const t = customRules.slice(b.start, b.end).replace(new RegExp(`(\\b${key}[ \\t]+)[^\\s;}]+`), (_, k) => k + value.trim());
    customRules = customRules.slice(0, b.start) + t + customRules.slice(b.end);
    mineChanged();
  }

  /** One card per rule of My rules: threshold and window in fields. */
  function mineCards() {
    const list = el("div", { id: "alert-mine" });
    const blocks = ruleBlocks(customRules);
    blocks.forEach((b, n) => {
      const nth = blocks.slice(0, n).filter((r) => r.name === b.name).length;
      const t = customRules.slice(b.start, b.end);
      const card = el("div", { className: "rule my" }, el("strong", { textContent: b.name }), " ");
      for (const [key, label] of [["above", "Threshold"], ["window", "Window"]]) {
        const v = ruleValue(t, key);
        const input = el("input", { type: "text", size: 8, value: v ?? "", disabled: v === null, placeholder: v === null ? "none" : "", "aria-label": `${label} of ${b.name}` });
        input.dataset.key = key;
        input.addEventListener("change", () => { if (input.value.trim()) setRuleValue(b.name, nth, key, input.value); });
        card.append(el("label", {}, `${label} `, input), " ");
      }
      list.append(card);
    });
    return list;
  }

  /** Edit: a copy of a library rule goes to My rules (as My::Name); the original stays. */
  function copyRule(r) {
    takeDraft();
    const taken = new Set(ruleBlocks(customRules).map((b) => b.name));
    let name = `My::${r.name}`;
    for (let k = 2; taken.has(name); k++) name = `My::${r.name}_${k}`;
    let text = r.text.replace(/^([ \t]*rule[ \t]+)\S+/m, `$1${name}`).trimEnd();
    // The alerts of an example have its name as it runs here.
    for (const n of r.needs) text = text.replaceAll(`== ${n.replace(/^Example::/, "")}`, `== ${n}`);
    customRules = `${customRules.trimEnd()}${customRules.trim() ? "\n\n" : ""}${text}\n`;
    mineChanged();
  }

  function drawIo(data) {
    const rows = data.rows;
    const upto = Math.min(rows.length, limit);
    const tbody = el("tbody");
    for (let i = 0; i < upto; i++) {
      const [a, b, , , frames, bytes] = rows[i];
      tbody.append(el("tr", {}, el("td", { textContent: `${a} <> ${b}` }), el("td", { className: "num", textContent: String(frames) }), el("td", { className: "num", textContent: String(bytes) })));
    }
    const head = el("thead", {}, el("tr", {}, ...["Interval (s)", "Frames", "Bytes"].map((t) => el("th", { scope: "col", textContent: t }))));
    const table = el("table", { className: "stats", id: "stats-table" }, el("caption", { textContent: "Packets and bytes per interval" }), head, tbody);
    body.append(el("div", { className: "scroll", tabIndex: 0, role: "region", "aria-label": "Packets and bytes per interval" }, table), more(rows.length, upto, drawIo.bind(null, data)) ?? "");
  }

  const chartWidth = box => Math.max(280, Math.floor(box.clientWidth || panel.clientWidth || 600));
  let drawnWidth = 0;
  /** Bars of frames or bytes per interval; many intervals share a pixel column (the tallest wins). */
  function drawChart(data, box = null) {
    // A resize changes the chart only, leaving the table and its scrollbar geometry intact.
    const selected = Number(box?.querySelector("#io-index")?.value ?? 0);
    const focus = box?.contains(document.activeElement) ? document.activeElement.id : null;
    if (!box) {
      box = el("div", { id: "stats-chart" });
      body.append(box);
    }
    const rows = data.rows;
    const pick = (r) => (metric === "frames" ? r[4] : r[5]);
    if (!rows.length) {
      box.textContent = "No frames.";
      return;
    }
    const W = drawnWidth = chartWidth(box);
    const H = W < 500 ? 180 : 220;
    const m = { l: 56, r: 8, t: 8, b: 28 };
    const pw = W - m.l - m.r;
    const ph = H - m.t - m.b;
    const t1 = Math.max(...rows.map((r) => r[3]), 1);
    const columns = Math.min(rows.length, pw);
    const heights = new Float64Array(columns);
    const peak = new Int32Array(columns).fill(-1);
    rows.forEach((r, i) => {
      const x = Math.min(columns - 1, Math.floor((i / rows.length) * columns));
      if (peak[x] < 0 || pick(r) > heights[x]) peak[x] = i;
      heights[x] = Math.max(heights[x], pick(r));
    });
    const top = niceMax(Math.max(...heights));
    const label = metric === "frames" ? "Frames" : "Bytes";
    const g = svg("svg", { viewBox: `0 0 ${W} ${H}`, width: W, height: H, role: "img", class: "chart", "aria-label": `${label} per interval of ${data.interval} s` });
    for (let k = 0; k <= 4; k++) {
      const y = m.t + ph - (ph * k) / 4;
      g.append(svg("line", { x1: m.l, x2: W - m.r, y1: y, y2: y, class: "grid" }), svg("text", { x: m.l - 6, y: y + 4, class: "tick", "text-anchor": "end" }, document.createTextNode(((top * k) / 4).toLocaleString("en-US"))));
    }
    const source = shown.filter;
    const slider = el("input", { type: "range", id: "io-index", min: 0, max: rows.length - 1, value: 0, "aria-label": "Inspect interval" });
    const readout = el("output", { id: "io-counts" });
    function inspect(i) {
      slider.value = i;
      const [a, b, , , frames, bytes] = rows[i];
      readout.textContent = a + "–" + b + " s · " + frames + " frames · " + bytes + " bytes";
      slider.setAttribute("aria-valuetext", readout.textContent);
    }
    slider.addEventListener("input", () => inspect(slider.valueAsNumber));
    inspect(Math.min(selected, rows.length - 1));
    const narrow = el("button", { textContent: "Filter interval", id: "io-narrow" });
    narrow.disabled = !data.interval_us || !firstEpoch();
    narrow.addEventListener("click", () => {
      if (filterText() !== source) return;
      const i = slider.valueAsNumber;
      // IoStat rounds the difference from frame one half up to microseconds.
      // Keep epoch nanoseconds exact even for large timestamps.
      const origin = BigInt(firstEpoch().replace(".", ""));
      const boundary = index => {
        const ns = origin + BigInt(index) * BigInt(data.interval_us) * 1000n - 500n;
        const digits = (ns < 0n ? -ns : ns).toString().padStart(10, "0");
        return (ns < 0n ? "-" : "") + digits.slice(0, -9) + "." + digits.slice(-9);
      };
      const clauses = [];
      if (source.trim()) clauses.push("(" + source.trim() + ")");
      if (i) clauses.push("frame.time_epoch >= " + boundary(i));
      clauses.push("frame.time_epoch < " + boundary(i + 1));
      range = { original: range?.original ?? source, expression: clauses.join(" && ") };
      resetRange.hidden = false;
      select(range.expression);
    });
    const bw = Math.max(1, pw / columns - (pw / columns > 4 ? 1 : 0));
    for (let x = 0; x < columns; x++) {
      if (!heights[x]) continue;
      const h = (heights[x] / top) * ph;
      const r = rows[peak[x]];
      const bar = svg("rect", { x: m.l + (x * pw) / columns, y: m.t + ph - h, width: bw, height: h, class: "bar" });
      bar.append(svg("title", {}, document.createTextNode(`${r[0]} <> ${r[1]} s: ${heights[x].toLocaleString("en-US")} ${label.toLowerCase()}`)));
      bar.addEventListener("click", () => inspect(peak[x]));
      bar.addEventListener("pointerenter", () => inspect(peak[x]));
      g.append(bar);
    }
    g.append(svg("line", { x1: m.l, x2: W - m.r, y1: m.t + ph, y2: m.t + ph, class: "axis" }));
    g.append(svg("text", { x: m.l, y: H - 8, class: "tick" }, document.createTextNode("0 s")), svg("text", { x: W - m.r, y: H - 8, class: "tick", "text-anchor": "end" }, document.createTextNode(`${(t1 / 1e6).toLocaleString("en-US", { maximumFractionDigits: 3 })} s`)));
    box.replaceChildren(g, el("div", { className: "bar" }, slider, readout, narrow),
      el("small", { textContent: "Time filters use packet timestamps. Out-of-order frames can count toward a later bar." }));
    if (focus === "io-index" || focus === "io-narrow") $(focus).focus({ preventScroll: true });
  }

  // Wiring
  for (const t of tabs) {
    t.addEventListener("click", () => show(t.dataset.tab));
    t.addEventListener("keydown", (e) => {
      const i = tabs.indexOf(t) + (e.key === "ArrowRight" ? 1 : e.key === "ArrowLeft" ? -1 : 0);
      if (i === tabs.indexOf(t) || !tabs[(i + tabs.length) % tabs.length]) return;
      const next = tabs[(i + tabs.length) % tabs.length];
      next.focus();
      show(next.dataset.tab);
      e.preventDefault();
    });
  }
  type.addEventListener("change", () => start());
  interval.addEventListener("change", () => start());
  $("stats-scope-choice").addEventListener("change", (e) => {
    if (!scoped()) return;
    scopes[tab] = e.target.value;
    refreshWatchOptionsProfile();
    start();
  });
  moreKind.addEventListener("change", () => start());
  for (const r of document.querySelectorAll("input[name=stats-metric]")) {
    r.addEventListener("change", () => { metric = r.value; if (shown?.data.kind === "io") draw(); });
  }
  $("stats-cancel").addEventListener("click", () => {
    clearTimeout(timer);
    seq += 1;
    send({ type: "stats-cancel" });
    setBusy(false);
    if (tab === "overview" && shown) {
      shown.pending = false;
      shown.cancelled = true;
      draw();
    } else shown = null;
    note.textContent = "cancelled";
    stale = true;
  });
  let resizeQueued = false;
  new ResizeObserver(() => {
    if (resizeQueued) return;
    resizeQueued = true;
    // Rendering can change the observed panel's size. Do not write during observer delivery.
    requestAnimationFrame(() => {
      resizeQueued = false;
      if (tab !== "io" || panel.hidden || stale || shown?.pending || shown?.data.kind !== "io") return;
      const box = $("stats-chart");
      if (box?.clientWidth && shown.data.rows.length && chartWidth(box) !== drawnWidth)
        drawChart(shown.data, box);
    });
  }).observe(panel);

  return { message, reset, filterChanged, show, active: () => tab };
}
