// Test-only diagnostics for a browser pageerror during a capture/stats transition.
// No layout reads, packet/table text, network requests, retries, or error suppression.
export async function installStatsFailureTrace(page, environment, phase = () => "unspecified") {
  const prefix = "[stats failure trace] ";
  // Pair the browser's synchronous snapshot with Playwright's actual pageerror event.
  // Either event can arrive first; report at most the first three failures.
  const errors = [], traces = [];
  let reported = 0;
  const flush = () => {
    while (reported < 3 && errors.length && traces.length) {
      reported++;
      const error = errors.shift();
      console.log(`${prefix}${environment}, ${error.kind}, phase=${error.phase} ${traces.shift()}`);
    }
  };
  page.on("pageerror", error => {
    if (reported + errors.length < 3) errors.push({
      kind: String(error).includes("ResizeObserver loop") ? "resize-observer" : "other",
      phase: phase(),
    });
    flush();
  });
  page.on("console", message => {
    if (reported + traces.length < 3 && message.type() === "log" && message.text().startsWith(prefix))
      traces.push(message.text().slice(prefix.length));
    flush();
  });
  await page.addInitScript(({ prefix }) => {
    const recent = [];
    const fixtures = new Set(["small.pcap", "varied.pcap", "bad.pcap", "tcp_http.pcap", "arp_icmp.pcap",
      "ipv4_fragments.pcap", "dns_basic.pcap", "vlan.pcap", "nxdomain.pcap", "retransmission.pcap",
      "reassembly.pcap", "teardown.pcap", "tls.pcap", "httppipe.pcap"]);
    const byId = id => document.getElementById(id);
    const record = (kind, detail) => {
      const name = byId("capture-name")?.textContent;
      recent.push({ ms: Math.round(performance.now()), kind, detail,
        capture: !name ? "none" : fixtures.has(name) ? name : "other",
        tab: document.querySelector("#tabs [aria-selected=true]")?.id ?? "none",
        gridHidden: byId("grid")?.hidden, statsHidden: byId("stats")?.hidden,
        routing: Boolean(byId("input-status")?.textContent) });
      if (recent.length > 64) recent.shift();
    };
    const NativeObserver = window.ResizeObserver;
    window.ResizeObserver = class extends NativeObserver {
      constructor(callback) {
        super((entries, observer) => {
          const geometry = entries.filter(e => e.target.id === "stats" || e.target.id === "viewport")
            .map(e => [e.target.id, e.contentRect.width, e.contentRect.height]);
          record("resize-before", geometry);
          const body = byId("stats-body"), rows = byId("rows");
          const first = body?.firstElementChild, chart = body?.querySelector("svg"), row = rows?.firstElementChild;
          callback(entries, observer);
          record("resize-after", { bodyChanged: first !== body?.firstElementChild,
            chartChanged: chart !== body?.querySelector("svg"), rowsChanged: row !== rows?.firstElementChild });
        });
      }
    };
    // Only direct children/visibility changes on the known viewer containers. Do not log values.
    document.addEventListener("DOMContentLoaded", () => {
      const mutations = new MutationObserver(entries => {
        const targets = [...new Set(entries.map(e => e.target.id))];
        record("mutation", targets);
      });
      for (const id of ["capture-name", "input-status", "stats-body", "rows"]) {
        const node = byId(id);
        if (node) mutations.observe(node, { childList: true });
      }
      for (const id of ["grid", "stats"]) {
        const node = byId(id);
        if (node) mutations.observe(node, { attributes: true, attributeFilter: ["hidden"] });
      }
      const tabs = byId("tabs");
      if (tabs) mutations.observe(tabs, { subtree: true, attributes: true, attributeFilter: ["aria-selected"] });
    }, { once: true });
    let reported = 0;
    window.addEventListener("error", event => {
      if (!(event instanceof ErrorEvent) || reported >= 3) return;
      reported++;
      record("pageerror", null);
      console.log(prefix + JSON.stringify(recent));
      // The suite's existing pageerror handler still fails the run, for every error.
    });
  }, { prefix });
}
