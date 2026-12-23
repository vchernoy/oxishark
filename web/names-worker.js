// Worker side of the "Resolve names" View setting (#705; names-ui.mjs is the page side). Answers
// lookups of MAC addresses, ports and IP addresses with the tables built into the Wasm module
// (IEEE vendor labels, IANA service names; the CLI's -N m and -N t) and with the names that the
// capture's own DNS answers give (the CLI's -N nd), which it learns in one pass over the frames,
// paced like the statistics pass so other messages are served between two steps.
//
// Messages in:  {type:"names-learn"} | {type:"names-lookup", id, macs, ports, hosts}
// Messages out: {type:"names-progress", done, total} | {type:"names-learned"} |
//               {type:"names-result", id, macs, ports, hosts} (objects from value to name)

import { resolve_mac, resolve_port } from "./pkg/oxishark_wasm.js";

const STEP_MS = 25;

/**
 * `host` gives access to the worker's state: session(), mode(), readSpool(offset, length) (into the
 * shared buffer), buffer(), yieldToMessages(), post(message), stepBytes.
 */
export function createNames(host) {
  let generation = 0;

  async function learn() {
    const mine = ++generation;
    const s = host.session();
    if (!s) return;
    const total = s.names_begin();
    let step = 2000;
    let reported = 0;
    while (s.names_progress()[2] === 0) {
      if (mine !== generation || host.session() !== s) return; // superseded, or the capture is gone
      const t = performance.now();
      let n = s.names_skip(step);
      if (n < step && s.names_progress()[2] === 0) {
        if (host.mode() === "opfs") {
          const [off, bytes, frames] = s.names_plan(host.stepBytes, step - n);
          if (frames === 0) throw new Error("the name pass made no progress (the spool does not match the index)");
          host.readSpool(off, bytes);
          n += s.names_step_bytes(host.buffer().subarray(0, bytes), off);
        } else {
          n += s.names_step(step - n);
        }
      }
      if (n === 0 && s.names_progress()[2] === 0) throw new Error("the name pass made no progress");
      const dt = performance.now() - t;
      step = Math.max(100, Math.min(500_000, Math.round(step * Math.min(2, STEP_MS / Math.max(dt, 1)))));
      if (t - reported >= 100) {
        reported = t;
        const [done] = s.names_progress();
        host.post({ type: "names-progress", done, total });
      }
      await host.yieldToMessages();
    }
    if (mine === generation) host.post({ type: "names-learned" });
  }

  function lookup({ id, macs = [], ports = [], hosts = [] }) {
    const s = host.session();
    const out = { macs: {}, ports: {}, hosts: {} };
    for (const m of macs) out.macs[m] = resolve_mac(m);
    for (const p of ports) {
      const [proto, port] = p.split("/");
      out.ports[p] = resolve_port(proto, Number(port));
    }
    for (const h of hosts) out.hosts[h] = s ? s.host_name(h) : "";
    host.post({ type: "names-result", id, ...out });
  }

  return {
    /** Handles a names-* message; false for any other message. */
    handle(data) {
      if (data.type === "names-learn") {
        learn().catch((e) => host.post({ type: "names-error", message: String(e?.message ?? e) }));
      } else if (data.type === "names-lookup") lookup(data);
      else return false;
      return true;
    },
    cancel() {
      generation += 1;
      try { host.session()?.names_cancel(); } catch { /* the capture is closing */ }
    },
  };
}
