// Worker side of the statistics tabs (conversations, endpoints, I/O over time): walks the frames of
// the open capture in small steps, like the filter scan, so a new message (another filter, a new
// pass, close) is served between two steps. The counting is Rust's (the CLI's `-z conv,*`,
// `-z endpoints,*`, `-z io,stat`); this file only paces it and reads the frame bytes back from OPFS.
//
// Messages in:  {type:"stats", id, spec, filter} | {type:"stats-cancel"} |
//               {type:"stats-notices", id, off, on, custom, lists, library} (the Alerts tab, on a finished conn pass)
// Messages out: {type:"stats-progress", id, done, total} | {type:"stats-result", id, json, ms} |
//               {type:"stats-error", id, message, kind?, offset?} | {type:"stats-notices", id, json}

const STEP_MS = 25; // a step takes about this long
const REPORT_MS = 100; // progress messages are at most this often

/**
 * `host` gives access to the worker's state: session(), mode(), readSpool(offset, length) (into the
 * shared buffer), buffer() (that buffer), yieldToMessages(), post(message), stepBytes.
 */
export function createStats(host) {
  let generation = 0;

  const current = (s, mine) => mine === generation && host.session() === s;

  // One native pass; callers can finish it using the compact result rather than serializing all
  // the connection and log rows. The same generation guards every stage, including the handoff.
  async function pass(s, mine, id, spec, filter, result, base = 0, passes = 1) {
    if (!current(s, mine)) return null;
    let reported = 0;
    let step = 500;
    try {
      const begun = JSON.parse(s.stats_begin(spec, filter));
      if (!begun.ok) return { error: begun };
      for (;;) {
        if (!current(s, mine)) return null;
        const [done, total, state] = s.stats_progress();
        if (state === 2) return { error: { message: s.stats_error() } };
        if (state === 1) {
          host.post({ type: "stats-progress", id, done: base + total, total: passes * total });
          return { json: result() };
        }
        const t = performance.now();
        let n;
        if (host.mode() === "opfs") {
          n = s.stats_skip(step);
          if (n < step && s.stats_progress()[2] === 0) {
            const [off, bytes, frames] = s.stats_plan(host.stepBytes, step - n);
            if (frames === 0) throw new Error("the statistics pass made no progress (the spool does not match the index)");
            host.readSpool(off, bytes);
            n += s.stats_step_bytes(host.buffer().subarray(0, bytes), off);
          }
        } else {
          n = s.stats_step(step);
        }
        if (n === 0 && s.stats_progress()[2] === 0) throw new Error("the statistics pass made no progress");
        const dt = performance.now() - t;
        step = Math.max(100, Math.min(500_000, Math.round(step * Math.min(2, STEP_MS / Math.max(dt, 1)))));
        if (t - reported >= REPORT_MS) {
          reported = t;
          host.post({ type: "stats-progress", id, done: base + done + n, total: passes * total });
        }
        await host.yieldToMessages();
      }
    } catch (error) {
      return current(s, mine) ? { error: { message: String(error?.message ?? error) } } : null;
    }
  }

  const decoded = (result) => result.error ? { ok: false, ...result.error } : JSON.parse(result.json);

  async function run(id, spec, filter, profile = {}) {
    const mine = ++generation;
    const s = host.session();
    if (!s) return;
    const t0 = performance.now();
    if (spec === "overview") {
      // Whole-input facts are already in "opened". Problems must use packet-dissection semantics,
      // Connections must use statistics taps; don't silently combine their field plans. Two
      // cooperative, on-demand passes preserve both counts and permit cancellation between them.
      const problems = await pass(s, mine, id, "problems", "", () => s.stats_result(), 0, 2);
      if (!problems || !current(s, mine)) return;
      const data = { kind: "overview", problems: decoded(problems) };
      host.post({ type: "stats-overview-stage", id, json: JSON.stringify(data) });
      // Yield before the next pass, so the page can show first results and cancel.
      await host.yieldToMessages();
      if (!current(s, mine)) return;
      const conn = "conn," + Math.floor(Date.now() / 1000) + (profile.fingerprints ? ",fingerprints" : "");
      const connections = await pass(s, mine, id, conn, "", () => s.stats_overview_connections(), s.frames(), 2);
      if (!connections || !current(s, mine)) return;
      data.connections = decoded(connections);
      if (data.connections.ok) {
        try {
          const lists = profile.lists ?? [];
          data.notices = JSON.parse(s.stats_overview_notices(profile.off ?? "", profile.on ?? "", profile.custom ?? "",
            lists.map((l) => l.name), lists.map((l) => l.text)));
        } catch (error) {
          data.notices = { ok: false, message: String(error?.message ?? error) };
        }
      }
      // Only the bounded summary survives; don't create detailed log JSON solely for Overview.
      s.stats_cancel();
      host.post({ type: "stats-result", id, json: JSON.stringify(data), ms: performance.now() - t0 });
      return;
    }
    const counted = await pass(s, mine, id, spec, filter, () => s.stats_result());
    if (!counted || !current(s, mine)) return;
    if (counted.error) host.post({ type: "stats-error", id, ...counted.error });
    else host.post({ type: "stats-result", id, json: counted.json, ms: performance.now() - t0 });
  }

  return {
    run,
    /** The Alerts tab: oxiwatch rules on the logs of the finished Connections pass (no recount). */
    notices(id, off, on, custom, lists, library) {
      const s = host.session();
      const json = s ? s.stats_notices(off ?? "", on ?? "", custom ?? "", (lists ?? []).map((l) => l.name), (lists ?? []).map((l) => l.text)) : JSON.stringify({ ok: false, message: "no capture" });
      // The rule library with what each rule gives on this capture, asked once per pass.
      host.post({ type: "stats-notices", id, json, library: s && library ? s.stats_library() : undefined });
    },
    /** Stops the running pass (it notices between two steps) and frees what it holds. */
    cancel() {
      generation += 1;
      try { host.session()?.stats_cancel(); } catch { /* the capture is closing */ }
    },
  };
}
