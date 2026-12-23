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

  async function run(id, spec, filter) {
    const mine = ++generation;
    const s = host.session();
    if (!s) return;
    const begun = JSON.parse(s.stats_begin(spec, filter));
    if (!begun.ok) {
      host.post({ type: "stats-error", id, ...begun });
      return;
    }
    const t0 = performance.now();
    let reported = 0;
    let step = 500;
    for (;;) {
      if (mine !== generation || host.session() !== s) return; // superseded, or the capture is gone
      const [done, total, state] = s.stats_progress();
      if (state === 2) {
        host.post({ type: "stats-error", id, message: s.stats_error() });
        return;
      }
      if (state === 1) {
        host.post({ type: "stats-progress", id, done: total, total });
        host.post({ type: "stats-result", id, json: s.stats_result(), ms: performance.now() - t0 });
        return;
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
        host.post({ type: "stats-progress", id, done: done + n, total });
      }
      await host.yieldToMessages();
    }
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
