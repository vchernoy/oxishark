// Worker side of Follow stream (follow.mjs): walks the frames of the open capture in small steps,
// like a statistics pass, and keeps the chunks of one TCP or UDP stream. The selection, the TCP
// reassembly and the text are Rust's (the CLI's `-z follow`); this file paces the pass and reads the
// frame bytes back from OPFS.
//
// Messages in:  {type:"follow", id, spec, frames?} | {type:"follow-text", id, mode, peer, max} |
//               {type:"follow-download", id, mode} | {type:"follow-cancel"}
// Messages out: {type:"follow-progress", id, done, total} | {type:"follow-ready", id, sequence} |
//               {type:"follow-text", id, mode, peer, json} | {type:"follow-download", id, mode, text} |
//               {type:"follow-error", id, message}

const STEP_MS = 25; // a step takes about this long
const REPORT_MS = 100; // progress messages are at most this often

/** `host` as for createStats (worker-stats.js). */
export function createFollow(host) {
  let generation = 0;

  async function run(id, spec, frames) {
    const mine = ++generation;
    const s = host.session();
    if (!s) return;
    const begun = JSON.parse(frames ? s.follow_connection_begin(spec, ...frames) : s.follow_begin(spec));
    if (!begun.ok) {
      host.post({ type: "follow-error", id, message: begun.message });
      return;
    }
    let reported = 0;
    let step = 500;
    for (;;) {
      if (mine !== generation || host.session() !== s) return; // superseded, or the capture is gone
      const [done, total, state] = s.follow_progress();
      if (state === 2) {
        host.post({ type: "follow-error", id, message: s.follow_error() });
        return;
      }
      if (state === 1) {
        host.post({ type: "follow-progress", id, done: total, total });
        host.post({ type: "follow-ready", id, sequence: JSON.parse(s.follow_sequence()) });
        return;
      }
      const t = performance.now();
      let n;
      if (host.mode() === "opfs") {
        n = s.follow_skip(step * 20);
        if (n < step * 20 && s.follow_progress()[2] === 0) {
          const [off, bytes, frames] = s.follow_plan(host.stepBytes, step);
          if (frames === 0) throw new Error("the follow pass made no progress (the spool does not match the index)");
          host.readSpool(off, bytes);
          n += s.follow_step_bytes(host.buffer().subarray(0, bytes), off);
        }
      } else {
        n = s.follow_step(step);
      }
      if (n === 0 && s.follow_progress()[2] === 0) throw new Error("the follow pass made no progress");
      const dt = performance.now() - t;
      step = Math.max(100, Math.min(500_000, Math.round(step * Math.min(2, STEP_MS / Math.max(dt, 1)))));
      if (t - reported >= REPORT_MS) {
        reported = t;
        host.post({ type: "follow-progress", id, done: done + n, total });
      }
      await host.yieldToMessages();
    }
  }

  return {
    run,
    text(id, mode, peer, max) {
      const s = host.session();
      if (s) host.post({ type: "follow-text", id, mode, peer, json: s.follow_text(mode, peer, max) });
    },
    download(id, mode) {
      const s = host.session();
      if (s) host.post({ type: "follow-download", id, mode, text: s.follow_download(mode) });
    },
    /** Stops the running pass (it notices between two steps) and frees the stream it kept. */
    cancel() {
      generation += 1;
      try { host.session()?.follow_cancel(); } catch { /* the capture is closing */ }
    },
  };
}
