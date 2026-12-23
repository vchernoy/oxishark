// Worker side of the HTTP objects dialog (objects-ui.mjs): walks every frame of the open capture in
// small steps, like a statistics pass, so other messages are served between two steps. Finding the
// objects, their bytes and their file names is Rust's, the code of `oxishark --export-objects
// http,<dir>`; this file paces the pass, reads the frame bytes back from OPFS and packs "Save all"
// into a ZIP (zip.mjs).
//
// Messages in:  {type:"objects", id} | {type:"objects-cancel"} | {type:"objects-file", id, index} |
//               {type:"objects-zip", id}
// Messages out: {type:"objects-progress", id, done, total} | {type:"objects-result", id, json, ms} |
//               {type:"objects-error", id, message} | {type:"objects-file", id, index, blob} |
//               {type:"objects-zip", id, blob, count}

import { zipParts } from "./zip.mjs";

const STEP_MS = 25; // a step takes about this long
const REPORT_MS = 100; // progress messages are at most this often

/**
 * `host` gives access to the worker's state: session(), mode(), readSpool(offset, length) (into the
 * shared buffer), buffer() (that buffer), yieldToMessages(), post(message), stepBytes.
 */
export function createObjects(host) {
  let generation = 0;
  let count = 0; // objects of the finished pass

  async function run(id) {
    const mine = ++generation;
    count = 0;
    const s = host.session();
    if (!s) return;
    const begun = JSON.parse(s.objects_begin());
    if (!begun.ok) {
      host.post({ type: "objects-error", id, message: begun.message });
      return;
    }
    const t0 = performance.now();
    let reported = 0;
    let step = 500;
    for (;;) {
      if (mine !== generation || host.session() !== s) return; // superseded, or the capture is gone
      const [done, total, state] = s.objects_progress();
      if (state === 2) {
        host.post({ type: "objects-error", id, message: s.objects_error() });
        return;
      }
      if (state === 1) {
        const json = s.objects_list();
        count = JSON.parse(json).objects?.length ?? 0;
        host.post({ type: "objects-progress", id, done: total, total });
        host.post({ type: "objects-result", id, json, ms: performance.now() - t0 });
        return;
      }
      const t = performance.now();
      let n;
      if (host.mode() === "opfs") {
        const [off, bytes, frames] = s.objects_plan(host.stepBytes, step);
        if (frames === 0) throw new Error("the object pass made no progress (the spool does not match the index)");
        host.readSpool(off, bytes);
        n = s.objects_step_bytes(host.buffer().subarray(0, bytes), off);
      } else {
        n = s.objects_step(step);
      }
      if (n === 0 && s.objects_progress()[2] === 0) throw new Error("the object pass made no progress");
      const dt = performance.now() - t;
      step = Math.max(100, Math.min(500_000, Math.round(step * Math.min(2, STEP_MS / Math.max(dt, 1)))));
      if (t - reported >= REPORT_MS) {
        reported = t;
        host.post({ type: "objects-progress", id, done: done + n, total });
      }
      await host.yieldToMessages();
    }
  }

  return {
    run,
    /** One object's bytes, as a Blob for a download. */
    file(id, index) {
      const s = host.session();
      if (!s || index >= count) {
        host.post({ type: "objects-error", id, message: "the object list is gone; open the dialog again" });
        return;
      }
      host.post({ type: "objects-file", id, index, blob: new Blob([s.objects_data(index)], { type: "application/octet-stream" }) });
    },
    /** Every object of the list in one ZIP, under the names the CLI gives the files. */
    zip(id) {
      const s = host.session();
      if (!s || count === 0) {
        host.post({ type: "objects-error", id, message: "there are no objects to save" });
        return;
      }
      const entries = [];
      for (let i = 0; i < count; i++) entries.push({ name: s.objects_name(i), data: s.objects_data(i) });
      const blob = new Blob(zipParts(entries), { type: "application/zip" });
      host.post({ type: "objects-zip", id, blob, count });
    },
    /** Stops the running pass (it notices between two steps) and frees the objects. */
    cancel() {
      generation += 1;
      count = 0;
      try { host.session()?.objects_cancel(); } catch { /* the capture is closing */ }
    },
  };
}
