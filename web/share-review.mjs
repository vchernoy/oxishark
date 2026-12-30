// Same bits as Session::share_indicators. Only counts and one-based
// evidence frame numbers leave the worker. No values, payloads or errors.
const fields = [
  ["HTTP · http.host", 1], ["HTTP · http.request.uri", 2],
  ["DNS · dns.qry.name", 4], ["DNS · dns.resp.name", 8],
  ["HTTP · http.referer", 32], ["HTTP · http.cookie", 64], ["HTTP · http.set_cookie", 128],
  ["HTTP · http.authorization", 256],
];
const MAX_FRAMES = 4096;
const MAX_BYTES = 8 * 1024 * 1024;
const EXAMPLES = 5;

export async function inspectSelection(indices, session, read, pause, current) {
  if (indices.length > MAX_FRAMES) throw new Error();
  const groups = fields.map(() => ({ count: 0, frames: [] }));
  const spans = session.locate(indices);
  if (spans.length !== indices.length * 2) throw new Error();
  let inspected = 0;
  let truncated = 0;
  let remaining = MAX_BYTES;
  for (const index of indices) {
    const offset = spans[2 * inspected];
    const length = spans[2 * inspected + 1];
    if (length > remaining) break;
    const mask = session.share_indicators(index, read(offset, length));
    if (!Number.isInteger(mask) || mask < 0 || mask > 511) throw new Error();
    remaining -= length;
    inspected++;
    if (mask & 16) truncated++;
    groups.forEach((group, i) => {
      if (mask & fields[i][1]) {
        group.count++;
        if (group.frames.length < EXAMPLES) group.frames.push(index + 1);
      }
    });
    if (inspected % 32 === 0) {
      await pause();
      if (!current()) return null;
    }
  }
  return { groups, inspected, truncated };
}

export function setupShareReview({ $, send, jump, selection }) {
  const start = $("review-start");
  const cancel = $("review-cancel");
  const status = $("review-status");
  const evidence = $("review-evidence");
  let serial = 0;
  let active = null;
  let scope = null;

  function reset() {
    if (active) send({ type: "review-cancel", id: active.id });
    active = null;
    cancel.hidden = true;
    status.textContent = "";
    evidence.replaceChildren();
    start.disabled = true;
  }

  start.addEventListener("click", () => {
    const { count, ids, partial } = selection();
    const indices = ids ? ids.slice(0, Math.min(count, MAX_FRAMES))
      : Uint32Array.from({ length: Math.min(count, MAX_FRAMES) }, (_, i) => i);
    active = { id: ++serial, count, partial };
    status.textContent = `Reviewing ${count} selected frames…`;
    evidence.replaceChildren();
    start.disabled = true;
    cancel.hidden = false;
    send({ type: "review", id: active.id, indices });
  });
  cancel.addEventListener("click", () => {
    reset();
    status.textContent = "Review cancelled.";
    start.disabled = false;
  });

  return {
    reset,
    update(key, enabled) {
      if (scope !== key) reset();
      scope = key;
      start.disabled = !enabled || Boolean(active);
    },
    receive({ id, result }) {
      if (!active || active.id !== id) return;
      const { count, partial } = active;
      active = null;
      cancel.hidden = true;
      start.disabled = false;
      if (!result) {
        status.textContent = "Review failed. Selection not assessed.";
        return;
      }
      const { groups, inspected, truncated } = result;
      const skipped = count - inspected;
      const notes = [`${count} selected · ${inspected} inspected · ${skipped} skipped.`];
      if (partial) notes.push("Capture or analysis history incomplete.");
      if (skipped) notes.push("Review limit reached.");
      if (truncated) notes.push(`${truncated} truncated frames.`);
      if (!groups.some((group) => group.count)) notes.push("No listed indicators in inspected bytes.");
      status.textContent = notes.join(" ");
      groups.forEach((group, i) => {
        if (!group.count) return;
        const line = document.createElement("div");
        line.append(`${fields[i][0]} · ${group.count} ${group.count === 1 ? "frame" : "frames"} `);
        for (const frame of group.frames) {
          const button = document.createElement("button");
          button.type = "button";
          button.textContent = `#${frame}`;
          button.setAttribute("aria-label", `Filter to frame ${frame}`);
          button.addEventListener("click", () => jump(frame));
          line.append(button);
        }
        evidence.append(line);
      });
    },
  };
}
