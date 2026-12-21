// Chromium 161 delivered only the first ten downloads in a sub-second
// burst (#326). CSV/JSON exports and capture saves share a page and budget.
import { setTimeout as delay } from "node:timers/promises";

const recent = new WeakMap();

export async function clickDownload(page, selector, timeout) {
  const times = recent.get(page) ?? [];
  recent.set(page, times);
  // The checks await each download in turn. Measure from the actual event,
  // so slow saves need no extra delay and fast ones cannot bunch up.
  if (times.length === 10) {
    const remaining = times.shift() + 1100 - performance.now();
    if (remaining > 0) await delay(Math.ceil(remaining));
  }
  const [file] = await Promise.all([page.waitForEvent("download", { timeout }), page.click(selector)]);
  times.push(performance.now());
  return file;
}
