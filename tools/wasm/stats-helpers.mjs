// Shared by the full statistics suite and the no-network check. The statistics tabs show numeric
// addresses, so the CLI runs with -n (it names MAC addresses by default, as tshark does).
import { execFileSync } from "node:child_process";
import { basename } from "node:path";
import { fileURLToPath } from "node:url";

export const cli = fileURLToPath(new URL("../../target/release/oxishark", import.meta.url));
export const words = (s) => s.split(/\s+/).filter(Boolean);

// A picker change now sniffs file headers asynchronously, leaving the previous
// capture visible until routing finishes. Wait for the requested capture, not
// merely the previous capture's successful status.
export const captureReady = name => document.getElementById("capture-name").textContent === name
  && !document.getElementById("input-status").textContent
  && /frames (parsed|restored)|error/.test(document.getElementById("status").textContent);

export async function openCapture(page, file, timeout = 60000) {
  await page.setInputFiles("#file", file);
  const name = typeof file === "string" ? basename(file) : file.name;
  await page.waitForFunction(captureReady, name, { timeout });
}

/** The rows of `-z conv|endpoints,<type>[,filter]` as lists of words. */
export function cliTable(file, what, type, filter) {
  const arg = filter ? `${what},${type},${filter}` : `${what},${type}`;
  const out = execFileSync(cli, ["-n", "-r", file, "-q", "-z", arg], { encoding: "utf8", maxBuffer: 1 << 28 }).split("\n");
  if (what === "conv") return out.filter((l) => l.includes(" <-> ")).map((l) => words(l.replace(" <-> ", " ")));
  const head = out.findIndex((l) => /Rx Bytes \|/.test(l));
  return out.slice(head + 1).filter((l) => l.trim() && !l.startsWith("=")).map(words);
}

/** The rows of `-z io,stat,<interval>[,filter]` as [start, end, frames, bytes]. */
export function cliIo(file, interval, filter) {
  const arg = filter ? `io,stat,${interval},${filter}` : `io,stat,${interval}`;
  const out = execFileSync(cli, ["-n", "-r", file, "-q", "-z", arg], { encoding: "utf8", maxBuffer: 1 << 28 }).split("\n");
  return out.map((l) => l.match(/^\|\s*(\S+)\s*<>\s*(\S+)\s*\|\s*(\d+)\s*\|\s*(\d+)\s*\|/)).filter(Boolean).map((m) => m.slice(1));
}

/** Opens `tab` with `type` / `interval` and `filter`, waits for that pass, returns the table's rows as lists of words. */
export async function pageTable(page, tab, { type, interval, filter }) {
  await page.fill("#filter", filter);
  await page.press("#filter", "Escape"); // closes the suggestions, which cover the tabs
  if (!(await page.$eval(`#tab-${tab}`, (t) => t.getAttribute("aria-selected") === "true"))) await page.click(`#tab-${tab}`);
  if (tab === "io") await page.selectOption("#stats-interval", interval);
  else if (tab !== "protocols") await page.selectOption("#stats-type", type);
  const spec = tab === "protocols" ? "io,phs" : tab === "io" ? `io,stat,${interval}` : `${tab === "conversations" ? "conv" : "endpoints"},${type}`;
  await page.waitForFunction((k) => document.getElementById("stats-body").dataset.key === k, `${spec}|${filter.trim()}`, { timeout: 60000 });
  while (await page.$("#stats-all")) await page.click("#stats-all");
  return page.$$eval("#stats-table tbody tr", (rows) => rows.map((r) => [...r.children].map((c) => c.textContent).join(" ")));
}

/** Keep indentation in the comparison so a child cannot move to another level. */
export function cliHierarchy(file, filter) {
  const arg = filter ? `io,phs,${filter}` : "io,phs";
  const text = execFileSync(cli, ["-n", "-r", file, "-q", "-z", arg], { encoding: "utf8" });
  return text.split("\n").map((line) => line.match(/^( *\S+) +frames:(\d+) bytes:(\d+)$/))
    .filter(Boolean).map((m) => m.slice(1).join(" "));
}
