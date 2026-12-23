// Follow stream (web/follow.mjs) against the CLI's `-z follow`: from the packet inspector and from the
// Connections and Conversations rows, the dialog's text (header, colored chunks, closing bar) must
// equal `oxishark -q -z follow,<proto>,<mode>,<target>` in each mode, and so must the download; the
// direction filter must keep only one node's chunks; "Filter on this stream" must show exactly the
// packets `oxishark -Y <filter>` selects; and on a 390 px phone screen the dialog must fit.
// Usage: node tools/wasm/follow.mjs [chromium|webkit]
// Needs `playwright` with the browser and target/release/oxishark.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { serve } from "./serve.mjs";

const root = resolve(fileURLToPath(import.meta.url), "../../..");
const playwright = createRequire(import.meta.url)("playwright");
const [browserName = "chromium"] = process.argv.slice(2);
const oxishark = join(root, "target/release/oxishark");
const MODES = ["ascii", "hex", "raw", "yaml"];

const cli = (file, spec) => execFileSync(oxishark, ["-n", "-q", "-r", file, "-z", `follow,${spec}`], { encoding: "utf8" });
const count = (file, filter) =>
  execFileSync(oxishark, ["-r", file, "-T", "fields", "-e", "frame.number", "-Y", filter], { encoding: "utf8" }).split("\n").filter(Boolean).length;

async function open(page, file) {
  if (await page.isVisible("#tab-packets")) await page.click("#tab-packets");
  await page.setInputFiles("#file", file);
  await page.waitForFunction(() => /frames (parsed|restored)|error/.test(document.getElementById("status").textContent), null, { timeout: 60000 });
  await page.evaluate(() => { delete document.getElementById("stats-body")?.dataset.key; });
}

/** Shows the frame `number` (1-based) in the inspector through the display filter. */
async function inspect(page, number) {
  await page.fill("#filter", `frame.number == ${number}`);
  await page.press("#filter", "Escape");
  await page.waitForFunction(() => document.querySelector("#displayed").textContent.startsWith("1 of"), null, { timeout: 30000 });
  await page.click("#rows .r");
  await page.waitForSelector("#follow-stream:not([hidden])", { timeout: 10000 });
}

/** Waits for the dialog's text after an open or a change of mode or direction. */
async function shown(page, mode, peer = "-1") {
  await page.selectOption("#follow-mode", mode);
  await page.selectOption("#follow-peer", peer);
  await page.waitForFunction(([m, p]) => {
    const t = document.getElementById("follow-text");
    return t.dataset.mode === m && t.dataset.peer === p && !document.getElementById("follow-download").disabled;
  }, [mode, peer], { timeout: 30000 });
  return page.$eval("#follow-text", (t) => t.textContent);
}

async function downloaded(page) {
  const [download] = await Promise.all([page.waitForEvent("download"), page.click("#follow-download")]);
  return readFileSync(await download.path(), "utf8");
}

/** Every mode of the open dialog equals the CLI's text for `spec` (without the mode). */
async function compareModes(page, file, proto, target, label) {
  for (const mode of MODES) {
    const want = cli(file, `${proto},${mode},${target}`);
    assert.equal(await shown(page, mode), want, `${label}: ${mode} text differs from the CLI`);
    assert.equal(await downloaded(page), want, `${label}: ${mode} download differs from the CLI`);
  }
  // One direction only: the header, that node's chunks, the bar.
  for (const peer of ["0", "1"]) {
    const text = await shown(page, "ascii", peer);
    const other = await page.$$eval(`#follow-text .peer${1 - Number(peer)}`, (s) => s.length);
    const mine = await page.$$eval(`#follow-text .peer${peer}`, (s) => s.map((x) => x.textContent).join(""));
    assert.equal(other, 0, `${label}: direction ${peer} shows the other node`);
    assert.ok(text.includes(mine), `${label}: direction ${peer}`);
  }
  await shown(page, "ascii");
  console.log(`[${browserName}] ${label}: ${MODES.join(", ")} and downloads equal \`oxishark -z follow,${proto},<mode>,${target}\``);
}

async function closeDialog(page) {
  await page.click("#follow-close");
  await page.waitForFunction(() => !document.getElementById("follow").open);
}

async function checkInspector(page) {
  const file = join(root, "web/examples/retransmission.pcap");
  await open(page, file);
  await inspect(page, 14); // a fast retransmission of stream 0
  assert.equal(await page.textContent("#follow-stream"), "Follow TCP stream");
  await page.click("#follow-stream");
  await compareModes(page, file, "tcp", "0", "retransmission.pcap, inspector");
  assert.equal(await page.textContent("#follow-title"), "Follow TCP stream 0");
  // Filter on this stream: the packets of tcp.stream == 0.
  await page.click("#follow-filter");
  assert.equal(await page.inputValue("#filter"), "tcp.stream == 0");
  const want = count(file, "tcp.stream == 0");
  await page.waitForFunction((w) => document.querySelector("#displayed").textContent.startsWith(`${w} of`), want, { timeout: 30000 });
  console.log(`[${browserName}] filter on this stream: tcp.stream == 0 shows ${want} packets`);

  const multi = join(root, "web/examples/varied.pcap");
  await open(page, multi);
  // A TCP segment of the second HTTP connection and a DNS datagram.
  const tcp = execFileSync(oxishark, ["-r", multi, "-T", "fields", "-e", "frame.number", "-e", "tcp.stream", "-Y", "tcp.len > 0 && tcp.stream > 0"], { encoding: "utf8" }).split("\n")[0].split("\t");
  await inspect(page, Number(tcp[0]));
  await page.click("#follow-stream");
  await compareModes(page, multi, "tcp", tcp[1], `varied.pcap, inspector, stream ${tcp[1]}`);
  await closeDialog(page);
  const udp = execFileSync(oxishark, ["-r", multi, "-T", "fields", "-e", "frame.number", "-e", "ip.src", "-e", "udp.srcport", "-e", "ip.dst", "-e", "udp.dstport", "-Y", "dns && ip"], { encoding: "utf8" }).split("\n")[0].split("\t");
  await inspect(page, Number(udp[0]));
  assert.equal(await page.textContent("#follow-stream"), "Follow UDP stream");
  await page.click("#follow-stream");
  await compareModes(page, multi, "udp", `${udp[1]}:${udp[2]},${udp[3]}:${udp[4]}`, "varied.pcap, inspector, UDP");
  await page.click("#follow-filter");
  const filter = await page.inputValue("#filter");
  const n = count(multi, filter);
  await page.waitForFunction((w) => document.querySelector("#displayed").textContent.startsWith(`${w} of`), n, { timeout: 30000 });
  console.log(`[${browserName}] filter on this UDP stream shows ${n} packets`);
  await page.fill("#filter", "");
  await page.press("#filter", "Escape");
}

async function checkRows(page) {
  const file = join(root, "web/examples/httppipe.pcap");
  await open(page, file);
  for (const [tab, key] of [["connections", "conn"], ["conversations", "conv,tcp"]]) {
    await page.fill("#filter", "");
    await page.press("#filter", "Escape");
    await page.click(`#tab-${tab}`);
    if (tab === "conversations") await page.selectOption("#stats-type", "tcp");
    await page.waitForFunction((k) => (document.getElementById("stats-body").dataset.key ?? "").startsWith(k), key, { timeout: 60000 });
    const label = await page.getAttribute("#stats-table tbody tr .follow-row", "aria-label");
    const [, a, b] = label.match(/TCP stream (\S+) ⇄ (\S+)$/);
    await page.click("#stats-table tbody tr .follow-row");
    await page.waitForFunction(() => document.getElementById("follow").open);
    // The click opens the dialog and leaves the table where it is.
    assert.equal(await page.isVisible("#stats-table"), true, `${tab}: the row click went through to the table`);
    await compareModes(page, file, "tcp", `${a},${b}`, `httppipe.pcap, ${tab} row`);
    await closeDialog(page);
  }
  await page.click("#tab-packets");
}

async function checkPhone(browser) {
  const page = await browser.newPage({ viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true });
  page.on("pageerror", (e) => fail("page error", String(e)));
  try {
    await page.goto(base);
    await open(page, join(root, "web/examples/httppipe.pcap"));
    await inspect(page, 4);
    await page.tap("#follow-stream");
    await shown(page, "hex");
    const m = await page.evaluate(() => {
      const d = document.getElementById("follow").getBoundingClientRect();
      const text = document.getElementById("follow-text");
      const right = Math.max(...[...document.querySelectorAll("#follow .follow-controls > *, #follow-close")].map((e) => e.getBoundingClientRect().right));
      return { width: document.documentElement.clientWidth, dialog: d.right, controls: right, scrolls: text.scrollWidth > text.clientWidth };
    });
    assert.ok(m.dialog <= m.width + 1, "the dialog is wider than the screen");
    assert.ok(m.controls <= m.width, "a control of the dialog is off screen");
    assert.ok(m.scrolls, "the hex text should scroll inside its own box");
    await page.tap("#follow-close");
    console.log(`[${browserName}] phone: 390 px fits the dialog, the text scrolls in its box`);
  } finally {
    await page.close();
  }
}

let failed = false;
const fail = (msg, extra) => { failed = true; console.log(`FAIL ${msg}`, extra ?? ""); };
const server = await serve(0);
const base = `http://127.0.0.1:${server.address().port}/`;
const browser = await playwright[browserName].launch();
try {
  const page = await browser.newPage({ viewport: { width: 1280, height: 800 }, acceptDownloads: true });
  page.on("pageerror", (e) => fail("page error", String(e)));
  await page.goto(base);
  await checkInspector(page);
  await checkRows(page);
  await page.close();
  await checkPhone(browser);
} finally {
  await browser.close();
  server.close();
}
process.exit(failed ? 1 : 0);
