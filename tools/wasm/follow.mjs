// Follow stream (web/follow.mjs) against the CLI's `-z follow`: from the packet inspector and from the
// Connections and Conversations rows, the dialog's whole-stream text (header, colored chunks, closing bar)
// and download must equal `oxishark -q -z follow,<proto>,<mode>,<target>`. TCP Connections rows limit
// the numbered stream to their frame bounds, including rows split by a timeout. The
// direction filter must keep only one node's chunks; "Filter on this stream" must show exactly the
// packets `oxishark -Y <filter>` selects; and on a 390 px phone screen the dialog must fit.
// Usage: node tools/wasm/follow.mjs [chromium|webkit]
// Needs `playwright` with the browser and target/release/oxishark.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { openCapture } from "./stats-helpers.mjs";
import { installStatsFailureTrace } from "./stats-failure-trace.mjs";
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
  await openCapture(page, file);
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
async function compareModes(page, file, proto, target, label, frameScope = "") {
  for (const mode of MODES) {
    const want = cli(file, `${proto},${mode},${target}`).replace(`Filter: tcp.stream eq ${target}\n`, `Filter: tcp.stream eq ${target}${frameScope}\n`);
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

async function checkInspector(page, phase) {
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
  phase("open varied capture");
  await open(page, multi);
  // A TCP segment of the second HTTP connection and a DNS datagram.
  const tcp = execFileSync(oxishark, ["-r", multi, "-T", "fields", "-e", "frame.number", "-e", "tcp.stream", "-Y", "tcp.len > 0 && tcp.stream > 0"], { encoding: "utf8" }).split("\n")[0].split("\t");
  await inspect(page, Number(tcp[0]));
  await page.click("#follow-stream");
  await compareModes(page, multi, "tcp", tcp[1], `varied.pcap, inspector, stream ${tcp[1]}`);
  await closeDialog(page);
  phase("varied UDP inspector and dialog");
  const udp = execFileSync(oxishark, ["-r", multi, "-T", "fields", "-e", "frame.number", "-e", "ip.src", "-e", "udp.srcport", "-e", "ip.dst", "-e", "udp.dstport", "-Y", "dns && ip"], { encoding: "utf8" }).split("\n")[0].split("\t");
  await inspect(page, Number(udp[0]));
  assert.equal(await page.textContent("#follow-stream"), "Follow UDP stream");
  await page.click("#follow-stream");
  await compareModes(page, multi, "udp", `${udp[1]}:${udp[2]},${udp[3]}:${udp[4]}`, "varied.pcap, inspector, UDP");
  assert.ok(await page.isHidden("#follow-toggle"));
  await page.click("#follow-filter");
  const filter = await page.inputValue("#filter");
  const n = count(multi, filter);
  await page.waitForFunction((w) => document.querySelector("#displayed").textContent.startsWith(`${w} of`), n, { timeout: 30000 });
  console.log(`[${browserName}] filter on this UDP stream shows ${n} packets`);
  phase("clear UDP stream filter");
  await page.fill("#filter", "");
  await page.press("#filter", "Escape");
}

/** The first frame's stream and the connection's bounds, independently from the CLI/row selector. */
function connectionScope(file, selector) {
  const fields = execFileSync(oxishark, ["-r", file, "-T", "fields", "-e", "tcp.stream", "-Y", selector], { encoding: "utf8" });
  const stream = fields.split("\n")[0];
  assert.match(stream, /^\d+$/, selector);
  const bounds = selector.match(/frame\.number (?:== (\d+)|in \{(\d+)\.\.(\d+)\})$/);
  assert.ok(bounds, selector);
  const first = bounds[1] ?? bounds[2];
  const last = bounds[1] ?? bounds[3];
  return { stream, suffix: ` && frame.number >= ${first} && frame.number <= ${last}`, title: `Follow TCP stream ${stream}, connection frames ${first}–${last}` };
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
    const row = page.locator("#stats-table tbody tr").first();
    const label = await row.locator(".follow-row").getAttribute("aria-label");
    const selector = await row.getAttribute("data-filter");
    await row.locator(".follow-row").click();
    await page.waitForFunction(() => document.getElementById("follow").open);
    // The click opens the dialog and leaves the table where it is.
    assert.equal(await page.isVisible("#stats-table"), true, `${tab}: the row click went through to the table`);
    if (tab === "connections") {
      const scope = connectionScope(file, selector);
      assert.equal(label, scope.title);
      await compareModes(page, file, "tcp", scope.stream, `httppipe.pcap, ${tab} row`, scope.suffix);
    } else {
      const [, a, b] = label.match(/TCP stream (\S+) ⇄ (\S+)$/);
      await compareModes(page, file, "tcp", `${a},${b}`, `httppipe.pcap, ${tab} row`);
      assert.ok(await page.isHidden("#follow-toggle"));
    }
    await closeDialog(page);
  }
  await page.click("#tab-packets");
}

async function sequenceRows(page) {
  await page.waitForSelector("#follow-toggle");
  await page.locator("#follow-toggle").press("Enter");
  await page.waitForSelector("#follow-sequence tbody tr");
  assert.ok(await page.isDisabled("#follow-download"));
  return page.$$eval("#follow-sequence tbody tr", (rows) =>
    rows.map((r) => Array.from(r.cells, (c) => c.textContent)));
}

async function checkSequence(page, phase) {
  async function fromPacket(file, frame) {
    phase("sequence open " + file);
    await open(page, join(root, "web/examples", file));
    phase("sequence inspect " + file);
    await inspect(page, frame);
    phase("sequence dialog " + file);
    await page.click("#follow-stream");
    return sequenceRows(page);
  }

  const tcp = await fromPacket("retransmission.pcap", 14);
  assert.equal(tcp.length, 23);
  assert.deepEqual(tcp[0].slice(0, 5), ["1", "0.000000000", "0 ⟶ 1", "SYN", "0"]);
  assert.deepEqual(tcp[1].slice(0, 5), ["2", "0.020000000", "0 ⟵ 1", "SYN ACK", "0"]);
  // Three repeats of frame 10, then frame 18 repeats the ACK from frame 15.
  const duplicates = tcp.filter((row) => row[5].includes("Duplicate ACK"));
  assert.deepEqual(duplicates.map((row) => Number(row[0])), [11, 12, 13, 18]);
  for (const n of [14, 19]) assert.match(tcp[n - 1][5], /retransmission/i);
  const links = page.locator("#follow-sequence button");
  phase("sequence keyboard navigation");
  await links.first().focus();
  for (const [key, frame] of [["ArrowUp", 1], ["End", 23], ["ArrowDown", 23], ["Home", 1],
    ["ArrowDown", 2], ["End", 23], ["ArrowUp", 22], ["ArrowUp", 21], ["ArrowUp", 20], ["ArrowUp", 19]]) {
    await page.keyboard.press(key);
    assert.equal(await page.evaluate(() => document.activeElement.textContent), String(frame));
  }
  assert.deepEqual(await links.evaluateAll(els => els.filter(e => e.tabIndex === 0).map(e => e.textContent)), ["19"]);
  phase("sequence keyboard select");
  await page.keyboard.press("Enter");
  assert.equal(await page.inputValue("#filter"), "frame.number == 19");
  assert.ok(!(await page.isVisible("#follow")));

  const split = await fromPacket("reassembly.pcap", 4);
  assert.deepEqual([4, 5, 7, 18, 19, 21].map((n) => split[n - 1][4]), ["38", "24", "41", "55", "51", "381"]);
  for (const n of [7, 21]) assert.match(split[n - 1][5], /HTTP request/);
  phase("reassembly close dialog");
  await closeDialog(page);

  const fin = await fromPacket("teardown.pcap", 15);
  assert.deepEqual(fin.map((r) => Number(r[0])), Array.from({ length: 12 }, (_, i) => i + 11));
  assert.deepEqual(fin.filter((r) => r[3].includes("FIN")).map((r) => [r[0], r[2]]),
    [["15", "0 ⟶ 1"], ["21", "0 ⟵ 1"]]);
  phase("teardown close and clear filter");
  await closeDialog(page);
  await page.fill("#filter", "");
  await page.press("#filter", "Escape");
  await page.waitForFunction(() => !document.querySelector("#displayed").textContent.startsWith("1 of"));
  phase("teardown reset inspect and dialog");
  await inspect(page, 29);
  await page.click("#follow-stream");
  const reset = await sequenceRows(page);
  assert.deepEqual(reset.map((r) => Number(r[0])), [23, 24, 25, 26, 27, 28, 29, 30, 31]);
  assert.deepEqual(reset.filter((r) => r[3].includes("RST")).map((r) => r[0]), ["29", "31"]);
  phase("reset close and clear filter");
  await closeDialog(page);
  await page.fill("#filter", "");
  await page.press("#filter", "Escape");
}

/** Two rows on the same ports: different numbered streams, and a timer split within one stream. */
async function checkSamePorts(page) {
  for (const [capture, port, sameStream] of [
    ["conn_timers.pcap", 40001, true],
    ["conn_tcp_history.pcap", 40011, false],
  ]) {
    const file = join(root, "crates/oxiwatch/tests/data", capture);
    await open(page, file);
    await page.fill("#filter", "");
    await page.press("#filter", "Escape");
    await page.click("#tab-connections");
    await page.waitForFunction(() => (document.getElementById("stats-body").dataset.key ?? "").startsWith("conn|"), null, { timeout: 60000 });
    // Change the sort order: a target must stay with the row it belongs to.
    await page.click("#stats-table thead th:nth-child(7) button");
    const rows = await page.$$eval("#stats-table tbody tr", (trs) => trs.map((r) => r.dataset.filter));
    const targets = rows.filter((f) => f.includes(`tcp.port == ${port} &&`) || f.endsWith(`tcp.port == ${port}`));
    assert.equal(targets.length, 2, capture);
    const scopes = targets.map((selector) => connectionScope(file, selector));
    assert.equal(scopes[0].stream === scopes[1].stream, sameStream, capture);
    for (const [i, selector] of targets.entries()) {
      const scope = scopes[i];
      const row = page.locator("#stats-table tbody tr").nth(rows.indexOf(selector));
      const button = row.locator(".follow-row");
      assert.equal(await button.getAttribute("aria-label"), scope.title);
      await button.click();
      assert.equal(await page.textContent("#follow-title"), scope.title);
      assert.equal(await page.textContent("#follow-filter"), "Filter on this connection");
      if (sameStream) {
        const text = await shown(page, "ascii");
        if (selector.includes("1..8")) {
          assert.ok(text.includes("\n10\naaaaaaaaaa\n"), text);
          assert.ok(!text.includes("later"), text);
        } else {
          assert.match(selector, /frame\.number == 9$/);
          assert.ok(text.includes("\n5\nlater\n"), text);
          assert.ok(!text.includes("aaaaaaaaaa"), text);
        }
        assert.equal(await downloaded(page), text);
        const segments = await sequenceRows(page);
        const first = selector.includes("1..8");
        assert.deepEqual(segments.map((r) => Number(r[0])), first ? [1, 2, 3, 4, 5, 6, 7, 8] : [9]);
        assert.equal((await page.textContent("#follow-sequence caption")).includes("midstream"), !first);
        await page.click("#follow-toggle");
        assert.equal(await shown(page, "ascii"), text);
      } else {
        await compareModes(page, file, "tcp", scope.stream, `${capture} reused ports`, scope.suffix);
      }
      if (i === 1) {
        await page.click("#follow-filter");
        const filter = `tcp.stream == ${scope.stream}${scope.suffix}`;
        assert.equal(await page.inputValue("#filter"), filter);
        const n = count(file, filter);
        assert.equal(n, count(file, selector), "only packets of the selected connection");
        await page.waitForFunction((w) => document.querySelector("#displayed").textContent.startsWith(`${w} of`), n, { timeout: 30000 });
      } else {
        await closeDialog(page);
      }
    }
    await page.fill("#filter", "");
    await page.press("#filter", "Escape");
    console.log(`[${browserName}] ${capture}: both connection rows follow their own frame range`);
  }
}

/** A filter hiding the new SYN can create a row that is not a single TCP stream. */
async function checkFilteredConnections(page) {
  const file = join(root, "crates/oxiwatch/tests/data/conn_tcp_history.pcap");
  await open(page, file);
  const show = async (filter) => {
    await page.fill("#filter", filter);
    await page.press("#filter", "Escape");
    await page.click("#tab-connections");
    await page.waitForFunction((f) => document.getElementById("stats-body").dataset.key === `conn|${f}`, filter, { timeout: 60000 });
    assert.equal(await page.locator("#stats-table tbody tr").count(), 1);
    return page.locator("#stats-table tbody tr");
  };
  const ambiguous = await show("frame.number == 197 || frame.number == 201");
  const unavailable = ambiguous.locator(".follow-row");
  assert.ok(await unavailable.isDisabled(), "a filtered row crossing streams must not follow the first stream");
  assert.match(await unavailable.getAttribute("aria-label"), /multiple or unidentified TCP streams/);
  // Row packet navigation is still available.
  const selector = await ambiguous.getAttribute("data-filter");
  await ambiguous.click();
  assert.equal(await page.inputValue("#filter"), selector);
  assert.ok(!(await page.isVisible("#follow")), "row navigation is not a misleading Follow dialog");

  const single = await show("frame.number == 201");
  const scope = connectionScope(file, await single.getAttribute("data-filter"));
  const available = single.locator(".follow-row");
  assert.ok(await available.isEnabled(), "a row in only one stream remains followable");
  assert.equal(await available.getAttribute("aria-label"), scope.title);
  await available.click();
  await shown(page, "ascii");
  await page.click("#follow-filter");
  const filter = `tcp.stream == ${scope.stream}${scope.suffix}`;
  assert.equal(await page.inputValue("#filter"), filter);
  assert.equal(count(file, filter), 1);
  await page.waitForFunction(() => document.querySelector("#displayed").textContent.startsWith("1 of"), null, { timeout: 30000 });
  await page.fill("#filter", "");
  await page.press("#filter", "Escape");
  console.log(`[${browserName}] filtered connection across two TCP streams is unavailable; a single-stream row still follows`);
}

// Interleave two different TCP handshakes, then repeat each final ACK. Both
// examples start with three 54-byte Ethernet frames in little-endian pcap.
function interleavedStreams(count) {
  const streams = ["retransmission", "teardown"].map(name =>
    readFileSync(join(root, "web/examples", name + ".pcap")));
  const size = 16 + 54;
  const buffer = Buffer.alloc(24 + 2 * count * size);
  streams[0].copy(buffer, 0, 0, 24);
  for (const [stream, source] of streams.entries()) {
    assert.deepEqual(source.subarray(0, 24), buffer.subarray(0, 24));
    for (let i = 0; i < 3; i++) assert.equal(source.readUInt32LE(24 + i * size + 8), 54);
    for (let i = 0; i < count; i++) {
      const start = 24 + Math.min(i, 2) * size;
      const index = 2 * i + stream;
      const offset = 24 + index * size;
      source.copy(buffer, offset, start, start + size);
      buffer.writeUInt32LE(index, offset + 4); // one microsecond between packets
    }
  }
  return { name: "interleaved.pcap", mimeType: "application/octet-stream", buffer };
}

async function checkLongSequence(browser) {
  for (const count of [256, 8192]) {
    const page = await browser.newPage({ offline: true });
    try {
      await page.goto(pathToFileURL(join(root, "web/pkg/oxishark.html")).href);
      await open(page, interleavedStreams(count));
      // Follow the last packet of the second stream, even outside the rendered prefix.
      await inspect(page, 2 * count);
      const start = performance.now();
      await page.click("#follow-stream");
      const rows = await sequenceRows(page);
      const elapsed = Math.round(performance.now() - start);
      const caption = await page.textContent("#follow-sequence caption");
      assert.ok(caption.includes(`Showing 256 of ${count} TCP segments`));
      assert.equal(caption.includes("View truncated."), count > 256);
      assert.deepEqual(rows.map(row => Number(row[0])), Array.from({ length: 256 }, (_, i) => 2 * i + 2));
      assert.equal(rows[255][1], "0.000510000");
      await page.locator("#follow-sequence button").first().press("End");
      assert.equal(await page.evaluate(() => document.activeElement.textContent), "512");
      await page.keyboard.press("Enter");
      assert.equal(await page.inputValue("#filter"), "frame.number == 512");
      await page.waitForFunction(() => document.querySelector("#rows .r .c")?.textContent === "512");
      console.log(`[${browserName}] ${count} segments: Follow to sequence rows in ${elapsed} ms`);
    } finally {
      await page.close();
    }
  }
}

async function checkOfflineSequence(browser) {
  const page = await browser.newPage({ viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true, offline: true });
  const requests = [];
  page.on("request", r => { if (/^https?:/.test(r.url())) requests.push(r.url()); });
  page.on("pageerror", (e) => fail("page error", String(e)));
  try {
    await page.goto(pathToFileURL(join(root, "web/pkg/oxishark.html")).href);
    await open(page, join(root, "web/examples/retransmission.pcap"));
    await inspect(page, 14);
    await page.tap("#follow-stream");
    await page.tap("#follow-toggle");
    const link = page.getByRole("button", { name: "Filter to frame 19", exact: true });
    await link.waitFor();
    // Scroll both axes before testing visibility. Playwright's tap can auto-scroll.
    await link.evaluate(button => {
      button.scrollIntoView({ block: "center" });
      const box = document.getElementById("follow-sequence");
      box.scrollLeft = box.scrollWidth;
    });
    const visible = await link.evaluate(button => {
      const rect = button.getBoundingClientRect();
      const box = document.getElementById("follow-sequence");
      const bounds = box.getBoundingClientRect();
      const header = box.querySelector("th").getBoundingClientRect();
      const analysis = button.closest("tr").lastElementChild;
      return box.scrollLeft > 0 && rect.left >= bounds.left && rect.top >= header.bottom &&
        rect.bottom <= bounds.bottom && analysis.getBoundingClientRect().right <= bounds.right + 1 &&
        /retransmission/i.test(analysis.textContent) &&
        document.elementFromPoint(rect.x + rect.width / 2, rect.y + rect.height / 2) === button;
    });
    assert.ok(visible, "frame 19 remains tappable beside its retransmission hint");
    await link.tap();
    assert.equal(await page.inputValue("#filter"), "frame.number == 19");
    assert.ok(!(await page.isVisible("#follow")));
    assert.deepEqual(requests, []);
  } finally {
    await page.close();
  }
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
  let phase = "startup";
  const tracePhase = label => { phase = label; };
  await installStatsFailureTrace(page, `follow ${browserName} ${browser.version()} served`, () => phase);
  await page.goto(base);
  tracePhase("initial inspector");
  await checkInspector(page, tracePhase);
  tracePhase("sequence");
  await checkSequence(page, tracePhase);
  tracePhase("connection and conversation rows");
  await checkRows(page);
  tracePhase("same-port connections");
  await checkSamePorts(page);
  tracePhase("filtered connections");
  await checkFilteredConnections(page);
  await page.close();
  await checkPhone(browser);
  await checkOfflineSequence(browser);
  await checkLongSequence(browser);
} finally {
  await browser.close();
  server.close();
}
process.exit(failed ? 1 : 0);
