// HTTP objects dialog of the page (issue #704) against the CLI: for each capture every object the
// dialog lists must be a file that `oxishark -r <capture> --export-objects http,<dir>` writes, in the
// same order and with the same name, size and bytes ("Save" downloads it), and "Save all as ZIP"
// must give a ZIP whose entries are exactly those files (names, bytes and CRC-32 checked by Python's
// zipfile). A click on a frame number shows that frame in the packet list. On a 390 px phone screen
// the dialog opens from the Export menu behind "More", fits the screen while its table scrolls in
// its own container, and its buttons work.
// Usage: node tools/wasm/objects.mjs [chromium|webkit] [file.pcap ...]
// Needs `playwright` with the browser, target/release/oxishark and python3.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { clickDownload } from "./download.mjs";
import { serve } from "./serve.mjs";

const root = resolve(fileURLToPath(import.meta.url), "../../..");
const playwright = createRequire(import.meta.url)("playwright");
const [browserName = "chromium", ...given] = process.argv.slice(2);
// The HTTP examples, one without HTTP, and the CLI's capture of edge cases (names, codings, losses).
const files = given.length ? given.map((f) => resolve(f)) : [
  ...["small", "varied", "httppipe", "reassembly", "arp"].map((f) => `web/examples/${f}.pcap`),
  "crates/oxishark-cli/tests/data/http_objects.pcap",
].map((f) => join(root, f));
const oxishark = join(root, "target/release/oxishark");

/** The files the CLI writes: name (as the page shows it, U+FFFD for bytes that are not UTF-8) ->
 * {raw: the name's bytes, bytes}. (File times do not keep its order, so the order is checked
 * through the numbering of repeated names.) */
function cliObjects(file) {
  const top = mkdtempSync(join(tmpdir(), "oxishark-objects-"));
  const dir = join(top, "out");
  execFileSync(oxishark, ["-r", file, "-q", "--export-objects", `http,${dir}`], { stdio: "ignore" });
  const out = new Map();
  for (const raw of readdirSync(dir, { encoding: "buffer" })) {
    const path = Buffer.concat([Buffer.from(`${dir}/`), raw]);
    out.set(raw.toString("utf8"), { raw, bytes: readFileSync(path) });
  }
  rmSync(top, { recursive: true, force: true });
  return out;
}

/** The entries of a ZIP file as Python's zipfile reads them (it checks every CRC-32):
 * [[name bytes, method, data]], the name as stored (UTF-8 with flag bit 11, else as given). */
function unzip(path) {
  const script = "import base64, json, sys, zipfile\n" +
    "z = zipfile.ZipFile(sys.argv[1])\n" +
    "assert z.testzip() is None\n" +
    "raw = lambda i: i.filename.encode('utf-8' if i.flag_bits & 0x800 else 'cp437')\n" +
    "b64 = lambda b: base64.b64encode(b).decode()\n" +
    "print(json.dumps([[b64(raw(i)), i.compress_type, b64(z.read(i))] for i in z.infolist()]))\n";
  const entries = JSON.parse(execFileSync("python3", ["-I", "-c", script, path], { encoding: "utf8", maxBuffer: 1 << 28 }));
  return entries.map(([name, method, data]) => [Buffer.from(name, "base64"), method, Buffer.from(data, "base64")]);
}

async function open(page, file) {
  if (await page.isVisible("#tab-packets")) await page.click("#tab-packets");
  await page.setInputFiles("#file", file);
  await page.waitForFunction(() => /frames (parsed|restored)|error/.test(document.getElementById("status").textContent), null, { timeout: 60000 });
  await page.waitForFunction(() => !document.getElementById("objects-open").disabled, null, { timeout: 10000 });
}

/** Opens the dialog from the Export menu and waits for its list. */
async function showObjects(page, phone = false) {
  const tap = (sel) => (phone ? page.tap(sel) : page.click(sel));
  if (!(await page.isVisible("#downloads > summary"))) await tap("#tools-toggle");
  if (!(await page.isVisible("#objects-open"))) await tap("#downloads > summary");
  await tap("#objects-open");
  await page.waitForFunction(() => {
    const s = document.getElementById("objects-status").textContent;
    return /objects, .* bytes|No HTTP objects|err/.test(s) || document.getElementById("objects-status").className === "err";
  }, null, { timeout: 60000 });
  assert.notEqual(await page.getAttribute("#objects-status", "class"), "err", await page.textContent("#objects-status"));
  return page.$$eval("#objects-table tbody tr", (rows) => rows.map((r) => ({
    name: r.dataset.name, size: Number(r.dataset.size), cells: [...r.children].slice(0, 5).map((c) => c.textContent),
  })));
}

/** The numbering of the CLI: `x(2).y` comes after `x(1).y`, which comes after `x.y`. */
function counter(name) {
  const m = /\((\d+)\)(\.[^.]*)?$/.exec(name);
  return m ? [name.slice(0, m.index) + (m[2] ?? ""), Number(m[1])] : [name, 0];
}

async function checkFile(page, file) {
  const name = file.split("/").pop();
  await open(page, file);
  const want = cliObjects(file);
  const rows = await showObjects(page);
  assert.equal(rows.length, want.size, `${name}: objects listed by the page vs files of the CLI`);
  const seen = new Map();
  const example = file.startsWith(join(root, "web/examples"));
  let renamed = 0;
  for (const [i, row] of rows.entries()) {
    const cli = want.get(row.name);
    assert.ok(cli, `${name}: object ${i} "${row.name}" is not a file of the CLI`);
    assert.equal(row.size, cli.bytes.length, `${name}: size of ${row.name}`);
    assert.equal(row.cells[4], row.name, `${name}: file name cell of ${row.name}`);
    assert.equal(row.cells[3], cli.bytes.length.toLocaleString("en-US"), `${name}: size cell of ${row.name}`);
    assert.match(row.cells[0], /^\d+$/, `${name}: frame cell of ${row.name}`);
    // Repeated names are numbered in the order the objects come, as the CLI numbers them (on the
    // examples; the exact order is checked against the core in crates/oxishark-wasm's tests).
    const [stem, n] = counter(row.name);
    if (example) assert.ok((seen.get(stem) ?? -1) < n, `${name}: ${row.name} listed before an earlier number`);
    seen.set(stem, n);
    const download = await clickDownload(page, `#objects-table tbody tr:nth-child(${i + 1}) button[aria-label^="Save"]`, 30000);
    const got = readFileSync(await download.path());
    assert.ok(got.equals(cli.bytes), `${name}: bytes of the downloaded ${row.name}`);
    // The browser may change a name it saves (a leading dot, a name cut inside a UTF-8 sequence,
    // which has no exact string form); the ZIP keeps every name. The examples have plain names.
    const suggested = download.suggestedFilename();
    if (suggested !== row.name || !Buffer.from(row.name).equals(cli.raw)) {
      assert.ok(!example, `${name}: the browser saves ${row.name} as ${suggested}`);
      renamed += 1;
    }
  }
  if (rows.length > 0) {
    const download = await clickDownload(page, "#objects-zip", 60000);
    assert.equal(download.suggestedFilename(), "http-objects.zip");
    const entries = unzip(await download.path());
    assert.equal(entries.length, rows.length, `${name}: ZIP entries`);
    for (const [k, [entry, method, data]] of entries.entries()) {
      const cli = want.get(rows[k].name);
      assert.ok(entry.equals(cli.raw), `${name}: ZIP entry ${k} is named ${entry.toString("utf8")}, not ${rows[k].name}`);
      assert.equal(method, 0, `${name}: ${rows[k].name} is stored`);
      assert.ok(data.equals(cli.bytes), `${name}: bytes of ${rows[k].name} in the ZIP`);
    }
    await page.waitForFunction(() => /^Saved \d+ objects as http-objects\.zip/.test(document.getElementById("objects-status").textContent), null, { timeout: 10000 });
  } else {
    assert.ok(await page.isDisabled("#objects-zip"), `${name}: Save all is enabled with no objects`);
  }
  const zipped = (rows.length ? `, ZIP of ${rows.length} entries` : "") + (renamed ? `; the browser renamed ${renamed} single downloads` : "");
  console.log(`[${browserName}] ${name}: ${rows.length} objects match --export-objects http (names, sizes, bytes${zipped})`);
  await page.click("#objects-close");
}

async function checkFrameClick(page, file) {
  await open(page, file);
  const rows = await showObjects(page);
  const row = rows.length - 1;
  const frame = rows[row].cells[0];
  await page.click(`#objects-table tbody tr:nth-child(${row + 1}) button.link`);
  await page.waitForFunction(() => !document.getElementById("objects").open, null, { timeout: 5000 });
  assert.equal(await page.inputValue("#filter"), `frame.number == ${frame}`);
  await page.waitForFunction(() => Number(document.getElementById("range").textContent.split(" of ")[1]) === 1, null, { timeout: 30000 });
  // The list is kept for the capture: opening the dialog again shows it without a new pass.
  await page.fill("#filter", "");
  const again = await showObjects(page);
  assert.deepEqual(again, rows, "the list after reopening the dialog");
  await page.click("#objects-close");
  console.log(`[${browserName}] frame click: shows frame ${frame}; the list stays for the capture`);
}

async function checkPhone(browser, file) {
  const page = await browser.newPage({ viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true, acceptDownloads: true });
  page.on("pageerror", (e) => fail("page error", String(e)));
  try {
    await page.goto(base);
    await open(page, file);
    const rows = await showObjects(page, true);
    assert.ok(rows.length > 0, "phone: objects listed");
    const m = await page.evaluate(() => {
      const doc = document.documentElement;
      const dialog = document.getElementById("objects").getBoundingClientRect();
      const scroll = document.querySelector("#objects .scroll");
      const right = (id) => document.getElementById(id).getBoundingClientRect().right;
      return {
        width: doc.clientWidth, content: doc.scrollWidth, left: dialog.left, right: dialog.right,
        scroll: scroll.scrollWidth > scroll.clientWidth, zip: right("objects-zip"), close: right("objects-close"),
      };
    });
    assert.equal(m.content, m.width, "phone: the page scrolls sideways");
    assert.ok(m.left >= 0 && m.right <= m.width, `phone: the dialog (${m.left}-${m.right}) is wider than the screen (${m.width})`);
    assert.ok(m.scroll, "phone: the table should scroll inside its own container");
    assert.ok(m.zip <= m.width && m.close <= m.width, "phone: a dialog button is off screen");
    const [download] = await Promise.all([page.waitForEvent("download", { timeout: 30000 }), page.tap("#objects-zip")]);
    assert.equal(download.suggestedFilename(), "http-objects.zip");
    assert.equal(unzip(await download.path()).length, rows.length, "phone: ZIP entries");
    await page.tap("#objects-close");
    assert.equal(await page.evaluate(() => document.getElementById("objects").open), false, "phone: Close");
    console.log(`[${browserName}] phone: 390 px fits, the table scrolls in its container, Save all and Close work`);
  } finally {
    await page.close();
  }
}

let failed = false;
const fail = (msg, extra) => { failed = true; console.log(`FAIL ${msg}`, extra ?? ""); };
assert.ok(statSync(oxishark).isFile(), "build target/release/oxishark first");
const server = await serve(0);
const base = `http://127.0.0.1:${server.address().port}/`;
const browser = await playwright[browserName].launch();
try {
  const page = await browser.newPage({ viewport: { width: 1280, height: 800 }, acceptDownloads: true });
  page.on("pageerror", (e) => fail("page error", String(e)));
  await page.goto(base);
  for (const f of files) await checkFile(page, f);
  await checkFrameClick(page, join(root, "web/examples/httppipe.pcap"));
  await page.close();
  await checkPhone(browser, join(root, "web/examples/varied.pcap"));
} finally {
  await browser.close();
  server.close();
}
process.exit(failed ? 1 : 0);
