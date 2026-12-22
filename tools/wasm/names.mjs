// The "Resolve names" View setting (#705) against the CLI: with the default setting the Source and
// Destination columns show the MAC names `oxishark -T fields -e eth.src_resolved` prints (tshark's
// default), "Port names" puts the IANA names of `oxishark -N t` into Info, "DNS names" names the
// addresses the capture's own DNS answers name (`oxishark -N nd`), the choice survives a reload
// (local storage), and on a 390 px phone screen the setting fits.
// Usage: node tools/wasm/names.mjs [chromium|webkit]
// Needs `playwright` with the browser, a built page (tools/wasm/build.sh) and target/release/oxishark.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { serve } from "./serve.mjs";

const root = resolve(fileURLToPath(import.meta.url), "../../..");
const playwright = createRequire(import.meta.url)("playwright");
const [browserName = "chromium"] = process.argv.slice(2);
const oxishark = join(root, "target/release/oxishark");
const fields = (file, args) => execFileSync(oxishark, ["-r", file, ...args], { encoding: "utf8" })
  .split("\n").filter(Boolean).map((l) => l.split("\t"));

/** A pcap: a DNS answer naming 10.0.0.1 router.test, then datagrams from and to that address. */
function dnsCapture() {
  const mac = (s) => s.split(":").map((h) => parseInt(h, 16));
  const ip = (s) => s.split(".").map(Number);
  const u16 = (n) => [n >> 8, n & 255];
  const frame = (src, dst, sport, dport, payload) => {
    const udp = [...u16(sport), ...u16(dport), ...u16(8 + payload.length), 0, 0, ...payload];
    const ipv4 = [0x45, 0, ...u16(20 + udp.length), 0, 0, 0, 0, 64, 17, 0, 0, ...ip(src), ...ip(dst)];
    return [...mac("ff:ff:ff:ff:ff:ff"), ...mac("00:50:56:ab:cd:ef"), 8, 0, ...ipv4, ...udp];
  };
  const name = [6, ..."router".split("").map((c) => c.charCodeAt(0)), 4, ..."test".split("").map((c) => c.charCodeAt(0)), 0];
  const answer = [0, 1, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, ...name, 0, 1, 0, 1, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, ...ip("10.0.0.1")];
  const frames = [
    frame("10.0.0.1", "10.0.0.5", 53, 40000, answer),
    frame("10.0.0.1", "10.0.0.5", 40001, 53, [1, 2, 3, 4]),
    frame("10.0.0.5", "10.0.0.1", 53, 40001, [5, 6, 7, 8]),
  ];
  const le32 = (n) => [n & 255, (n >> 8) & 255, (n >> 16) & 255, n >>> 24];
  const out = [0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, ...le32(0), ...le32(0), ...le32(65535), ...le32(1)];
  frames.forEach((f, i) => out.push(...le32(i), ...le32(0), ...le32(f.length), ...le32(f.length), ...f));
  const file = join(mkdtempSync(join(tmpdir(), "names-")), "dns-names.pcap");
  writeFileSync(file, Uint8Array.from(out));
  return file;
}

async function open(page, file) {
  if (await page.isVisible("#tab-packets")) await page.click("#tab-packets");
  await page.setInputFiles("#file", file);
  await page.waitForFunction(() => /frames (parsed|restored)|error/.test(document.getElementById("status").textContent), null, { timeout: 60000 });
}

/** The cells of the rows drawn, once `ok(rows)` holds. */
async function rows(page, ok, what) {
  const read = () => page.$$eval("#rows .r", (rs) => rs.map((r) => [...r.children].map((c) => c.textContent)));
  for (let i = 0; i < 100; i++) {
    const got = await read();
    if (got.length && got.every((r) => r[0] !== "") && ok(got)) return got;
    await page.waitForTimeout(100);
  }
  const got = await read();
  assert.fail(`${what}: ${JSON.stringify(got.slice(0, 4))}`);
}

async function setting(page, kind, on) {
  if (!(await page.isVisible(`#names-${kind}`))) {
    if (!(await page.$eval("#view", (d) => d.open))) await page.click("#view > summary");
    if (!(await page.$eval("#names", (d) => d.open))) await page.click("#names > summary");
  }
  if ((await page.isChecked(`#names-${kind}`)) !== on) await page.click(`#names-${kind}`);
}

const label = (text) => {
  // `name (port)` from a CLI label, or the bare port when it has no name.
  const [, name, port] = /^(.*) \((\d+)\)$/.exec(text);
  return name === port ? port : `${name} (${port})`;
};

async function check(page, file) {
  const short = file.split("/").pop();
  await open(page, file);
  const want = fields(file, ["-T", "fields", "-E", "aggregator=|", "-e", "ip.src", "-e", "ipv6.src", "-e", "eth.src_resolved", "-e", "eth.src",
    "-e", "ip.dst", "-e", "ipv6.dst", "-e", "eth.dst_resolved", "-e", "eth.dst"]);
  const named = (r) => [r[0] || r[1] || r[2], r[4] || r[5] || r[6]];
  const numeric = (r) => [r[0] || r[1] || r[3], r[4] || r[5] || r[7]];
  const match = (pick) => (got) => got.every((r) => {
    const w = want[Number(r[0]) - 1];
    return w && r[2] === pick(w)[0] && r[3] === pick(w)[1];
  });
  await setting(page, "mac", true);
  const first = await rows(page, match(named), `${short}: MAC names as -e eth.src_resolved`);
  await setting(page, "mac", false);
  await rows(page, match(numeric), `${short}: numeric addresses with MAC names off`);
  await setting(page, "mac", true);
  console.log(`[${browserName}] ${short}: ${first.length} rows, Source and Destination as eth.*_resolved`);
}

async function checkPorts(page) {
  const file = join(root, "corpus/synthetic/link_fields.pcap");
  await open(page, file);
  const want = fields(file, ["-N", "t", "-T", "fields", "-e", "frame.number", "-e", "udp"]).map(([, l]) => {
    const m = /^User Datagram Protocol, Src Port: (.*), Dst Port: (.*)$/.exec(l ?? "");
    return m && `${label(m[1])} → ${label(m[2])}`;
  });
  const udp = (got) => got.filter((r) => r[4] === "UDP");
  await setting(page, "ports", true);
  const got = await rows(page, (g) => udp(g).length > 0 && udp(g).every((r) => r[6] === want[Number(r[0]) - 1]),
    "port names in Info");
  await setting(page, "ports", false);
  await rows(page, (g) => udp(g).every((r) => /^\d+ → \d+$/.test(r[6])), "numeric ports with port names off");
  console.log(`[${browserName}] port names in Info equal oxishark -N t (${udp(got)[0][6]})`);
}

async function checkDns(page) {
  const file = dnsCapture();
  const cli = fields(file, ["-N", "nd", "-T", "fields", "-e", "ip.src_host", "-e", "ip.dst_host"]);
  assert.deepEqual(cli.slice(1), [["router.test", "10.0.0.5"], ["10.0.0.5", "router.test"]], "CLI -N nd");
  await open(page, file);
  await setting(page, "dns", true);
  // The page learns every answer first, so the answer itself is named too (the CLI names later packets).
  await rows(page, (got) => got[1]?.[2] === "router.test" && got[2]?.[3] === "router.test" && got[0][2] === "router.test",
    "DNS names from the capture");
  await setting(page, "dns", false);
  await rows(page, (got) => got[1]?.[2] === "10.0.0.1", "numeric with DNS names off");
  console.log(`[${browserName}] DNS names from the capture's answers equal oxishark -N nd`);
}

async function checkSaved(page) {
  await setting(page, "ports", true);
  await setting(page, "mac", false);
  await page.reload();
  await open(page, join(root, "web/examples/arp.pcap"));
  await page.click("#view > summary");
  await page.click("#names > summary");
  assert.ok(await page.isChecked("#names-ports"), "port names are not kept");
  assert.ok(!(await page.isChecked("#names-mac")), "MAC names off is not kept");
  await setting(page, "ports", false);
  await setting(page, "mac", true);
  console.log(`[${browserName}] the setting is kept in local storage`);
}

async function checkPhone(browser) {
  const page = await browser.newPage({ viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true });
  page.on("pageerror", (e) => fail("page error", String(e)));
  try {
    await page.goto(base);
    await open(page, join(root, "web/examples/arp.pcap"));
    // On a phone the View button sits behind the More toggle of the filter tools.
    if (await page.isVisible("#tools-toggle") && !(await page.isVisible("#view > summary"))) await page.tap("#tools-toggle");
    await page.tap("#view > summary");
    await page.tap("#names > summary");
    const m = await page.evaluate(() => {
      const doc = document.documentElement;
      const boxes = [...document.querySelectorAll("#names .names-option")].map((l) => l.getBoundingClientRect());
      return { width: doc.clientWidth, content: doc.scrollWidth, right: Math.max(...boxes.map((b) => b.right)), height: Math.min(...boxes.map((b) => b.height)) };
    });
    assert.equal(m.content, m.width, "the page scrolls sideways");
    assert.ok(m.right <= m.width, "an option is off screen");
    assert.ok(m.height >= 44, `an option is a small touch target (${m.height}px)`);
    await page.tap("#names-ports");
    assert.ok(await page.isChecked("#names-ports"));
    await page.tap("#names-ports");
    console.log(`[${browserName}] phone: the setting fits 390 px with 44 px targets`);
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
  const page = await browser.newPage({ viewport: { width: 1280, height: 800 } });
  page.on("pageerror", (e) => fail("page error", String(e)));
  await page.goto(base);
  for (const f of ["web/examples/arp.pcap", "corpus/synthetic/link_fields.pcap", "corpus/synthetic/ipv6_neighbor_discovery.pcap"]) {
    await check(page, join(root, f));
  }
  await checkPorts(page);
  await checkDns(page);
  await checkSaved(page);
  await page.close();
  await checkPhone(browser);
} finally {
  await browser.close();
  server.close();
}
process.exit(failed ? 1 : 0);
