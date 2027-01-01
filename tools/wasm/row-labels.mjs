// Checks of the Protocol and Info columns of Summary, shared by the Chromium and WebKit runs:
//  - SSDP datagrams (HTTP over UDP) say SSDP, and the HTTP chip does not count them (#1243);
//  - mDNS and LLMNR messages (DNS fields) have their own names and stay in the DNS chip (#1249);
//  - a DNS answer with an error says which one, in the words of the CLI's Info column (#1244).
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { pcap, udp } from "./alert-fixtures.mjs";
import { chipFiltersMatchColors } from "./legend.mjs";

const cli = join(resolve(fileURLToPath(import.meta.url), "../../.."), "target/release/oxishark");
const [PROTOCOL, INFO] = [4, 6];
const CLIENT = "192.0.2.1", SERVER = "192.0.2.53";

/** A DNS message with the 16-bit `flags`, with or without its question (A www.example.com). */
function dns(flags, asked = true) {
  const name = ["www", "example", "com"].flatMap((l) => [l.length, ...Buffer.from(l)]);
  return [0x1a, 0x11, flags >> 8, flags & 0xff, 0, asked ? 1 : 0, 0, 0, 0, 0, 0, 0, ...(asked ? [...name, 0, 0, 1, 0, 1] : [])];
}

/** Source and destination port of a query, and the name that its row has: the lower known port wins. */
const NAMED = [[5353, 5353, "MDNS"], [40000, 5353, "MDNS"], [5355, 40000, "LLMNR"], [40000, 5355, "LLMNR"],
  [5355, 5353, "MDNS"], [5353, 53, "DNS"], [53, 5355, "DNS"]];

/** Frames 1 and 2: SSDP. Frame 3: a query. Frames 4 to 19: answers with codes 0 to 15. Frame 20: no question.
 *  From frame 21: NAMED. */
const FRAMES = [
  udp(CLIENT, 50000, "239.255.255.250", 1900,
    Buffer.from('M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: "ssdp:discover"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n')),
  udp("192.0.2.9", 1900, CLIENT, 50000, Buffer.from("HTTP/1.1 200 OK\r\nST: upnp:rootdevice\r\nUSN: uuid:1\r\n\r\n")),
  udp(CLIENT, 40000, SERVER, 53, dns(0x0100)),
  ...Array.from({ length: 16 }, (_, code) => udp(SERVER, 53, CLIENT, 40000, dns(0x8180 | code))),
  udp(SERVER, 53, CLIENT, 40000, dns(0x8185, false)),
  ...NAMED.map(([from, to]) => udp(CLIENT, from, SERVER, to, dns(0x0100))),
];
const NAMES = NAMED.map(([, , name]) => name);
const DNS_ROWS = FRAMES.length - 2;

/** The Protocol column of the CLI's packet list by frame number. */
const cliProtocols = (file) => new Map(execFileSync(cli, ["-n", "-r", file, "-T", "tabs"], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] })
  .split("\n").filter(Boolean).map((line) => line.split("\t")).map((c) => [c[0].trim(), c[5].trim()]));

/** The error of every DNS answer of `file` by frame number, from the CLI's packet list ("" if it has none). */
function cliErrors(file) {
  const out = new Map();
  for (const line of execFileSync(cli, ["-n", "-r", file], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).split("\n")) {
    const answer = /^\s*(\d+) .* Standard query response 0x[0-9a-f]{4}(.*)$/.exec(line);
    if (answer) out.set(answer[1], /^ ?([A-Z][A-Za-z]+(?:[ -][A-Za-z]+)+(?: \(\d+\))?|Refused)?(?= [A-Z]+ |  ?\[|$)/.exec(answer[2])?.[1] ?? "");
  }
  return out;
}

/** The cells of the first `count` rows by frame number, once they are all drawn. */
async function rows(page, count) {
  await page.waitForFunction((n) => {
    const drawn = [...document.querySelectorAll("#grid.summary #rows .r")];
    return drawn.length >= n && drawn.slice(0, n).every((r) => r.children[0]?.textContent);
  }, count, { timeout: 30000 });
  const all = await page.$$eval("#rows .r", (rs) => rs.map((r) => ({
    cells: [...r.children].map((c) => c.textContent), protocol: r.dataset.protocol, classes: [...r.classList],
    visible: [...r.children].map((c) => c.getClientRects().length > 0),
  })));
  return new Map(all.slice(0, count).map((r) => [r.cells[0], r]));
}

const chipCount = async (page, name) => {
  await page.waitForFunction((n) => document.querySelector(`#legend [data-chip="${n}"]`)?.dataset.count, name);
  return page.$eval(`#legend [data-chip="${name}"]`, (b) => Number(b.dataset.count));
};

function checkErrors(drawn, errors, tag) {
  for (const [frame, error] of errors) {
    const info = drawn.get(frame).cells[INFO];
    assert.ok(error ? info.startsWith(error) : info.startsWith("Response "), `[${tag}] frame ${frame}: "${info}", the CLI says "${error}"`);
  }
}

export async function checkRowLabels(browser, base, root) {
  const dir = mkdtempSync(join(tmpdir(), "oxishark-labels-"));
  const file = join(dir, "labels.pcap");
  writeFileSync(file, pcap(FRAMES));
  const sample = cliErrors(join(root, "web/examples/nxdomain.pcap"));
  const errors = cliErrors(file);
  assert.deepEqual([...sample], [["2", ""], ["4", "No such name"], ["6", ""], ["8", "No such name"], ["10", "Server failure"],
    ["12", "Refused"], ["14", ""], ["16", "No such name"]]);
  assert.equal(errors.size, 17);
  assert.equal(new Set(errors.values()).size, 16, "11 named codes, no error, 4 unknown errors with their number");
  try {
    const counts = chipFiltersMatchColors(file);
    assert.deepEqual([counts.HTTP, counts.UDP, counts.DNS], [0, 2, DNS_ROWS]);
    const protocols = cliProtocols(file);
    assert.deepEqual([...protocols.values()].slice(20), NAMES);
    for (const viewport of [{ width: 1280, height: 900 }, { width: 390, height: 1700 }]) {
      const page = await browser.newPage({ viewport });
      const tag = `labels ${viewport.width}`;
      const thrown = [];
      page.on("pageerror", (e) => thrown.push(String(e)));
      try {
        await page.goto(base);
        await page.setInputFiles("#file", file);
        const drawn = await rows(page, FRAMES.length);
        for (const [frame, info] of [["1", "M-SEARCH *"], ["2", "HTTP 200"]]) {
          const row = drawn.get(frame);
          assert.deepEqual([row.cells[PROTOCOL], row.cells[INFO]], ["SSDP", info], `[${tag}] frame ${frame}`);
          assert.equal(row.protocol, "UDP");
          assert.ok(row.classes.includes("UDP") && !row.classes.includes("HTTP"), `[${tag}] frame ${frame}: ${row.classes}`);
        }
        assert.deepEqual([await chipCount(page, "HTTP"), await chipCount(page, "UDP"), await chipCount(page, "DNS")], [0, 2, DNS_ROWS]);
        for (const [frame, row] of drawn) assert.equal(row.cells[PROTOCOL], protocols.get(frame), `[${tag}] frame ${frame}: protocol`);
        assert.equal(drawn.get("3").cells[INFO], "A www.example.com");
        assert.equal(drawn.get("7").cells[INFO], "No such name · A www.example.com");
        assert.equal(drawn.get("19").cells[INFO], "Unknown error (15) · A www.example.com");
        assert.equal(drawn.get("20").cells[INFO], "Refused");
        checkErrors(drawn, errors, tag);
        for (const [frame, row] of drawn) assert.ok(row.visible[PROTOCOL] && row.visible[INFO], `[${tag}] frame ${frame} hides a label`);
        await page.click("#close");
        await page.click('[data-example="nxdomain.pcap"]');
        await page.waitForFunction(() => document.querySelector("#capture-name").textContent === "nxdomain.pcap");
        checkErrors(await rows(page, 16), sample, `${tag} nxdomain`);
        assert.deepEqual(thrown, []);
      } finally {
        await page.close();
      }
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
  console.log("[labels] SSDP, mDNS and LLMNR rows and chips, and every DNS response code as the CLI, on desktop and phone");
}
