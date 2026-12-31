import { chromium, webkit } from "playwright";
import { createHash } from "node:crypto";
import { pathToFileURL } from "node:url";

// Chris Sanders, packets (README permits use with attribution). Keep inputs in memory only.
const source = "https://raw.githubusercontent.com/chrissanders/packets/0412fb1dc0aa671128f9da6689e0dbd4459c0b51/";
const cases = {
  arp_gratuitous: ["63b911fe92360af7374b546e5aef8f45a95becf48bb33c3fa588b22256dc4e9a", 1, [
    ["arp.opcode == 1", [1]],
    ["arp.isgratuitous", [1]],
    ["arp.opcode == 2", []],
  ]],
  arp_resolution: ["70ee2e68676ac0f8ef3a5771cc13110fad8d5c5f23af6d31d7febfb8605b2a77", 2, [
    ["arp.opcode == 1", [1]],
    ["arp.opcode == 2", [2]],
  ]],
  dns_reverse_lookup: ["f2122f4764fee2988d55a985a0fe928c7caceef1fb925c6c5a44fd327044aff2", 2, [
    ["dns.qry.type == 12", [1, 2]],
    ["dns.flags.response == 1 && dns.flags.rcode == 0 && dns.count.answers == 1", [2]],
    ["dns.flags.rcode == 3", []],
  ]],
  icmp_echo: ["132accec4fc83a373ab15e7bb525dd8fb1f7935a105710d43a0b53a9a018b385", 8, [
    ["icmp.type == 8", [1, 3, 5, 7]],
    ["icmp.type == 0", [2, 4, 6, 8]],
  ]],
  icmpv6_neighbor_solicitation: ["3ccb5d31c7000e44417189af5840c5c3644b1d6edfe2713e765b6b5483e481e7", 7, [
    ["icmpv6.type == 135", [1]],
    ["icmpv6.type == 136", [2]],
    ["icmpv6.type == 129", [3, 5, 7]],
    ["icmpv6.type == 128", [4, 6]],
  ]],
  tcp_retransmissions: ["bc433d4a5387a36239c03084da67211993aa8ad09b7ef9a2250d7368c666889d", 6, [
    ["tcp.len == 648", [1, 2, 3, 4, 5, 6]],
    ["tcp.analysis.retransmission", [2, 3, 4, 5, 6]],
    ["tcp.flags.reset == 1", []],
    ["tcp.analysis.fast_retransmission", []],
    ["tcp.analysis.spurious_retransmission", []],
  ]],
  nowebaccess2: ["9b06892032bcf9ac3ccaf1ac36f9463a5161584162c5adf18856b76291a6020e", 8, [
    ["tcp.flags.reset == 1", [4, 6, 8]],
    ["tcp.len == 0", [3, 4, 5, 6, 7, 8]],
    ["http.response.code", []],
  ]],
};

const inputs = new Map();
for (const [name, [digest]] of Object.entries(cases)) {
  const response = await fetch(source + name + ".pcapng", { redirect: "error", signal: AbortSignal.timeout(30000) });
  if (!response.ok) throw Error("sample acquisition failed");
  const bytes = Buffer.from(await response.arrayBuffer());
  if (createHash("sha256").update(bytes).digest("hex") !== digest) throw Error("sample hash mismatch");
  inputs.set(name, bytes);
}

async function table(page, total, filter, expected) {
  await page.waitForFunction(({ total, filter, expected }) => {
    const text = id => document.getElementById(id).textContent;
    if (!text("status").includes(total + " frames parsed") || document.querySelector("#status.err")) return false;
    if (document.querySelector("#filter").value !== filter) return false;
    const done = "done: " + total + " / " + total + " frames, " + expected.length + " found ";
    if (filter ? !text("progress").startsWith(done) : text("progress") !== "") return false;
    if (text("displayed") !== expected.length + " of " + total + " displayed") return false;
    const rows = [...document.querySelectorAll("#rows .r")];
    return rows.length === expected.length && rows.every((row, i) =>
      row.dataset.row === String(i) && row.firstChild.textContent === String(expected[i]));
  }, { total, filter, expected }, { timeout: 15000 });
}

for (const engine of [chromium, webkit]) {
  const browser = await engine.launch();
  let passed = 0, failed = 0, requests = 0, errors = 0, sockets = 0;
  try {
    for (const [name, [, total, questions]] of Object.entries(cases)) {
      for (const [filter, expected] of questions) {
        const context = await browser.newContext({
          offline: true, serviceWorkers: "block", viewport: { width: 1600, height: 1200 },
        });
        context.on("request", request => { if (/^https?:/i.test(request.url())) requests++; });
        await context.route(/^https?:/i, route => route.abort());
        try {
          const page = await context.newPage();
          page.on("pageerror", () => errors++);
          page.on("websocket", () => sockets++);
          await page.goto(pathToFileURL("oxishark.html").href);
          await page.setInputFiles("#file", {
            name: "local.pcapng", mimeType: "application/octet-stream", buffer: inputs.get(name),
          });
          await table(page, total, "", Array.from({ length: total }, (_, i) => i + 1));
          await page.fill("#filter", filter);
          await table(page, total, filter, expected);
          passed++;
        } catch {
          failed++;
        } finally {
          await context.close();
        }
      }
    }
  } finally {
    await browser.close();
  }
  console.log(JSON.stringify({ engine: engine.name(), version: browser.version(), files: inputs.size,
    passed, failed, requests, errors, sockets }));
  if (inputs.size !== 7 || passed !== 22 || failed || requests || errors || sockets) process.exitCode = 1;
}
