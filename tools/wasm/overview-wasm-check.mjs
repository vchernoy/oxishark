// Actual generated WebAssembly plus the production worker scheduler and card
// projection. Exercise both memory and RAM-backed spool modes, not real OPFS.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { initSync, Session } from "../../web/pkg/oxishark_wasm.js";
import { createStats } from "../../web/worker-stats.js";
import { captureMetrics, analysisMetrics } from "../../web/overview.mjs";
const fixture = name => readFileSync(new URL("../../web/examples/" + name, import.meta.url));
initSync({ module: readFileSync(new URL("../../web/pkg/oxishark_wasm_bg.wasm", import.meta.url)) });
const dns = fixture("nxdomain.pcap");
const repeated = Buffer.concat([dns.subarray(0, 24), ...Array(40).fill(dns.subarray(24))]);
let checks = 0;
for (const [name, bytes, expected] of [
  ["DNS", dns, { frames: "16", "captured-bytes": "1,662", duration: "7.117 s", connections: "8", failed: "0", nxdomain: "3", servfail: "1", "dns-error": "1", notices: "1" }],
  ["retransmission", fixture("retransmission.pcap"), { frames: "23", retransmission: "2" }],
  ["over 100", repeated, { frames: "640", nxdomain: "120" }],
  ["partial", dns.subarray(0, dns.length - 3), { frames: "15", nxdomain: "2" }],
]) {
  for (const mode of ["memory", "opfs"]) {
    const session = mode === "memory" ? Session.streaming() : Session.spooled();
    try {
      session.push(bytes);
      session.finish();
      const spool = mode === "opfs" ? session.take_spool() : null;
      const buffer = new Uint8Array(1 << 20);
      const messages = [];
      const stats = createStats({
        session: () => session, mode: () => mode, buffer: () => buffer, stepBytes: buffer.length,
        readSpool: (offset, length) => buffer.set(spool.subarray(Number(offset), Number(offset) + length)),
        yieldToMessages: async () => {}, post: message => messages.push(message),
      });
      const info = JSON.parse(session.info());
      // The capture overview is whole-input even when the packet view was filtered.
      await stats.run(1, "overview", "dns.flags.rcode == 2", {});
      const stage = messages.find(message => message.type === "stats-overview-stage");
      const last = messages.find(message => message.type === "stats-result");
      assert.ok(stage && last, name + " " + mode);
      checks++;
      const result = JSON.parse(last.json);
      const cards = [
        ...captureMetrics({ ...info.overview, total: info.total, warning: info.warning }),
        ...analysisMetrics(result, { incomplete: Boolean(info.warning) }),
      ];
      const values = Object.fromEntries(cards.map(card => [card.id, card.value]));
      for (const [key, value] of Object.entries(expected)) {
        assert.equal(values[key], value, name + " " + mode + " " + key);
        checks++;
      }
      assert.ok(!("rows" in result.connections) && !("rows" in result.notices), "compact native data only");
      checks++;
      if (name === "DNS") {
        const g = result.problems.groups.find(group => group.id === "nxdomain");
        assert.equal(g.filter, "dns.flags.rcode == 3");
        checks++;
      }
    } finally { session.free(); }
  }
}
assert.equal(checks, 48);
console.log("48 actual WASM/worker overview checks passed (memory and RAM-backed spool)");
