// A hostile TLS capture (#903): server flights whose Certificate message holds thousands of
// four-byte certificates. The web session keeps a note for every frame, and the notes of such
// frames used to take 40 times the size of the file; now Wasm memory stays within a small
// multiple of the capture. Also checks that the rows are those of the command line.
// Usage: node tools/wasm/hostile.mjs
// Needs: tools/wasm/build.sh and `cargo build --release` (target/release/oxishark).
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(fileURLToPath(import.meta.url), "../../..");
const { initSync, Session } = await import(join(root, "web/pkg/oxishark_wasm.js"));
const wasm = initSync({ module: readFileSync(join(root, "web/pkg/oxishark_wasm_bg.wasm")) });

const u16 = (n) => [n >> 8, n & 255];
const u24 = (n) => [n >> 16, (n >> 8) & 255, n & 255];
const u32 = (n) => [n >>> 24, (n >> 16) & 255, (n >> 8) & 255, n & 255];

function checksum(bytes) {
  let sum = 0;
  for (let i = 0; i < bytes.length; i += 2) sum += (bytes[i] << 8) | (bytes[i + 1] ?? 0);
  while (sum > 0xffff) sum = (sum & 0xffff) + (sum >> 16);
  return ~sum & 0xffff;
}

/** One Ethernet/IPv4/TCP frame. */
function packet(from, sport, dport, seq, ack, flags, data) {
  const server = from === "server";
  const tcp = [...u16(sport), ...u16(dport), ...u32(seq), ...u32(ack), 0x50, flags, 0xff, 0xff, 0, 0, 0, 0, ...data];
  const src = server ? [10, 0, 0, 1] : [10, 0, 0, 2];
  const dst = server ? [10, 0, 0, 2] : [10, 0, 0, 1];
  const ip = [0x45, 0, ...u16(20 + tcp.length), 0, 0, 0, 0, 64, 6, 0, 0, ...src, ...dst];
  ip.splice(10, 2, ...u16(checksum(ip)));
  const pseudo = [...src, ...dst, 0, 6, ...u16(tcp.length), ...tcp];
  tcp.splice(16, 2, ...u16(checksum(pseudo)));
  return Uint8Array.from([...new Array(12).fill(0), 8, 0, ...ip, ...tcp]);
}

/** A pcap of one TLS 1.2 conversation: `records` Certificate messages of `per` certificates each. */
function capture(records, per) {
  const record = (type, body) => [type, 3, 3, ...u16(body.length), ...body];
  const hello = [3, 3, ...new Array(32).fill(0x11), 0, ...u16(4), ...u16(0xc02f), ...u16(0x0035), 1, 0, 0, 0];
  const client = record(22, [1, ...u24(hello.length), ...hello]);
  const reply = [3, 3, ...new Array(32).fill(0x22), 0, ...u16(0xc02f), 0, 0, 0];
  let stream = record(22, [2, ...u24(reply.length), ...reply]);
  const certs = [];
  for (let i = 0; i < per; i++) certs.push(...u24(4), 1, 2, 3, i & 255);
  const body = [...u24(certs.length), ...certs];
  const message = record(22, [11, ...u24(body.length), ...body]);
  const parts = [stream, ...new Array(records).fill(message)];
  const frames = [
    packet("client", 40000, 443, 1000, 0, 0x02, []),
    packet("server", 443, 40000, 5000, 1001, 0x12, []),
    packet("client", 40000, 443, 1001, 5001, 0x10, []),
    packet("client", 40000, 443, 1001, 5001, 0x18, client),
  ];
  let seq = 5001;
  for (const part of parts) {
    for (let i = 0; i < part.length; i += 1400) {
      const data = part.slice(i, i + 1400);
      frames.push(packet("server", 443, 40000, seq, 1001 + client.length, 0x18, data));
      seq += data.length;
    }
  }
  const out = [...u32(0xa1b2c3d4).reverse(), 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 1, 0, 0, 0];
  frames.forEach((f, i) => out.push(...u32(1700000000 + i).reverse(), 0, 0, 0, 0, ...u32(f.length).reverse(), ...u32(f.length).reverse(), ...f));
  return Uint8Array.from(out);
}

const bytes = capture(250, 2300);
const session = Session.streaming();
for (let at = 0; at < bytes.length; at += 65536) session.push(bytes.subarray(at, at + 65536));
session.finish();
const memory = wasm.memory.buffer.byteLength;
const ratio = memory / bytes.length;
console.log(`${bytes.length} bytes, ${session.frames()} frames, Wasm memory ${memory} (${ratio.toFixed(1)} times)`);
// Without the packed notes this was 15 times the file; the page's own copies take about 4.
assert(ratio < 10, `Wasm memory is ${ratio.toFixed(1)} times the capture`);

// The certificates are still there when the frames are looked at: the frames that the filters pick
// are those of the command line.
const tmp = mkdtempSync(join(tmpdir(), "oxishark-hostile-"));
try {
  const file = join(tmp, "hostile.pcap");
  writeFileSync(file, bytes);
  const cli = join(root, "target/release/oxishark");
  for (const filter of [
    "tls.handshake.type == 11",
    "tls.handshake.certificates_length == 16100",
    "tls.handshake.certificate_length == 4 && frame.number > 100",
    "tls.handshake.certificate_length == 5",
    "tls.handshake.type == 2",
  ]) {
    const want = spawnSync(cli, ["-r", file, "-Y", filter, "-T", "fields", "-e", "frame.number"], { encoding: "utf8", maxBuffer: 1 << 28 });
    assert.equal(want.status, 0, want.stderr);
    const frames = want.stdout.split("\n").filter(Boolean).map((n) => Number(n) - 1);
    assert.equal(JSON.parse(session.set_filter(filter)).ok, true, filter);
    assert.deepEqual(Array.from(session.scan(0, session.frames())), frames, filter);
    assert(frames.length > 0 || filter.endsWith("== 5"), filter);
  }
} finally {
  rmSync(tmp, { recursive: true, force: true });
}
session.free();
console.log("ok");
