// Capture files for tools/wasm/alerts.mjs, built here so that the frame numbers an alert must show
// are known from how the file is made, not from the selector the page produced.
// A capture is a list of [time, frame bytes]; `expected` lists the frames each alert must show.

const checksum = (bytes) => {
  let sum = 0;
  for (let i = 0; i < bytes.length; i += 2) sum += (bytes[i] << 8) | (bytes[i + 1] ?? 0);
  while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
  return ~sum & 0xffff;
};
const ipBytes = (a) => a.split(".").map(Number);
const u16 = (n) => [n >> 8, n & 0xff];
const u32 = (n) => [(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff];

/** An Ethernet + IPv4 frame around `payload` (a TCP or UDP segment built by `segment`). */
function ipv4(proto, src, dst, payload) {
  const head = [0x45, 0, ...u16(20 + payload.length), 0, 1, 0x40, 0, 64, proto, 0, 0, ...ipBytes(src), ...ipBytes(dst)];
  head.splice(10, 2, ...u16(checksum(head)));
  const mac = (last) => [0xaa, 0xbb, 0xcc, 0, 0, last];
  return Buffer.from([...mac(ipBytes(dst)[3]), ...mac(ipBytes(src)[3]), 0x08, 0x00, ...head, ...payload]);
}

function pseudo(proto, src, dst, segment) {
  return [...ipBytes(src), ...ipBytes(dst), 0, proto, ...u16(segment.length), ...segment];
}

export function tcp(src, sport, dst, dport, flags, seq = 0, ack = 0) {
  const seg = [...u16(sport), ...u16(dport), ...u32(seq), ...u32(ack), 0x50, flags, ...u16(1024), 0, 0, 0, 0];
  seg.splice(16, 2, ...u16(checksum(pseudo(6, src, dst, seg))));
  return ipv4(6, src, dst, seg);
}

export function udp(src, sport, dst, dport, data) {
  const seg = [...u16(sport), ...u16(dport), ...u16(8 + data.length), 0, 0, ...data];
  seg.splice(6, 2, ...u16(checksum(pseudo(17, src, dst, seg))));
  return ipv4(17, src, dst, seg);
}

export const SYN = 0x02, RST = 0x04, ACK = 0x10;

/** The classic pcap file of `frames` (one second apart, so that they all fall in one minute). */
export function pcap(frames) {
  const out = [Buffer.from([0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 1, 0, 0, 0])];
  frames.forEach((f, i) => {
    const h = Buffer.alloc(16);
    h.writeUInt32LE(1700000000 + i, 0);
    h.writeUInt32LE(f.length, 8);
    h.writeUInt32LE(f.length, 12);
    out.push(h, f);
  });
  return Buffer.concat(out);
}

/**
 * One client retries the same service, always from the same source port, so the four-tuple repeats
 * in seven refused connections (Conn::Repeated_Failures needs more than five). Between the
 * attempts come frames that must stay out of the alert: a UDP datagram with the very same
 * addresses and ports, and two frames of another client's connection that was answered (no failure).
 * Frame numbers by construction: attempt k (0..6) is the pair 5k+1, 5k+2; the three frames after
 * it are the UDP datagram (5k+3), the other client's SYN (5k+4) and the SYN+ACK to it (5k+5).
 */
export function repeatedEndpoint() {
  const client = "10.0.0.77", server = "10.0.0.5", other = "10.0.0.88";
  const frames = [];
  const expected = [];
  for (let k = 0; k < 7; k++) {
    frames.push(tcp(client, 40000, server, 81, SYN, 1000 + k));
    frames.push(tcp(server, 81, client, 40000, RST | ACK, 0, 1001 + k));
    // The alert is raised by the sixth refused connection: the seventh comes after it.
    if (k < 6) expected.push(frames.length - 1, frames.length);
    frames.push(udp(client, 40000, server, 81, [0x70, 0x69, 0x6e, 0x67]));
    // Another client's connection is answered by a SYN+ACK: not a failure, so no alert.
    frames.push(tcp(other, 41000 + k, server, 80, SYN, 5000 + k));
    frames.push(tcp(server, 80, other, 41000 + k, SYN | ACK, 9000 + k, 5001 + k));
  }
  return { file: pcap(frames), frames: frames.length, alert: "Conn::Repeated_Failures", expected };
}
