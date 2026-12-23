// A small ZIP writer (PKWARE APPNOTE 6.3.10): every entry is stored as it is (method 0, no
// compression), so the archive is built in one pass with nothing but a CRC-32 per entry. Used by the
// HTTP objects dialog for "Save all" (objects-ui.mjs, worker-objects.js). No ZIP64: at most 65535
// entries and 4 GiB in all, far above what the dialog keeps.

const TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();

/** The CRC-32 of `bytes` (ISO-HDLC, the one ZIP and gzip use). */
export function crc32(bytes) {
  let c = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) c = TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

/** MS-DOS time and date of `when` (local time, two-second steps, 1980 at the earliest). */
function dosTime(when) {
  const year = Math.max(1980, when.getFullYear());
  return {
    time: (when.getHours() << 11) | (when.getMinutes() << 5) | (when.getSeconds() >> 1),
    date: ((year - 1980) << 9) | ((when.getMonth() + 1) << 5) | when.getDate(),
  };
}

const strict = new TextDecoder("utf-8", { fatal: true });
/** Whether `bytes` is valid UTF-8. */
function utf8(bytes) {
  try {
    strict.decode(bytes);
    return true;
  } catch {
    return false;
  }
}

const MAX_ENTRIES = 0xffff;
const MAX_OFFSET = 0xffffffff;

/**
 * The parts of a ZIP archive (an array for `new Blob(parts)`) holding `entries`, each
 * `{name, data}`: `name` a string or the bytes of the name (general purpose bit 11, UTF-8, is set
 * when a name has a byte above 0x7f and is valid UTF-8), `data` a Uint8Array. Names are stored as given: the caller
 * makes them unique and safe. `when` is the modification time of every entry.
 */
export function zipParts(entries, when = new Date()) {
  if (entries.length > MAX_ENTRIES) throw new Error(`a ZIP archive without ZIP64 holds at most ${MAX_ENTRIES} files`);
  const encoder = new TextEncoder();
  const { time, date } = dosTime(when);
  const parts = [];
  const central = [];
  let offset = 0;
  for (const { name, data } of entries) {
    const bytes = typeof name === "string" ? encoder.encode(name) : name;
    if (bytes.length === 0 || bytes.length > 0xffff) throw new Error("a ZIP entry needs a name of 1 to 65535 bytes");
    // Bit 11: the name is UTF-8. A name cut inside a UTF-8 sequence is stored without it, as bytes.
    const flags = bytes.some((b) => b > 0x7f) && utf8(bytes) ? 0x0800 : 0;
    const crc = crc32(data);
    if (offset + 30 + bytes.length + data.length > MAX_OFFSET) throw new Error("a ZIP archive without ZIP64 holds at most 4 GiB");
    const local = new DataView(new ArrayBuffer(30));
    local.setUint32(0, 0x04034b50, true); // local file header signature
    local.setUint16(4, 20, true); // version needed to extract: 2.0
    local.setUint16(6, flags, true);
    local.setUint16(8, 0, true); // stored
    local.setUint16(10, time, true);
    local.setUint16(12, date, true);
    local.setUint32(14, crc, true);
    local.setUint32(18, data.length, true); // compressed size
    local.setUint32(22, data.length, true); // uncompressed size
    local.setUint16(26, bytes.length, true);
    local.setUint16(28, 0, true); // extra field length
    parts.push(local, bytes, data);
    const entry = new DataView(new ArrayBuffer(46));
    entry.setUint32(0, 0x02014b50, true); // central directory file header signature
    entry.setUint16(4, 20, true); // version made by: 2.0, MS-DOS attributes
    entry.setUint16(6, 20, true);
    entry.setUint16(8, flags, true);
    entry.setUint16(10, 0, true);
    entry.setUint16(12, time, true);
    entry.setUint16(14, date, true);
    entry.setUint32(16, crc, true);
    entry.setUint32(20, data.length, true);
    entry.setUint32(24, data.length, true);
    entry.setUint16(28, bytes.length, true);
    // Extra field, comment, disk number, internal and external attributes: all 0.
    entry.setUint32(42, offset, true); // offset of the local header
    central.push(entry, bytes);
    offset += 30 + bytes.length + data.length;
  }
  const size = central.reduce((n, p) => n + p.byteLength, 0);
  if (offset + size > MAX_OFFSET) throw new Error("a ZIP archive without ZIP64 holds at most 4 GiB");
  const end = new DataView(new ArrayBuffer(22));
  end.setUint32(0, 0x06054b50, true); // end of central directory signature
  end.setUint16(8, entries.length, true); // entries on this disk
  end.setUint16(10, entries.length, true); // entries in all
  end.setUint32(12, size, true);
  end.setUint32(16, offset, true);
  return [...parts, ...central, end];
}
