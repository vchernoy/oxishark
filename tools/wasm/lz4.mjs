// Independent 64 KiB blocks with a single literal sequence. The descriptor
// checksum for FLG=0x60 and BD=0x40 is 0x82 (tools/oracle/lz4_input.py).
export function lz4(data) {
  const blocks = [Buffer.from("04224d18604082", "hex")];
  for (let pos = 0; pos < data.length; pos += 32768) {
    const part = data.subarray(pos, pos + 32768);
    const extra = part.length - 15;
    const length = extra < 0 ? Buffer.from([part.length << 4])
      : Buffer.concat([Buffer.from([0xf0]), Buffer.alloc(Math.floor(extra / 255), 255), Buffer.from([extra % 255])]);
    const header = Buffer.alloc(4);
    header.writeUInt32LE(part.length + length.length);
    blocks.push(header, length, part);
  }
  return Buffer.concat([...blocks, Buffer.alloc(4)]);
}
