// Detect by content, including captures with no filename extension.
export async function isGzip(file) {
  const [a, b, c, d] = new Uint8Array(await file.slice(0, 4).arrayBuffer());
  if (a === 0x28 && b === 0xb5 && c === 0x2f && d === 0xfd) {
    throw new Error("zstd captures need the oxishark CLI or local decompression before opening");
  }
  return a === 0x1f && b === 0x8b;
}

// Limit input per pull: even highly compressible data cannot make a single
// decoder write queue the entire expanded capture. Cancel on early exit.
export async function* inflate(file, limit) {
  let decoder;
  try {
    decoder = new DecompressionStream("gzip");
  } catch {
    throw new Error("this browser cannot decompress gzip; use the oxishark CLI");
  }
  let offset = 0;
  const input = new ReadableStream({
    async pull(controller) {
      const data = await file.slice(offset, offset + 16384).arrayBuffer();
      offset += data.byteLength;
      controller.enqueue(new Uint8Array(data));
      if (offset >= file.size) controller.close();
    },
  });
  const reader = input.pipeThrough(decoder).getReader();
  let expanded = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read().catch(() => {
        throw new Error("cannot read gzip capture: incomplete or damaged archive");
      });
      if (done) return;
      expanded += value.byteLength;
      if (expanded > limit) throw new Error("expanded gzip capture exceeds the browser memory limit; use the oxishark CLI");
      yield { bytes: value, expanded };
    }
  } finally {
    await reader.cancel().catch(() => {});
  }
}
