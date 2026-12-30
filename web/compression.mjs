import { Lz4Stream, ZstdStream } from "./pkg/oxishark_wasm.js";

import { compressionMagic } from "./input-kind.mjs";

// Detect by content, including a leading skippable Zstandard frame.
export async function compression(file) {
  return compressionMagic(new Uint8Array(await file.slice(0, 4).arrayBuffer()));
}

export async function* inflate(file, codec, limit) {
  let expanded = 0;
  const chunks = codec === "gzip" ? gunzip(file) : decode(file, codec);
  for await (const bytes of chunks) {
    expanded += bytes.byteLength;
    if (expanded > limit) throw new Error(`expanded ${codec} capture exceeds the browser memory limit; use the oxishark CLI`);
    yield { bytes, expanded };
  }
}

async function* decode(file, codec) {
  const decoder = codec === "lz4" ? new Lz4Stream() : new ZstdStream();
  try {
    const slice = 128 * 1024;
    let pending = 0;
    for (let pos = 0; pos < file.size; pos += slice) {
      const input = await file.slice(pos, pos + slice).arrayBuffer();
      decoder.feed(new Uint8Array(input), pos + slice >= file.size);
      for (;;) {
        const bytes = decoder.drain();
        if (!bytes.length) break;
        yield bytes;
        // A small input may expand into many blocks. Let the worker handle close.
        pending += bytes.length;
        if (pending >= 4 * 1024 * 1024) {
          pending = 0;
          await new Promise(resolve => setTimeout(resolve, 0));
        }
      }
    }
  } finally {
    decoder.free();
  }
}

// Limit input per pull: even highly compressible data cannot make a single
// decoder write queue the entire expanded capture. Cancel on early exit.
async function* gunzip(file) {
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
  try {
    for (;;) {
      const { done, value } = await reader.read().catch(() => {
        throw new Error("cannot read gzip capture: incomplete or damaged archive");
      });
      if (done) return;
      yield value;
    }
  } finally {
    await reader.cancel().catch(() => {});
  }
}
