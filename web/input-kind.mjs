// Classify an input from a bounded prefix only. This is a routing hint, not
// validation; the existing capture/log/EVE readers still own all parsing.
import { MAX_EVE_BYTES } from "./eve.mjs";

export const MAX_LOG_FILES = 16;
export const MAX_LOG_BYTES = 8 * 1024 * 1024;
export const LOG_LIMITS = "Select up to 16 logs, 8 MiB each and 16 MiB total.";
export const INPUT_PREFIX_BYTES = 64 * 1024;

export function logSizeError(files) {
  if (files.some(file => file.size > MAX_LOG_BYTES) ||
      files.reduce((sum, file) => sum + file.size, 0) > 2 * MAX_LOG_BYTES) return LOG_LIMITS;
  return null;
}

// Shared with the streaming capture reader. Leading skippable Zstandard
// frames belong to the same codec as ordinary Zstandard frames.
export function compressionMagic([a, b, c, d]) {
  if (a === 0x1f && b === 0x8b) return "gzip";
  if (a === 0x04 && b === 0x22 && c === 0x4d && d === 0x18) return "lz4";
  if (a === 0x28 && b === 0xb5 && c === 0x2f && d === 0xfd) return "zstd";
  if ((a & 0xf0) === 0x50 && b === 0x2a && c === 0x4d && d === 0x18) return "zstd";
  return null;
}

// The capture reader also supports nanosecond, modified and Red Hat pcap
// variants, and Ethernet snoop v2. Do not regress their existing input.
const pcapMagic = new Set(["d4c3b2a1", "a1b2c3d4", "4d3cb2a1", "a1b23c4d", "34cdb2a1", "a1b2cd34"]);
const hex = bytes => Array.from(bytes, b => b.toString(16).padStart(2, "0")).join("");

function captureKind(bytes, size) {
  const codec = compressionMagic(bytes);
  if (codec) return size < (codec === "gzip" ? 10 : 4)
    ? { error: "Compressed capture header is truncated." } : { kind: "capture" };
  const magic = hex(bytes.subarray(0, 4));
  let minimum;
  if (pcapMagic.has(magic)) minimum = 24;
  else if (magic === "0a0d0d0a") minimum = 28;
  else if (hex(bytes) === "736e6f6f70000000") minimum = 16;
  if (minimum !== undefined) return size < minimum
    ? { error: "Capture header is truncated." } : { kind: "capture" };
  return null;
}

// Find the EVE discriminator in a top-level object on a line. Do not parse
// JSON here: the EVE reader owns UTF-8, object, depth, member and line limits.
// A quoted or nested event_type in an unrelated JSON object is not a cue.
function eventCue(line) {
  if (!line.startsWith("{")) return false;
  let depth = 0;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (c === "{" || c === "[") depth++;
    else if (c === "}" || c === "]") {
      if (--depth <= 0) break;
    } else if (c === '"') {
      const start = ++i;
      while (i < line.length && line[i] !== '"') {
        if (line[i] === "\\") i++;
        i++;
      }
      if (i >= line.length) return false;
      if (depth !== 1 || i - start > 60) continue;
      // The literal key is 10 ASCII chars; each can instead use a six-char
      // Unicode escape. Other escapes cannot spell this ASCII key.
      const key = line.slice(start, i).replace(/\\u([0-9a-f]{4})/ig, (_, code) => String.fromCharCode(parseInt(code, 16)));
      if (key !== "event_type") continue;
      let after = i + 1;
      while (after < line.length && /[ \t\r]/.test(line[after])) after++;
      if (line[after] === ":") return true;
    }
  }
  return false;
}

// Track an apparent multi-line JSON container without parsing any JSON.
// A valid EVE-looking line nested inside this container is ambiguous until
// the container closes. A malformed row may leave an unmatched container;
// recover a later standalone EVE line when the full file ends or the
// continuation becomes structurally impossible. Never guess past a cut prefix.
function updateContainer(line, stack) {
  let quoted = false;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (quoted) {
      if (c === "\\") i++;
      else if (c === '"') quoted = false;
    } else if (c === '"') quoted = true;
    else if (c === "{" || c === "[") stack.push(c);
    else if (c === "}" || c === "]") {
      if (stack.pop() !== (c === "}" ? "{" : "[")) return false;
    }
  }
  // JSON strings cannot continue across a raw newline.
  return !quoted;
}

export function textKind(bytes, complete = true) {
  // A prefix may end partway through UTF-8 or a line. A cue merely identifies
  // the appropriate reader, which will reject invalid input or show invalid rows.
  const text = new TextDecoder().decode(bytes);
  if (/^#separator(?:[ \t\r\n]|$)/.test(text)) return { kind: "logs" };
  let json = false, deferred = false;
  const stack = [];
  for (const line of text.split("\n")) {
    const start = line.trimStart();
    const startsJson = start.startsWith("{") || start.startsWith("[");
    if (startsJson) json = true;
    const cue = eventCue(start);
    if (!stack.length) {
      if (cue) return { kind: "eve" };
      if (!startsJson) continue;
    } else if (cue) deferred = true;
    if (!updateContainer(start, stack)) {
      // Impossible nesting or unterminated string: prior malformed JSONL
      // rows must not hide a genuine subsequent EVE object.
      if (deferred) return { kind: "eve" };
      stack.length = 0;
    }
    if (!stack.length) deferred = false; // a closed outer JSON is not JSONL
  }
  if (complete && deferred) return { kind: "eve" }; // unmatched malformed row(s)
  return { error: json
    ? "JSON is not recognized as Suricata EVE JSON Lines. Choose an uncompressed EVE file with an event_type field near the beginning (not a JSON array or Zeek JSON)."
    : "Unrecognized file contents. Choose PCAP/PCAPNG (optionally gzip, LZ4 or Zstandard), Zeek/OxiWatch TSV with a #separator header, or Suricata EVE JSON Lines." };
}

export async function classifyFile(file, current = () => true) {
  if (!file.size) return { error: "Empty file. Choose a nonempty capture or log." };
  const head = new Uint8Array(await file.slice(0, 8).arrayBuffer());
  if (!current()) return null;
  const capture = captureKind(head, file.size);
  if (capture) return capture;
  const bytes = file.size <= head.length ? head : new Uint8Array(await file.slice(0, INPUT_PREFIX_BYTES).arrayBuffer());
  if (!current()) return null;
  return textKind(bytes, bytes.length === file.size);
}

// Snapshot only a bounded number of files and stop reading when a newer
// choice supersedes this one. In particular, never drop a valid subset from a
// mixed or partially invalid selection, or load any capture during sniffing.
export async function classifySelection(files, current = () => true) {
  if (!current()) return null;
  if (!files.length) return { error: "No files selected. Choose files or use Open Zeek folder for a folder." };
  if (files.length > MAX_LOG_FILES) return { error: LOG_LIMITS };
  const selection = Array.from(files);
  let kind;
  for (const [i, file] of selection.entries()) {
    if (!current()) return null;
    const name = "File " + (i + 1) + (file.name ? " (" + file.name.slice(0, 120) + ")" : "") + ": ";
    let detected;
    try {
      detected = await classifyFile(file, current);
    } catch {
      if (!current()) return null;
      return { error: name + "Could not read the file header." };
    }
    if (!current() || !detected) return null;
    if (detected.error) return { error: name + detected.error };
    if (kind && kind !== detected.kind) return { error: "Mixed file types. Choose one capture, one EVE file, or a set of Zeek/OxiWatch TSV logs." };
    kind = detected.kind;
  }
  if (kind !== "logs" && selection.length !== 1) return { error: kind === "capture"
    ? "Choose one capture file at a time." : "Choose one Suricata EVE file at a time." };
  if (kind === "logs") {
    const error = logSizeError(selection);
    if (error) return { error };
  }
  if (kind === "eve" && selection[0].size > MAX_EVE_BYTES) return { error: "Choose a nonempty EVE file up to 8 MiB." };
  return { kind, files: selection };
}
