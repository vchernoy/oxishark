// Portable settings (#882). This module has no storage, worker or DOM access.
// Only pass explicitly selected, applied sections. An omitted section stays
// untouched. The caller must confirm replacement before applying the result.
import { MAX_COLUMNS, TIME_FORMATS } from "./columns.mjs";

// The first two sections have at most 32 short field names and no free text.
// Check File.size against this cap before reading, then decode as strict UTF-8.
export const MAX_PROFILE_BYTES = 16 * 1024;
const KIND = "oxishark-profile";

function requireProfile(ok, message) {
  if (!ok) throw new Error(message);
}

function record(value, keys) {
  requireProfile(value && typeof value === "object" && !Array.isArray(value) &&
    Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key)),
    "Unexpected or missing profile property");
}

// JSON.parse normally keeps only the last occurrence of a key. Count object
// members in the wire text and compare with the parsed tree, including keys
// written with different escapes. Bound depth before invoking the reviver.
function parse(text) {
  requireProfile(typeof text === "string" && text.length <= MAX_PROFILE_BYTES &&
    new TextEncoder().encode(text).length <= MAX_PROFILE_BYTES, "Invalid or oversized profile");
  let quoted = false, depth = 0, members = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quoted && ch === "\\") i++;
    else if (ch === '"') quoted = !quoted;
    else if (!quoted) {
      if (ch === ":") members++;
      if (ch === "{" || ch === "[") requireProfile(++depth <= 4, "Profile nesting too deep");
      if (ch === "}" || ch === "]") depth--;
    }
  }
  let document;
  try {
    document = JSON.parse(text, (_, value) => {
      if (value && typeof value === "object" && !Array.isArray(value)) members -= Object.keys(value).length;
      return value;
    });
  } catch {
    // Parser diagnostics can include private input.
    throw new Error("Invalid profile JSON");
  }
  requireProfile(members === 0, "Duplicate profile property");
  return document;
}

function layout(value, available) {
  // Same shape as columnsUi.restore. Do not use the forgiving storage
  // sanitizer here: dropping even one column would change exported rows.
  record(value, ["summary", "columns", "time"]);
  const { summary, columns, time } = value;
  requireProfile(typeof summary === "boolean" && TIME_FORMATS.some(f => f.value === time) &&
    (!summary || (columns === null && time === "raw")), "Invalid preset or time format");
  if (columns !== null) {
    requireProfile(Array.isArray(columns) && columns.length > 0 && columns.length <= MAX_COLUMNS &&
      new Set(columns).size === columns.length, "Invalid or duplicate profile columns");
    for (const name of columns) {
      requireProfile(typeof name === "string" && name.length > 0 && name.length < 100 &&
        Array.isArray(available) && available.includes(name), "Unsupported profile field");
    }
  }
  return { summary, columns: columns === null ? null : [...columns], time };
}

function appearance(value) {
  record(value, ["theme", "colors", "names"]);
  const { theme, colors, names } = value;
  record(names, ["mac", "ports", "dns"]);
  const { mac, ports, dns } = names;
  requireProfile(["system", "light", "dark"].includes(theme) &&
    [colors, mac, ports, dns].every(flag => typeof flag === "boolean"), "Invalid display preference");
  return { theme, colors, names: { mac, ports, dns } };
}

function validate(doc, { engine, available }) {
  record(doc, ["kind", "version", "engine", "sections"]);
  requireProfile(doc.kind === KIND && doc.version === 1, "Unsupported profile format");
  record(doc.engine, ["version", "revision"]);
  const { version, revision } = doc.engine;
  requireProfile(typeof version === "string" && /^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?$/.test(version) &&
    typeof revision === "string" && /^[a-f0-9]{40}$/.test(revision) &&
    version === engine?.version && revision === engine.revision, "Incompatible or unknown engine build");

  const sections = {};
  const selected = doc.sections;
  requireProfile(selected && typeof selected === "object" && !Array.isArray(selected) &&
    Object.keys(selected).length > 0, "Select at least one profile section");
  for (const key of Object.keys(selected)) {
    if (key === "columns") sections.columns = layout(selected.columns, available);
    else if (key === "appearance") sections.appearance = appearance(selected.appearance);
    else throw new Error("Unsupported profile section");
  }
  return { kind: KIND, version: 1, engine: { version, revision }, sections };
}

/** context supplies trusted build metadata and Session.info().available. */
export function encodeProfile(sections, context) {
  const doc = validate({ kind: KIND, version: 1, engine: context.engine, sections }, context);
  const text = JSON.stringify(doc, null, 2) + "\n";
  requireProfile(new TextEncoder().encode(text).length <= MAX_PROFILE_BYTES, "Oversized profile");
  return text;
}

/** Return a detached preview or throw. No partial state is applied or saved. */
export function stageProfile(text, context) {
  return validate(parse(text), context);
}
