// Portable settings (#882). This module has no storage, worker or DOM access.
// Only pass explicitly selected, applied sections. An omitted section stays
// untouched. The caller must confirm replacement before applying the result.
import { MAX_COLUMNS, TIME_FORMATS } from "./columns.mjs";
import { MAX_FILTER, MAX_NAME, MAX_RULES, PALETTE } from "./rules.mjs";

// Keep the existing column-only transfer limit. An adapter that explicitly
// supplies the engine's filter checker can opt in to a larger profile with
// sensitive text. Check File.size before reading and decode as strict UTF-8.
export const MAX_PROFILE_BYTES = 16 * 1024;
export const MAX_FILTER_PROFILE_BYTES = 256 * 1024;
const byteLimit = context => typeof context?.checkFilters === "function" ||
  typeof context?.checkWatchCustom === "function" ? MAX_FILTER_PROFILE_BYTES : MAX_PROFILE_BYTES;
const KIND = "oxishark-profile";
const MAX_WATCH_RULES = 256;
const MAX_WATCH_LISTS = 16;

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
// A custom rules bundle may contain an array of list-file records (depth 5).
function parse(text, limit) {
  requireProfile(typeof text === "string" && text.length <= limit &&
    new TextEncoder().encode(text).length <= limit, "Invalid or oversized profile");
  let quoted = false, depth = 0, members = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quoted && ch === "\\") i++;
    else if (ch === '"') quoted = !quoted;
    else if (!quoted) {
      if (ch === ":") members++;
      if (ch === "{" || ch === "[") requireProfile(++depth <= 5, "Profile nesting too deep");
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

// These sections carry user-selected sensitive text, never capture rows. Do
// not normalize names/filters or silently drop disabled or invalid rules.
const unsafeText = /[\x00-\x08\x0a-\x1f\x7f-\x9f\u2028\u2029\uD800-\uDFFF]/u;
function boundedText(value, limit) {
  return typeof value === "string" && value.length <= limit && !unsafeText.test(value);
}

function displayFilter(value) {
  record(value, ["applied"]);
  requireProfile(boundedText(value.applied, MAX_FILTER), "Invalid applied profile filter");
  return { applied: value.applied };
}

function coloringRules(value) {
  requireProfile(Array.isArray(value) && value.length <= MAX_RULES, "Invalid profile rule list");
  return Array.from(value, rule => {
    record(rule, ["name", "filter", "color", "on"]);
    const { name, filter, color, on } = rule;
    requireProfile(boundedText(name, MAX_NAME) && name.length > 0 &&
      boundedText(filter, MAX_FILTER) && filter.length > 0 && filter.trim() === filter &&
      Number.isInteger(color) && color >= 0 && color < PALETTE.length &&
      typeof on === "boolean", "Invalid profile coloring rule");
    return { name, filter, color, on };
  });
}

// The Alerts editor stores built-in-off names and example-on keys separately.
// Only the trusted same-build stats_library() can identify those keys; do
// not infer them from display names, user text, or a profile's own metadata.
// Custom rules, lists, scope and fingerprints are deliberately not part of
// this section, and must remain untouched on a confirmed replacement.
function watchRuleSwitches(value, library) {
  record(value, ["off", "on"]);
  const validKey = key => typeof key === "string" && key.length <= 128 && key.trim() === key &&
    /^[A-Za-z0-9_]+(?:::[A-Za-z0-9_]+)*$/.test(key);
  requireProfile(library?.ok === true && Array.isArray(library.rules) &&
    library.rules.length > 0 && library.rules.length <= MAX_WATCH_RULES,
    "Profile alert library unavailable");
  const sources = new Map();
  for (const rule of library.rules) {
    requireProfile(validKey(rule?.key) && ["built-in", "example"].includes(rule.source) &&
      !sources.has(rule.key), "Invalid profile alert library");
    sources.set(rule.key, rule.source);
  }

  function switches(keys, source) {
    requireProfile(Array.isArray(keys) && keys.length <= MAX_WATCH_RULES &&
      new Set(keys).size === keys.length, "Invalid or duplicate profile alert switches");
    for (const key of keys) {
      requireProfile(validKey(key) && sources.get(key) === source, "Unknown or wrong-source profile alert rule");
    }
    return [...keys];
  }

  return { off: switches(value.off, "built-in"), on: switches(value.on, "example") };
}

// Connections and Alerts have independent scopes. In particular, restoring
// the display filter alone must not imply that it also scopes the alerts.
// Preserve the applied options, never counts, selectors, log rows or a
// capture-dependent effective filter. An omitted section changes nothing.
function watchOptions(value) {
  record(value, ["connections", "alerts", "fingerprints"]);
  const { connections, alerts, fingerprints } = value;
  requireProfile(["whole", "matching"].includes(connections) &&
    ["whole", "matching"].includes(alerts) && typeof fingerprints === "boolean",
    "Invalid profile analysis scope or fingerprints option");
  return { connections, alerts, fingerprints };
}

// The custom rules text and the explicitly selected file contents are one
// replacement unit. Only basenames are stored, never a local File or path.
// Unlike a display filter, rules and list text legitimately contain newlines.
const unsafeMultiline = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u2028\u2029\uD800-\uDFFF]/u;
function watchCustom(value) {
  record(value, ["rules", "lists"]);
  const { rules, lists } = value;
  const text = new TextEncoder();
  const multiline = s => typeof s === "string" && s.length <= MAX_FILTER_PROFILE_BYTES &&
    !unsafeMultiline.test(s);
  requireProfile(multiline(rules) && Array.isArray(lists) && lists.length <= MAX_WATCH_LISTS &&
    (rules.trim() || lists.length === 0), "Invalid profile custom rules or list files");
  let total = text.encode(rules).length;
  requireProfile(total <= MAX_FILTER_PROFILE_BYTES, "Oversized profile custom rules or list files");
  const names = new Set();
  const copied = Array.from(lists, list => {
    record(list, ["name", "text"]);
    const { name, text: contents } = list;
    requireProfile(boundedText(name, 255) && name.length > 0 && name !== "." && name !== ".." &&
      !/[/\\]/.test(name) && !names.has(name) && multiline(contents),
    "Invalid or duplicate profile list file");
    names.add(name);
    total += text.encode(name).length + text.encode(contents).length;
    requireProfile(total <= MAX_FILTER_PROFILE_BYTES, "Oversized profile custom rules or list files");
    return { name, text: contents };
  });
  return { rules, lists: copied };
}

function validateWatchCustom(sections, checker) {
  if (!Object.hasOwn(sections, "watchCustom")) return;
  requireProfile(typeof checker === "function", "Profile custom rule validation unavailable");
  const { rules, lists } = sections.watchCustom;
  const switches = sections.watchRuleSwitches ?? { off: [], on: [] };
  let result;
  try {
    result = JSON.parse(checker(rules, lists, switches));
  } catch {
    throw new Error("Profile custom rule validation unavailable");
  }
  // stats_notices can return ok:true while waiting for a missing list, or
  // while reporting a rule dependency or an ignored Intel entry. A portable
  // bundle must be complete; do not silently export or apply that result.
  // Never echo parser text, filenames, list entries or diagnostic remarks.
  requireProfile(result?.ok === true && result.remark === "",
    "Invalid or incomplete profile custom rules or list dependencies");
}

/** A same-build checker for the codec. Parsing uses a fresh empty capture
 * and discarded results; it never applies rules to the active capture.
 * Enable the optional fingerprint schema so rules may name its fields.
 * Use stageProfileForApply before applying either partial alert section,
 * since the destination's omitted settings are retained. */
export function makeWatchCustomChecker(Session) {
  return (rules, lists, switches) => {
    const session = Session.streaming();
    try {
      // Classic little-endian Ethernet PCAP header, with no packet records.
      session.push(Uint8Array.of(0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0xff, 0xff, 0, 0, 1, 0, 0, 0));
      session.finish();
      const pass = JSON.parse(session.stats_begin("conn,0,fingerprints", ""));
      requireProfile(pass.ok === true && pass.total === 0 && session.stats_progress()[2] === 1,
        "Profile custom rule validation unavailable");
      return session.stats_notices(switches.off.join("\n"), switches.on.join("\n"), rules,
        lists.map(list => list.name), lists.map(list => list.text));
    } finally {
      session.free();
    }
  };
}

function validateFilters(sections, checkFilters) {
  if (!Object.hasOwn(sections, "displayFilter") && !Object.hasOwn(sections, "coloringRules")) return;
  requireProfile(typeof checkFilters === "function", "Profile filter validation unavailable");
  const applied = sections.displayFilter?.applied;
  const expressions = [
    ...(applied?.trim() ? [applied] : []),
    ...(sections.coloringRules ?? []).map(rule => rule.filter),
  ];
  if (expressions.length === 0) return;
  // check_filters is the capture-independent Wasm parser used by coloring
  // rules. It returns one result per line. Reject the whole profile even
  // when only a disabled rule fails; never echo diagnostic input text.
  let parsed;
  try {
    parsed = JSON.parse(checkFilters(expressions.join("\n")));
  } catch {
    throw new Error("Profile filter validation unavailable");
  }
  requireProfile(Array.isArray(parsed) && parsed.length === expressions.length &&
    parsed.every(result => result?.ok === true), "Invalid profile filter expression");
}

function validateStructure(doc, { engine, available, watchLibrary }, coloringOnly = false) {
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
  // Reject other sections before consulting their unavailable UI-specific
  // catalogs (e.g. a named column needs the packet field catalog).
  if (coloringOnly) requireProfile(Object.keys(selected).length === 1 && Object.hasOwn(selected, "coloringRules"),
    "Choose a coloring-rules-only profile");
  for (const key of Object.keys(selected)) {
    if (key === "columns") sections.columns = layout(selected.columns, available);
    else if (key === "appearance") sections.appearance = appearance(selected.appearance);
    else if (key === "displayFilter") sections.displayFilter = displayFilter(selected.displayFilter);
    else if (key === "coloringRules") sections.coloringRules = coloringRules(selected.coloringRules);
    else if (key === "watchRuleSwitches") sections.watchRuleSwitches = watchRuleSwitches(selected.watchRuleSwitches, watchLibrary);
    else if (key === "watchOptions") sections.watchOptions = watchOptions(selected.watchOptions);
    else if (key === "watchCustom") sections.watchCustom = watchCustom(selected.watchCustom);
    else throw new Error("Unsupported profile section");
  }
  return { kind: KIND, version: 1, engine: { version, revision }, sections };
}

function validate(doc, context) {
  const normalized = validateStructure(doc, context);
  validateFilters(normalized.sections, context.checkFilters);
  validateWatchCustom(normalized.sections, context.checkWatchCustom);
  return normalized;
}

// The coloring editor has an asynchronous worker parser rather than a local
// Wasm export. Validate the entire wire document before sending expressions;
// never use a permissive placeholder parser or apply only a subset.
async function checkedColoringDocument(doc, engine, check) {
  const normalized = validateStructure(doc, { engine }, true);
  const { sections } = normalized;
  const rules = sections.coloringRules;
  if (rules.length) {
    requireProfile(typeof check === "function", "Profile filter validation unavailable");
    let result;
    try { result = await check(rules); }
    catch { throw new Error("Profile filter validation unavailable"); }
    validateFilters(sections, () => JSON.stringify(result));
  }
  return normalized;
}

export async function stageColoringProfile(text, engine, check) {
  return (await checkedColoringDocument(parse(text, MAX_FILTER_PROFILE_BYTES), engine, check)).sections.coloringRules;
}

export async function encodeColoringProfile(rules, engine, check) {
  const doc = await checkedColoringDocument({ kind: KIND, version: 1, engine,
    sections: { coloringRules: rules } }, engine, check);
  const text = JSON.stringify(doc, null, 2) + "\n";
  requireProfile(new TextEncoder().encode(text).length <= MAX_FILTER_PROFILE_BYTES, "Oversized profile");
  return { text, rules: doc.sections.coloringRules };
}

/** Context supplies trusted build metadata and Session.info().available.
 * For selected filter/rule sections, also supply the engine check_filters function.
 * For selected alert switches, supply the full trusted stats_library() result.
 * For custom rules and selected list files, supply makeWatchCustomChecker(Session).
 * This bundle requires explicit selection and has no capture or result rows.
 * Its combined serialized profile is limited to 256 KiB and 16 list files;
 * larger editor inputs must be shared separately, never truncated.
 * The checker conservatively rejects parser warnings as well as errors.
 * A future UI must disclose the sensitive strings and the limited alert-switch
 * scope before exporting or replacing them. A matching analysis scope uses
 * the applied display filter; if its separate section is absent the caller
 * must make clear that the destination filter is retained. */
export function encodeProfile(sections, context) {
  const doc = validate({ kind: KIND, version: 1, engine: context.engine, sections }, context);
  const text = JSON.stringify(doc, null, 2) + "\n";
  requireProfile(new TextEncoder().encode(text).length <= byteLimit(context), "Oversized profile");
  return text;
}

/** Return a detached preview or throw. No partial state is applied or saved. */
export function stageProfile(text, context) {
  return validate(parse(text, byteLimit(context)), context);
}

/** Stage a replacement against the current destination's applied alert settings.
 * Neither alert section is implicitly added to the returned preview. A selected
 * custom bundle can conflict with retained switches; selected switches can
 * likewise conflict with retained custom rules. Require the omitted section
 * from a trusted destination snapshot and validate the effective combination
 * on a detached engine. The same bounded custom bundle limits apply to this
 * snapshot; an oversized retained bundle must be resolved separately.
 *
 * The caller must stage again with current applied settings after confirmation
 * (before mutating any section), and not apply a preview from a stale snapshot.
 * This function does not save settings or execute rules on the active capture.
 */
export function stageProfileForApply(text, context, destination) {
  const staged = stageProfile(text, context);
  const { sections } = staged;
  const hasCustom = Object.hasOwn(sections, "watchCustom");
  const hasSwitches = Object.hasOwn(sections, "watchRuleSwitches");
  if (hasCustom === hasSwitches) return staged;

  if (hasCustom) {
    const switches = watchRuleSwitches(destination?.watchRuleSwitches, context.watchLibrary);
    validateWatchCustom({ watchCustom: sections.watchCustom, watchRuleSwitches: switches },
      context.checkWatchCustom);
  } else {
    const custom = watchCustom(destination?.watchCustom);
    // With no retained custom rules, preserve the existing switch-only
    // semantics (example-library remarks are not custom-rule failures).
    if (custom.rules.trim() || custom.lists.length) {
      validateWatchCustom({ watchCustom: custom, watchRuleSwitches: sections.watchRuleSwitches },
        context.checkWatchCustom);
    }
  }
  return staged;
}
