// Portable display profiles (#882). Run from check.mjs against the current Wasm build.
import assert from "node:assert/strict";
import { MAX_COLUMNS, TIME_FORMATS } from "../../web/columns.mjs";
import { encodeProfile, MAX_FILTER_PROFILE_BYTES, MAX_PROFILE_BYTES, stageProfile } from "../../web/profile.mjs";
import { MAX_FILTER, MAX_NAME, MAX_RULES, PALETTE, toWorker } from "../../web/rules.mjs";

// Synthetic metadata: the codec checks exact agreement, not the current release number.
const engine = { version: "0.2.0", revision: "a".repeat(40) };
const columns = { summary: false, columns: ["dns.qry.name", "frame.number", "frame.time_epoch"], time: "r" };
const appearance = { colors: false, theme: "dark", names: { mac: true, ports: false, dns: true } };

export function checkProfileCodec() {
  const available = Array.from({ length: MAX_COLUMNS + 1 }, (_, i) => "field." + i);
  const context = { engine, available: [...columns.columns, ...available], capture: "private.pcap" };
  const sections = { columns, appearance };
  const text = encodeProfile(sections, context);
  assert.equal(text.includes("private.pcap"), false);
  assert.equal(text.includes("field.0"), false);
  const preview = stageProfile(text, context);
  assert.deepEqual(preview.sections, sections);
  assert.equal(encodeProfile(preview.sections, context), text);
  preview.sections.columns.columns.reverse();
  preview.sections.appearance.names.mac = false;
  assert.equal(encodeProfile(sections, context), text);

  const roundTrip = selected => assert.deepEqual(stageProfile(encodeProfile(selected, context), context).sections, selected);
  roundTrip({ appearance });
  roundTrip({ columns: { summary: true, columns: null, time: "raw" } });
  for (const { value: time } of TIME_FORMATS) {
    roundTrip({ columns: { summary: false, columns: null, time } });
    roundTrip({ columns: { summary: false, columns: available.slice(0, MAX_COLUMNS), time } });
  }

  const reject = selected => {
    assert.throws(() => encodeProfile(selected, context));
    assert.throws(() => stageProfile(JSON.stringify({ ...JSON.parse(text), sections: selected }), context));
  };
  for (const list of [[], available, ["frame.number", "frame.number"], ["unknown"], ["frame.number\nip.src"], [null], "dns"]) {
    reject({ columns: { ...columns, columns: list } });
  }
  for (const invalid of [{}, null, [], { capture: "private.pcap" }, { filter: "dns" },
    { columns: { ...columns, time: "local" } }, { columns: { ...columns, summary: true } },
    { columns: { ...columns, path: "/private" } }, { appearance: { ...appearance, theme: "other" } },
    { appearance: { ...appearance, names: { dns: true } } },
    { columns, appearance: { ...appearance, colors: 0 } }]) reject(invalid);

  const fail = (input, pattern) => assert.throws(() => stageProfile(input, context), pattern);
  fail(text.replace("oxishark-profile", "oxishark-report"), /format/);
  fail(text.replace('"version": 1', '"version": 2'), /format/);
  fail(text.replace(engine.revision, "b".repeat(40)), /build/);
  fail(text.replace(engine.version, "0.3.0"), /build/);
  fail(text.replace('"theme":', '"th\\u0065me":"light","theme":'), /Duplicate/);
  fail(text.replace('"kind":', '"kind":"bad","kind":'), /Duplicate/);
  fail(text.replace('"sections": {', '"sections": {"__proto__":{},'), /section/);
  fail(text.replace('"engine": {', '"engine": {"constructor":false,'), /property/);
  fail(text.slice(0, -2), /JSON/);
  fail('{"private.pcap": invalid}', /Invalid profile JSON$/);
  fail(text.replace('"theme":', '"0:[{}]":true,"theme":'), /property/);
  fail("[".repeat(5000) + "]".repeat(5000), /nesting/);
  fail(" ".repeat(MAX_PROFILE_BYTES + 1), /oversized/);
  fail('"' + "é".repeat(MAX_PROFILE_BYTES / 2) + '"', /oversized/);
  assert.throws(() => stageProfile(text, { engine, available: ["frame.number"] }), /field/);
  assert.throws(() => encodeProfile(sections, { ...context, engine: { ...engine, revision: "" } }), /build/);
  assert.equal(encodeProfile(sections, context), text);
  checkFilterProfileCodec(context, text);
  checkWatchRuleSwitchCodec(context, text);
}



const displayFilter = { applied: "dns.flags.rcode == 3" };
const coloringRules = [
  { name: "Disabled first", filter: "frame.number == 4", color: 0, on: false },
  { name: "DNS errors —例 📡", filter: "dns.flags.rcode == 3", color: 7, on: true },
  { name: "Other packets", filter: "frame.number >= 1", color: 9, on: true },
];

function checkFilterProfileCodec(context, text) {
  const submitted = [];
  const checkFilters = expressions => {
    const filters = expressions.split("\n");
    submitted.push(filters);
    return JSON.stringify(filters.map(filter => ({ ok: filter !== "invalid (" })));
  };
  const withChecker = { ...context, checkFilters };
  const selected = { columns, displayFilter, coloringRules };
  const exported = encodeProfile(selected, withChecker);
  assert.deepEqual(submitted.at(-1), [displayFilter.applied, ...coloringRules.map(rule => rule.filter)]);
  const staged = stageProfile(exported, withChecker);
  assert.deepEqual(staged.sections, selected);
  assert.deepEqual(submitted.at(-1), submitted.at(-2));
  staged.sections.coloringRules.reverse();
  staged.sections.coloringRules[0].name = "changed";
  staged.sections.displayFilter.applied = "";
  assert.equal(encodeProfile(selected, withChecker), exported);
  assert.doesNotMatch(exported, /private\.pcap/);

  // Empty sections mean explicitly clear, while an omitted section stays
  // absent. A legacy columns-only adapter must refuse these new sections.
  const cleared = { displayFilter: { applied: "" }, coloringRules: [] };
  const count = submitted.length;
  assert.deepEqual(stageProfile(encodeProfile(cleared, withChecker), withChecker).sections, cleared);
  assert.equal(submitted.length, count);
  assert.deepEqual(stageProfile(encodeProfile({ columns }, withChecker), withChecker).sections, { columns });
  assert.throws(() => stageProfile(exported, context), /validation unavailable/);
  assert.throws(() => encodeProfile(cleared, context), /validation unavailable/);
  assert.deepEqual(stageProfile(text, withChecker).sections, { columns, appearance });

  const reject = invalid => {
    assert.throws(() => encodeProfile(invalid, withChecker));
    assert.throws(() => stageProfile(JSON.stringify({ ...JSON.parse(text), sections: invalid }), withChecker));
  };
  for (const applied of [null, 5, "dns\nhttp", "dns\rhttp", "dns\u0000", "\ud800", "x".repeat(MAX_FILTER + 1), "invalid ("]) {
    reject({ displayFilter: { applied } });
  }
  const first = coloringRules[0];
  for (const change of [
    { name: "" }, { name: "x".repeat(MAX_NAME + 1) }, { filter: "" }, { filter: " dns" },
    { filter: "dns\nhttp" }, { filter: "invalid (" }, { filter: "x".repeat(MAX_FILTER + 1) },
    { color: -1 }, { color: PALETTE.length }, { color: 1.5 }, { on: "false" }, { extra: true },
  ]) reject({ coloringRules: [{ ...first, ...change }] });
  reject({ coloringRules: Array.from({ length: MAX_RULES + 1 }, () => first) });
  assert.throws(() => encodeProfile({ coloringRules: Array(1) }, withChecker));
  for (const checkFilters of [() => "bad JSON", () => "[]", () => '[{"ok":1}]',
    () => { throw new Error("PRIVATE_FILTER_SENTINEL"); }]) {
    const badContext = { ...context, checkFilters };
    assert.throws(() => stageProfile(exported, badContext), /Profile filter validation unavailable|Invalid profile filter expression/);
  }
  // Larger valid shape: preserve all 20 rules without silently applying the
  // old columns-only limit. The independent parser double accepts the text;
  // the actual filter semantics are exercised by the session check below.
  const large = { coloringRules: Array.from({ length: MAX_RULES }, (_, i) => ({
    name: "rule " + i, filter: "x".repeat(MAX_FILTER), color: 0, on: i % 2 === 0,
  })) };
  const largeText = encodeProfile(large, withChecker);
  assert.ok(new TextEncoder().encode(largeText).length > MAX_PROFILE_BYTES);
  assert.deepEqual(stageProfile(largeText, withChecker).sections, large);
  assert.throws(() => stageProfile(largeText, context), /oversized/);
  assert.throws(() => stageProfile(" ".repeat(MAX_FILTER_PROFILE_BYTES + 1), withChecker), /oversized/);
  assert.throws(() => stageProfile(exported.replace('"on": false', '"on": true,"\\u006fn": false'), withChecker), /Duplicate/);
}

export function checkProfileSessions(Session, bytes) {
  const first = Session.streaming();
  const second = Session.streaming();
  try {
    const open = session => {
      session.push(bytes);
      session.finish();
      return { engine, available: JSON.parse(session.info()).available };
    };
    const source = open(first);
    const destination = open(second);
    const ids = Uint32Array.from({ length: first.frames() }, (_, i) => i);
    const rows = (session, prefs) => {
      const layout = JSON.parse(session.set_columns(prefs.columns.join("\n")));
      assert.ok(layout.ok);
      assert.deepEqual(layout.columns.slice(0, layout.visible), columns.columns);
      assert.ok(session.set_time_format(prefs.time));
      return JSON.parse(session.rows(ids)).map(row => row.slice(0, layout.visible));
    };
    const expected = rows(first, columns);
    assert.equal(expected.length, 16);
    assert.deepEqual(expected[1].slice(1), ["2", "0.012000"]);
    const text = encodeProfile({ columns }, source);
    const before = second.rows(ids);
    assert.throws(() => stageProfile(text.replace("dns.qry.name", "unknown.field"), destination), /field/);
    const staged = stageProfile(text, destination);
    assert.equal(second.rows(ids), before, "preview and rejection must not change the active session");
    assert.deepEqual(rows(second, staged.sections.columns), expected);
    checkFilterProfileSessions(Session, first, second, ids, source, destination);
    checkWatchRuleSwitchSessions(first, second, source, destination);
  } finally {
    first.free();
    second.free();
  }
}

function checkFilterProfileSessions(Session, first, second, ids, source, destination) {
  // A scratch session has no capture and uses exactly the same Rust rule
  // parser as the capture-independent check_filters Wasm export. Do not
  // call set_filter/set_rules on either active session during validation.
  const parser = Session.streaming();
  try {
    const checkFilters = text => parser.set_rules(text, new Uint8Array(text.split("\n").length));
    const src = { ...source, checkFilters };
    const dst = { ...destination, checkFilters };
    const select = session => Array.from(session.scan(0, session.frames()), i => i + 1);
    const colors = session => Array.from(session.rule_colors(ids));
    const apply = (session, sections) => {
      assert.equal(JSON.parse(session.set_filter(sections.displayFilter.applied)).ok, true);
      const { text, enabled } = toWorker(sections.coloringRules);
      assert.ok(JSON.parse(session.set_rules(text, enabled)).every(result => result.ok));
    };
    const selected = { displayFilter, coloringRules };
    apply(first, selected);
    const known = [4, 8, 16];
    assert.deepEqual(select(first), known);
    assert.deepEqual(colors(first), Array.from(ids, i => known.includes(i + 1) ? 1 : 2));

    apply(second, {
      displayFilter: { applied: "frame.number == 2" },
      coloringRules: [{ name: "One", filter: "frame.number == 1", color: 4, on: true }],
    });
    const before = { selection: select(second), colors: colors(second) };
    assert.deepEqual(before.selection, [2]);
    assert.deepEqual(before.colors, [0, ...Array(ids.length - 1).fill(255)]);

    const text = encodeProfile(selected, src);
    const staged = stageProfile(text, dst);
    assert.throws(() => stageProfile(text.replace("frame.number == 4", "invalid ("), dst), /filter expression/);
    assert.deepEqual({ selection: select(second), colors: colors(second) }, before);
    apply(second, staged.sections);
    assert.deepEqual(select(second), select(first));
    assert.deepEqual(colors(second), colors(first));
  } finally {
    parser.free();
  }
}


const watchRuleSwitches = {
  off: ["DNS::NXDOMAIN_Storm", "Conn::Repeated_Failures"],
  on: ["Example::DNS::NXDOMAIN_Storm", "Example::SSH::Login_By_Password_Guesser"],
};

function checkWatchRuleSwitchCodec(context, baseText) {
  // The engine library contains capture-specific observations. None of
  // those fields, display names, definitions, or counts belongs in a profile.
  const watchLibrary = {
    ok: true,
    rules: [
      { source: "built-in", key: "DNS::NXDOMAIN_Storm", text: "PRIVATE_RULE_SENTINEL", alerts: 71983 },
      { source: "built-in", key: "Conn::Repeated_Failures" },
      { source: "built-in", key: "Scan::Port_Scan" },
      { source: "example", key: "Example::DNS::NXDOMAIN_Storm", name: "DNS::NXDOMAIN_Storm" },
      { source: "example", key: "Example::SSH::Login_By_Password_Guesser",
        needs: ["Example::SSH::Password_Guessing"] },
      { source: "example", key: "Example::SSH::Password_Guessing" },
    ],
  };
  const checked = { ...context, watchLibrary };
  const selected = { columns, watchRuleSwitches };
  const text = encodeProfile(selected, checked);
  const preview = stageProfile(text, checked);
  assert.deepEqual(preview.sections, selected);
  assert.doesNotMatch(text, /PRIVATE_RULE_SENTINEL|71983|private\.pcap|Password_Guessing"/);
  preview.sections.watchRuleSwitches.off.reverse();
  preview.sections.watchRuleSwitches.on.push("Example::SSH::Password_Guessing");
  assert.equal(encodeProfile(selected, checked), text);
  assert.throws(() => encodeProfile(selected, context), /library unavailable/);
  assert.throws(() => stageProfile(text, context), /library unavailable/);
  const reset = { watchRuleSwitches: { off: [], on: [] } };
  assert.deepEqual(stageProfile(encodeProfile(reset, checked), checked).sections, reset);
  assert.equal(Object.hasOwn(stageProfile(baseText, checked).sections, "watchRuleSwitches"), false);

  const reject = value => {
    assert.throws(() => encodeProfile({ watchRuleSwitches: value }, checked));
    assert.throws(() => stageProfile(JSON.stringify({ ...JSON.parse(baseText),
      sections: { watchRuleSwitches: value } }), checked));
  };
  for (const invalid of [
    null, [], { off: [] }, { off: "", on: [] }, { off: [], on: null },
    { off: [], on: [], custom: "private" }, { off: [], on: [], lists: [] },
    { off: ["DNS::NXDOMAIN_Storm", "DNS::NXDOMAIN_Storm"], on: [] },
    { off: [], on: ["Example::DNS::NXDOMAIN_Storm", "Example::DNS::NXDOMAIN_Storm"] },
    { off: ["Example::DNS::NXDOMAIN_Storm"], on: [] },
    { off: [], on: ["DNS::NXDOMAIN_Storm"] },
    { off: ["unknown"], on: [] }, { off: [], on: ["Example::unknown"] },
    { off: ["DNS::NXDOMAIN_Storm\n"], on: [] }, { off: [], on: [17] },
    { off: [], on: Array.from({ length: 257 }, (_, i) => "Example::Rule" + i) },
  ]) reject(invalid);
  assert.throws(() => encodeProfile({ watchRuleSwitches: { off: Array(1), on: [] } }, checked));
  assert.throws(() => stageProfile(text.replace('"off":', '"off":[],"\\u006fff":'), checked), /Duplicate/);
  for (const invalidLibrary of [
    { ok: false, rules: watchLibrary.rules }, { ok: true, rules: [] },
    { ok: true, rules: [...watchLibrary.rules, watchLibrary.rules[0]] },
    { ok: true, rules: [...watchLibrary.rules, { source: "external", key: "X" }] },
    { ok: true, rules: [...watchLibrary.rules, { source: "example", key: "X\n" }] },
    { ok: true, rules: Array(1) },
  ]) {
    assert.throws(() => stageProfile(text, { ...checked, watchLibrary: invalidLibrary }), /alert library/);
  }
}

function checkWatchRuleSwitchSessions(first, second, source, destination) {
  // Run the actual whole-input Connections pass on both captures. The
  // previous profile tests leave different filters/rules; the stats pass
  // uses its explicitly empty filter, as the default Alerts scope does.
  const ready = session => {
    assert.equal(JSON.parse(session.stats_begin("conn,0", "")).ok, true);
    while (session.stats_progress()[2] === 0) assert.ok(session.stats_step(5) > 0);
    assert.equal(session.stats_progress()[2], 1);
    const library = JSON.parse(session.stats_library());
    assert.equal(library.ok, true);
    return library;
  };
  const src = { ...source, watchLibrary: ready(first) };
  const dst = { ...destination, watchLibrary: ready(second) };
  const notices = (session, { off, on }) => {
    const result = JSON.parse(session.stats_notices(off.join("\n"), on.join("\n"), "", [], []));
    assert.equal(result.ok, true);
    return {
      builtin: result.builtin.map(({ name, on }) => [name, on]),
      notes: result.rows.map(row => row[result.fields.indexOf("note")]),
      rows: result.rows, selectors: result.selectors, triggers: result.triggers,
      remark: result.remark,
    };
  };
  const defaults = { off: [], on: [] };
  const before = notices(second, defaults);
  assert.deepEqual(before.notes, ["DNS::NXDOMAIN_Storm"]);
  assert.equal(before.selectors.length, 1);
  const expected = notices(first, watchRuleSwitches);
  assert.deepEqual(expected.notes, []);
  assert.equal(expected.selectors.length, 0);
  assert.deepEqual(expected.builtin.filter(([, on]) => !on).map(([name]) => name), watchRuleSwitches.off);
  // Enabling an example has an observable effect even below its DNS
  // threshold: the combined SSH example reports its disabled dependency.
  assert.match(expected.remark, /Example::SSH::Password_Guessing/);
  assert.doesNotMatch(before.remark, /Example::SSH::Password_Guessing/);
  const selected = { watchRuleSwitches };
  const text = encodeProfile(selected, src);
  const preview = stageProfile(text, dst);
  assert.throws(() => stageProfile(text.replace("Example::DNS::NXDOMAIN_Storm", "DNS::NXDOMAIN_Storm"), dst), /wrong-source/);
  assert.deepEqual(notices(second, defaults), before);
  assert.deepEqual(notices(second, preview.sections.watchRuleSwitches), expected);
  assert.deepEqual(notices(second, stageProfile(encodeProfile({ watchRuleSwitches: defaults }, src), dst)
    .sections.watchRuleSwitches), before);

  // An enabled built-in at the unchanged low threshold still yields the
  // same alert and precise packet selector when an unrelated switch changes.
  const keptAlert = { off: ["Conn::Repeated_Failures"], on: ["Example::DNS::NXDOMAIN_Storm"] };
  const kept = notices(first, keptAlert);
  assert.deepEqual(kept.notes, before.notes);
  assert.deepEqual(kept.rows, before.rows);
  assert.deepEqual(kept.selectors, before.selectors);
  assert.deepEqual(kept.triggers, before.triggers);
  const keptText = encodeProfile({ watchRuleSwitches: keptAlert }, src);
  assert.deepEqual(notices(second, stageProfile(keptText, dst).sections.watchRuleSwitches), kept);
}
