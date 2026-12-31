// Portable display profiles (#882). Run from check.mjs against the current Wasm build.
import assert from "node:assert/strict";
import { MAX_COLUMNS, TIME_FORMATS } from "../../web/columns.mjs";
import { encodeColoringProfile, stageColoringProfile, encodeProfile, makeWatchCustomChecker, MAX_FILTER_PROFILE_BYTES, MAX_PROFILE_BYTES, stageProfile, stageProfileForApply } from "../../web/profile.mjs";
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
  checkWatchOptionsCodec(context, text);
  checkWatchCustomCodec(context, text);
  checkEffectiveWatchCodec(context, text);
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
    checkWatchOptionsSessions(Session, first, second, source, destination);
    checkWatchCustomSessions(Session, first, second, source, destination);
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


const watchOptions = { connections: "matching", alerts: "whole", fingerprints: true };

function checkWatchOptionsCodec(context, baseText) {
  for (const connections of ["whole", "matching"]) {
    for (const alerts of ["whole", "matching"]) {
      for (const fingerprints of [false, true]) {
        const selected = { watchOptions: { connections, alerts, fingerprints } };
        const text = encodeProfile(selected, context);
        const preview = stageProfile(text, context);
        assert.deepEqual(preview.sections, selected);
        assert.equal(encodeProfile(preview.sections, context), text);
        preview.sections.watchOptions.connections = connections === "whole" ? "matching" : "whole";
        preview.sections.watchOptions.fingerprints = !fingerprints;
        assert.equal(encodeProfile(selected, context), text);
        assert.deepEqual(stageProfile(text, context).sections, selected);
      }
    }
  }
  const selected = { watchOptions };
  const text = encodeProfile(selected, context);
  assert.doesNotMatch(text, /private\.pcap|displayFilter|watchRuleSwitches/);
  assert.equal(Object.hasOwn(stageProfile(baseText, context).sections, "watchOptions"), false);
  const reject = invalid => {
    assert.throws(() => encodeProfile({ watchOptions: invalid }, context));
    assert.throws(() => stageProfile(JSON.stringify({ ...JSON.parse(baseText),
      sections: { watchOptions: invalid } }), context));
  };
  for (const invalid of [
    null, [], {}, { connections: "matching", alerts: "whole" },
    { ...watchOptions, connections: true }, { ...watchOptions, alerts: "filtered" },
    { ...watchOptions, alerts: "WHOLE" }, { ...watchOptions, fingerprints: "false" },
    { ...watchOptions, fingerprints: 0 }, { ...watchOptions, fingerprints: null },
    { ...watchOptions, filter: "private" }, { ...watchOptions, rows: [] },
    { ...watchOptions, selectors: [] }, { ...watchOptions, source: "private.pcap" },
  ]) reject(invalid);
  assert.throws(() => stageProfile(text.replace('"alerts":', '"alerts":"matching","\\u0061lerts":'), context), /Duplicate/);
}

function checkWatchOptionsSessions(Session, first, second, source, destination) {
  const parser = Session.streaming();
  try {
    const context = (session, base) => ({
      ...base, watchLibrary: JSON.parse(session.stats_library()),
      checkFilters: text => parser.set_rules(text, new Uint8Array(text.split("\n").length)),
    });
    const src = context(first, source);
    const dst = context(second, destination);
    const selected = {
      watchOptions, displayFilter: { applied: "frame.number == 2" },
      watchRuleSwitches: { off: ["Conn::Repeated_Failures"], on: ["Example::DNS::NXDOMAIN_Storm"] },
    };
    const baseline = { ...selected, watchOptions: { connections: "whole", alerts: "matching", fingerprints: false } };
    // Mimic the existing stats.js adapter without changing it: the chosen
    // scope controls the pass filter, while fingerprints control the schema.
    const pass = (session, sections, tab) => {
      const options = sections.watchOptions;
      const applied = sections.displayFilter.applied;
      assert.equal(JSON.parse(session.set_filter(applied)).ok, true);
      assert.deepEqual(Array.from(session.scan(0, session.frames()), i => i + 1), [2]);
      const filter = options[tab] === "whole" ? "" : applied;
      const spec = options.fingerprints ? "conn,0,fingerprints" : "conn,0";
      assert.equal(JSON.parse(session.stats_begin(spec, filter)).ok, true);
      while (session.stats_progress()[2] === 0) assert.ok(session.stats_step(5) > 0);
      assert.equal(session.stats_progress()[2], 1);
      const result = JSON.parse(session.stats_result());
      assert.equal(result.ok, true);
      const log = name => result.logs.find(l => l.name === name);
      const ssl = log("ssl").fields, ssh = log("ssh").fields;
      for (const field of ["ja3", "ja3s", "ja4"]) assert.equal(ssl.includes(field), options.fingerprints);
      for (const field of ["hassh", "hasshServer"]) assert.equal(ssh.includes(field), options.fingerprints);
      const { off, on } = sections.watchRuleSwitches;
      const notices = JSON.parse(session.stats_notices(off.join("\n"), on.join("\n"), "", [], []));
      assert.equal(notices.ok, true);
      assert.equal(notices.remark, "");
      const notes = notices.rows.map(row => row[notices.fields.indexOf("note")]);
      const whole = options[tab] === "whole";
      assert.equal(result.rows.length, whole ? 8 : 1);
      assert.equal(log("dns").rows.length, whole ? 8 : 1);
      assert.deepEqual(notes, whole ? ["DNS::NXDOMAIN_Storm"] : []);
      assert.deepEqual(notices.triggers, whole ? [3] : []);
      assert.equal(notices.selectors.length, whole ? 1 : 0);
      if (whole) {
        assert.equal(JSON.parse(session.set_filter(notices.selectors[0])).ok, true);
        assert.deepEqual(Array.from(session.scan(0, session.frames()), i => i + 1), [3, 4, 7, 8, 15, 16]);
        assert.equal(JSON.parse(session.set_filter(applied)).ok, true);
      }
      return { rows: result.rows, dns: log("dns").rows, ssl, ssh, notes, notices: notices.rows, selectors: notices.selectors, triggers: notices.triggers };
    };
    const expected = ["connections", "alerts"].map(tab => pass(first, selected, tab));
    const before = ["connections", "alerts"].map(tab => pass(second, baseline, tab));
    assert.notDeepEqual(before, expected);
    const unchanged = second.stats_result();
    const text = encodeProfile(selected, src);
    const preview = stageProfile(text, dst);
    assert.throws(() => stageProfile(text.replace('"alerts": "whole"', '"alerts": "other"'), dst), /analysis scope/);
    assert.equal(second.stats_result(), unchanged, "preview and rejection changed the active statistics pass");
    assert.deepEqual(Array.from(second.scan(0, second.frames()), i => i + 1), [2]);
    assert.deepEqual(["connections", "alerts"].map(tab => pass(second, preview.sections, tab)), expected);
  } finally {
    parser.free();
  }
}

const customRules = [
  'set selected domain from "intel/targets.txt"',
  'rule My::Selected_DNS {',
  '    log dns',
  '    where query in $selected',
  '    group query',
  '    above 0',
  '}',
  '',
].join("\n");
const watchCustom = { rules: customRules, lists: [{ name: "targets.txt", text: "wwww.example.com\n" }] };

function checkWatchCustomCodec(context, baseText) {
  const calls = [];
  const checkWatchCustom = (rules, lists, switches) => {
    calls.push({ rules, lists: lists.map(list => ({ ...list })), switches });
    return '{"ok":true,"remark":""}';
  };
  const checked = { ...context, checkWatchCustom };
  const selected = { columns, watchCustom };
  const text = encodeProfile(selected, checked);
  const staged = stageProfile(text, checked);
  assert.deepEqual(staged.sections, selected);
  assert.deepEqual(calls.at(-1), { ...watchCustom, switches: { off: [], on: [] } });
  staged.sections.watchCustom.rules = "";
  staged.sections.watchCustom.lists[0].text = "changed";
  assert.equal(encodeProfile(selected, checked), text);
  assert.doesNotMatch(text, /private\.pcap|selectors|triggers|watchRuleSwitches/);
  assert.equal(Object.hasOwn(stageProfile(baseText, checked).sections, "watchCustom"), false);
  assert.throws(() => stageProfile(text, context), /validation unavailable/);
  assert.throws(() => encodeProfile(selected, context), /validation unavailable/);
  const clear = { watchCustom: { rules: "", lists: [] } };
  assert.deepEqual(stageProfile(encodeProfile(clear, checked), checked).sections, clear);
  const reject = value => {
    const count = calls.length;
    assert.throws(() => encodeProfile({ watchCustom: value }, checked));
    assert.throws(() => stageProfile(JSON.stringify({ ...JSON.parse(baseText),
      sections: { watchCustom: value } }), checked));
    assert.equal(calls.length, count, "structurally invalid input must not reach the engine");
  };
  for (const v of [
    null, [], {}, { rules: "", lists: "" }, { rules: 3, lists: [] },
    { ...watchCustom, rows: [] }, { ...watchCustom, rules: "\u0000" },
    { ...watchCustom, rules: "\ud800" }, { ...watchCustom, rules: " " },
    { ...watchCustom, lists: Array.from({ length: 17 }, (_, i) => ({ name: "a" + i, text: "" })) },
    { ...watchCustom, lists: [watchCustom.lists[0], watchCustom.lists[0]] },
    { ...watchCustom, lists: [{ name: "", text: "" }] },
    { ...watchCustom, lists: [{ name: "..", text: "" }] },
    { ...watchCustom, lists: [{ name: "a/b", text: "" }] },
    { ...watchCustom, lists: [{ name: "a\\b", text: "" }] },
    { ...watchCustom, lists: [{ name: "a\n", text: "" }] },
    { ...watchCustom, lists: [{ name: "a", text: 5 }] },
    { ...watchCustom, lists: [{ name: "a", text: "\u001b" }] },
    { ...watchCustom, lists: [{ name: "a", text: "", path: "/private/a" }] },
    { rules: "é".repeat(MAX_FILTER_PROFILE_BYTES / 2), lists: [{ name: "a", text: "x" }] },
  ]) reject(v);
  assert.throws(() => encodeProfile({ watchCustom: { ...watchCustom, lists: Array(1) } }, checked));
  assert.throws(() => stageProfile(text.replace('"name":', '"name":"duplicate","\\u006eame":'), checked), /Duplicate/);
  for (const result of ["not JSON", '{"ok":false,"message":"PRIVATE_LIST_SENTINEL"}',
    '{"ok":true,"remark":"PRIVATE_LIST_SENTINEL"}', '{"ok":true}', '{"ok":1,"remark":""}']) {
    assert.throws(() => stageProfile(text, { ...checked, checkWatchCustom: () => result }),
      error => /custom rule|custom rules/.test(error.message) && !error.message.includes("PRIVATE_LIST_SENTINEL"));
  }
  assert.throws(() => stageProfile(text, {
    ...checked, checkWatchCustom: () => { throw new Error("PRIVATE_LIST_SENTINEL"); },
  }), /Profile custom rule validation unavailable$/);
  // A profile with explicitly selected multi-line/Unicode content may exceed
  // the column-only limit, but must still stay within the total UTF-8 cap.
  const large = { watchCustom: { rules: "# café\r\n" + customRules,
    lists: [{ name: "targets.txt", text: "example.test\n".repeat(3000) }] } };
  const big = encodeProfile(large, checked);
  assert.ok(new TextEncoder().encode(big).length > MAX_PROFILE_BYTES);
  assert.deepEqual(stageProfile(big, checked).sections, large);
  assert.throws(() => stageProfile(big, context), /oversized/);
  assert.throws(() => stageProfile(" ".repeat(MAX_FILTER_PROFILE_BYTES + 1), checked), /oversized/);
  // JSON escaping has its own cost even below the raw byte cap.
  assert.throws(() => encodeProfile({ watchCustom: { rules: "# " + "\n".repeat(140000), lists: [] } }, checked),
    /Oversized profile/);
}

function checkWatchCustomSessions(Session, first, second, source, destination) {
  const ready = (session, base) => {
    assert.ok(JSON.parse(session.stats_begin("conn,0,fingerprints", "")).ok);
    while (session.stats_progress()[2] === 0) assert.ok(session.stats_step(5) > 0);
    assert.equal(session.stats_progress()[2], 1);
    return { ...base, watchLibrary: JSON.parse(session.stats_library()),
      checkWatchCustom: makeWatchCustomChecker(Session) };
  };
  const src = ready(first, source), dst = ready(second, destination);
  const switches = { off: ["DNS::NXDOMAIN_Storm"], on: [] };
  const selected = { watchRuleSwitches: switches, watchCustom };
  const baseline = { watchRuleSwitches: switches, watchCustom: { rules: customRules,
    lists: [{ name: "targets.txt", text: "nosuchhost.example.org\n" }] } };
  const run = (session, sections) => {
    const { off, on } = sections.watchRuleSwitches;
    const { rules, lists } = sections.watchCustom;
    const result = JSON.parse(session.stats_notices(off.join("\n"), on.join("\n"), rules,
      lists.map(list => list.name), lists.map(list => list.text)));
    assert.equal(result.ok, true);
    assert.equal(result.remark, "");
    assert.deepEqual(result.rows.map(row => row[result.fields.indexOf("note")]), ["My::Selected_DNS"]);
    assert.deepEqual(result.triggers, [1]);
    assert.equal(result.selectors.length, 1);
    assert.ok(JSON.parse(session.set_filter(result.selectors[0])).ok);
    const frames = Array.from(session.scan(0, session.frames()), i => i + 1);
    return { rows: result.rows, selectors: result.selectors, triggers: result.triggers, frames };
  };
  const expected = run(first, selected);
  assert.deepEqual(expected.frames, [3, 4]);
  const before = run(second, baseline);
  assert.deepEqual(before.frames, [7, 8]);
  const unchanged = second.stats_result();
  const portable = encodeProfile(selected, src);
  const pending = stageProfile(portable, dst);
  assert.deepEqual(pending.sections, selected);

  // The actual parser returns ok:true plus a remark when a required list
  // was not picked. That must be an atomic rejection, not a successful import.
  const missing = JSON.parse(dst.checkWatchCustom(customRules, [], switches));
  assert.equal(missing.ok, true);
  assert.match(missing.remark, /wait for targets\.txt/);
  const reject = custom => {
    assert.throws(() => encodeProfile({ watchRuleSwitches: switches, watchCustom: custom }, src),
      /Invalid or incomplete profile custom rules/);
    assert.throws(() => stageProfile(JSON.stringify({ ...JSON.parse(portable),
      sections: { watchRuleSwitches: switches, watchCustom: custom } }), dst),
    /Invalid or incomplete profile custom rules/);
  };
  reject({ rules: customRules, lists: [] });
  reject({ rules: customRules, lists: [{ name: "other.txt", text: watchCustom.lists[0].text }] });
  reject({ rules: customRules.replace("above 0", "not_a_rule_key 0"), lists: watchCustom.lists });
  reject({ rules: customRules, lists: [{ name: "targets.txt", text: "invalid domain !\n" }] });
  reject({ rules: 'set a domain from "one/targets.txt"\n' + customRules, lists: watchCustom.lists });
  // Disabling a built-in and explicitly supplying a custom rule with that
  // name is valid together, but invalid against default active switches.
  const renamed = { ...watchCustom, rules: customRules.replace("My::Selected_DNS", "DNS::NXDOMAIN_Storm") };
  assert.throws(() => encodeProfile({ watchCustom: renamed }, src), /Invalid or incomplete profile custom rules/);
  assert.deepEqual(stageProfile(encodeProfile({ watchRuleSwitches: switches, watchCustom: renamed }, src),
    dst).sections.watchCustom, renamed);
  // The scratch parser enables fingerprints without altering real passes.
  const fingerprintRule = { rules: 'rule My::Fingerprint {\n log ssl\n where ja3 == "demo"\n group ja3\n above 0\n}\n', lists: [] };
  assert.deepEqual(stageProfile(encodeProfile({ watchCustom: fingerprintRule }, src), dst).sections.watchCustom,
    fingerprintRule);
  // A source-valid custom-only profile collides with a destination-enabled
  // example. Conversely a source-valid switch-only profile collides with a
  // retained custom rule. Both directions must fail before any mutation.
  const example = { ...watchCustom, rules: customRules.replace("My::Selected_DNS", "Example::DNS::NXDOMAIN_Storm") };
  const exampleOn = { off: [], on: ["Example::DNS::NXDOMAIN_Storm"] };
  const defaults = { off: [], on: [] };
  const customOnly = encodeProfile({ watchCustom: example }, src);
  const switchesOnly = encodeProfile({ watchRuleSwitches: exampleOn }, src);
  assert.deepEqual(stageProfile(customOnly, dst).sections, { watchCustom: example });
  assert.deepEqual(stageProfile(switchesOnly, dst).sections, { watchRuleSwitches: exampleOn });
  assert.throws(() => stageProfileForApply(customOnly, dst, { watchRuleSwitches: exampleOn }),
    /Invalid or incomplete profile custom rules/);
  assert.throws(() => stageProfileForApply(switchesOnly, dst, { watchCustom: example }),
    /Invalid or incomplete profile custom rules/);
  assert.deepEqual(stageProfileForApply(customOnly, dst, { watchRuleSwitches: defaults }).sections, { watchCustom: example });
  assert.deepEqual(stageProfileForApply(switchesOnly, dst, { watchCustom }).sections, { watchRuleSwitches: exampleOn });
  // A changed destination after preview is not authorized by the older result.
  assert.throws(() => stageProfileForApply(customOnly, dst, { watchRuleSwitches: exampleOn }),
    /Invalid or incomplete profile custom rules/);
  // Full replacement ignores old alert state and still verifies the new pair.
  assert.deepEqual(stageProfileForApply(portable, dst, {
    watchRuleSwitches: exampleOn, watchCustom: example,
  }).sections, selected);
  assert.equal(second.stats_result(), unchanged, "preview and rejected imports changed active statistics");
  assert.deepEqual(Array.from(second.scan(0, second.frames()), i => i + 1), before.frames);
  assert.deepEqual(run(second, pending.sections), expected);
  assert.equal(first.stats_progress()[2], 1);
}

function checkEffectiveWatchCodec(context, baseText) {
  const defaults = { off: [], on: [] };
  const disabled = { off: ["DNS::NXDOMAIN_Storm"], on: [] };
  const empty = { rules: "", lists: [] };
  const customOnly = { watchCustom };
  const switchesOnly = { watchRuleSwitches: disabled };
  const both = { ...customOnly, ...switchesOnly };
  const calls = [];
  const checked = { ...context, watchLibrary: { ok: true, rules: [
    { source: "built-in", key: "DNS::NXDOMAIN_Storm" },
  ] }, checkWatchCustom: (rules, lists, switches) => {
    calls.push(structuredClone({ rules, lists, switches }));
    return '{"ok":true,"remark":""}';
  } };
  const customText = encodeProfile(customOnly, checked);
  const switchText = encodeProfile(switchesOnly, checked);
  const bothText = encodeProfile(both, checked);
  const target = { watchRuleSwitches: disabled, watchCustom };
  const oldTarget = structuredClone(target);
  // Neither a no-alert profile nor a full replacement consults retained alert settings.
  assert.deepEqual(stageProfileForApply(baseText, context).sections, stageProfile(baseText, context).sections);
  assert.deepEqual(stageProfileForApply(bothText, checked).sections, both);
  assert.deepEqual(stageProfileForApply(customText, checked, target).sections, customOnly);
  assert.deepEqual(calls.at(-1), { ...watchCustom, switches: disabled });
  assert.deepEqual(stageProfileForApply(switchText, checked, target).sections, switchesOnly);
  assert.deepEqual(calls.at(-1), { ...watchCustom, switches: disabled });
  assert.deepEqual(target, oldTarget);
  const before = calls.length;
  assert.deepEqual(stageProfileForApply(switchText, checked, { watchCustom: empty }).sections, switchesOnly);
  assert.equal(calls.length, before, "empty retained custom settings need no custom parser");
  for (const invalid of [undefined, {}, { watchRuleSwitches: { off: ["private-unknown"], on: [] } }]) {
    assert.throws(() => stageProfileForApply(customText, checked, invalid));
  }
  for (const invalid of [undefined, {}, { watchCustom: { ...empty, lists: [{ name: "private", text: "x" }] } },
    { watchCustom: { rules: "x".repeat(MAX_FILTER_PROFILE_BYTES + 1), lists: [] } }]) {
    assert.throws(() => stageProfileForApply(switchText, checked, invalid));
  }
  assert.throws(() => stageProfileForApply(switchText, { ...checked, checkWatchCustom: undefined }, target),
    /validation unavailable/);
  const conflicting = { ...checked, checkWatchCustom: (rules, lists, switches) =>
    switches.off.length ? '{"ok":true,"remark":"PRIVATE_RETAINED_SENTINEL"}' : '{"ok":true,"remark":""}' };
  assert.throws(() => stageProfileForApply(customText, conflicting, target),
    err => /Invalid or incomplete/.test(err.message) && !err.message.includes("PRIVATE_RETAINED_SENTINEL"));
  assert.throws(() => stageProfileForApply(switchText, conflicting, target),
    err => /Invalid or incomplete/.test(err.message) && !err.message.includes("PRIVATE_RETAINED_SENTINEL"));
  assert.deepEqual(target, oldTarget);
  assert.deepEqual(stageProfileForApply(customText, checked, { watchRuleSwitches: defaults }).sections, customOnly);
}

// Exercise the async UI adapter with the real rule parser. Invalid disabled
// rules and incomplete parser answers are not accepted as an empty success.
export async function checkColoringProfile(Session, checkFilters, bytes) {
  const active = Session.streaming();
  try {
    active.push(bytes);
    active.finish();
    const ids = Uint32Array.from({ length: active.frames() }, (_, i) => i);
    const before = Array.from(active.rule_colors(ids));
    const check = async rules => {
      return JSON.parse(checkFilters(toWorker(rules).text));
    };
    const rules = [
      { name: "<private>&", filter: "frame.number == 4", color: 1, on: true },
      { name: "Disabled", filter: "frame.number == 8", color: 2, on: false },
      { name: "Fallback", filter: "dns", color: 3, on: true },
    ];
    const encoded = await encodeColoringProfile(rules, engine, check);
    assert.deepEqual(JSON.parse(encoded.text).sections, { coloringRules: rules });
    const staged = await stageColoringProfile(encoded.text, engine, check);
    assert.deepEqual(staged, rules);
    assert.deepEqual(Array.from(active.rule_colors(ids)), before);
    const { text, enabled } = toWorker(staged);
    assert.ok(JSON.parse(active.set_rules(text, enabled)).every(r => r.ok));
    assert.equal(active.rule_colors(ids)[3], 0);
    assert.equal(active.rule_colors(ids)[7], 2);
    const extra = JSON.parse(encoded.text);
    extra.sections.appearance = appearance;
    // The coloring editor has no column catalog; diagnose the wrong kind
    // of profile rather than reporting its perfectly valid columns as unsupported.
    const namedColumns = encodeProfile({ columns }, { engine, available: columns.columns });
    await assert.rejects(stageColoringProfile(namedColumns, engine, () => assert.fail("wrong section checked")),
      /Choose a coloring-rules-only profile/);
    await assert.rejects(stageColoringProfile(JSON.stringify(extra), engine, () => assert.fail("mixed profile checked")),
      /Choose a coloring-rules-only profile/);
    const bad = [
      encoded.text.replace("frame.number == 8", "unknown.field"),
      encoded.text.replace(engine.revision, "b".repeat(40)),
      JSON.stringify(extra), "{", " ".repeat(MAX_FILTER_PROFILE_BYTES + 1),
      encoded.text.replace('"on": false', '"on":false,"on":true'),
    ];
    for (const input of bad) await assert.rejects(stageColoringProfile(input, engine, check));
    for (const test of [async () => null, async () => [], async () => [{ ok: true }],
      async () => rules.map((_, i) => ({ ok: i !== 1 }))]) {
      await assert.rejects(stageColoringProfile(encoded.text, engine, test));
    }
    const cleared = await encodeColoringProfile([], engine, () => assert.fail("empty list needs no parser"));
    assert.deepEqual(await stageColoringProfile(cleared.text, engine), []);
    assert.equal(active.rule_colors(ids)[3], 0, "rejected imports must not mutate the active session");
    console.log("Coloring profiles: actual async Wasm validation, ordered rule colors and wrong-section diagnostics");
  } finally {
    active.free();
  }
}
