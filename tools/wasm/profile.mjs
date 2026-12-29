// Portable display profiles (#882). Run from check.mjs against the current Wasm build.
import assert from "node:assert/strict";
import { MAX_COLUMNS, TIME_FORMATS } from "../../web/columns.mjs";
import { encodeProfile, MAX_PROFILE_BYTES, stageProfile } from "../../web/profile.mjs";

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
  } finally {
    first.free();
    second.free();
  }
}
