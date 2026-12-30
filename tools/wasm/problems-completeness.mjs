// Release trust (#330): zero Problems rows are not proof that a capture or
// its stateful analysis is complete. Exercise actual native and Wasm engines
// on the same independent fixtures, not only on healthy captures.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";

export function checkProblemsCompleteness(Session, cli, dns, eviction) {
  const env = Object.fromEntries(Object.entries(process.env).filter(([key]) => !key.startsWith("OXISHARK_MAX_")));
  env.OXISHARK_COMPAT = "4.6.10";
  const run = (args, bytes, limits = {}) => spawnSync(cli, args, {
    input: bytes, encoding: "utf8", env: { ...env, ...limits },
  });
  const report = (bytes, scope, limits = {}, strict = false) => {
    const out = run(["problems", "-", "--json", "-Y", scope, ...(strict ? ["--ox-strict"] : [])], bytes, limits);
    return { out, data: JSON.parse(out.stdout) };
  };
  const direct = (bytes, fields, selector = "", limits = {}) =>
    run(["-n", "-r", "-", "-Y", selector, "-T", "fields", ...fields.flatMap(field => ["-e", field])], bytes, limits);
  const compare = (session, data, bytes, scope, status) => {
    assert.equal(JSON.parse(session.set_filter(scope)).ok, true);
    assert.equal(data.capture.scoped_frames, session.scan(0, session.frames()).length);
    assert.equal(JSON.parse(session.stats_begin("problems", scope)).ok, true);
    while (session.stats_progress()[2] === 0) assert.ok(session.stats_step(5) > 0);
    const web = JSON.parse(session.stats_result());
    assert.equal(web.ok, true);
    assert.equal(web.kind, "problems");
    assert.equal(data.groups.length, 19);
    assert.equal(web.groups.length, data.groups.length);
    for (const [i, group] of data.groups.entries()) {
      for (const key of ["id", "label", "severity", "summary", "filter", "count"])
        assert.deepEqual(group[key], web.groups[i][key], group.id + " " + key);
      const out = direct(bytes, ["frame.number"], group.selector);
      assert.equal(out.status, status, out.stderr);
      const frames = out.stdout.split("\n").filter(Boolean).map(Number);
      assert.equal(group.count, frames.length);
      assert.deepEqual(group.frames, frames.slice(0, 100));
      assert.equal(group.omitted_frames, Math.max(0, frames.length - 100));
      assert.equal(JSON.parse(session.set_filter(group.selector)).ok, true);
      assert.deepEqual(Array.from(session.scan(0, session.frames()), n => n + 1), frames);
    }
  };

  // The final NXDOMAIN response must disappear from both engines if its
  // record is cut short. Even an empty scope still has an incomplete input.
  for (const partial of [false, true]) {
    const bytes = partial ? dns.subarray(0, dns.length - 3) : dns;
    const last = partial ? 15 : 16;
    const session = Session.streaming();
    try {
      session.push(bytes);
      session.finish();
      assert.equal(session.frames(), last);
      const warning = JSON.parse(session.info()).warning;
      if (partial) assert.match(warning, /truncated record after frame 15/);
      else assert.equal(warning, null);
      assert.ok(Object.values(JSON.parse(session.lost_state())).every(n => n === 0));
      for (const [scope, scoped, expected] of [
        ["", last, partial ? [4, 8] : [4, 8, 16]],
        ["frame.number >= 8", last - 7, partial ? [8] : [8, 16]],
        ["frame.number > 100", 0, []],
      ]) {
        const { out, data } = report(bytes, scope);
        const status = partial ? 14 : 0;
        assert.equal(out.status, status, out.stderr);
        assert.equal(out.stderr.includes("cut short"), partial);
        assert.deepEqual(data.capture, { frames: last, scoped_frames: scoped, read_status: partial ? "partial" : "complete" });
        assert.equal(data.analysis_complete, !partial);
        assert.ok(Object.values(data.lost_state).every(n => n === 0));
        const nx = data.groups.find(group => group.id === "nxdomain");
        assert.deepEqual(nx.frames, expected);
        compare(session, data, bytes, scope, status);
      }
    } finally { session.free(); }
  }

  // Native can explicitly constrain the TCP tracker; the browser engine
  // uses its own fixed limits, not the native environment variable. Test
  // the limited native path separately, without claiming forced Web loss.
  const one = { OXISHARK_MAX_FLOWS: "1" }, two = { OXISHARK_MAX_FLOWS: "2" };
  for (const partial of [false, true]) {
    const bytes = partial ? eviction.subarray(0, eviction.length - 3) : eviction;
    const last = partial ? 9 : 10;
    for (const [scope, scoped] of [["frame.number >= 8", last - 7], ["frame.number > 100", 0]]) {
      for (const [limit, lost] of [[one, 2], [two, 0]]) {
        const plain = report(bytes, scope, limit);
        const strict = report(bytes, scope, limit, true);
        assert.equal(plain.out.status, partial ? 14 : 0, plain.out.stderr);
        assert.equal(strict.out.status, partial ? 14 : lost ? 20 : 0, strict.out.stderr);
        assert.equal(plain.out.stdout, strict.out.stdout);
        assert.equal(plain.out.stderr, strict.out.stderr);
        assert.equal(strict.out.stderr.includes("forgot 2 TCP conversations"), lost !== 0);
        assert.equal(strict.out.stderr.includes("cut short"), partial);
        assert.deepEqual(strict.data.capture,
          { frames: last, scoped_frames: scoped, read_status: partial ? "partial" : "complete" });
        assert.equal(strict.data.lost_state.tcp_conversations, lost);
        assert.equal(strict.data.analysis_complete, !partial && lost === 0);
        assert.equal(strict.data.groups.length, 19);
        assert.ok(strict.data.groups.every(g => g.count === 0 && g.frames.length === 0 && g.omitted_frames === 0));
      }
    }
  }
  // The same cap must not change packet-local values or imply a failed
  // read, while the stateful split request needs both conversations.
  const local = ["frame.number", "ip.src", "ip.dst", "tcp.srcport", "tcp.dstport", "tcp.seq_raw",
    "tcp.ack_raw", "tcp.flags", "tcp.len"];
  const small = direct(eviction, local, "", one), roomy = direct(eviction, local, "", two);
  assert.equal(small.status, 0);
  assert.equal(roomy.status, 0);
  assert.equal(small.stderr, "");
  assert.equal(roomy.stderr, "");
  assert.equal(small.stdout, roomy.stdout);
  assert.equal(roomy.stdout.trimEnd().split("\n").length, 10);
  const fields = ["frame.number", "http.host"];
  const lost = direct(eviction, fields, "", one), complete = direct(eviction, fields, "", two);
  assert.equal(lost.status, 0);
  assert.equal(complete.status, 0);
  assert.match(lost.stderr, /forgot 2 TCP conversations/);
  assert.equal(complete.stderr, "");
  assert.equal(lost.stdout.includes("a.example"), false);
  assert.equal(complete.stdout.split("\n")[7], "8\ta.example");
  console.log("Problems completeness: 114 exact native/Wasm group selections, 16 lost-state/partial/scope controls and packet-local parity");
}
