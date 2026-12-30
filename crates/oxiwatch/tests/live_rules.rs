//! Rules on rows as they come (`rules::Live`) against rules on whole logs (`Rules::notices`): on every
//! capture of the repository, on random logs whose rows come late, and on input that would need
//! more memory than a rule may have.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use oxishark_core::Compat;
use oxishark_input::open_capture_variants;
use oxiwatch::rules::{BUILTIN, Live, Rules, SPEC};
use oxiwatch::writer::{LogSpec, Row, UNSET, ascii};
use oxiwatch::{Logs, Output, Stream, log};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

const EXAMPLES: &str = include_str!("../rules/examples.rules");
const COMBINED: &str = include_str!("../rules/combined.rules");

/// Rules of every kind, with thresholds so low that they fire on small captures.
const LOW: &str = r#"
    rule L::First     { group id.orig_h; above 0 }
    rule L::Each      { group uid; above 0; suppress 0 }
    rule L::Slide     { group id.orig_h; above 2; window 5s; suppress 10s }
    rule L::Slide_0   { group id.orig_h; above 2; window 5s; suppress 0 }
    rule L::Slide_1   { group id.resp_h; above 1; window 10s; suppress 3s }
    rule L::Ports     { group id.orig_h; count distinct id.resp_p; above 1; window 60s }
    rule L::Hosts     { group id.resp_p; count distinct id.orig_h; above 1; window 1h; suppress 0 }
    rule L::All_Ports { count distinct id.resp_p; above 2 }
    rule L::Bytes     { group id.orig_h, id.resp_h; sum orig_bytes; above 100; window 1m }
    rule L::All_Bytes { sum resp_bytes; above 1000; suppress 20s }
    rule L::Seconds   { group id.resp_h; sum duration; above 0.5; window 30s; suppress 0 }
    rule L::Names     { log dns; group id.orig_h; count distinct query; above 1; window 60s }
    rule L::Replies   { log dns; where any(answers) in 0.0.0.0/0; above 1; window 10s; suppress 1s }
    rule L::Requests  { log http; group id.orig_h; above 1; window 60s; suppress 0 }
    rule L::Files     { log files; group mime_type; above 0 }
    rule L::Then_Conn { first dns; then conn; by id.orig_h; within 1m; suppress 0 }
    rule L::Two_Conns { first conn where proto == tcp; then conn; by id.orig_h; within 20s
                        msg "{first.uid} {then.uid} {first.ts} {then.ts} {group}" }
    rule M::Kinds     { log notice; group src; count distinct note; above 2; window 2m; suppress 0 }
    rule M::Alerts    { log notice; where note != L::Each; group src; above 3; window 5m }
    rule M::Sum       { log notice; where note == L::Slide; group src; sum n; above 3 }
    rule M::Later     { first notice where note == L::Slide; then conn; by src = id.orig_h
                        within 1m; msg "{first.msg}" }
"#;

fn captures(dir: &Path, found: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            captures(&path, found);
        } else if path
            .file_name()
            .is_some_and(|n| n.to_string_lossy().contains(".pcap"))
        {
            found.push(path);
        }
    }
}

fn frames(path: &str, mut each: impl FnMut(&oxishark_core::Frame<'_>)) {
    let Ok(mut reader) = open_capture_variants(path, true, Compat::default()) else {
        return;
    };
    while let Ok(Some(frame)) = reader.next_frame() {
        each(&frame);
    }
}

/// A row that came while the latest packet had the time `now`.
type Came = (&'static LogSpec, Row, u64);

/// The logs of a capture, the time of its first packet and its rows as they come.
fn read(path: &str) -> (Vec<Output>, u64, Vec<Came>) {
    let mut logs = Logs::default();
    let mut stream = Stream::new(false);
    let mut first = None;
    let mut came = Vec::new();
    frames(path, |f| {
        logs.frame(f);
        stream.frame(f);
        let now = stream.latest();
        first.get_or_insert(now);
        came.extend(stream.finished().map(|r| (r.spec, r.row, now)));
    });
    let now = stream.latest();
    stream.end();
    came.extend(stream.finished().map(|r| (r.spec, r.row, now)));
    (logs.finish(), first.unwrap_or_default(), came)
}

/// The alerts that are raised while the rows come.
fn live<'a>(
    rules: &Rules,
    first: Option<u64>,
    rows: impl IntoIterator<Item = (&'static LogSpec, &'a Row, u64)>,
) -> Vec<Row> {
    let mut live = Live::new(rules);
    if let Some(first) = first {
        live.starts(first);
    }
    let rows = rows.into_iter();
    let raised = rows.flat_map(|(spec, row, now)| live.row(spec, row, now));
    let raised = raised.collect();
    assert_eq!(live.warnings().count(), 0);
    raised
}

fn cell(spec: &LogSpec, row: &Row, name: &str) -> String {
    let at = spec.fields.iter().position(|(n, _)| *n == name).unwrap();
    ascii(spec, row).nth(at).unwrap().into_owned()
}

/// The rule and the group of each alert.
fn groups(rows: &[Row]) -> BTreeSet<Vec<String>> {
    let at = |name: &str| SPEC.fields.iter().position(|(n, _)| *n == name).unwrap();
    let [note, src, msg, n] = ["note", "src", "msg", "n"].map(at);
    let connection = ["uid", "dst", "p"].map(at);
    let group = |r: &Row| {
        let cells: Vec<&str> = r.cells().collect();
        let mut out = vec![cells[note].to_owned(), cells[src].to_owned()];
        // The connection of a sequence is that of its `then` row, and only `src` its group.
        if cells[n] != UNSET {
            out.extend(connection.map(|i| cells[i].to_owned()));
        }
        // Named in the text.
        if cells[note].starts_with(['R', 'S']) {
            out.push(cells[msg].to_owned());
        } else if let Some((_, group)) = cells[msg].split_once(", for ") {
            out.push(group.to_owned());
        }
        out
    };
    rows.iter().map(group).collect()
}

/// The alerts that only one side has.
fn differences(got: &[Row], want: &[Row]) -> Vec<String> {
    let (got, want) = (texts(got), texts(want));
    let missing = want
        .iter()
        .filter(|l| !got.contains(l))
        .map(|l| format!("missing: {l}"));
    let more = got
        .iter()
        .filter(|l| !want.contains(l))
        .map(|l| format!("more: {l}"));
    let mut out: Vec<String> = missing.chain(more).collect();
    if out.is_empty() && got.len() != want.len() {
        out.push(format!("{} for {}", got.len(), want.len()));
    }
    out
}

fn texts(rows: &[Row]) -> Vec<String> {
    let mut out: Vec<String> = rows
        .iter()
        .map(|r| ascii(&SPEC, r).collect::<Vec<_>>().join("\t"))
        .collect();
    out.sort();
    out
}

fn all_captures() -> Vec<PathBuf> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut paths = Vec::new();
    for dir in ["corpus", "web/examples", "crates/oxiwatch/tests/data"] {
        captures(&root.join(dir), &mut paths);
    }
    paths.sort();
    assert!(paths.len() > 100, "{}", paths.len());
    paths
}

/// The rows of all logs by their times, as if every row came at its `ts`.
fn by_time(logs: &[Output]) -> Vec<(&'static LogSpec, &Row, u64)> {
    let mut rows = Vec::new();
    for log in logs {
        for row in &log.rows {
            let ts = cell(log.spec, row, "ts").replace('.', "");
            rows.push((log.spec, row, ts.parse::<u64>().unwrap_or(0) * 1000));
        }
    }
    rows.sort_by_key(|r| r.2);
    rows
}

#[test]
fn same_alerts_as_from_the_whole_capture() {
    let sets = [BUILTIN, &format!("{EXAMPLES}{COMBINED}"), LOW];
    let sets = sets.map(|text| Rules::parse(text).unwrap());
    let mut fired = [0; 3];
    for path in all_captures() {
        let path = path.to_str().unwrap();
        let (logs, first, came) = read(path);
        let in_order = by_time(&logs);
        for (n, (rules, fired)) in sets.iter().zip(&mut fired).enumerate() {
            let file = rules.notices(&logs).rows;
            let rows = came.iter().map(|(spec, row, now)| (*spec, row, *now));
            let raised = live(rules, Some(first), rows);
            *fired += raised.len();
            assert_eq!(groups(&raised), groups(&file), "{path} {n}");
            // In the order of the times nothing differs at all.
            let raised = live(rules, None, in_order.iter().copied());
            assert_eq!(groups(&raised), groups(&file), "{path} {n}");
            // A file run has the alerts of one time in the order of the rules, and here they are in the
            // order of the rows. Rules over alerts can tell.
            let own = |rows: &[Row]| -> Vec<Row> {
                let ties = in_order.windows(2).any(|w| w[0].2 == w[1].2);
                let rows = rows
                    .iter()
                    .filter(|r| !ties || !r.cells().any(|c| c.starts_with("M::")));
                rows.cloned().collect()
            };
            assert_eq!(
                differences(&own(&raised), &own(&file)),
                [""; 0],
                "{path} {n}"
            );
        }
    }
    let [builtin, examples, low] = fired;
    assert!(builtin > 10 && examples > 30 && low > 5_000, "{fired:?}");
}

/// A small generator of numbers (xorshift).
struct Random(u64);

impl Random {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n
    }

    fn one_of<'a>(&mut self, all: &[&'a str]) -> &'a str {
        all[usize::try_from(self.below(all.len() as u64)).unwrap()]
    }
}

fn spec(name: &str) -> &'static LogSpec {
    let specs = oxiwatch::analyzers::specs();
    let conn = (name == "conn").then_some(&log::SPEC);
    conn.or_else(|| specs.iter().find(|s| s.path == name).copied())
        .unwrap()
}

fn row(spec: &LogSpec, cells: &[(&str, String)]) -> Row {
    let cell = |(name, _): &(&str, &str)| {
        let own = cells.iter().find(|(n, _)| n == name);
        own.map_or(UNSET, |(_, cell)| cell).to_owned()
    };
    spec.fields.iter().map(cell).collect::<Vec<_>>().into()
}

const START: u64 = 1_700_000_000_000_000;

/// Compare the same ordered rules evaluated together and separately. The shared key must not
/// share counters or conditions, confuse different column orders, or survive into the next row.
#[test]
fn same_group_keys_keep_independent_rule_state() {
    let sources = [
        "rule A { group id.orig_h, id.resp_h; above 1; suppress 0 }",
        "rule B { group id.orig_h, id.resp_h; count distinct id.resp_p; above 1; suppress 0 }",
        "rule C { where conn_state == REJ; group id.orig_h, id.resp_h; sum orig_bytes; above 3; suppress 0 }",
        "rule D { group id.resp_h, id.orig_h; above 0; suppress 0; msg \"{group}\" }",
        "rule E { group id.orig_h, id.resp_h; above 0; suppress 0; msg \"{group}\" }",
        "rule F { above 1; suppress 0 }",
        "rule G { above 0; suppress 0 }",
    ];
    let together = Rules::parse(&sources.join("\n")).unwrap();
    let separately = sources.map(|s| Rules::parse(s).unwrap());
    let mut combined = Live::new(&together);
    let mut independent = separately.iter().map(Live::new).collect::<Vec<_>>();
    let mut fired = BTreeSet::new();
    for (i, (src, dst, port, state, bytes)) in [
        ("10.0.0.1", "10.0.0.2", "80", "REJ", "2"),
        ("10.0.0.1", "10.0.0.2", "80", "SF", "4"),
        ("10.0.0.1", "10.0.0.2", "81", "REJ", "3"),
        ("10.0.0.2", "10.0.0.1", "81", "SF", "2"),
        (UNSET, "10.0.0.1", UNSET, "REJ", "1"),
        (UNSET, "10.0.0.1", UNSET, "REJ", "5"),
    ]
    .into_iter()
    .enumerate()
    {
        let now = START + u64::try_from(i).unwrap() * 1_000_000;
        let input = row(
            &log::SPEC,
            &[
                ("ts", format!("{}.000000", now / 1_000_000)),
                ("id.orig_h", src.into()),
                ("id.resp_h", dst.into()),
                ("id.resp_p", port.into()),
                ("conn_state", state.into()),
                ("orig_bytes", bytes.into()),
            ],
        );
        let got = combined.row(&log::SPEC, &input, now * 1000);
        let expected = independent
            .iter_mut()
            .flat_map(|rule| rule.row(&log::SPEC, &input, now * 1000))
            .collect::<Vec<_>>();
        assert_eq!(got, expected);
        fired.extend(got.iter().map(|r| cell(&SPEC, r, "note")));
    }
    assert_eq!(
        fired,
        BTreeSet::from(["A", "B", "C", "D", "E", "F", "G"].map(str::to_owned))
    );
    assert_eq!(combined.warnings().count(), 0);
}

/// Two rules over alerts with the same group must both skip an unset address. The following
/// alert has an address; it must not reuse the missing key from the previous alert.
#[test]
fn shared_notice_key_does_not_reuse_missing_address() {
    let rules = Rules::parse(
        "rule Ungrouped { where id.resp_p == 80; above 0; suppress 0 }
         rule Grouped { where id.resp_p == 81; group id.orig_h; above 0; suppress 0 }
         rule First { log notice; group src; above 0; suppress 0 }
         rule Second { log notice; group src; count distinct note; above 0; suppress 0 }",
    )
    .unwrap();
    let mut live = Live::new(&rules);
    let one = rejected(START, "10.0.0.1", 80);
    let two = rejected(START + 1_000_000, "10.0.0.2", 81);
    let got = live.row(&log::SPEC, &one, START * 1000);
    let names = |rows: &[Row]| {
        rows.iter()
            .map(|r| cell(&SPEC, r, "note"))
            .collect::<Vec<_>>()
    };
    assert_eq!(names(&got), ["Ungrouped"]);
    let got = live.row(&log::SPEC, &two, (START + 1_000_000) * 1000);
    assert_eq!(names(&got), ["Grouped", "First", "Second"]);
    assert_eq!(live.warnings().count(), 0);
}

/// Random connections, DNS answers and SSH logins of a few hosts, with a port scan and password guessing
/// among them: `ts` in microseconds, the time at which the row comes, and the row.
fn random_rows(random: &mut Random, late: u64) -> Vec<(u64, u64, &'static LogSpec, Row)> {
    let mut out = Vec::new();
    let span = 1 + random.below(300_000_000);
    let hosts = ["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"];
    for i in 0..300 {
        // Many at the same time, too.
        let ts = START + random.below(span) / 250_000 * 250_000;
        let kind = random.below(10);
        let ssh = [("auth_success", random.one_of(&["T", "F", "-", "F"]).into())];
        let dns = [
            (
                "query",
                random.one_of(&["a.b", "c.d", "e.f", "g.h", "i.j"]).into(),
            ),
            ("rcode_name", random.one_of(&["NXDOMAIN", "NOERROR"]).into()),
        ];
        let conn = [
            ("conn_state", random.one_of(&["SF", "REJ", "S0"]).to_owned()),
            ("proto", "tcp".into()),
            ("orig_bytes", random.below(300).to_string()),
        ];
        let (name, own) = match kind {
            0..=1 => ("ssh", &ssh[..]),
            2..=3 => ("dns", &dns[..]),
            _ => ("conn", &conn[..]),
        };
        let spec = spec(name);
        let mut cells = vec![
            ("ts", format!("{}.{:06}", ts / 1_000_000, ts % 1_000_000)),
            ("uid", format!("C{i}")),
            ("id.orig_h", random.one_of(&hosts).into()),
            ("id.resp_h", random.one_of(&hosts).into()),
            ("id.resp_p", (20 + random.below(12)).to_string()),
        ];
        cells.extend(own.iter().cloned());
        out.push((ts, ts + random.below(late), spec, row(spec, &cells)));
    }
    out
}

/// A rule with a window, a quiet time and a threshold of any size.
fn random_rule(random: &mut Random, n: usize) -> String {
    let log = random.one_of(&["conn", "conn", "dns", "ssh"]);
    let count = random.one_of(match log {
        "conn" => &["count", "count distinct id.resp_p", "sum orig_bytes"][..],
        "dns" => &["count", "count distinct query"],
        _ => &["count", "count distinct id.resp_h"],
    });
    let above = random.below(if count.starts_with("sum") { 1500 } else { 6 });
    let group = random.one_of(&["", "group id.orig_h;", "group id.orig_h, id.resp_h;"]);
    let suppress = random.one_of(&["0", "1s", "10s", "1m", "1h"]);
    let window = random.one_of(&["", "window 1s;", "window 20s;", "window 2m;"]);
    let name = format!("R::R{n}");
    format!(
        "rule {name} {{ log {log}; {group} {count}; above {above}; {window} suppress {suppress}
                        msg \"{{group}}\" }}\n"
    )
}

const SEQUENCES: &str = r#"
    rule S::Login { first ssh where auth_success == F; then ssh where auth_success == T
                    by id.orig_h, id.resp_h; within 20s; msg "{group}" }
    rule S::Name  { first dns where rcode_name == NXDOMAIN; then conn where conn_state == SF
                    by id.orig_h; within 3s; suppress 5s; msg "{group}" }
"#;

/// Late rows raise the same alerts, by rule and group, and none at a time when the rows known at the end
/// would not raise it.
#[test]
fn random_logs() {
    let mut random = Random(88_172_645_463_325_252);
    let (mut alerts, mut same) = (0, 0);
    for round in 0..400 {
        let mut text: String = (0..6).map(|n| random_rule(&mut random, n)).collect();
        text += SEQUENCES;
        let rules = Rules::parse(&text).unwrap();
        let late = random.one_of(&["1", "3000000", "60000000", "400000000"]);
        let mut rows = random_rows(&mut random, late.parse().unwrap());
        rows.sort_by_key(|r| (r.0, r.2.path));
        let mut logs: Vec<Output> = Vec::new();
        for name in ["conn", "dns", "ssh"] {
            let own = rows.iter().filter(|r| r.2.path == name);
            let rows = own.map(|r| r.3.clone()).collect();
            logs.push(Output {
                spec: spec(name),
                rows,
            });
        }
        let file = rules.notices(&logs).rows;
        let ordered = live(&rules, None, rows.iter().map(|r| (r.2, &r.3, r.0 * 1000)));
        assert_eq!(differences(&ordered, &file), [""; 0], "{round}\n{text}");
        rows.sort_by_key(|r| r.1);
        let raised = live(&rules, None, rows.iter().map(|r| (r.2, &r.3, r.1 * 1000)));
        assert_eq!(groups(&raised), groups(&file), "{round} {late}\n{text}");
        // Not more often than the quiet time allows.
        for name in groups(&raised) {
            let own = raised
                .iter()
                .filter(|r| groups(&[(*r).clone()]).contains(&name));
            let mut times: Vec<f64> = own
                .clone()
                .map(|r| cell(&SPEC, r, "ts").parse().unwrap())
                .collect();
            times.sort_by(f64::total_cmp);
            let quiet: f64 = own
                .into_iter()
                .next_back()
                .map(|r| cell(&SPEC, r, "suppress_for").parse().unwrap())
                .unwrap();
            assert!(
                times.windows(2).all(|t| t[1] - t[0] >= quiet - 1e-6),
                "{name:?} {times:?}"
            );
        }
        alerts += raised.len();
        same += usize::from(texts(&raised) == texts(&file));
    }
    assert!(alerts > 5000 && same > 80, "{alerts} {same}");
}

/// A row of a rejected connection at `ts`, in microseconds.
fn rejected(ts: u64, from: &str, port: u64) -> Row {
    let cells = [
        ("ts", format!("{}.{:06}", ts / 1_000_000, ts % 1_000_000)),
        ("uid", format!("C{ts}")),
        ("id.orig_h", from.to_owned()),
        ("id.orig_p", "1000".into()),
        ("id.resp_h", "10.0.0.9".into()),
        ("id.resp_p", port.to_string()),
        ("proto", "tcp".into()),
        ("conn_state", "REJ".into()),
        ("orig_bytes", "10".into()),
    ];
    row(&log::SPEC, &cells)
}

/// The rows of an endless capture are forgotten once no later row can need them, and found while one
/// can.
#[test]
fn what_is_kept_does_not_grow() {
    let text = format!(
        "{BUILTIN}
         rule T::Pair {{ first conn where id.resp_p == 1; then conn where id.resp_p == 2
                        by id.orig_h; within 1m }}
         rule T::Fixed {{ group id.orig_h; count distinct id.resp_p; above 1000; window 1m fixed }}
         rule T::Seen {{ group id.orig_h; above 0; window 1m; suppress 10m }}
         rule T::Two {{ log notice; group src; count distinct note; above 5; window 10m }}"
    );
    let rules = Rules::parse(&text).unwrap();
    let mut live = Live::new(&rules);
    let mut kept = Vec::new();
    // Two rows a second for a day, each from another host than the last thousands.
    for i in 0..180_000_u64 {
        let ts = START + i * 500_000;
        let from = format!("10.{}.{}.{}", i >> 16 & 255, i >> 8 & 255, i & 255);
        live.row(&log::SPEC, &rejected(ts, &from, 1 + i % 3), ts * 1000);
        if i % 1000 == 0 {
            kept.push(live.kept());
        }
    }
    assert_eq!(live.warnings().count(), 0);
    let (early, late) = kept.split_at(kept.len() / 10);
    let (early, late) = (early.iter().max().unwrap(), late.iter().max().unwrap());
    assert!(10 * late <= 11 * early, "{late} {early}");
    assert!(*late < 20_000_000, "{late}");
}

/// Rows that come up to ten minutes late are still put together, with those of a scan long over.
#[test]
fn late_by_minutes() {
    let rules = Rules::parse(BUILTIN).unwrap();
    let mut live = Live::new(&rules);
    let mut raised = Vec::new();
    for k in 0..6 {
        // The scan is in the first second; each row comes 100 s after the one before.
        let ts = START + (5 - k) * 100_000;
        let now = START + k * 100_000_000;
        assert_eq!(raised, [] as [oxiwatch::writer::Row; 0]);
        raised.extend(live.row(&log::SPEC, &rejected(ts, "10.0.0.1", k), now * 1000));
        for i in 0..100 {
            let ts = now + i * 1_000_000;
            let other = rejected(ts, &format!("10.1.0.{i}"), 80);
            let none: [oxiwatch::writer::Row; 0] = [];
            assert_eq!(live.row(&log::SPEC, &other, ts * 1000), none);
        }
    }
    let names: Vec<_> = raised.iter().map(|r| cell(&SPEC, r, "note")).collect();
    assert_eq!(names, ["Scan::Port_Scan", "Conn::Repeated_Failures"]);
    // At the time at which the scan went over the threshold, with the text of the row that came last.
    let first = &raised[0];
    assert_eq!(cell(&SPEC, first, "ts"), "1700000000.500000");
    assert_eq!(cell(&SPEC, first, "sub"), "last target 10.0.0.9:5");
}

/// Rules with thresholds that are never reached, under a flood: the limit holds, and it is said.
#[test]
fn a_limit_for_each_rule() {
    for (rule, warned) in [
        (
            "group id.orig_h; count distinct id.resp_p; above 1000000; window 1d",
            true,
        ),
        ("group id.orig_h, id.orig_p; above 9; window 1d", true),
        (
            "group id.resp_h; sum orig_bytes; above 1e12; window 1d",
            true,
        ),
        ("group id.orig_h; above 9; window 1ms fixed", true),
        ("count distinct id.resp_p; above 1e9", true),
        ("above 1e9", false),
        ("group id.orig_h; above 9", true),
        ("group id.orig_h; above 0; suppress 30d", true),
        ("above 0; suppress 0", false),
        ("above 1; window 1us; suppress 1us", false),
    ] {
        let rules = Rules::parse(&format!("rule T::A {{ {rule} }}")).unwrap();
        check_limit(&rules, rule, warned);
    }
    for (by, warned) in [("id.orig_h", true), ("uid", true)] {
        let text = format!(
            "rule T::A {{ first conn where id.resp_p == 1; then conn where id.resp_p != 1
                          by {by}; within 1d }}"
        );
        check_limit(&Rules::parse(&text).unwrap(), &text, warned);
    }
}

fn check_limit(rules: &Rules, name: &str, warned: bool) {
    const LIMIT: usize = 1 << 20;
    let mut live = Live::new(rules).with_limit(LIMIT);
    let start = std::time::Instant::now();
    for i in 0..60_000_u64 {
        // Many at one time, and some much later or earlier than others.
        let ts = START + i / 100 * 1000 + i % 7 / 6 * 5_000_000;
        let from = format!("10.1.{}.{}", i >> 8 & 255, i & 255);
        live.row(&log::SPEC, &rejected(ts, &from, i % 50_000), ts * 1000);
        assert!(live.kept() <= LIMIT, "{name}");
    }
    assert!(
        start.elapsed().as_secs() < 60,
        "{name}: {:?}",
        start.elapsed()
    );
    let warnings: Vec<_> = live.warnings().collect();
    assert_eq!(warnings.len(), usize::from(warned), "{name}: {warnings:?}");
    assert!(
        warnings.iter().all(|w| w.starts_with("rule T::A: ")),
        "{warnings:?}"
    );
}

/// A fast scan is found in a flood from forged addresses that takes all the room.
#[test]
fn a_scan_in_a_flood() {
    let rules = Rules::parse(BUILTIN).unwrap();
    let mut live = Live::new(&rules).with_limit(1 << 20);
    let mut raised = Vec::new();
    for i in 0..100_000_u64 {
        let ts = START + i * 200;
        let from = format!("10.{}.{}.{}", 1 + (i >> 16), i >> 8 & 255, i & 255);
        raised.extend(live.row(&log::SPEC, &rejected(ts, &from, 80), ts * 1000));
        // Seven ports, 40 ms from each other.
        if i % 200 == 0 && (90_000..91_300).contains(&i) {
            raised.extend(live.row(&log::SPEC, &rejected(ts, "10.0.0.1", i), ts * 1000));
        }
    }
    assert!(live.warnings().count() > 0);
    assert_eq!(raised.len(), 2);
    assert!(raised.iter().all(|r| cell(&SPEC, r, "src") == "10.0.0.1"));
}

/// One host with a hundred thousand rows in a window, half of which come late: each costs little.
#[test]
fn large_groups_are_cheap() {
    let rules = Rules::parse(
        "rule T::Sum { sum orig_bytes; above 1e12; window 1h }
         rule T::Ports { count distinct uid; above 1e9; window 1h }",
    )
    .unwrap();
    let mut live = Live::new(&rules);
    let start = std::time::Instant::now();
    for i in 0..100_000_u64 {
        let late = if i % 2 == 0 { 0 } else { i % 101 * 5_000_000 };
        let ts = START + 600_000_000 + i * 10_000 - late;
        let now = START + 600_000_000 + i * 10_000;
        live.row(&log::SPEC, &rejected(ts, "10.0.0.1", 1), now * 1000);
    }
    assert!(start.elapsed().as_secs() < 60, "{:?}", start.elapsed());
}
