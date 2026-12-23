//! Rules over the alerts of other rules (`log notice`): what they see of an alert, and the checks
//! that need all rules.
//!
//! There are two layers. The rules over ordinary logs run first; those that read `notice` run
//! after them and see only their alerts, so there are no cycles. A rule raises no new alert for a
//! group during its quiet time (`suppress`), so while it is over its threshold again in that time
//! the alert counts once more, at that later time: activity that goes on is not forgotten.

use super::expr::Expr;
use super::{Entry, Fired, Rules, SPEC, column};
use crate::writer::LogSpec;
use std::collections::BTreeSet;

/// An alert counts again at most this often, in microseconds.
const STEP: i64 = 1_000_000;

/// The rule of alert `k` of `fired` is over its threshold again at `t`.
pub(super) fn again(fired: &mut [Fired], k: usize, t: i64) {
    if let Some(f) = fired.get_mut(k) {
        if t - f.again.last().unwrap_or(&f.t) >= STEP {
            f.again.push(t);
        }
    }
}

impl Entry {
    /// Whether the rule reads the alerts of others.
    pub(super) fn reads_alerts(&self) -> bool {
        self.steps().iter().any(|(log, _)| log.path == SPEC.path)
    }

    /// Whether the alerts of the rule can have the column `name` of notice.log.
    fn gives(&self, name: &str) -> bool {
        let source = |log: &LogSpec| {
            let source = match name {
                "src" => "id.orig_h",
                "dst" => "id.resp_h",
                "p" => "id.resp_p",
                name => name,
            };
            column(log, source).map(|_| source)
        };
        let connection = |r: &super::Rule| r.grouped("uid");
        match (name, self) {
            ("ts" | "note" | "msg" | "actions" | "suppress_for", _) => true,
            ("n", rule) => matches!(rule, Entry::Count(_)),
            ("sub", Entry::Count(r)) => r.sub.is_some(),
            ("sub", Entry::Sequence(s)) => s.sub.is_some(),
            ("src" | "dst" | "p", Entry::Count(r)) => {
                source(r.log).is_some_and(|c| connection(r) || r.grouped(c))
            }
            ("proto", Entry::Count(r)) => {
                source(r.log).is_some() && (connection(r) || r.grouped("id.resp_p"))
            }
            ("uid" | "id.orig_h" | "id.orig_p" | "id.resp_h" | "id.resp_p", Entry::Count(r)) => {
                source(r.log).is_some() && connection(r)
            }
            (
                "uid" | "id.orig_h" | "id.orig_p" | "id.resp_h" | "id.resp_p" | "proto" | "src"
                | "dst" | "p",
                Entry::Sequence(s),
            ) => source(s.then.log).is_some(),
            _ => false,
        }
    }
}

/// The conditions of a rule on `notice`, each with the columns by which it groups or pairs alerts.
fn over_alerts(rule: &Entry) -> Vec<(Option<&Expr>, Vec<usize>)> {
    let steps = match rule {
        Entry::Count(r) => vec![(r.log, r.cond.as_ref(), r.group.clone())],
        Entry::Sequence(s) => {
            let (first, then) = s.by.iter().copied().unzip();
            vec![
                (s.first.log, s.first.cond.as_ref(), first),
                (s.then.log, s.then.cond.as_ref(), then),
            ]
        }
    };
    let steps = steps.into_iter();
    let steps = steps.filter(|(log, _, _)| log.path == SPEC.path);
    steps.map(|(_, cond, keys)| (cond, keys)).collect()
}

impl Rules {
    /// Checks the rules that name other rules (`note == Scan::Port_Scan`), once all files are read.
    /// Returns remarks for the user: names that no rule has.
    ///
    /// # Errors
    /// A name that can never match: of a rule that reads alerts itself, or of one whose alerts
    /// never have a column that this rule groups by.
    pub fn check(&self) -> Result<Vec<String>, String> {
        let mut remarks = Vec::new();
        let Some(note) = column(&SPEC, "note") else {
            return Ok(remarks);
        };
        for rule in self.list.iter().filter(|r| r.reads_alerts()) {
            let who = rule.name();
            for (cond, keys) in over_alerts(rule) {
                let mut named = BTreeSet::new();
                if let Some(cond) = cond {
                    cond.wanted(note, &mut |text| {
                        named.insert(text.to_owned());
                    });
                }
                for name in named {
                    let Some(base) = self.list.iter().find(|r| r.name() == name) else {
                        remarks.push(format!(
                            "rule {who}: there is no rule {name} in these files"
                        ));
                        continue;
                    };
                    if base.reads_alerts() {
                        return Err(format!(
                            "rule {who}: {name} reads alerts itself, and such a rule sees only the \
                             alerts of rules over other logs"
                        ));
                    }
                    let keys = keys.iter().filter_map(|i| SPEC.fields.get(*i));
                    if let Some((key, _)) = keys.into_iter().find(|(key, _)| !base.gives(key)) {
                        let why = match (*key, base) {
                            ("src", Entry::Count(_)) => ": it does not group by id.orig_h or uid",
                            ("dst", Entry::Count(_)) => ": it does not group by id.resp_h or uid",
                            _ => "",
                        };
                        return Err(format!(
                            "rule {who}: the alerts of {name} never have {key}{why}"
                        ));
                    }
                }
            }
        }
        Ok(remarks)
    }
}

#[cfg(test)]
mod tests {
    use crate::Output;
    use crate::rules::{Rules, column};
    use crate::writer::{LogSpec, Row, UNSET};

    type Cells<'a> = &'a [(&'a str, &'a str)];

    /// A log with these set cells; `ts` is the first number, in seconds.
    fn log(path: &str, rows: &[(f64, Cells<'_>)]) -> Output {
        let specs = crate::analyzers::specs();
        let spec: &'static LogSpec = match path {
            "conn" => &crate::log::SPEC,
            _ => specs.iter().find(|s| s.path == path).unwrap(),
        };
        let row = |(ts, cells): &(f64, Cells<'_>)| -> Row {
            let mut row = vec![UNSET.to_string(); spec.fields.len()];
            row[column(spec, "ts").unwrap()] = format!("{ts:.6}");
            for (name, cell) in *cells {
                row[column(spec, name).unwrap()] = (*cell).to_string();
            }
            row.into()
        };
        Output {
            spec,
            rows: rows.iter().map(row).collect(),
        }
    }

    /// `ts note src dst n msg` of each notice.
    fn notices(rules: &str, logs: &[Output]) -> Vec<String> {
        let out = Rules::parse(rules).unwrap().notices(logs);
        let cell = |r: &Row, name: &str| {
            let at = column(out.spec, name).unwrap();
            r.get(at).unwrap().trim_end_matches(".000000").to_string()
        };
        let line = |r: &Row| {
            ["ts", "note", "src", "dst", "n", "msg"]
                .map(|c| cell(r, c))
                .join(" ")
        };
        out.rows.iter().map(line).collect()
    }

    const A: (&str, &str) = ("id.orig_h", "10.0.0.1");
    const B: (&str, &str) = ("id.orig_h", "10.0.0.2");

    const KINDS: &str = "
        rule K::Rejected { where conn_state == REJ; group id.orig_h; above 0; suppress 0; msg r }
        rule K::Silent   { where conn_state == S0; group id.orig_h; above 0; suppress 0; msg s }
        rule K::Server   { where conn_state == S1; group id.resp_h; above 0; suppress 0; msg v }
        rule M::Two { log notice; group src; count distinct note; above 1; window 60s
                      msg \"{src}: {n}, last {msg}\" }";

    #[test]
    fn alerts_of_several_kinds() {
        let conn = |rows: &[(f64, &str, (&str, &str))]| {
            let cells: Vec<_> = rows
                .iter()
                .map(|(_, s, o)| [("conn_state", *s), *o])
                .collect();
            let rows: Vec<(f64, Cells<'_>)> = rows
                .iter()
                .zip(&cells)
                .map(|((t, _, _), c)| (*t, &c[..]))
                .collect();
            [log("conn", &rows)]
        };
        let combined = |rows: &[(f64, &str, (&str, &str))]| {
            let mut all = notices(KINDS, &conn(rows));
            all.retain(|n| n.contains("M::Two"));
            all
        };
        // Both kinds from one host; the combined alert follows the one that completes it.
        let rows = [(1.0, "REJ", A), (2.0, "S0", B), (30.0, "S0", A)];
        assert_eq!(
            notices(KINDS, &conn(&rows)),
            [
                "1 K::Rejected 10.0.0.1 - 1 r",
                "2 K::Silent 10.0.0.2 - 1 s",
                "30 K::Silent 10.0.0.1 - 1 s",
                "30 M::Two 10.0.0.1 - 2 10.0.0.1: 2, last s",
            ]
        );
        // Outside the window, and one kind twice.
        assert_eq!(combined(&[(1.0, "REJ", A), (61.0, "S0", A)]), [""; 0]);
        assert_eq!(combined(&[(1.0, "REJ", A), (2.0, "REJ", A)]), [""; 0]);
        // Alerts without `src` are not put together.
        assert_eq!(
            combined(&[(1.0, "S1", A), (2.0, "S0", B), (3.0, "REJ", A)]),
            [""; 0]
        );
    }

    /// Alerts are quiet for an hour, but activity that goes on still counts.
    #[test]
    fn activity_that_goes_on() {
        let rules = "
            rule K::Many { where conn_state == REJ; group id.orig_h; above 1; window 60s }
            rule K::Dns { log dns; group id.orig_h; above 0 }
            rule M::Two { log notice; group src; count distinct note; above 1; window 5m }
            rule M::Rows { log notice; group src; above 2; window 5m }";
        let rejected = |until: u32| {
            let rows: Vec<(f64, Cells<'_>)> = (0..=until / 20)
                .map(|k| (20.0 * f64::from(k), &[("conn_state", "REJ"), A][..]))
                .collect();
            log("conn", &rows)
        };
        let run = |until: u32, dns: f64| {
            let mut all = notices(rules, &[rejected(until), log("dns", &[(dns, &[A])])]);
            all.retain(|n| n.contains("M::"));
            all.iter()
                .map(|n| n.split(" within").next().unwrap().to_owned())
                .collect::<Vec<_>>()
        };
        // The only alert of K::Many is at 20 s; its rule is over the threshold until 2000 s.
        let want = "2000 M::Two 10.0.0.1 - 2 distinct note is 2, above 1, for src=10.0.0.1";
        assert_eq!(run(2000, 2000.0), [want]);
        assert_eq!(run(1000, 1290.0).len(), 1);
        assert!(
            run(1000, 1310.0).is_empty(),
            "5 minutes after the last time"
        );
        // What happens later does not count: at 400 s the last time was 20 s, not 2000 s.
        let logs = [
            log(
                "conn",
                &[0.0, 20.0, 1980.0, 2000.0].map(|t| (t, &[("conn_state", "REJ"), A][..])),
            ),
            log("dns", &[(400.0, &[A][..])]),
        ];
        let got = notices(rules, &logs);
        assert!(!got.iter().any(|n| n.starts_with("400 M::Two")), "{got:?}");
    }

    /// An alert that counts again can raise the combined one, at that time; without a new alert
    /// there is no other one.
    #[test]
    fn raised_by_an_alert_that_counts_again() {
        let rules = "
            rule K::Many { where conn_state == REJ; group id.orig_h; above 1 }
            rule K::Dns { log dns; group id.orig_h; above 0; sub \"a\\\\b\" }
            rule M::Two { log notice; group src; count distinct note; above 1; window 10s; suppress 0
                          msg \"{sub}\" }
            rule M::Any { log notice; where note == K::Many; group src; above 0; suppress 0 }";
        let rejected: Vec<(f64, Cells<'_>)> = [0.0, 1.5, 30.0, 40.25, 41.0, 50.0]
            .map(|t| (t, &[("conn_state", "REJ"), A][..]))
            .to_vec();
        let logs = [log("conn", &rejected), log("dns", &[(35.0, &[A][..])])];
        let got = notices(rules, &logs);
        let starts: Vec<String> = got
            .iter()
            .map(|n| n.split(' ').take(2).collect::<Vec<_>>().join(" "))
            .collect();
        let want = [
            "1.500000 K::Many",
            "1.500000 M::Any",
            "35 K::Dns",
            "40.250000 M::Two",
        ];
        assert_eq!(starts, want);
        // The texts of the alerts are escaped once: `sub` of the K::Dns alert in M::Dns.
        let more = "rule M::Dns { log notice; where sub; group src; above 0; msg \"b\\\\ {sub}\" }";
        let got_more = notices(&format!("{rules}\n{more}"), &logs);
        let escaped = "35 M::Dns 10.0.0.1 - 1 b\\x5c a\\x5cb";
        assert!(got_more.iter().any(|n| n == escaped), "{got_more:?}");
        assert!(
            got[2].ends_with("for id.orig_h=10.0.0.1 within the capture"),
            "{got:?}"
        );
    }

    #[test]
    fn triggers_point_at_the_alerts() {
        let rows = [
            ("REJ", A, 5.0),
            ("S0", B, 1.0),
            ("S0", A, 6.0),
            ("S0", B, 6.0),
        ];
        let cells: Vec<_> = rows
            .iter()
            .map(|(s, o, _)| [("conn_state", *s), *o])
            .collect();
        let rows: Vec<(f64, Cells<'_>)> = rows
            .iter()
            .zip(&cells)
            .map(|(r, c)| (r.2, &c[..]))
            .collect();
        let rules = Rules::parse(KINDS).unwrap();
        let (out, triggers) = rules.notices_with_triggers(&[log("conn", &rows)]);
        let note = column(out.spec, "note").unwrap();
        let at = out
            .rows
            .iter()
            .position(|r| r.get(note) == Some("M::Two"))
            .unwrap();
        let [t] = &triggers[at][..] else { panic!() };
        let kinds: Vec<_> = t
            .rows
            .iter()
            .map(|&k| out.rows[k].get(note).unwrap())
            .collect();
        assert_eq!(
            (t.log, &kinds[..]),
            ("notice", &["K::Rejected", "K::Silent"][..])
        );
        assert_eq!(triggers[t.rows[0]][0].rows, [0]);
        assert_eq!(triggers[t.rows[1]][0].rows, [2]);
    }

    const LOGIN: &str = "
        rule S::Guess { log ssh; where auth_success != T; group id.orig_h; above 2; window 10m }
        rule S::Login { first notice where note == S::Guess; then ssh where auth_success == T
                        by src = id.orig_h; within 30m
                        msg \"{first.src} to {then.id.resp_h} after {first.n} in {within}\" }";

    #[test]
    fn a_login_after_guessing() {
        let run = |guesses: &[f64], login: f64, who| {
            let bad = [A, ("id.resp_h", "10.0.0.9")];
            let good = [
                who,
                ("id.resp_h", "10.0.0.9"),
                ("auth_success", "T"),
                ("uid", "C1"),
            ];
            let mut rows: Vec<(f64, Cells<'_>)> = guesses.iter().map(|t| (*t, &bad[..])).collect();
            rows.push((login, &good[..]));
            let mut all = notices(LOGIN, &[log("ssh", &rows)]);
            all.retain(|n| n.contains("S::Login"));
            all
        };
        let guesses = [10.0, 20.0, 30.0];
        let want = "40 S::Login 10.0.0.1 10.0.0.9 - 10.0.0.1 to 10.0.0.9 after 3 in 30m";
        assert_eq!(run(&guesses, 40.0, A), [want]);
        assert!(run(&guesses, 40.0, B).is_empty(), "another client");
        assert!(
            run(&guesses, 30.0, A).is_empty(),
            "not later than the alert"
        );
        assert!(run(&guesses, 25.0, A).is_empty(), "before the alert");
        assert_eq!(run(&guesses, 1830.0, A).len(), 1);
        assert!(run(&guesses, 1831.0, A).is_empty(), "too late");
        // 50 minutes of guessing give one alert, and still a login at their end counts.
        let long: Vec<f64> = (0..300).map(|k| 10.0 * f64::from(k)).collect();
        assert_eq!(run(&long, 3100.0, A).len(), 1);
    }

    #[test]
    fn steps_of_two_logs() {
        let rules = "rule D::Then_Conn {
            first dns where query endswith .test
            then  conn where conn_state == SF
            by    id.orig_h, answers = id.resp_h
            within 10s
            suppress 5s
        }";
        let dns = [A, ("query", "a.test"), ("answers", "10.0.0.7")];
        let to = |ip| [A, ("id.resp_h", ip), ("conn_state", "SF")];
        let (seven, eight) = (to("10.0.0.7"), to("10.0.0.8"));
        let conn: [(f64, Cells<'_>); 6] = [
            (1.0, &seven),
            (3.0, &eight),
            (4.0, &seven),
            (8.0, &seven),
            (9.0, &seven),
            (20.0, &seven),
        ];
        let logs = [log("dns", &[(2.0, &dns)]), log("conn", &conn)];
        // 1 s: before; 3 s: another address; 8 s: quiet; 20 s: too late.
        let what = "a row of dns.log, then one of conn.log for id.orig_h=10.0.0.1 \
                    id.resp_h=10.0.0.7 within 10s";
        assert_eq!(
            notices(rules, &logs),
            [
                format!("4 D::Then_Conn 10.0.0.1 10.0.0.7 - {what}"),
                format!("9 D::Then_Conn 10.0.0.1 10.0.0.7 - {what}"),
            ]
        );
        let (_, triggers) = Rules::parse(rules).unwrap().notices_with_triggers(&logs);
        let parts: Vec<_> = triggers[0]
            .iter()
            .map(|t| (t.log, t.rows.clone()))
            .collect();
        assert_eq!(parts, [("dns", vec![0]), ("conn", vec![2])]);
    }

    #[test]
    fn checks() {
        let check = |more: &str| Rules::parse(&format!("{KINDS}\n{more}")).unwrap().check();
        assert_eq!(check(""), Ok(vec![]));
        let named = |name: &str, by: &str| {
            check(&format!(
                "rule X {{ log notice; where note in {{{name}, K::Silent}}; group {by}; above 0 }}"
            ))
        };
        assert_eq!(named("K::Rejected", "src"), Ok(vec![]));
        assert_eq!(named("K::Server", "dst").unwrap_err(), {
            "rule X: the alerts of K::Silent never have dst: it does not group by id.resp_h or uid"
        });
        assert!(
            named("K::Server", "src")
                .unwrap_err()
                .contains("K::Server never have src")
        );
        assert!(
            named("M::Two", "src")
                .unwrap_err()
                .contains("reads alerts itself")
        );
        assert_eq!(
            named("K::Typo", "src").unwrap(),
            ["rule X: there is no rule K::Typo in these files"]
        );
        assert!(
            named("K::Rejected", "uid")
                .unwrap_err()
                .contains("never have uid")
        );
        assert_eq!(named("K::Rejected", "note"), Ok(vec![]));
        // Each step has its own names and columns.
        let steps =
            "rule X { first notice where note == K::Server; then notice where note == K::Silent
                                  by dst = src; within 1h }";
        assert_eq!(check(steps), Ok(vec![]));
        let step = "rule X { first notice where note == K::Server; then conn
                                 by src = id.orig_h; within 1h }";
        assert!(check(step).unwrap_err().contains("never have src"));
    }
}
