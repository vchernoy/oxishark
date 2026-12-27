//! The Connections tab: every `oxiwatch` log of the frames that pass the filter.
//!
//! [`Watch`] feeds the frames into [`oxiwatch::Logs`] during the pass and ends it once, when the
//! page first asks for the result: `conn.log` and each protocol log (`dns.log`, `http.log`, ...)
//! with the cells and the whole text exactly as `oxiwatch -r <capture>` writes them, and for each
//! row a display filter that selects its connection's packets. The Alerts tab evaluates `oxiwatch`
//! rules ([`oxiwatch::rules`]) on the same finished logs ([`Session::stats_notices`]).

use super::Session;
use crate::push_json_str;
use oxishark_core::Frame;
use oxishark_core::dissect::Fields;
use oxiwatch::rules::{self, Rules};
use oxiwatch::{Conn, Logs, Output, log, writer};
use std::cell::{OnceCell, RefCell};
use std::collections::HashMap;
use std::fmt::Write as _;
use wasm_bindgen::prelude::wasm_bindgen;

/// The logs of a pass: being filled, then finished.
pub(super) struct Watch {
    logs: RefCell<Logs>,
    /// Capture frame numbers counted for each connection index in this statistics pass.
    counted: RefCell<HashMap<u64, Vec<u32>>>,
    /// For each TCP row, its single numbered stream, or None if any counted packet has
    /// a different or unidentified stream. The original capture index includes every frame,
    /// but these rows are drawn from only the frames selected by the statistics filter.
    tcp_streams: RefCell<HashMap<u64, Option<u32>>>,
    done: OnceCell<Finished>,
    /// The `#open`/`#close` stamp (the page's clock).
    stamp: String,
    /// `ssl.log` and `ssh.log` have their fingerprint columns.
    fingerprints: bool,
}

/// The logs once the pass is over.
pub(super) struct Finished {
    conns: Vec<Conn>,
    counted: HashMap<u64, Vec<u32>>,
    /// `conn.log`, then each protocol log that has rows (the order of `oxiwatch`'s files).
    outputs: Vec<Output>,
    /// The place in `conns` of each connection, by uid, and for each certificate that of the first
    /// connection that showed it, by fingerprint (a row of x509.log names no connection).
    places: HashMap<Box<str>, usize>,
}

impl Finished {
    /// The cells that lead to the connections of the rows in `t` ([`uid_column`]).
    fn uids(&self, t: &rules::Trigger) -> Vec<&str> {
        let Some(o) = self.outputs.iter().find(|o| o.spec.path == t.log) else {
            return Vec::new();
        };
        let col = uid_column(o.spec);
        let cells = t.rows.iter();
        cells.filter_map(|&r| o.rows.get(r)?.get(col?)).collect()
    }

    /// The display filter for the connections that these cells name (a cell with `uids` names
    /// several); empty when there are none.
    fn selector(&self, cells: &[&str]) -> String {
        let uids = cells.iter().flat_map(|cell| cell.split(','));
        let places = uids.filter_map(|u| self.places.get(u));
        let conns: Vec<&Conn> = places.filter_map(|&i| self.conns.get(i)).collect();
        log::selector_with_frames(&conns, &self.counted)
    }
}

impl Watch {
    pub(super) fn new(stamp: String, fingerprints: bool) -> Self {
        let mut logs = Logs::default();
        if fingerprints {
            logs = logs.with_fingerprints();
        }
        Watch {
            logs: RefCell::new(logs),
            counted: RefCell::default(),
            tcp_streams: RefCell::new(HashMap::new()),
            done: OnceCell::new(),
            stamp,
            fingerprints,
        }
    }

    /// Adds one frame that passed the filter.
    pub(super) fn frame_fields(&self, frame: &Frame<'_>, fields: &Fields, stream: Option<u32>) {
        let seen = self.logs.borrow_mut().frame_fields_seen(frame, fields);
        let Some(seen) = seen else { return };
        // Session frame numbers are one-based and fit in u32, even for a spooled capture.
        self.counted
            .borrow_mut()
            .entry(seen.index)
            .or_default()
            .push(frame.number as u32);
        if seen.proto == oxiwatch::Proto::Tcp {
            self.tcp_streams
                .borrow_mut()
                .entry(seen.index)
                .and_modify(|previous| {
                    if *previous != stream {
                        *previous = None;
                    }
                })
                .or_insert(stream);
        }
    }

    /// Connections seen so far.
    pub(super) fn len(&self) -> usize {
        self.logs.borrow().len()
    }

    /// Ends the logs (the first call) and gives them.
    pub(super) fn finished(&self) -> &Finished {
        self.done.get_or_init(|| {
            let logs = std::mem::take(&mut *self.logs.borrow_mut());
            let (conns, outputs) = logs.finish_with_conns();
            let mut places: HashMap<Box<str>, usize> = conns
                .iter()
                .enumerate()
                .map(|(i, c)| (c.uid.as_str().into(), i))
                .collect();
            by_certificate(&outputs, &mut places);
            Finished {
                conns,
                counted: self.counted.take(),
                outputs,
                places,
            }
        })
    }

    /// `"kind":"conn","rows":[[22 conn.log cells],..],"selectors":[..],"tcp_targets":[..],"log":"..","logs":[..]`:
    /// `conn.log` as before, and in `logs` every protocol log `oxiwatch` knows, in its order:
    /// `{"name":"dns","fields":[..],"types":[..],"rows":[[cells],..],"selectors":[..],"log":".."}`
    /// (no rows and an empty `log` when the capture has none, as `oxiwatch --stdout --log dns`).
    pub(super) fn push_result(&self, out: &mut String) {
        let f = self.finished();
        let conn = f.outputs.first().map_or(&[][..], |o| &o.rows[..]);
        out.push_str("\"kind\":\"conn\",\"rows\":[");
        push_rows(out, &log::SPEC, conn);
        out.push_str("],\"selectors\":[");
        for (k, c) in f.conns.iter().enumerate() {
            if k > 0 {
                out.push(',');
            }
            push_json_str(out, &log::selector(c));
        }
        // The stream number and inclusive frame bounds, in row order. Zeek timeouts can
        // split rows within one stream, and a filter can hide a new SYN so that one row spans
        // multiple streams. Only offer Follow for an unambiguous row.
        let streams = self.tcp_streams.borrow();
        out.push_str("],\"tcp_targets\":[");
        for (k, c) in f.conns.iter().enumerate() {
            if k > 0 {
                out.push(',');
            }
            match streams.get(&c.index).copied().flatten() {
                Some(n) => {
                    let (first, last) = c.frames();
                    let _ = write!(out, "[{n},{first},{last}]");
                }
                None => out.push_str("null"),
            }
        }
        out.push_str("],\"log\":");
        push_json_str(
            out,
            &writer::text(&log::SPEC, conn, &self.stamp, &self.stamp),
        );
        out.push_str(",\"logs\":[");
        let specs = if self.fingerprints {
            oxiwatch::analyzers::specs_with_fingerprints()
        } else {
            oxiwatch::analyzers::specs()
        };
        for (k, spec) in specs.into_iter().enumerate() {
            if k > 0 {
                out.push(',');
            }
            let rows = f
                .outputs
                .iter()
                .find(|o| o.spec.path == spec.path)
                .map_or(&[][..], |o| &o.rows[..]);
            push_log(out, spec, rows, f, &self.stamp);
        }
        out.push(']');
    }

    /// Whether `log` has rows in the finished logs.
    fn has_rows(&self, log: &str) -> bool {
        let outputs = &self.finished().outputs;
        let mut found = outputs.iter().filter(|o| o.spec.path == log);
        found.any(|o| !o.rows.is_empty())
    }

    /// The names of the notices that `rules` raise on the finished logs, with how many.
    fn counts(&self, rules: &Rules) -> HashMap<String, usize> {
        let notice = rules.notices(&self.finished().outputs);
        let note = rules::SPEC.fields.iter().position(|(n, _)| *n == "note");
        let mut counts = HashMap::new();
        for name in notice.rows.iter().filter_map(|r| r.get(note?)) {
            *counts.entry(name.to_string()).or_default() += 1;
        }
        counts
    }

    /// `"fields":[..],"rows":[[notice.log cells],..],"selectors":[..],"triggers":[..],"log":".."`:
    /// the notices of `rules` on the finished logs, as `oxiwatch --rules` writes them (`log` is
    /// empty when no rule fired), with, for each notice, a display filter for the connections of
    /// the rows that made it fire and how many rows those were. `"parts"` has, for a notice over
    /// other notices or of a sequence, what is behind it, and `null` for the others:
    /// `{"log":"notice","alerts":[indices of rows]}` or `{"log","rows":count,"selector"}`.
    fn push_notices(&self, out: &mut String, rules: &Rules) {
        let f = self.finished();
        let (notice, triggers) = rules.notices_with_triggers(&f.outputs);
        out.push_str("\"fields\":[");
        push_names(out, rules::SPEC.fields.iter().map(|(n, _)| *n));
        out.push_str("],\"rows\":[");
        push_rows(out, &rules::SPEC, &notice.rows);
        out.push_str("],\"selectors\":[");
        for (k, t) in triggers.iter().enumerate() {
            if k > 0 {
                out.push(',');
            }
            // An alert over alerts stands for the rows behind those.
            let over = t.iter().filter(|t| t.log == rules::SPEC.path);
            let below = over.flat_map(|t| t.rows.iter().filter_map(|&k| triggers.get(k)));
            let mut uids: Vec<&str> = Vec::new();
            for t in t.iter().chain(below.flatten()) {
                uids.extend(f.uids(t));
            }
            push_json_str(out, &f.selector(&uids));
        }
        out.push_str("],\"triggers\":[");
        for (k, t) in triggers.iter().enumerate() {
            if k > 0 {
                out.push(',');
            }
            let rows: usize = t.iter().map(|t| t.rows.len()).sum();
            out.push_str(&rows.to_string());
        }
        out.push_str("],\"parts\":[");
        for (k, parts) in triggers.iter().enumerate() {
            if k > 0 {
                out.push(',');
            }
            if parts.len() < 2 && parts.iter().all(|t| t.log != rules::SPEC.path) {
                out.push_str("null");
                continue;
            }
            for (j, t) in parts.iter().enumerate() {
                out.push(if j > 0 { ',' } else { '[' });
                out.push_str("{\"log\":");
                push_json_str(out, t.log);
                if t.log == rules::SPEC.path {
                    let alerts: Vec<String> = t.rows.iter().map(ToString::to_string).collect();
                    let _ = write!(out, ",\"alerts\":[{}]}}", alerts.join(","));
                } else {
                    let _ = write!(out, ",\"rows\":{},\"selector\":", t.rows.len());
                    push_json_str(out, &f.selector(&f.uids(t)));
                    out.push('}');
                }
            }
            out.push(']');
        }
        out.push_str("],\"log\":");
        if notice.rows.is_empty() {
            out.push_str("\"\"");
        } else {
            push_json_str(
                out,
                &writer::text(&rules::SPEC, &notice.rows, &self.stamp, &self.stamp),
            );
        }
    }
}

#[wasm_bindgen]
impl Session {
    /// Compact overview of a finished Connections pass, without serializing the connection/log
    /// rows or their selectors. Failed attempts are precisely the TCP states S0, REJ and RSTOS0
    /// (as in the built-in `Repeated_Failures` rule), not proof of network loss (the capture may
    /// end before the reply).
    #[must_use]
    pub fn stats_overview_connections(&self) -> String {
        let Some(watch) = self.stats.as_ref().and_then(|r| r.watch()) else {
            return failure("no finished Connections pass");
        };
        let conns = &watch.finished().conns;
        let tcp = conns.iter().filter(|c| c.proto == oxiwatch::Proto::Tcp);
        let tcp_count = tcp.clone().count();
        let failed = tcp
            .filter(|c| matches!(c.state, "S0" | "REJ" | "RSTOS0"))
            .count();
        format!(
            "{{\"ok\":true,\"connections\":{},\"tcp_connections\":{tcp_count},\"failed_attempts\":{failed}}}",
            conns.len(),
        )
    }

    /// The Alerts tab: the notices of the built-in rules (`crates/oxiwatch/rules/builtin.rules`)
    /// except those named in `off` (one name per line), of the example rules
    /// (`crates/oxiwatch/rules/examples.rules`) whose key is in `on` (one `Example::Name` per line),
    /// then of the rules in `custom` (the format of `oxiwatch --rules`, `docs/oxiwatch.md`), on
    /// the logs of the finished Connections pass (`stats_begin("conn,..")`). An example rule runs
    /// as `Example::Name`, so it never clashes with a built-in rule of the same name. `lists` are
    /// the texts of the list files (`set .. from`) that the user picked, `list_names` their names.
    ///
    /// Returns `{"ok":true,"builtin":[{"name","about","on"},..],"remark":"..",` (names in the rules
    /// that no rule has, or empty) and the notices (see
    /// `Watch::push_notices`) `}`, or `{"ok":false,"message":".."}` when `custom` does not parse
    /// (`your rules: line N: ..`) or no Connections pass is finished; `.. with fingerprints` when a
    /// rule names a fingerprint column and the pass was begun without them.
    #[must_use]
    #[allow(clippy::needless_pass_by_value)] // wasm-bindgen gives vectors by value
    pub fn stats_notices(
        &self,
        off: &str,
        on: &str,
        custom: &str,
        list_names: Vec<String>,
        lists: Vec<String>,
    ) -> String {
        self.notice_result(off, on, custom, &list_names, &lists, false)
    }

    /// Like `stats_notices` but counts notice rows and returns the applied built-in rules and
    /// remarks only. Use exactly the same rule loading and validation path as Alerts.
    #[must_use]
    #[allow(clippy::needless_pass_by_value)]
    pub fn stats_overview_notices(
        &self,
        off: &str,
        on: &str,
        custom: &str,
        list_names: Vec<String>,
        lists: Vec<String>,
    ) -> String {
        self.notice_result(off, on, custom, &list_names, &lists, true)
    }
}

impl Session {
    fn notice_result(
        &self,
        off: &str,
        on: &str,
        custom: &str,
        list_names: &[String],
        lists: &[String],
        compact: bool,
    ) -> String {
        let Some(watch) = self.stats.as_ref().and_then(|r| r.watch()) else {
            return failure("no finished Connections pass");
        };
        let off: Vec<&str> = off.lines().map(str::trim).collect();
        let on: Vec<&str> = on.lines().map(str::trim).collect();
        let builtin = blocks(rules::BUILTIN);
        let mut rules = Rules::default();
        let mut out = String::from("{\"ok\":true,\"builtin\":[");
        for (k, b) in builtin.iter().enumerate() {
            let on = !off.contains(&b.name);
            if on {
                if let Err(e) = add(&mut rules, &b.text) {
                    return failure(&format!("{}: {e}", b.name));
                }
            }
            if k > 0 {
                out.push(',');
            }
            out.push_str("{\"name\":");
            push_json_str(&mut out, b.name);
            out.push_str(",\"about\":");
            push_json_str(&mut out, &b.about);
            out.push_str(if on {
                ",\"on\":true}"
            } else {
                ",\"on\":false}"
            });
        }
        for e in library() {
            if e.source == "example" && on.contains(&e.key.as_str()) {
                if let Err(err) = add(&mut rules, &e.running()) {
                    return failure(&format!("{}: {err}", e.key));
                }
            }
        }
        // `set x addr from "intel/hosts.txt"`: a picked file has only its name.
        let mut paths: HashMap<String, String> = HashMap::new();
        let mut missing = None;
        let mut list = |path: &str| {
            let path = path.trim_start_matches("./");
            let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
            let first = paths.entry(name.to_owned()).or_insert(path.to_owned());
            if first != path {
                return Err(format!(
                    "{first} has the same file name, which the page cannot tell apart: rename one"
                ));
            }
            let picked = list_names.iter().zip(lists).find(|(n, _)| *n == name);
            picked.map(|(_, text)| text.clone()).ok_or_else(|| {
                missing = Some(name.to_owned());
                String::new()
            })
        };
        let custom = Rules::parse_with(custom, &mut list).map_err(|e| e.to_string());
        // The page forgets picked files when it is closed: the other rules run without them.
        let (custom, waiting) = match missing {
            Some(name) => (
                Ok(Rules::default()),
                Some(format!(
                    "My rules wait for {name}: pick it under List files"
                )),
            ),
            None => (custom, None),
        };
        let custom = custom.and_then(|r| {
            rules.extend(r).map_err(|name| {
                format!("rule {name} is on above already: switch it off or rename yours")
            })
        });
        let remarks = match custom.and_then(|()| rules.check()) {
            Ok(remarks) => remarks,
            Err(e) => return failure(&format!("your rules: {e}")),
        };
        if !watch.fingerprints && !rules.fingerprints().is_empty() {
            return failure("no finished Connections pass with fingerprints");
        }
        out.push_str("],\"remark\":");
        let notes = rules.notes().iter().cloned();
        let remarks: Vec<String> = waiting.into_iter().chain(remarks).chain(notes).collect();
        push_json_str(&mut out, &remarks.join("; "));
        out.push(',');
        if compact {
            let _ = write!(
                out,
                "\"count\":{}",
                rules.notices(&watch.finished().outputs).rows.len()
            );
        } else {
            watch.push_notices(&mut out, &rules);
        }
        out.push('}');
        out
    }
}

#[wasm_bindgen]
impl Session {
    /// The rule library of the Alerts tab, for the finished Connections pass: every ready-made
    /// rule (the built-in ones, then the examples) with what it gives on this capture.
    ///
    /// Returns `{"ok":true,"rules":[{"source":"built-in"|"example","key","name","about","text",
    /// "log","needs","reads","alerts"},..]}`: `needs` has the keys of the rules whose alerts it
    /// counts by name, `key` is the name the rule has in
    /// the saved switches (`Example::Name` for an example), `reads` whether the log the rule reads
    /// has rows in this capture (for a rule over alerts: whether there are any), `alerts` how many
    /// notices the rule gives when all rules are on. Or
    /// `{"ok":false,"message":".."}` when no Connections pass is finished.
    #[must_use]
    pub fn stats_library(&self) -> String {
        let Some(watch) = self.stats.as_ref().and_then(|r| r.watch()) else {
            return failure("no finished Connections pass");
        };
        let mut out = String::from("{\"ok\":true,\"rules\":[");
        let library = library();
        // All rules at once: they do not change each other's notices, and the combined ones need
        // those of the others.
        let mut all = Rules::default();
        for e in &library {
            let _ = add(&mut all, &e.running());
        }
        let counts = watch.counts(&all);
        for (k, e) in library.iter().enumerate() {
            if k > 0 {
                out.push(',');
            }
            let parsed = Rules::parse(&e.text).unwrap_or_default();
            let log = parsed.logs().first().copied().unwrap_or_default();
            let reads = if log == rules::SPEC.path {
                !counts.is_empty()
            } else {
                watch.has_rows(log)
            };
            let alerts = counts.get(&e.key).copied().unwrap_or(0);
            let _ = write!(out, "{{\"source\":\"{}\",\"key\":", e.source);
            push_json_str(&mut out, &e.key);
            out.push_str(",\"name\":");
            push_json_str(&mut out, e.name);
            out.push_str(",\"about\":");
            push_json_str(&mut out, &e.about);
            out.push_str(",\"text\":");
            push_json_str(&mut out, &e.text);
            out.push_str(",\"log\":");
            push_json_str(&mut out, log);
            out.push_str(",\"needs\":[");
            for (j, needed) in e.needs().iter().enumerate() {
                if j > 0 {
                    out.push(',');
                }
                push_json_str(&mut out, needed);
            }
            let _ = write!(out, "],\"reads\":{reads},\"alerts\":{alerts}}}");
        }
        out.push_str("]}");
        out
    }
}

/// `{"ok":false,"message":".."}`.
fn failure(message: &str) -> String {
    let mut out = String::from("{\"ok\":false,\"message\":");
    push_json_str(&mut out, message);
    out.push('}');
    out
}

/// The example rules (`crates/oxiwatch/rules/examples.rules`, read only): the page offers them
/// next to the built-in ones.
const EXAMPLES: &str = include_str!("../../../oxiwatch/rules/examples.rules");

/// The example rules over the alerts of the others.
const COMBINED: &str = include_str!("../../../oxiwatch/rules/combined.rules");

/// A ready-made rule of the library.
struct Entry<'a> {
    /// `built-in` or `example`.
    source: &'static str,
    /// The name in the saved switches: the rule name, `Example::Name` for an example (two files
    /// have rules of the same name with different thresholds).
    key: String,
    name: &'a str,
    about: String,
    /// The rule's text as in its file.
    text: String,
}

impl Entry<'_> {
    /// The text the rule runs with: an example under its key, so its notices say where it is from,
    /// and with the keys of the examples that it names.
    fn running(&self) -> String {
        if self.source == "example" {
            let text = self.text.replacen(
                &format!("rule {}", self.name),
                &format!("rule {}", self.key),
                1,
            );
            let named = self.needs().into_iter();
            named.fold(text, |text, key| {
                let name = key.trim_start_matches("Example::").to_owned();
                text.replace(&format!("== {name}"), &format!("== {key}"))
            })
        } else {
            self.text.clone()
        }
    }

    /// The keys of the examples whose alerts the rule names (`note == Name`).
    fn needs(&self) -> Vec<String> {
        let names = self.text.split("note == ").skip(1);
        let names = names.filter_map(|rest| rest.split_whitespace().next());
        names.map(|name| format!("Example::{name}")).collect()
    }
}

/// Every ready-made rule: the built-in ones, then the examples.
fn library() -> Vec<Entry<'static>> {
    let mut out = Vec::new();
    for (source, file) in [
        ("built-in", rules::BUILTIN),
        ("example", EXAMPLES),
        ("example", COMBINED),
    ] {
        for b in blocks(file) {
            let key = if source == "example" {
                format!("Example::{}", b.name)
            } else {
                b.name.to_owned()
            };
            out.push(Entry {
                source,
                key,
                name: b.name,
                about: b.about,
                text: b.text,
            });
        }
    }
    out
}

/// One rule of a rules file, for the page's switches.
struct Block<'a> {
    name: &'a str,
    /// The comment lines right above the rule, without `#`.
    about: String,
    /// The rule's text, from `rule` to its closing brace.
    text: String,
}

/// Adds the rules in `text`.
fn add(rules: &mut Rules, text: &str) -> Result<(), String> {
    let new = Rules::parse(text).map_err(|e| e.to_string())?;
    rules
        .extend(new)
        .map_err(|name| format!("rule {name} is there already"))
}

/// Splits a rules file into its rules (each `rule Name {` block ends at a line that is only `}`).
fn blocks(file: &str) -> Vec<Block<'_>> {
    let mut out = Vec::new();
    let mut about: Vec<&str> = Vec::new();
    let mut lines = file.lines();
    while let Some(line) = lines.next() {
        let t = line.trim();
        if let Some(c) = t.strip_prefix('#') {
            about.push(c.trim());
        } else if let Some(rest) = t.strip_prefix("rule ") {
            let name = rest.trim_end_matches('{').trim();
            let mut text = vec![line];
            if !t.ends_with('}') {
                for l in lines.by_ref() {
                    text.push(l);
                    if l.trim() == "}" {
                        break;
                    }
                }
            }
            out.push(Block {
                name,
                about: about.join(" "),
                text: text.join("\n") + "\n",
            });
            about.clear();
        } else {
            about.clear();
        }
    }
    out
}

/// Adds the place of the first connection in ssl.log whose certificate chains list each
/// fingerprint.
fn by_certificate(outputs: &[Output], places: &mut HashMap<Box<str>, usize>) {
    let Some(ssl) = outputs.iter().find(|o| o.spec.path == "ssl") else {
        return;
    };
    let chains: Vec<usize> = (0..)
        .zip(ssl.spec.fields)
        .filter(|(_, (name, _))| name.ends_with("cert_chain_fps"))
        .map(|(i, _)| i)
        .collect();
    let uid = uid_column(ssl.spec);
    for row in &ssl.rows {
        let Some(&place) = uid.and_then(|i| places.get(row.get(i)?)) else {
            continue;
        };
        for fingerprint in chains.iter().filter_map(|&i| row.get(i)) {
            for f in fingerprint.split(',') {
                if ![writer::UNSET, writer::EMPTY].contains(&f) && !places.contains_key(f) {
                    places.insert(f.into(), place);
                }
            }
        }
    }
}

/// The column of a log that leads to its connection: `uid`, `uids` (a set, in dhcp.log) or a
/// certificate's `fingerprint` (x509.log).
fn uid_column(spec: &writer::LogSpec) -> Option<usize> {
    spec.fields
        .iter()
        .position(|(n, _)| matches!(*n, "uid" | "uids" | "fingerprint"))
}

/// The rows as JSON arrays of the cells the tab-separated log shows.
fn push_rows(out: &mut String, spec: &writer::LogSpec, rows: &[writer::Row]) {
    for (k, row) in rows.iter().enumerate() {
        if k > 0 {
            out.push(',');
        }
        out.push('[');
        for (j, cell) in writer::ascii(spec, row).enumerate() {
            if j > 0 {
                out.push(',');
            }
            push_json_str(out, &cell);
        }
        out.push(']');
    }
}

fn push_names(out: &mut String, names: impl Iterator<Item = &'static str>) {
    for (k, n) in names.enumerate() {
        if k > 0 {
            out.push(',');
        }
        push_json_str(out, n);
    }
}

/// One protocol log of the result (see [`Watch::push_result`]).
fn push_log(
    out: &mut String,
    spec: &writer::LogSpec,
    rows: &[writer::Row],
    finished: &Finished,
    stamp: &str,
) {
    out.push_str("{\"name\":");
    push_json_str(out, spec.path);
    out.push_str(",\"fields\":[");
    push_names(out, spec.fields.iter().map(|(n, _)| *n));
    out.push_str("],\"types\":[");
    push_names(out, spec.fields.iter().map(|(_, t)| *t));
    out.push_str("],\"rows\":[");
    push_rows(out, spec, rows);
    out.push_str("],\"selectors\":[");
    let uid = uid_column(spec);
    for (k, row) in rows.iter().enumerate() {
        if k > 0 {
            out.push(',');
        }
        let cell = uid.and_then(|i| row.get(i)).unwrap_or_default();
        push_json_str(out, &finished.selector(&[cell]));
    }
    out.push_str("],\"log\":");
    if rows.is_empty() {
        out.push_str("\"\"");
    } else {
        push_json_str(out, &writer::text(spec, rows, stamp, stamp));
    }
    out.push('}');
}

#[cfg(test)]
mod tests {
    use super::super::Session;
    use super::*;

    /// The logs `oxiwatch -r <capture>` writes, with `x` as the clock.
    fn oxiwatch(bytes: &[u8]) -> Vec<(String, String)> {
        let capture = oxishark_core::capture::read_capture(bytes).unwrap_or_default();
        let mut logs = Logs::default();
        for f in &capture.frames {
            logs.frame(f);
        }
        logs.finish()
            .iter()
            .map(|o| {
                (
                    o.spec.path.to_owned(),
                    writer::text(o.spec, &o.rows, "x", "x"),
                )
            })
            .collect()
    }

    #[test]
    fn every_log_equals_oxiwatch() {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../web/examples/varied.pcap");
        let bytes = std::fs::read(path).unwrap_or_default();
        let want = oxiwatch(&bytes);
        assert!(want.len() > 2, "varied.pcap should have protocol logs");
        let mut s = Session::from_bytes(&bytes).unwrap_or_else(|_| unreachable!());
        assert!(s.stats_begin("conn,0", "").starts_with("{\"ok\":true"));
        while s.stats_progress()[2] == 0.0 {
            assert!(s.stats_step(5) > 0);
        }
        let got = s.stats_result();
        // Asking again gives the same result (the logs are ended once).
        assert_eq!(s.stats_result(), got);
        let stamp = log::stamp(0);
        for (name, text) in &want {
            let mut quoted = format!("\"name\":\"{name}\",");
            if name == "conn" {
                quoted = "\"kind\":\"conn\",".to_owned();
            }
            let mut log = String::from("\"log\":");
            push_json_str(&mut log, &text.replace("\tx\n", &format!("\t{stamp}\n")));
            let at = got
                .find(&quoted)
                .unwrap_or_else(|| unreachable!("no {name} log"));
            let next = got
                .get(at + 1..)
                .and_then(|r| r.find("\"log\":"))
                .map_or(0, |k| at + 1 + k);
            assert!(
                got.get(next..).is_some_and(|r| r.starts_with(&log)),
                "{name}.log differs"
            );
        }
        // Every row of a protocol log selects its connection.
        assert!(got.contains("\"name\":\"dns\""));
        assert!(
            !got.contains("\"selectors\":[\"\""),
            "a row without a filter"
        );
    }

    #[test]
    fn compact_overview_uses_the_finished_connection_and_alert_passes() {
        let (mut s, _) = pass("nxdomain.pcap");
        assert_eq!(
            s.stats_overview_connections(),
            "{\"ok\":true,\"connections\":8,\"tcp_connections\":0,\"failed_attempts\":0}"
        );
        let counted = s.stats_overview_notices("", "", "", vec![], vec![]);
        assert!(counted.contains("\"count\":1"));
        assert!(!counted.contains("\"rows\":"));
        assert!(
            s.stats_notices("", "", "", vec![], vec![])
                .contains("DNS::NXDOMAIN_Storm")
        );
        let disabled = s.stats_overview_notices("DNS::NXDOMAIN_Storm", "", "", vec![], vec![]);
        assert!(disabled.contains("\"count\":0"));
        let bad = s.stats_overview_notices("", "", "rule A {", vec![], vec![]);
        assert!(bad.starts_with("{\"ok\":false"));
        s.stats_cancel();
        assert!(s.stats_overview_connections().starts_with("{\"ok\":false"));
        assert!(
            s.stats_overview_notices("", "", "", vec![], vec![])
                .starts_with("{\"ok\":false")
        );
    }

    #[test]
    fn builtin_blocks() {
        let b = blocks(rules::BUILTIN);
        let names: Vec<&str> = b.iter().map(|b| b.name).collect();
        assert_eq!(
            names,
            [
                "Scan::Port_Scan",
                "DNS::NXDOMAIN_Storm",
                "Conn::Repeated_Failures"
            ]
        );
        for block in &b {
            assert!(block.about.len() > 20, "{}: no description", block.name);
            assert!(
                !block.about.contains("Built-in"),
                "{}: file header",
                block.name
            );
            assert_eq!(Rules::parse(&block.text).map(|r| r.len()).ok(), Some(1));
        }
        let one = blocks("rule A { above 1 }\n# x\nrule B {\n above 2\n}\n");
        assert_eq!(one.len(), 2);
        assert_eq!(one[1].about, "x");
        assert_eq!(one[1].text, "rule B {\n above 2\n}\n");
    }

    /// Runs a Connections pass over a capture of web/examples.
    fn pass(name: &str) -> (Session, Vec<u8>) {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join(format!("../../web/examples/{name}"));
        let bytes = std::fs::read(path).unwrap_or_default();
        let mut s = Session::from_bytes(&bytes).unwrap_or_else(|_| unreachable!());
        assert!(
            s.stats_notices("", "", "", vec![], vec![])
                .contains("no finished")
        );
        assert!(s.stats_begin("conn,0", "").starts_with("{\"ok\":true"));
        while s.stats_progress()[2] == 0.0 {
            assert!(s.stats_step(5) > 0);
        }
        (s, bytes)
    }

    #[test]
    fn sequences_and_list_files() {
        let (s, _) = pass("portscan.pcap");
        let steps =
            "rule My::Steps { first conn where conn_state == REJ; then conn where conn_state == REJ
                                      by id.orig_h; within 1h }";
        let off = "Conn::Repeated_Failures\nScan::Port_Scan";
        let got = s.stats_notices(off, "", steps, vec![], vec![]);
        let step = "{\"log\":\"conn\",\"rows\":1,\"selector\":\"ip.addr == 10.0.0.66 && ";
        assert_eq!(got.matches(step).count(), 2, "{got}");
        // A list file that was picked, and one that was not.
        let listed = "set nets addr from \"intel/nets.txt\"
                      rule My::Net { where id.orig_h in $nets; group id.orig_h; above 0 }";
        let got = s.stats_notices(
            off,
            "",
            listed,
            vec!["nets.txt".into()],
            vec!["0.0.0.0/0".into()],
        );
        assert!(got.contains("My::Net"), "{got}");
        let got = s.stats_notices(off, "", listed, vec![], vec![]);
        let waits = "\"remark\":\"My rules wait for nets.txt: pick it under List files\"";
        assert!(
            got.starts_with("{\"ok\":true") && got.contains(waits),
            "{got}"
        );
        assert!(!got.contains("My::Net"), "{got}");
        // Two files of one name cannot be told apart; entries that were left out are told.
        let two = "set a addr from \"x/n.txt\"
                   set b addr from \"y/n.txt\"
                   rule My::Two { where id.orig_h in $a or id.orig_h in $b; above 0 }";
        let got = s.stats_notices("", "", two, vec!["n.txt".into()], vec!["10.0.0.1".into()]);
        assert!(got.contains("x/n.txt has the same file name"), "{got}");
        let intel = "#fields\tindicator\tindicator_type\nevil.example\tIntel::DOMAIN\n0.0.0.0\tIntel::ADDR\n";
        let got = s.stats_notices("", "", listed, vec!["nets.txt".into()], vec![intel.into()]);
        assert!(
            got.contains("\"ok\":true") && !got.contains("\"remark\":\"\""),
            "{got}"
        );
    }

    /// The pass of the page with the fingerprint columns, and what makes the page start it.
    #[test]
    fn fingerprints() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../oxiwatch/tests/data/fingerprints.pcap"
        );
        let bytes = std::fs::read(path).unwrap_or_default();
        let mut s = Session::from_bytes(&bytes).unwrap_or_else(|_| unreachable!());
        let mut run = |spec: &str| {
            assert!(s.stats_begin(spec, "").starts_with("{\"ok\":true"));
            while s.stats_progress()[2] == 0.0 {
                assert!(s.stats_step(500) > 0);
            }
            let rule =
                "rule My::Client { log ssl; where ja3 == \"11138d9933242c3a03b6aad35a296476\"
                                          group id.orig_h; above 0 }";
            let notices = s.stats_notices("", "", rule, vec![], vec![]);
            (s.stats_result(), notices)
        };
        let ssl = "\"sni_matches_cert\",\"ja3\",\"ja3s\",\"ja4\"]";
        let ssh = "\"host_key_fingerprint\",\"hassh\",\"hasshServer\"]";
        let (result, notices) = run("conn,0");
        assert!(!result.contains(ssl) && !result.contains(ssh));
        let again = "{\"ok\":false,\"message\":\"no finished Connections pass with fingerprints\"}";
        assert_eq!(notices, again);
        let (result, notices) = run("conn,0,fingerprints");
        assert!(result.contains(ssl) && result.contains(ssh), "{result}");
        assert!(notices.contains("My::Client") && notices.contains("10.9.1.2"));
        assert!(!notices.contains("10.9.1.1"), "{notices}");
    }

    /// Conditions on two columns, and what the page says about mistakes in them.
    #[test]
    fn columns_and_calculations() {
        let (s, bytes) = pass("varied.pcap");
        let text = "rule My::Same { where orig_pkts == resp_pkts; group uid; above 0 }
                    rule My::Fast { where (orig_bytes + resp_bytes) * 8 / duration > 1000 * 1000
                                    group uid; above 0 }";
        let capture = oxishark_core::capture::read_capture(&bytes).unwrap_or_default();
        let mut logs = Logs::default();
        for f in &capture.frames {
            logs.frame(f);
        }
        let rules = Rules::parse(text).unwrap_or_default();
        let want = rules.notices(&logs.finish());
        let off = "Conn::Repeated_Failures";
        let got = s.stats_notices(off, "", text, vec![], vec![]);
        let mut log = String::from("\"log\":");
        let stamp = log::stamp(0);
        push_json_str(
            &mut log,
            &writer::text(&rules::SPEC, &want.rows, &stamp, &stamp),
        );
        assert!(got.ends_with(&format!("{log}}}")), "{got}");
        assert!(
            got.contains("My::Same") && got.contains("My::Fast"),
            "{got}"
        );
        for (cond, message) in [
            (
                "id.orig_h - 1 > 2",
                "id.orig_h is an address: it cannot be calculated with",
            ),
            ("duration > orig_byte / 2", "unknown column 'orig_byte'"),
        ] {
            let text = format!("rule My::X {{\n where {cond}\n above 0 }}");
            let got = s.stats_notices("", "", &text, vec![], vec![]);
            let want = format!(
                "{{\"ok\":false,\"message\":\"your rules: line 2: in where: {message} (conn.log)\"}}"
            );
            assert_eq!(got, want);
        }
        let text = "rule My::X {\n log http\n where username == password\n above 0 }";
        let got = s.stats_notices("", "", text, vec![], vec![]);
        let remark = "\"remark\":\"line 3: in where: 'password' is the column here";
        assert!(got.contains(remark), "{got}");
    }

    #[test]
    fn notices_equal_oxiwatch() {
        for (capture, fired) in [
            ("portscan.pcap", 2),
            ("nxdomain.pcap", 1),
            ("small.pcap", 0),
        ] {
            let (s, bytes) = pass(capture);
            let rules = Rules::parse(rules::BUILTIN).unwrap_or_default();
            let capture_rows = oxishark_core::capture::read_capture(&bytes).unwrap_or_default();
            let mut logs = Logs::default();
            for f in &capture_rows.frames {
                logs.frame(f);
            }
            let want = rules.notices(&logs.finish());
            assert_eq!(want.rows.len(), fired, "{capture}");
            let got = s.stats_notices("", "", "", vec![], vec![]);
            let mut log = String::from("\"log\":");
            if want.rows.is_empty() {
                log.push_str("\"\"");
            } else {
                push_json_str(
                    &mut log,
                    &writer::text(&rules::SPEC, &want.rows, &log::stamp(0), &log::stamp(0)),
                );
            }
            assert!(got.ends_with(&format!("{log}}}")), "{capture}: {got}");
            assert!(
                !got.contains("\"selectors\":[\"\""),
                "{capture}: an alert without packets"
            );
        }
        // The port scan fired at its 6th failed port: six connections.
        let (s, _) = pass("portscan.pcap");
        let got = s.stats_notices("", "", "", vec![], vec![]);
        assert!(got.contains("\"triggers\":[6,6]"), "{got}");
        assert_eq!(got.matches("tcp.port == 54321").count(), 12, "{got}");
        assert!(got.starts_with("{\"ok\":true,\"builtin\":[{\"name\":\"Scan::Port_Scan\""));
        // A rule turned off, and a rule of the user's.
        let got = s.stats_notices(
            "Conn::Repeated_Failures\nScan::Port_Scan",
            "",
            "rule My::Rejects { where conn_state == REJ; above 4 }",
            vec![],
            vec![],
        );
        assert!(got.contains("\"on\":false"), "{got}");
        assert!(got.contains("\"triggers\":[5]"), "{got}");
        assert!(got.contains("My::Rejects"), "{got}");
        assert_eq!(
            got.matches("Scan::Port_Scan").count(),
            1,
            "only listed: {got}"
        );
        // A rule over the two alerts of the scan shows the packets behind them.
        let over = "rule My::Both { log notice; group src; count distinct note; above 1 }";
        let got_over = s.stats_notices("", "", over, vec![], vec![]);
        let got = &got_over;
        assert!(got.contains("\"triggers\":[6,6,2]"), "{got}");
        assert_eq!(got.matches("tcp.port == 54321").count(), 18, "{got}");
        let wrong = "rule My::X { log notice; where note == Flood::X; group src; above 1 }";
        let got = s.stats_notices("", "", wrong, vec![], vec![]);
        let remark = "\"remark\":\"rule My::X: there is no rule Flood::X in these files\"";
        assert!(got.contains("\"ok\":true") && got.contains(remark), "{got}");
        let wrong = format!("{over}\nrule My::X {{ log notice; where note == My::Both; above 1 }}");
        let got = s.stats_notices("", "", &wrong, vec![], vec![]);
        assert!(
            got.contains("your rules: rule My::X: My::Both reads"),
            "{got}"
        );
        // What is behind a combined alert: the two alerts, or a row of each step.
        assert!(
            got_over.contains("\"parts\":[null,null,[{\"log\":\"notice\",\"alerts\":[0,1]}]]"),
            "{got_over}"
        );
        let bad = s.stats_notices("", "", "rule A {", vec![], vec![]);
        assert!(
            bad.starts_with("{\"ok\":false,\"message\":\"your rules: line"),
            "{bad}"
        );
    }

    #[test]
    fn library_hints_and_example_names() {
        let (s, _) = pass("portscan.pcap");
        let lib = s.stats_library();
        assert!(lib.starts_with("{\"ok\":true,\"rules\":["), "{lib}");
        // 3 built-in and 16 example rules; the same names are told apart by their keys.
        assert_eq!(lib.matches("\"source\":\"built-in\"").count(), 3, "{lib}");
        assert_eq!(lib.matches("\"source\":\"example\"").count(), 16, "{lib}");
        assert!(
            lib.contains("\"key\":\"Example::Scan::Port_Scan\""),
            "{lib}"
        );
        assert!(
            lib.contains("\"key\":\"Scan::Port_Scan\",\"name\":\"Scan::Port_Scan\""),
            "{lib}"
        );
        // The scan gives 2 alerts the two conn rules give 1 alert each; the examples have high thresholds; the dns log is empty here.
        assert!(
            lib.contains("\"log\":\"conn\",\"needs\":[],\"reads\":true,\"alerts\":1"),
            "{lib}"
        );
        assert!(
            lib.contains("\"log\":\"dns\",\"needs\":[],\"reads\":false,\"alerts\":0"),
            "{lib}"
        );
        // An example rule runs next to the built-in rule of its name.
        // An example over the alerts of another names it as it runs, and says so.
        assert!(
            lib.contains("\"needs\":[\"Example::SSH::Password_Guessing\"]"),
            "{lib}"
        );
        let login = "Example::SSH::Login_By_Password_Guesser";
        let got = s.stats_notices("", login, "", vec![], vec![]);
        let remark = "there is no rule Example::SSH::Password_Guessing";
        assert!(got.contains(remark), "{got}");
        let both = format!("{login}\nExample::SSH::Password_Guessing");
        let got = s.stats_notices("", &both, "", vec![], vec![]);
        assert!(got.contains("\"remark\":\"\""), "{got}");
        let got = s.stats_notices("", "Example::Scan::Port_Scan", "", vec![], vec![]);
        assert!(got.starts_with("{\"ok\":true"), "{got}");
        let bad = s.stats_notices("", "Example::Nope", "", vec![], vec![]);
        assert!(bad.starts_with("{\"ok\":true"), "{bad}");
    }

    /// Finishes a Connections pass over a capture of the repository.
    fn connections(capture: &str) -> Session {
        connections_filtered(capture, "")
    }

    fn connections_filtered(capture: &str, filter: &str) -> Session {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let bytes = std::fs::read(root.join(capture)).unwrap_or_default();
        let mut s = Session::from_bytes(&bytes).unwrap_or_else(|_| unreachable!());
        assert!(s.stats_begin("conn,0", filter).starts_with("{\"ok\":true"));
        while s.stats_progress()[2] == 0.0 {
            assert!(s.stats_step(5) > 0);
        }
        s
    }

    /// The numbers of the frames that pass `filter`.
    fn frames(s: &mut Session, filter: &str) -> Vec<u32> {
        let set = s.set_filter(filter);
        assert!(!set.contains("\"ok\":false"), "{filter}: {set}");
        let hits = s.scan(0, s.frames());
        hits.iter().map(|i| i + 1).collect()
    }

    #[test]
    fn a_row_selects_its_own_packets() {
        let mut reused = 0;
        for (capture, repeats) in [
            // Connections that timers, a reset or a close split on the same ports.
            ("crates/oxiwatch/tests/data/conn_timers.pcap", 6),
            ("crates/oxiwatch/tests/data/conn_tcp_history.pcap", 1),
            ("crates/oxiwatch/tests/data/rules_events.pcap", 0),
            ("web/examples/portscan.pcap", 0),
            ("web/examples/teardown.pcap", 0),
        ] {
            let mut s = connections(capture);
            let rows: Vec<(String, u64)> = {
                let f = s.stats.as_ref().and_then(|r| r.watch()).unwrap().finished();
                let one = |c: &Conn| (log::selector(c), c.pkts[0] + c.pkts[1]);
                f.conns.iter().map(one).collect()
            };
            let mut seen = std::collections::HashSet::new();
            let mut ends = std::collections::HashSet::new();
            for (filter, packets) in &rows {
                let own = frames(&mut s, filter);
                assert_eq!(own.len() as u64, *packets, "{capture}: {filter}");
                assert!(own.iter().all(|&n| seen.insert(n)), "{capture}: {filter}");
                if !ends.insert(filter.split(" && frame.number").next()) {
                    reused += 1;
                }
            }
            assert_eq!(rows.len() - ends.len(), repeats, "{capture}");
        }
        assert_eq!(reused, 7);
    }

    /// Packet inspector's stream (independent of the connection tap).
    fn inspector_stream(s: &Session, frame: u32) -> Option<u32> {
        s.details(frame - 1, &[])
            .split_once("\"tcp.stream\",[\"")?
            .1
            .split_once('"')?
            .0
            .parse()
            .ok()
    }

    #[test]
    fn connection_rows_name_their_stream_and_own_frame_range() {
        for (capture, port, same_stream) in [
            ("crates/oxiwatch/tests/data/conn_timers.pcap", 40001, true),
            (
                "crates/oxiwatch/tests/data/conn_tcp_history.pcap",
                40011,
                false,
            ),
        ] {
            let mut s = connections(capture);
            let got = s.stats_result();
            let rows = s
                .stats
                .as_ref()
                .and_then(|r| r.watch())
                .unwrap()
                .finished()
                .conns
                .clone();
            // Independently check all packets each unfiltered row's selector names.
            let mut expected = String::from("\"tcp_targets\":[");
            let mut pair = Vec::new();
            for (i, c) in rows.iter().enumerate() {
                if i != 0 {
                    expected.push(',');
                }
                if c.proto != oxiwatch::Proto::Tcp {
                    expected.push_str("null");
                    continue;
                }
                let (first, last) = c.frames();
                let ids: std::collections::HashSet<_> = frames(&mut s, &log::selector(c))
                    .into_iter()
                    .map(|n| inspector_stream(&s, n))
                    .collect();
                let stream = if ids.len() == 1 {
                    ids.iter().next().copied().flatten()
                } else {
                    None
                };
                if let Some(stream) = stream {
                    let _ = write!(expected, "[{stream},{first},{last}]");
                } else {
                    expected.push_str("null");
                }
                if c.orig.1 == port {
                    pair.push(stream.unwrap());
                }
            }
            expected.push(']');
            assert!(got.contains(&expected), "{capture}: {got}");
            assert_eq!(pair.len(), 2, "{capture}");
            assert_eq!(pair[0] == pair[1], same_stream, "{capture}");
        }
    }

    #[test]
    fn filtered_row_with_hidden_new_syn_has_no_single_tcp_target() {
        let capture = "crates/oxiwatch/tests/data/conn_tcp_history.pcap";
        let merged = connections_filtered(capture, "frame.number == 197 || frame.number == 201");
        let first = inspector_stream(&merged, 197).unwrap();
        let last = inspector_stream(&merged, 201).unwrap();
        assert_ne!(first, last);
        let rows = &merged
            .stats
            .as_ref()
            .and_then(|r| r.watch())
            .unwrap()
            .finished()
            .conns;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].frames(), (197, 201));
        assert!(merged.stats_result().contains("\"tcp_targets\":[null]"));

        // A narrower filter has a single identified stream and remains followable.
        let single = connections_filtered(capture, "frame.number == 201");
        assert!(
            single
                .stats_result()
                .contains(&format!("\"tcp_targets\":[[{last},201,201]]"))
        );
    }

    #[test]
    fn an_alert_selects_the_packets_of_all_its_rows() {
        let mut s = connections("crates/oxiwatch/tests/data/conn_timers.pcap");
        // Two connections from port 40005, before and after a reset.
        let rule = "rule My::Split { where id.orig_p == 40005; group id.orig_h; above 1 }";
        let off = "Conn::Repeated_Failures\nScan::Port_Scan\nDNS::NXDOMAIN_Storm";
        let got = s.stats_notices(off, "", rule, vec![], vec![]);
        let filter = "ip.addr == 10.5.0.1 && ip.addr == 10.5.0.2 && tcp.port == 40005 \
                      && tcp.port == 80 && frame.number in {21..25, 26}";
        assert!(
            got.contains(&format!("\"selectors\":[\"{filter}\"]")),
            "{got}"
        );
        assert_eq!(frames(&mut s, filter), [21, 22, 23, 24, 25, 26]);
    }

    fn many_selector(s: &Session) -> String {
        let rule = "rule My::Many { where id.resp_p >= 20000; group id.orig_h; above 1299 }";
        let off = "Conn::Repeated_Failures\nScan::Port_Scan\nDNS::NXDOMAIN_Storm";
        let got = s.stats_notices(off, "", rule, vec![], vec![]);
        got.split("\"selectors\":[\"")
            .nth(1)
            .and_then(|s| s.split('"').next())
            .unwrap()
            .to_owned()
    }

    #[test]
    fn large_alert_selects_just_its_connections() {
        // The second packet of capture() is Ethernet/IPv4/UDP to port 9.
        let sample = super::super::tests::capture();
        let mut bytes = sample[..24].to_vec();
        let mut packet = sample[24 + 16 + 42..].to_vec();
        let mut append = |port: u16| {
            let dst = 16 + 14 + 20 + 2;
            packet[dst..dst + 2].copy_from_slice(&port.to_be_bytes());
            bytes.extend(&packet);
        };
        for port in 20_000..21_300 {
            append(port);
        }
        append(9); // unrelated, even though it falls inside the first connection's span
        append(20_000);
        append(20_001); // excluded by the statistics filter
        append(20_002);

        let mut s = Session::from_bytes(&bytes).unwrap();
        assert!(
            s.stats_begin("conn,0", "frame.number != 1303")
                .contains("\"ok\":true")
        );
        while s.stats_progress()[2] == 0.0 {
            assert!(s.stats_step(128) > 0);
        }
        let selector = many_selector(&s);
        let filter = selector.as_str();
        assert_eq!(
            frames(&mut s, filter),
            (1..=1300).chain([1302, 1304]).collect::<Vec<_>>()
        );
        assert_eq!(filter, "frame.number in {1..1300, 1302, 1304}");
    }

    #[test]
    fn sparse_alert_selects_points_and_ranges_in_both_scans() {
        let sample = super::super::tests::capture();
        let mut bytes = sample[..24].to_vec();
        let mut packet = sample[24 + 16 + 42..].to_vec();
        let dst = 16 + 14 + 20 + 2;
        // Each selected connection contributes one isolated frame and a pair.
        for port in 20_000u16..21_300 {
            for p in [port, 9, port, port, 9] {
                packet[dst..dst + 2].copy_from_slice(&p.to_be_bytes());
                bytes.extend(&packet);
            }
        }
        let mut s = Session::from_bytes(&bytes).unwrap();
        assert!(s.stats_begin("conn,0", "").starts_with("{\"ok\":true"));
        while s.stats_progress()[2] == 0.0 {
            assert!(s.stats_step(128) > 0);
        }
        let selector = many_selector(&s);
        let filter = selector.as_str();
        assert!(filter.starts_with("frame.number in {1, 3..4, 6, 8..9, "));
        let want: Vec<_> = (1..=6500).filter(|n| matches!(n % 5, 1 | 3 | 4)).collect();
        assert_eq!(frames(&mut s, filter), want);
        s.set_summary(false);
        assert_eq!(frames(&mut s, filter), want);
    }

    #[test]
    fn selectors_of_uids() {
        let s = connections("web/examples/dhcp.pcap");
        let f = s.stats.as_ref().and_then(|r| r.watch()).unwrap().finished();
        let uid = |i: usize| f.conns.get(i).map_or("", |c| c.uid.as_str());
        let one = |i: usize| f.conns.get(i).map_or(String::new(), log::selector);
        assert!(one(0).starts_with("ip.addr == ") && one(0) != one(1));
        assert_eq!(f.selector(&[uid(0)]), one(0));
        let both = format!("({}) || ({})", one(0), one(1));
        assert_eq!(f.selector(&[uid(0), uid(1), uid(0)]), both);
        assert_eq!(
            f.selector(&[format!("{},{}", uid(0), uid(1)).as_str()]),
            both
        );
        assert_eq!(f.selector(&["-", ""]), "");
        assert_eq!(f.selector(&[]), "");
    }

    #[test]
    fn certificates_lead_to_their_first_connection() {
        let mut ssl = vec![writer::UNSET.to_string(); 18];
        let mut row = |uid: &str, server: &str, client: &str| {
            ssl[1] = uid.into();
            ssl[15] = server.into();
            ssl[16] = client.into();
            ssl.clone()
        };
        let rows = vec![
            row("Ca", "aa,bb", "(empty)"),
            row("Cb", "-", "-"),
            row("Cb", "bb,cc", "dd"),
        ];
        let spec = oxiwatch::analyzers::specs()
            .into_iter()
            .find(|s| s.path == "ssl")
            .unwrap();
        assert_eq!(spec.fields[15].0, "cert_chain_fps");
        let mut places: HashMap<Box<str>, usize> = [("Ca".into(), 0), ("Cb".into(), 1)].into();
        by_certificate(
            &[Output {
                spec,
                rows: rows.into_iter().map(writer::Row::from).collect(),
            }],
            &mut places,
        );
        let mut got: Vec<_> = places.iter().map(|(k, v)| format!("{k}={v}")).collect();
        got.sort();
        assert_eq!(got, ["Ca=0", "Cb=1", "aa=0", "bb=0", "cc=1", "dd=1"]);
    }
}
