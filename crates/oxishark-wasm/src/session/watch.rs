//! The Connections tab: every `oxiwatch` log of the frames that pass the filter.
//!
//! [`Watch`] feeds the frames into [`oxiwatch::Logs`] during the pass and ends it once, when the
//! page first asks for the result: `conn.log` and each protocol log (`dns.log`, `http.log`, ...)
//! with the cells and the whole text exactly as `oxiwatch -r <capture>` writes them, and for each
//! row a display filter that selects its connection's packets.

use crate::push_json_str;
use oxishark_core::Frame;
use oxishark_core::dissect::Fields;
use oxiwatch::{Conn, Logs, Output, log, writer};
use std::cell::{OnceCell, RefCell};
use std::collections::HashMap;

/// The logs of a pass: being filled, then finished.
pub(super) struct Watch {
    logs: RefCell<Logs>,
    done: OnceCell<Finished>,
    /// The `#open`/`#close` stamp (the page's clock).
    stamp: String,
}

/// The logs once the pass is over.
pub(super) struct Finished {
    conns: Vec<Conn>,
    /// `conn.log`, then each protocol log that has rows (the order of `oxiwatch`'s files).
    pub(super) outputs: Vec<Output>,
}

impl Watch {
    pub(super) fn new(stamp: String) -> Self {
        Watch {
            logs: RefCell::new(Logs::default()),
            done: OnceCell::new(),
            stamp,
        }
    }

    /// Adds one frame that passed the filter.
    pub(super) fn frame_fields(&self, frame: &Frame<'_>, fields: &Fields) {
        self.logs.borrow_mut().frame_fields(frame, fields);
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
            Finished { conns, outputs }
        })
    }

    /// `"kind":"conn","rows":[[22 conn.log cells],..],"selectors":[..],"log":"..","logs":[..]`:
    /// `conn.log` as before, and in `logs` every protocol log `oxiwatch` knows, in its order:
    /// `{"name":"dns","fields":[..],"types":[..],"rows":[[cells],..],"selectors":[..],"log":".."}`
    /// (no rows and an empty `log` when the capture has none, as `oxiwatch --stdout --log dns`).
    pub(super) fn push_result(&self, out: &mut String) {
        let f = self.finished();
        // The display filter of each connection, by uid, for the rows of the protocol logs.
        let conn = f.outputs.first().map_or(&[][..], |o| &o.rows[..]);
        let by_uid: HashMap<String, String> = conn
            .iter()
            .zip(&f.conns)
            .filter_map(|(row, c)| Some((row.get(1)?.clone(), log::selector(c))))
            .collect();
        out.push_str("\"kind\":\"conn\",\"rows\":[");
        push_rows(out, &log::SPEC, conn);
        out.push_str("],\"selectors\":[");
        for (k, c) in f.conns.iter().enumerate() {
            if k > 0 {
                out.push(',');
            }
            push_json_str(out, &log::selector(c));
        }
        out.push_str("],\"log\":");
        push_json_str(
            out,
            &writer::text(&log::SPEC, conn, &self.stamp, &self.stamp),
        );
        out.push_str(",\"logs\":[");
        for (k, a) in oxiwatch::analyzers::all().iter().enumerate() {
            let spec = a.spec();
            if k > 0 {
                out.push(',');
            }
            let rows = f
                .outputs
                .iter()
                .find(|o| o.spec.path == spec.path)
                .map_or(&[][..], |o| &o.rows[..]);
            push_log(out, spec, rows, &by_uid, &self.stamp);
        }
        out.push(']');
    }
}

/// The rows as JSON arrays of the cells the tab-separated log shows.
fn push_rows(out: &mut String, spec: &writer::LogSpec, rows: &[Vec<String>]) {
    for (k, row) in rows.iter().enumerate() {
        if k > 0 {
            out.push(',');
        }
        out.push('[');
        for (j, cell) in writer::ascii(spec, row).iter().enumerate() {
            if j > 0 {
                out.push(',');
            }
            push_json_str(out, cell);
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
    rows: &[Vec<String>],
    by_uid: &HashMap<String, String>,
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
    let uid = spec
        .fields
        .iter()
        .position(|(n, _)| *n == "uid" || *n == "uids");
    for (k, row) in rows.iter().enumerate() {
        if k > 0 {
            out.push(',');
        }
        let cell = uid.and_then(|i| row.get(i)).map_or("", String::as_str);
        push_json_str(out, &selector(cell, by_uid));
    }
    out.push_str("],\"log\":");
    if rows.is_empty() {
        out.push_str("\"\"");
    } else {
        push_json_str(out, &writer::text(spec, rows, stamp, stamp));
    }
    out.push('}');
}

/// The display filter for a row's `uid` (or `uids`, a set): its connection's, or the connections
/// joined with `||`; empty when no connection has that uid.
fn selector(uids: &str, by_uid: &HashMap<String, String>) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for u in uids.split(',') {
        match by_uid.get(u) {
            Some(s) if !parts.contains(&s.as_str()) => parts.push(s),
            _ => {}
        }
    }
    match parts.as_slice() {
        [one] => (*one).to_owned(),
        many => many
            .iter()
            .map(|s| format!("({s})"))
            .collect::<Vec<_>>()
            .join(" || "),
    }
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
    fn selectors_of_uids() {
        let by_uid: HashMap<String, String> = [
            ("Ca".to_owned(), "udp.port == 67".to_owned()),
            ("Cb".to_owned(), "udp.port == 68".to_owned()),
        ]
        .into_iter()
        .collect();
        assert_eq!(selector("Ca", &by_uid), "udp.port == 67");
        assert_eq!(
            selector("Ca,Cb,Ca", &by_uid),
            "(udp.port == 67) || (udp.port == 68)"
        );
        assert_eq!(selector("-", &by_uid), "");
        assert_eq!(selector("", &by_uid), "");
    }
}
