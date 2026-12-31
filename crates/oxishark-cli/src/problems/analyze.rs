//! Bounded whole-capture overview on the Problems streaming pass.

use super::{Request, ResultData, profile, run};
use oxishark_core::{
    Compat, Fields, Frame, Note, capture::RecordInfo, dissect::FieldPlan, overview::CaptureFacts,
};
use oxishark_filter::problems::Problems;
use oxiwatch::{Stream, overview::ConnectionCounts};
use std::{collections::BTreeMap, fmt::Write as _, io::Write as _, process::ExitCode};

/// Connections that are open at the same time: the memory follows them, not the length of the capture.
/// Only a capture that was made to do harm has as many.
const OPEN_CONNECTIONS: usize = 1_000_000;

pub(crate) fn command(args: &[String]) -> ExitCode {
    if crate::help::wanted(args) {
        return crate::print_help(
            "usage: oxishark analyze <file|-> [--json] [--ox-strict]\n\nWhole-capture overview: capture facts, protocol counts, connection counts,\nProblems groups and representative packets. Notices are not evaluated.\n--ox-strict exits 20 on otherwise successful lost-state analysis.\n",
        );
    }
    let request = match Request::parse(args) {
        Ok(request)
            if request.scope.is_empty()
                && request.group.is_none()
                && !args.iter().any(|arg| arg == "-Y") =>
        {
            request
        }
        _ => {
            eprintln!("oxishark: analyze needs one capture file and optional --json / --ox-strict");
            return ExitCode::from(2);
        }
    };
    let compat = crate::compat();
    let problems = match Problems::new(compat, None, 5) {
        Ok(problems) => problems,
        Err(e) => {
            eprintln!("oxishark: analyze: {e}");
            return ExitCode::from(2);
        }
    };
    run(&request, problems, None, compat, true)
}

pub(super) struct Overview {
    facts: CaptureFacts,
    protocols: BTreeMap<&'static str, u64>,
    /// The connections still open, until there are too many of them.
    logs: Option<Box<Stream>>,
    /// The connections that have ended.
    counts: ConnectionCounts,
    log_fields: Fields,
    log_plan: FieldPlan,
    unavailable: &'static str,
}

impl Default for Overview {
    fn default() -> Self {
        Self {
            facts: CaptureFacts::default(),
            protocols: BTreeMap::new(),
            logs: Some(Box::new(Stream::new(false))),
            counts: ConnectionCounts::default(),
            log_fields: Fields::default(),
            log_plan: FieldPlan::all_but_unread(std::iter::empty()),
            unavailable: "",
        }
    }
}

impl Overview {
    pub(super) fn observe(
        &mut self,
        frame: &Frame<'_>,
        info: &RecordInfo<'_>,
        fields: &Fields,
        note: Option<&Note>,
        compat: Compat,
    ) {
        self.facts.observe(frame, info.precision);
        let chain = fields.chain();
        // A protocol can occur several times within an encapsulated packet. `_ws.malformed` and
        // `_ws.short` are marks: the Problems groups count them, inside a quoted packet too.
        for (i, &name) in chain.iter().enumerate() {
            if !name.starts_with("_ws.") && !chain.iter().take(i).any(|seen| *seen == name) {
                *self.protocols.entry(name).or_default() += 1;
            }
        }
        let Some(logs) = &mut self.logs else {
            return;
        };
        // The browser Connections pass uses statistics taps, and does not apply
        // the datagram note which is appropriate for the packet display filter.
        self.log_plan
            .extract_record(frame, compat, &mut self.log_fields, true, None, Some(info));
        if let Some(note) = note.filter(|note| !note.is_datagram()) {
            note.apply(&mut self.log_fields);
        }
        info.interface.add_fields(&mut self.log_fields);
        info.add_packet_fields(&mut self.log_fields);
        logs.frame_fields(frame, &self.log_fields);
        logs.finished().for_each(|row| self.counts.observe(&row));
        if logs.open_connections() > OPEN_CONNECTIONS {
            self.logs = None;
            self.unavailable = "too many open connections";
        }
    }

    pub(super) fn render(mut self, data: &ResultData, compat: Compat, json: bool) -> Vec<u8> {
        let counts = if data.complete() {
            self.logs.take().map(|mut logs| {
                logs.end();
                logs.finished().for_each(|row| self.counts.observe(&row));
                self.counts
            })
        } else {
            self.unavailable = "capture or analysis incomplete";
            None
        };
        let duration_status = if self.facts.timed_frames() == 0 {
            "unavailable"
        } else if self.facts.timed_frames() != data.frames || data.read_status != "complete" {
            "partial"
        } else {
            "complete"
        };
        let mut out = Vec::new();
        if json {
            let _ = write!(
                out,
                r#"{{"schema_version":"1","kind":"analyze","compat":"{}","scope":"whole capture","analysis_complete":{},"capture":{{"frames":{},"read_status":"{}","captured_bytes":"{}","timed_frames":{},"duration_status":"{}","span_ns":"#,
                profile(compat),
                data.complete() && counts.is_some(),
                data.frames,
                data.read_status,
                self.facts.bytes(),
                self.facts.timed_frames(),
                duration_status
            );
            if let Some(span) = self.facts.span_ns() {
                let _ = write!(out, "\"{span}\"");
            } else {
                out.extend_from_slice(b"null");
            }
            out.extend_from_slice(b"},\"protocols\":{");
            for (i, (name, count)) in self.protocols.iter().enumerate() {
                if i != 0 {
                    out.push(b',');
                }
                crate::json::string(&mut out, name);
                let _ = write!(out, ":{count}");
            }
            out.extend_from_slice(b"},\"connections\":");
            if let Some(counts) = counts {
                let _ = write!(
                    out,
                    r#"{{"status":"complete","connections":{},"tcp_connections":{},"failed_attempts":{}}}"#,
                    counts.connections, counts.tcp_connections, counts.failed_attempts
                );
            } else {
                let _ = write!(
                    out,
                    r#"{{"status":"unavailable","reason":"{}","connections":null,"tcp_connections":null,"failed_attempts":null}}"#,
                    self.unavailable
                );
            }
            out.extend_from_slice(
                b",\"notices\":{\"status\":\"unsupported\",\"count\":null},\"problems\":",
            );
            out.extend_from_slice(data.render_json("", compat).trim_ascii_end());
            out.extend_from_slice(b"}\n");
        } else {
            let _ = writeln!(
                out,
                "Capture: {} frames, {} captured bytes\nRead: {}; time: {} ({} timed frames)",
                data.frames,
                self.facts.bytes(),
                data.read_status,
                duration_status,
                self.facts.timed_frames()
            );
            if let Some(span) = self.facts.span_ns() {
                let _ = writeln!(out, "Observed duration: {}", duration(span));
            }
            let _ = writeln!(out, "Protocols (frames; may overlap):");
            for (name, count) in self.protocols {
                let _ = writeln!(out, "  {name}: {count}");
            }
            if let Some(counts) = counts {
                let _ = writeln!(
                    out,
                    "Connections: {} ({} TCP, {} failed TCP attempts)",
                    counts.connections, counts.tcp_connections, counts.failed_attempts
                );
            } else {
                let _ = writeln!(out, "Connections unavailable: {}", self.unavailable);
            }
            out.extend_from_slice(
                b"Notices: not evaluated. Failed TCP attempts do not prove packet loss.\n",
            );
            out.extend(data.render_text("", compat));
        }
        out
    }
}

/// Seconds with the digits that the time has, and hours and minutes for a longer one:
/// `7.117 s`, `299.999827 s (4 min 59 s)`.
fn duration(nanos: u128) -> String {
    let second = 1_000_000_000;
    let (whole, rest) = (nanos / second, nanos % second);
    let mut text = format!("{whole}.{rest:09}");
    text.truncate(text.trim_end_matches('0').trim_end_matches('.').len());
    text.push_str(" s");
    let (days, hours, minutes) = (whole / 86_400, whole / 3600 % 24, whole / 60 % 60);
    let parts = [
        (days, "d"),
        (hours, "h"),
        (minutes, "min"),
        (whole % 60, "s"),
    ];
    if whole >= 60 {
        let parts = parts.iter().skip_while(|(n, _)| *n == 0);
        let parts: Vec<String> = parts.map(|(n, unit)| format!("{n} {unit}")).collect();
        let _ = write!(text, " ({})", parts.join(" "));
    }
    text
}

#[cfg(test)]
mod tests {
    use super::duration;

    #[test]
    fn durations_are_for_people() {
        for (nanos, text) in [
            (0, "0 s"),
            (1, "0.000000001 s"),
            (7_117_000_000, "7.117 s"),
            (10_000_000_000, "10 s"),
            (299_999_827_000, "299.999827 s (4 min 59 s)"),
            (3_600_000_000_000, "3600 s (1 h 0 min 0 s)"),
            (90_061_500_000_000, "90061.5 s (1 d 1 h 1 min 1 s)"),
        ] {
            assert_eq!(duration(nanos), text);
        }
    }
}
