//! Bounded whole-capture overview on the Problems streaming pass.

use super::{Request, ResultData, profile, run};
use oxishark_core::{
    Compat, Fields, Frame, Note, capture::RecordInfo, dissect::FieldPlan, overview::CaptureFacts,
};
use oxishark_filter::problems::Problems;
use oxiwatch::{Logs, overview::ConnectionCounts};
use std::{collections::BTreeMap, io::Write as _, process::ExitCode};

const LOG_FRAMES: u64 = 100_000;
const LOG_BYTES: u128 = 64 * 1024 * 1024;
const LOG_CONNECTIONS: usize = 20_000;

pub(crate) fn command(args: &[String]) -> ExitCode {
    if crate::help::wanted(args) {
        return crate::print_help(
            "usage: oxishark analyze <file|-> [--json] [--ox-strict]\n\nWhole-capture overview: capture facts, protocol counts, bounded connections,\nProblems groups and representative packets. Notices are not evaluated.\n--ox-strict exits 20 on otherwise successful lost-state analysis.\n",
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
    frames: u64,
    protocols: BTreeMap<&'static str, u64>,
    logs: Option<Box<Logs>>,
    log_fields: Fields,
    log_plan: FieldPlan,
    unavailable: &'static str,
}

impl Default for Overview {
    fn default() -> Self {
        Self {
            facts: CaptureFacts::default(),
            frames: 0,
            protocols: BTreeMap::new(),
            logs: Some(Box::default()),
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
        self.frames += 1;
        self.facts.observe(frame, info.precision);
        let chain = fields.chain();
        // A protocol can occur several times within an encapsulated packet. `_ws.malformed` and
        // `_ws.short` are marks: the Problems groups count them, inside a quoted packet too.
        for (i, &name) in chain.iter().enumerate() {
            if !name.starts_with("_ws.") && !chain.iter().take(i).any(|seen| *seen == name) {
                *self.protocols.entry(name).or_default() += 1;
            }
        }
        if self.logs.is_none() {
            return;
        }
        if self.frames > LOG_FRAMES || self.facts.bytes() > LOG_BYTES {
            self.logs = None;
            self.unavailable = "connection input budget exceeded";
            return;
        }
        // The browser Connections pass uses statistics taps, and does not apply
        // the datagram note which is appropriate for the packet display filter.
        self.log_plan
            .extract_record(frame, compat, &mut self.log_fields, true, None, Some(info));
        if let Some(note) = note.filter(|note| !note.is_datagram()) {
            note.apply(&mut self.log_fields);
        }
        info.interface.add_fields(&mut self.log_fields);
        info.add_packet_fields(&mut self.log_fields);
        if let Some(logs) = &mut self.logs {
            logs.frame_fields(frame, &self.log_fields);
            if logs.len() > LOG_CONNECTIONS {
                self.logs = None;
                self.unavailable = "connection row budget exceeded";
            }
        }
    }

    pub(super) fn render(mut self, data: &ResultData, compat: Compat, json: bool) -> Vec<u8> {
        let counts = if data.complete() {
            self.logs.take().and_then(|logs| {
                let (conns, _) = logs.finish_with_conns();
                if conns.len() > LOG_CONNECTIONS {
                    self.unavailable = "connection row budget exceeded";
                    None
                } else {
                    Some(ConnectionCounts::from_conns(&conns))
                }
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
                let _ = writeln!(out, "Observed duration: {span} ns");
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

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::{LOG_FRAMES, Overview};
    use oxishark_core::{Compat, Fields, capture::CaptureReader};
    use std::io::Cursor;

    #[test]
    fn connection_budget_does_not_stop_capture_facts() {
        let bytes = include_bytes!("../../../../web/examples/nxdomain.pcap");
        let mut reader = CaptureReader::new(Cursor::new(bytes)).unwrap();
        let (frame, info) = reader.next_record().unwrap().unwrap();
        let mut overview = Overview {
            frames: LOG_FRAMES,
            ..Overview::default()
        };
        overview.observe(&frame, &info, &Fields::default(), None, Compat::default());
        assert!(overview.logs.is_none());
        assert_eq!(overview.unavailable, "connection input budget exceeded");
        assert_eq!(overview.facts.bytes(), frame.data.len() as u128);
        assert_eq!(overview.frames, LOG_FRAMES + 1);
    }
}
