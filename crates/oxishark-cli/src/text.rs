//! The packet list: one line per frame as text, tab-separated columns or PSML.
//!
//! The Info text comes from [`oxishark_core::info`]. A line that is not known to be tshark's says so
//! itself, with [`MARK`] in front of the Info text, so that it cannot be taken for one that was
//! compared, also in a saved list.
use oxishark_core::info::{self, Context};
use oxishark_core::{Fields, Frame};
use std::io::Write as _;

/// In front of an Info text that tshark may word differently.
pub(crate) const MARK: &str = "[oxishark] ";

mod arp_history;
pub(crate) use arp_history::ArpHistory;

fn sections(out: &mut Vec<u8>, tag: &str, columns: [&str; 7]) {
    let _ = writeln!(out, "<{tag}>");
    for value in columns {
        out.extend(b"<section>");
        crate::pdml::attribute(out, value);
        out.extend(b"</section>\n");
    }
    let _ = writeln!(out, "</{tag}>\n");
}

pub(crate) fn psml_start(out: &mut Vec<u8>) {
    let _ = writeln!(
        out,
        r#"<?xml version="1.0" encoding="utf-8"?>
<psml version="0" creator="oxishark/{}">"#,
        env!("CARGO_PKG_VERSION")
    );
    sections(
        out,
        "structure",
        [
            "No.",
            "Time",
            "Source",
            "Destination",
            "Protocol",
            "Length",
            "Info",
        ],
    );
}

/// What standard error says at the end of a list with marked lines, or of rows with its columns.
pub(crate) fn note(marked: u64, all: u64, list: bool) -> String {
    if !list {
        return format!(
            "oxishark: tshark may have other values in the columns (_ws.col.*) of {marked} of {all} packets"
        );
    }
    let (verb, them) = if marked == 1 {
        ("has", "it")
    } else {
        ("have", "them")
    };
    format!(
        "oxishark: {marked} of {all} packets {verb} {} in the list: tshark may describe {them} differently",
        MARK.trim_end()
    )
}

/// A frame in the list, without its time.
pub(crate) struct Row {
    pub(crate) number: u64,
    /// The length on the wire.
    pub(crate) length: u32,
    pub(crate) line: info::Line,
}

impl Row {
    pub(crate) fn new(
        frame: &Frame<'_>,
        fields: &Fields,
        (context, mac_names): (Context, bool),
    ) -> Self {
        let mut line = info::line(frame, fields, context);
        if mac_names && line.hardware {
            line.source = oxishark_core::names::resolve_mac_text(&line.source);
            line.destination = oxishark_core::names::resolve_mac_text(&line.destination);
        }
        Self {
            number: frame.number,
            length: frame.orig_len,
            line,
        }
    }
}

/// Appends the line of a frame. Returns whether it is known to be what tshark prints.
pub(crate) fn packet(out: &mut Vec<u8>, row: &Row, time: &str, format: &str) -> bool {
    let Row {
        number,
        length,
        line,
    } = row;
    let mark = if line.exact { "" } else { MARK };
    let info::Line {
        source,
        destination,
        protocol,
        info,
        ..
    } = line;
    if format == "psml" {
        sections(
            out,
            "packet",
            [
                &number.to_string(),
                time,
                source,
                destination,
                protocol,
                &length.to_string(),
                &format!("{mark}{info}"),
            ],
        );
        return line.exact;
    }
    let sep = if format == "tabs" { '\t' } else { ' ' };
    let _ = writeln!(
        out,
        "{number:>5}{sep}{time:>10}{sep}{source:>12}{sep}→{sep}{destination:<12}{sep}{protocol}{sep}{length}{sep}{mark}{info}"
    );
    line.exact
}
