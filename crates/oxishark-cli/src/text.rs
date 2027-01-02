//! The packet list: one line per frame as text, tab-separated columns or PSML.
//!
//! The Info text comes from [`oxishark_core::info`]. A line that is not known to be tshark's says so
//! itself, with [`MARK`] in front of the Info text, so that it cannot be taken for one that was
//! compared, also in a saved list.
use crate::output::put_number;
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
            "oxishark: tshark may have other values in the columns (_ws.col.*) or in frame.protocols of {marked} of {all} packets"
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

/// What standard error says when a filter read such values.
pub(crate) fn filter_note((unsure, all): (u64, u64)) -> String {
    format!(
        "oxishark: the filter read columns (_ws.col.*) or frame.protocols, which tshark may fill differently in {unsure} of {all} packets"
    )
}

/// A frame in the list, without its time.
pub(crate) struct Row<'a> {
    pub(crate) number: u64,
    /// The length on the wire.
    pub(crate) length: u32,
    pub(crate) line: info::Line<'a>,
}

impl<'a> Row<'a> {
    pub(crate) fn new(
        frame: &'a Frame<'_>,
        fields: &'a Fields,
        (context, mac_names): (Context, bool),
    ) -> Self {
        let mut line = info::line(frame, fields, context);
        if mac_names && line.hardware {
            line.source = oxishark_core::names::resolve_mac_text(&line.source).into();
            line.destination = oxishark_core::names::resolve_mac_text(&line.destination).into();
        }
        Self {
            number: frame.number,
            length: frame.orig_len,
            line,
        }
    }
}

fn put(out: &mut Vec<u8>, text: &str) {
    crate::output::put(out, text.as_bytes());
}

/// Appends `text` in a column of this width, at its right end or its left.
fn cell(out: &mut Vec<u8>, text: &str, width: usize, right: bool) {
    let used = text.chars().count();
    if !right {
        put(out, text);
    }
    for _ in used..width {
        out.push(b' ');
    }
    if right {
        put(out, text);
    }
}

/// Appends the line of a frame. Returns whether it is known to be what tshark prints.
pub(crate) fn packet(out: &mut Vec<u8>, row: &Row<'_>, time: &str, format: &str) -> bool {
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
    let sep = if format == "tabs" { b'\t' } else { b' ' };
    put_number(out, *number, 5, b' ');
    out.push(sep);
    cell(out, time, 10, true);
    out.push(sep);
    cell(out, source, 12, true);
    out.push(sep);
    out.extend("→".as_bytes());
    out.push(sep);
    cell(out, destination, 12, false);
    out.push(sep);
    put(out, protocol);
    out.push(sep);
    put_number(out, u64::from(*length), 1, b' ');
    out.push(sep);
    put(out, mark);
    put(out, info);
    out.push(b'\n');
    line.exact
}

#[cfg(test)]
mod tests {
    use super::cell;

    /// Letters count, not bytes.
    #[test]
    fn a_cell_is_as_wide_as_with_format() {
        for text in [
            "",
            "0.000000",
            "10.0.0.1",
            "twelve chars",
            "Büro→Küche",
            "fe80::1:2:3:4",
        ] {
            let mut out = vec![];
            cell(&mut out, text, 12, true);
            cell(&mut out, text, 12, false);
            let want = format!("{text:>12}{text:<12}");
            assert_eq!(String::from_utf8(out).unwrap_or_default(), want);
        }
    }
}
