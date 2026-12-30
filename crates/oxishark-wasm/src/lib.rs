//! Browser front end of oxishark: a pcap/pcapng file in, the table of `oxishark table` out.
//!
//! Two entry points, with the same columns ([`oxishark_core::table::COLUMNS`]) and the same cell
//! text as the CLI (repeated fields joined with `|`):
//!
//! - `Session`: the file is pushed in chunks and only the frames are kept in Wasm
//!   memory, never the file; the page then filters and fetches rows. This is what the page uses.
//! - [`parse_capture`]: the whole file at once, JSON out (kept for small inputs and tests).
//!
//! Nothing here parses packets; it only renders the core's result.

mod bytes;
mod logs;
pub use logs::inspect_logs;
mod lz4;
mod session;
pub use session::Session;
pub use session::names::{resolve_mac, resolve_port};
mod summary;
mod zstd;

use oxishark_core::Frame;
use oxishark_core::dissect::{Compat, Fields};
use oxishark_core::table::COLUMNS;
use oxishark_core::{CaptureReader, Flows, Limits, Prefs};
use std::fmt::Write as _;
use wasm_bindgen::prelude::wasm_bindgen;

/// Checks a list of display filters (one per line) without a capture: a JSON array with one
/// entry per line, `{"ok":true}` or `{"ok":false,"kind":..,"offset":N,"message":..}` with the
/// "did you mean" names of the filter box. The page uses it before it saves a coloring rule.
#[wasm_bindgen]
#[must_use]
pub fn check_filters(text: &str) -> String {
    session::rules::check_json(text)
}

/// Completion vocabulary for the browser, as [name, type, operators] triples.
/// Protocols and fields are both legal presence tests.
#[wasm_bindgen]
#[must_use]
pub fn filter_fields() -> String {
    let mut out = String::from("[");
    let add = |name: &str, kind: &str, ops: &str| {
        if out.len() > 1 {
            out.push(',');
        }
        out.push('[');
        push_json_str(&mut out, name);
        let _ = write!(out, r#","{kind}","{ops}"]"#);
    };
    oxishark_filter::registry::completions_with_options(add);
    out.push(']');
    out
}

#[test]
fn completion_names_are_presence_tests() {
    use oxishark_filter::registry;
    let json = filter_fields();
    for name in registry::PROTOCOLS
        .iter()
        .copied()
        .chain(registry::fields().iter().map(|f| f.name))
        .chain(oxishark_core::capture::RecordInfo::PACKET_COLUMNS)
    {
        assert!(json.contains(&format!(r#"["{name}","#)));
        assert!(session::parse_filter(name).is_ok(), "{name}");
    }
    // A field without a value has no operators, and the app writes no comparison with it (#1108).
    assert!(json.contains(r#"["tcp.analysis.retransmission","presence",""]"#));
    assert!(session::parse_filter("tcp.analysis.retransmission == 1").is_err());
    assert!(json.contains(r#"["arp.isgratuitous","boolean","== !="]"#));
    assert!(session::parse_filter("arp.isgratuitous == 1").is_ok());
}

/// Appends `s` as a JSON string literal.
pub(crate) fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if u32::from(c) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// The table cells of one frame, in [`COLUMNS`] order (the rule of `table::to_tsv`).
pub(crate) fn row_cells(fr: &Frame<'_>, fields: &Fields) -> Vec<String> {
    COLUMNS
        .iter()
        .map(|c| {
            if *c == "frame.number" {
                fr.number.to_string()
            } else {
                fields
                    .get_all(c)
                    .map(oxishark_core::table::escape_controls)
                    .collect::<Vec<_>>()
                    .join("|")
            }
        })
        .collect()
}

/// Appends the JSON array of cell strings.
pub(crate) fn push_json_row(out: &mut String, cells: &[String]) {
    out.push('[');
    for (i, c) in cells.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_json_str(out, c);
    }
    out.push(']');
}

/// Parses a capture and renders it as JSON:
/// `{"ok":true,"columns":[..],"rows":[[..],..],"warning":null|".."}` or
/// `{"ok":false,"error":".."}`. Every cell is a string; an absent field is `""`.
#[must_use]
pub fn capture_to_json(bytes: &[u8]) -> String {
    match table_json(bytes) {
        Ok(out) => out,
        Err(e) => {
            let mut out = String::from("{\"ok\":false,\"error\":");
            push_json_str(&mut out, &e.to_string());
            out.push('}');
            out
        }
    }
}

fn table_json(bytes: &[u8]) -> Result<String, oxishark_core::OpenError> {
    let mut reader = CaptureReader::new(bytes)?;
    if reader.is_empty() {
        return Ok(String::from(r#"{"ok":false,"error":"file too short"}"#));
    }
    let mut out = String::from("{\"ok\":true,\"columns\":[");
    for (i, c) in COLUMNS.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_json_str(&mut out, c);
    }
    out.push_str("],\"rows\":[");
    let mut flows = Flows::new(Prefs::default(), Limits::default());
    flows.set_ip_defrag(true);
    let mut first = true;
    while let Some((fr, info)) = reader.next_record()? {
        if !first {
            out.push(',');
        }
        first = false;
        let fields = oxishark_core::table::record_fields(&fr, &info, &mut flows, Compat::default());
        push_json_row(&mut out, &row_cells(&fr, &fields));
    }
    out.push_str("],\"warning\":");
    match reader.warning() {
        Some(w) => push_json_str(&mut out, w),
        None => out.push_str("null"),
    }
    out.push('}');
    Ok(out)
}

/// JavaScript entry point: `parse_capture(Uint8Array) -> string` (JSON, see [`capture_to_json`]).
#[wasm_bindgen]
#[must_use]
pub fn parse_capture(bytes: &[u8]) -> String {
    capture_to_json(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_garbage() {
        assert!(capture_to_json(b"not a capture").starts_with("{\"ok\":false,\"error\":\""));
    }

    #[test]
    fn escapes() {
        let mut s = String::new();
        push_json_str(&mut s, "a\"b\\c\n\u{1}");
        assert_eq!(s, "\"a\\\"b\\\\c\\n\\u0001\"");
    }

    #[test]
    fn empty_capture_has_no_rows() {
        // pcap global header, little endian, no frames.
        let hdr = [
            0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 1, 0, 0,
            0,
        ];
        assert!(capture_to_json(&hdr).contains("\"rows\":[]"));
    }
}
