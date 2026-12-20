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

mod session;
mod summary;

use oxishark_core::Frame;
use oxishark_core::dissect::{Compat, Fields};
use oxishark_core::table::COLUMNS;
use oxishark_core::{Flows, Limits, Prefs, read_capture};
use std::fmt::Write as _;
use wasm_bindgen::prelude::wasm_bindgen;

/// Completion vocabulary for the browser, as [name, type, operators] triples.
/// Protocols and fields are both legal presence tests.
#[wasm_bindgen]
#[must_use]
pub fn filter_fields() -> String {
    use oxishark_filter::{registry, value::FieldType};
    let mut out = String::from("[");
    let mut add = |name: &str, kind: &str, ops: &str| {
        if out.len() > 1 {
            out.push(',');
        }
        out.push('[');
        push_json_str(&mut out, name);
        let _ = write!(out, r#","{kind}","{ops}"]"#);
    };
    for protocol in registry::PROTOCOLS {
        add(protocol, "protocol", "");
    }
    for field in registry::fields() {
        let (kind, ops) = match field.ty {
            FieldType::Uint(_) => ("integer", "== != < <= > >= in &"),
            FieldType::Bool => ("boolean", "== !="),
            FieldType::Str => ("string", "== != < <= > >= in contains matches"),
            FieldType::Mac => ("mac", "== != < <= > >= in contains"),
            FieldType::Ipv4 => ("ipv4", "== != < <= > >= in"),
            FieldType::Ipv6 => ("ipv6", "== != < <= > >= in"),
            FieldType::Time => ("time", "== != < <= > >= in"),
        };
        add(field.name, kind, ops);
    }
    out.push(']');
    out
}

#[test]
fn completion_names_are_presence_tests() {
    use oxishark_filter::{Filter, registry};
    let json = filter_fields();
    for name in registry::PROTOCOLS
        .iter()
        .copied()
        .chain(registry::fields().iter().map(|f| f.name))
    {
        assert!(json.contains(&format!(r#"["{name}","#)));
        assert!(Filter::parse(name).is_ok(), "{name}");
    }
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
                fields.get_all(c).collect::<Vec<_>>().join("|")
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
    let cap = match read_capture(bytes) {
        Ok(cap) => cap,
        Err(e) => {
            let mut out = String::from("{\"ok\":false,\"error\":");
            push_json_str(&mut out, &e.0);
            out.push('}');
            return out;
        }
    };
    let mut out = String::from("{\"ok\":true,\"columns\":[");
    for (i, c) in COLUMNS.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_json_str(&mut out, c);
    }
    out.push_str("],\"rows\":[");
    let mut flows = Flows::new(Prefs::default(), Limits::default());
    for (n, fr) in cap.frames.iter().enumerate() {
        if n > 0 {
            out.push(',');
        }
        let fields = flows.dissect(fr, Compat::default());
        push_json_row(&mut out, &row_cells(fr, &fields));
    }
    out.push_str("],\"warning\":");
    match &cap.warning {
        Some(w) => push_json_str(&mut out, w),
        None => out.push_str("null"),
    }
    out.push('}');
    out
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
