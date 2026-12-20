//! Browser front end of oxishark: a pcap/pcapng file in, the table of `oxishark table` out.
//!
//! Two entry points, with the same columns ([`oxishark_core::table::COLUMNS`]) and the same cell
//! text as the CLI (repeated fields joined with `|`):
//!
//! - [`StreamParser`]: the file is pushed in chunks, TSV rows come out per chunk. Memory does not
//!   depend on the size of the file; this is what the page uses.
//! - [`parse_capture`]: the whole file at once, JSON out (kept for small inputs and tests).
//!
//! Nothing here parses packets; it only renders the core's result.

use oxishark_core::dissect::dissect;
use oxishark_core::table::{COLUMNS, write_tsv_row};
use oxishark_core::{ChunkParser, Compat, Poll, read_capture};
use std::fmt::Write as _;
use wasm_bindgen::prelude::wasm_bindgen;

/// Appends `s` as a JSON string literal.
fn push_json_str(out: &mut String, s: &str) {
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
    for (n, fr) in cap.frames.iter().enumerate() {
        if n > 0 {
            out.push(',');
        }
        let fields = dissect(fr);
        out.push('[');
        for (i, c) in COLUMNS.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            // Same cell rule as `table::to_tsv`.
            let cell = if *c == "frame.number" {
                fr.number.to_string()
            } else {
                fields.get_all(c).collect::<Vec<_>>().join("|")
            };
            push_json_str(&mut out, &cell);
        }
        out.push(']');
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

/// Incremental parser: `push` file chunks in order, then `finish`. Each call returns the TSV rows
/// (cells joined with tab, one `\n` per row, no header) of the frames completed so far, which are
/// byte for byte the body of `oxishark table`. Only the bytes of an unfinished record are kept
/// between calls.
#[wasm_bindgen]
pub struct StreamParser {
    parser: ChunkParser,
    frames: u64,
    error: Option<String>,
}

impl Default for StreamParser {
    fn default() -> Self {
        Self::new()
    }
}

#[wasm_bindgen]
impl StreamParser {
    /// A parser with nothing pushed yet.
    #[wasm_bindgen(constructor)]
    #[must_use]
    pub fn new() -> Self {
        Self {
            parser: ChunkParser::new(),
            frames: 0,
            error: None,
        }
    }

    /// The column names as a JSON array (the header of every table).
    #[must_use]
    pub fn columns() -> String {
        let mut out = String::from("[");
        for (i, c) in COLUMNS.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            push_json_str(&mut out, c);
        }
        out.push(']');
        out
    }

    /// Feeds the next chunk; returns the rows of the frames it completed (empty after an error).
    pub fn push(&mut self, chunk: &[u8]) -> String {
        if self.error.is_none() {
            self.parser.feed(chunk);
        }
        self.drain()
    }

    /// Declares the end of the file; returns the rows of the frames still pending.
    pub fn finish(&mut self) -> String {
        if self.error.is_none() {
            self.parser.finish();
        }
        let rows = self.drain();
        if self.error.is_none() && self.parser.is_empty() {
            // The page has always refused an empty file (the CLI's `-r` accepts one).
            self.error = Some("file too short".into());
        }
        rows
    }

    /// Set if the input is not a capture file (the same message as [`parse_capture`]).
    #[must_use]
    pub fn error(&self) -> Option<String> {
        self.error.clone()
    }

    /// Set after `finish` if the file ended inside a record or had a bad block; the rows before it
    /// were returned.
    #[must_use]
    pub fn warning(&self) -> Option<String> {
        self.parser.warning().map(str::to_owned)
    }

    /// Frames returned so far (below 2^53, so a JS number is exact).
    #[must_use]
    #[allow(clippy::cast_precision_loss)] // a capture does not have 2^53 frames
    pub fn frames(&self) -> f64 {
        self.frames as f64
    }

    fn drain(&mut self) -> String {
        let mut out = Vec::new();
        while self.error.is_none() {
            match self.parser.poll() {
                Ok(Poll::Frame) => {
                    if let Some(fr) = self.parser.frame() {
                        let _ = write_tsv_row(&mut out, &fr, Compat::default());
                        self.frames += 1;
                    }
                }
                Ok(Poll::NeedInput | Poll::End) => break,
                Err(e) => self.error = Some(e.0),
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    }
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

    /// The page's path (chunks, rows as TSV) gives the CLI's table however the file is cut.
    #[test]
    fn stream_parser_matches_the_whole_buffer_table() {
        let mut f = vec![
            0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 1, 0, 0,
            0,
        ];
        let pkt = [0u8; 60];
        for n in 0..3u32 {
            f.extend(n.to_le_bytes());
            f.extend([0; 4]);
            f.extend((pkt.len() as u32).to_le_bytes());
            f.extend((pkt.len() as u32).to_le_bytes());
            f.extend(pkt);
        }
        f.extend([1, 2, 3]); // a cut record: a warning after three frames
        let whole = read_capture(&f).unwrap();
        let want: String = whole
            .frames
            .iter()
            .map(|fr| {
                let mut v = Vec::new();
                write_tsv_row(&mut v, fr, Compat::default()).unwrap();
                String::from_utf8(v).unwrap()
            })
            .collect();
        for piece in [1, 2, 7, 100, 10_000] {
            let mut p = StreamParser::new();
            let mut got = String::new();
            for c in f.chunks(piece) {
                got += &p.push(c);
            }
            got += &p.finish();
            assert_eq!(got, want, "piece {piece}");
            assert_eq!(p.warning(), whole.warning);
            assert_eq!(p.error(), None);
            assert!((p.frames() - 3.0).abs() < f64::EPSILON);
        }
    }

    #[test]
    fn stream_parser_rejects_garbage() {
        let mut p = StreamParser::new();
        assert_eq!(p.push(b"not a capture"), "");
        assert!(p.error().is_some());
        assert_eq!(p.finish(), "");
    }
}
