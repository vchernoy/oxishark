//! A parsed capture held in Wasm memory, queried by the page in small steps.
//!
//! The page never receives the whole table. It opens a [`Session`], sets a display filter,
//! asks for the matching frame indices a slice of frames at a time (so a long scan can be
//! interleaved with other messages and cancelled), and fetches only the rows it draws.

use crate::{push_json_row, push_json_str, row_cells};
use oxishark_core::Capture;
use oxishark_core::dissect::dissect;
use oxishark_core::read_capture;
use oxishark_core::table::COLUMNS;
use oxishark_filter::{ErrorKind, Filter};
use std::fmt::Write as _;
use wasm_bindgen::prelude::wasm_bindgen;

/// An open capture plus the current display filter.
#[wasm_bindgen]
pub struct Session {
    cap: Capture,
    filter: Option<Filter>,
}

impl Session {
    /// Parses `bytes`; the error is the reader's message.
    fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        let cap = read_capture(bytes).map_err(|e| e.0)?;
        Ok(Self { cap, filter: None })
    }

    fn info_json(&self) -> String {
        let mut out = String::from("{\"columns\":[");
        for (i, c) in COLUMNS.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            push_json_str(&mut out, c);
        }
        let _ = write!(out, "],\"total\":{},\"warning\":", self.cap.frames.len());
        match &self.cap.warning {
            Some(w) => push_json_str(&mut out, w),
            None => out.push_str("null"),
        }
        out.push('}');
        out
    }

    fn apply_filter(&mut self, text: &str) -> String {
        if text.trim().is_empty() {
            self.filter = None;
            return "{\"ok\":true}".to_owned();
        }
        match Filter::parse(text) {
            Ok(f) => {
                self.filter = Some(f);
                "{\"ok\":true}".to_owned()
            }
            Err(e) => {
                // The previous filter stays active, so a scan in progress is not disturbed
                // by a half-typed expression.
                let kind = match e.kind {
                    ErrorKind::Syntax => "syntax",
                    ErrorKind::UnknownField => "unknown-field",
                    ErrorKind::Type => "type",
                    ErrorKind::Unsupported => "unsupported",
                };
                let mut out = format!(
                    "{{\"ok\":false,\"kind\":\"{kind}\",\"offset\":{},\"message\":",
                    e.offset
                );
                push_json_str(&mut out, &e.message);
                out.push('}');
                out
            }
        }
    }

    fn scan_range(&self, start: usize, count: usize) -> Vec<u32> {
        let frames = &self.cap.frames;
        let end = start.saturating_add(count).min(frames.len());
        let slice = frames.get(start..end).unwrap_or_default();
        let mut hits = Vec::new();
        for (i, fr) in slice.iter().enumerate() {
            let pass = self
                .filter
                .as_ref()
                .is_none_or(|f| f.matches_reference(fr.number, &dissect(fr)));
            if pass {
                hits.push(u32::try_from(start + i).unwrap_or(u32::MAX));
            }
        }
        hits
    }

    fn rows_json(&self, indices: &[u32]) -> String {
        let mut out = String::from("[");
        let mut first = true;
        for &i in indices {
            let Some(fr) = self.cap.frames.get(i as usize) else {
                continue;
            };
            if !first {
                out.push(',');
            }
            first = false;
            push_json_row(&mut out, &row_cells(fr));
        }
        out.push(']');
        out
    }
}

#[wasm_bindgen]
impl Session {
    /// Parses a capture. Throws the reader's message when the bytes are not a capture.
    ///
    /// # Errors
    ///
    /// The message of the capture reader.
    #[wasm_bindgen(constructor)]
    pub fn new(bytes: &[u8]) -> Result<Session, String> {
        Self::from_bytes(bytes)
    }

    /// `{"columns":[..],"total":N,"warning":null|".."}`.
    #[must_use]
    pub fn info(&self) -> String {
        self.info_json()
    }

    /// Sets the display filter (blank text clears it). Returns `{"ok":true}` or
    /// `{"ok":false,"kind":"syntax|unknown-field|type|unsupported","offset":N,"message":".."}`;
    /// after an error the previous filter stays active.
    pub fn set_filter(&mut self, text: &str) -> String {
        self.apply_filter(text)
    }

    /// Indices (0-based positions in the file) of the frames in `[start, start + count)` that
    /// pass the current filter, in order.
    #[must_use]
    pub fn scan(&self, start: u32, count: u32) -> Vec<u32> {
        self.scan_range(start as usize, count as usize)
    }

    /// JSON array of table rows for the given frame indices (unknown indices are skipped).
    #[must_use]
    pub fn rows(&self, indices: &[u32]) -> String {
        self.rows_json(indices)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// pcap header (little endian, Ethernet) plus two Ethernet/IPv4/UDP frames, ports 53 and 9.
    fn capture() -> Vec<u8> {
        let mut v = vec![
            0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 1, 0, 0,
            0,
        ];
        for dport in [53u16, 9] {
            let mut f = vec![0u8; 12];
            f.extend([0x08, 0x00]);
            f.extend([
                0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
            ]);
            f.extend(1234u16.to_be_bytes());
            f.extend(dport.to_be_bytes());
            f.extend([0, 8, 0, 0]);
            let n = f.len() as u32;
            v.extend([0; 8]);
            v.extend(n.to_le_bytes());
            v.extend(n.to_le_bytes());
            v.extend(f);
        }
        v
    }

    #[test]
    fn filters_and_rows() {
        let mut s = Session::from_bytes(&capture()).unwrap();
        assert!(s.info_json().contains("\"total\":2"));
        assert_eq!(s.scan_range(0, 10), vec![0, 1]);
        assert_eq!(s.apply_filter("udp.dstport == 53"), "{\"ok\":true}");
        assert_eq!(s.scan_range(0, 10), vec![0]);
        assert_eq!(s.scan_range(1, 10), Vec::<u32>::new());
        assert_eq!(s.apply_filter(" "), "{\"ok\":true}");
        assert_eq!(s.scan_range(1, 10), vec![1]);
        assert!(s.rows_json(&[1, 7]).starts_with("[[\"2\","));
    }

    #[test]
    fn reports_filter_errors() {
        let mut s = Session::from_bytes(&capture()).unwrap();
        let r = s.apply_filter("nosuch.field == 1");
        assert!(
            r.contains("\"ok\":false") && r.contains("\"offset\":"),
            "{r}"
        );
        assert!(Session::from_bytes(b"junk").is_err());
    }
}
