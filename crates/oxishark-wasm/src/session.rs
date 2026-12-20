//! A parsed capture held in Wasm memory, queried by the page in small steps.
//!
//! The capture is pushed in chunks ([`Session::streaming`], [`Session::push`], [`Session::finish`])
//! and only the captured bytes of each frame are kept, in segments of 64 MiB (no giant
//! reallocation, no copy of the file). The page never receives the whole table. It opens a [`Session`], sets a display filter,
//! asks for the matching frame indices a slice of frames at a time (so a long scan can be
//! interleaved with other messages and cancelled), and fetches only the rows it draws.

use crate::{push_json_row, push_json_str, row_cells};
use oxishark_core::dissect::{Compat, Fields, dissect_as};
use oxishark_core::table::COLUMNS;
use oxishark_core::{Annotation, ChunkParser, Flows, Frame, Limits, Poll, Prefs};
use oxishark_filter::{ErrorKind, Filter};
use std::fmt::Write as _;
use wasm_bindgen::prelude::wasm_bindgen;

/// Segment size of the frame arena; a larger frame gets a segment of its own.
const SEGMENT: usize = if cfg!(test) { 200 } else { 64 * 1024 * 1024 };

/// Everything about a stored frame except its position in the file.
struct Meta {
    number: u64,
    ts_sec: u64,
    ts_nsec: u32,
    orig_len: u32,
    linktype: u32,
    /// Segment and byte range of the captured data.
    seg: u32,
    start: u32,
    len: u32,
    /// Index into `Store::notes` of what the frame's TCP conversation adds, or `NO_NOTE`.
    note: u32,
}

const NO_NOTE: u32 = u32::MAX;

/// The frames of a capture: metadata per frame, bytes in a few big segments.
#[derive(Default)]
struct Store {
    metas: Vec<Meta>,
    segs: Vec<Vec<u8>>,
    /// The conversation fields of the TCP frames, worked out once when the frame arrived (the
    /// conversation state cannot be replayed for a single frame).
    notes: Vec<Annotation>,
}

impl Store {
    fn add(&mut self, fr: &Frame<'_>, note: Option<Annotation>) {
        let fits = self
            .segs
            .last()
            .is_some_and(|s| s.len() + fr.data.len() <= SEGMENT);
        if !fits {
            self.segs.push(Vec::new());
        }
        let seg = self.segs.len() - 1;
        let start = self.segs.last().map_or(0, Vec::len);
        if let Some(s) = self.segs.last_mut() {
            s.extend_from_slice(fr.data);
        }
        let note = note.map_or(NO_NOTE, |a| {
            self.notes.push(a);
            u32::try_from(self.notes.len() - 1).unwrap_or(NO_NOTE)
        });
        self.metas.push(Meta {
            number: fr.number,
            ts_sec: fr.ts_sec,
            ts_nsec: fr.ts_nsec,
            orig_len: fr.orig_len,
            linktype: fr.linktype,
            seg: seg as u32,
            start: start as u32,
            len: fr.data.len() as u32,
            note,
        });
    }

    fn len(&self) -> usize {
        self.metas.len()
    }

    /// The frame's fields: dissected, plus what its conversation adds.
    fn fields(&self, i: usize) -> Option<(Frame<'_>, Fields)> {
        let fr = self.frame(i)?;
        let mut f = dissect_as(&fr, Compat::default());
        if let Some(a) = self
            .metas
            .get(i)
            .and_then(|m| self.notes.get(m.note as usize))
        {
            a.apply(&mut f);
        }
        Some((fr, f))
    }

    fn frame(&self, i: usize) -> Option<Frame<'_>> {
        let m = self.metas.get(i)?;
        let start = m.start as usize;
        let data = self
            .segs
            .get(m.seg as usize)?
            .get(start..start + m.len as usize)?;
        Some(Frame {
            number: m.number,
            ts_sec: m.ts_sec,
            ts_nsec: m.ts_nsec,
            orig_len: m.orig_len,
            linktype: m.linktype,
            data,
        })
    }
}

/// An open capture plus the current display filter.
#[wasm_bindgen]
pub struct Session {
    store: Store,
    parser: Option<ChunkParser>,
    warning: Option<String>,
    filter: Option<Filter>,
    /// Conversation state while frames come in (see `Store::notes`).
    flows: Flows,
}

impl Session {
    /// A session waiting for chunks.
    fn empty() -> Self {
        Self {
            store: Store::default(),
            parser: Some(ChunkParser::new()),
            warning: None,
            filter: None,
            flows: Flows::new(Prefs::default(), Limits::default()),
        }
    }

    /// Moves the frames the parser has complete into the store.
    fn drain(&mut self) -> Result<(), String> {
        let Some(p) = self.parser.as_mut() else {
            return Ok(());
        };
        loop {
            match p.poll() {
                Ok(Poll::Frame) => {
                    if let Some(fr) = p.frame() {
                        let fields = dissect_as(&fr, Compat::default());
                        let note = self.flows.annotate(&fr, &fields);
                        self.store.add(&fr, note);
                    }
                }
                Ok(Poll::NeedInput | Poll::End) => return Ok(()),
                Err(e) => {
                    self.parser = None;
                    return Err(e.0);
                }
            }
        }
    }

    fn push_chunk(&mut self, chunk: &[u8]) -> Result<(), String> {
        if let Some(p) = self.parser.as_mut() {
            p.feed(chunk);
        }
        self.drain()
    }

    fn finish_input(&mut self) -> Result<(), String> {
        if let Some(p) = self.parser.as_mut() {
            p.finish();
        }
        self.drain()?;
        if let Some(p) = self.parser.take() {
            if p.is_empty() {
                // The page has always refused an empty file (the CLI's `-r` accepts one).
                return Err("file too short".into());
            }
            self.warning = p.warning().map(str::to_owned);
        }
        Ok(())
    }

    /// Parses `bytes`; the error is the reader's message.
    fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        let mut s = Self::empty();
        s.push_chunk(bytes)?;
        s.finish_input()?;
        Ok(s)
    }

    fn info_json(&self) -> String {
        let mut out = String::from("{\"columns\":[");
        for (i, c) in COLUMNS.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            push_json_str(&mut out, c);
        }
        let _ = write!(out, "],\"total\":{},\"warning\":", self.store.len());
        match &self.warning {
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
        let end = start.saturating_add(count).min(self.store.len());
        let mut hits = Vec::new();
        for i in start..end {
            let Some((fr, fields)) = self.store.fields(i) else {
                continue;
            };
            let pass = self
                .filter
                .as_ref()
                .is_none_or(|f| f.matches_reference(fr.number, &fields));
            if pass {
                hits.push(u32::try_from(i).unwrap_or(u32::MAX));
            }
        }
        hits
    }

    fn rows_json(&self, indices: &[u32]) -> String {
        let mut out = String::from("[");
        let mut first = true;
        for &i in indices {
            let Some((fr, fields)) = self.store.fields(i as usize) else {
                continue;
            };
            if !first {
                out.push(',');
            }
            first = false;
            push_json_row(&mut out, &row_cells(&fr, &fields));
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

    /// A session for a capture that arrives in chunks: call [`Session::push`] for each, then
    /// [`Session::finish`]. Only the captured bytes of the frames are kept in Wasm memory, not
    /// the file.
    #[must_use]
    pub fn streaming() -> Session {
        Self::empty()
    }

    /// Feeds the next chunk of the file, in order.
    ///
    /// # Errors
    ///
    /// The reader's message when the bytes are not a capture.
    pub fn push(&mut self, chunk: &[u8]) -> Result<(), String> {
        self.push_chunk(chunk)
    }

    /// Declares the end of the file. After it `info()`, `set_filter`, `scan` and `rows` work.
    ///
    /// # Errors
    ///
    /// The reader's message when the file is empty or not a capture.
    pub fn finish(&mut self) -> Result<(), String> {
        self.finish_input()
    }

    /// Frames stored so far (below 2^32 and exact as a JS number).
    #[must_use]
    pub fn frames(&self) -> u32 {
        u32::try_from(self.store.len()).unwrap_or(u32::MAX)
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

    /// A pcap with a SYN, the same SYN again (a retransmission) and a segment of another stream.
    fn tcp_capture() -> Vec<u8> {
        let mut v = vec![
            0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 1, 0, 0,
            0,
        ];
        for (sport, secs) in [(1000u16, 1u32), (1000, 2), (2000, 3)] {
            let mut f = vec![0u8; 12];
            f.extend([0x08, 0x00]);
            f.extend([
                0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
            ]);
            f.extend(sport.to_be_bytes());
            f.extend(80u16.to_be_bytes());
            f.extend(777u32.to_be_bytes());
            f.extend([0, 0, 0, 0, 0x50, 0x02, 0x20, 0, 0, 0, 0, 0]);
            let n = f.len() as u32;
            v.extend(secs.to_le_bytes());
            v.extend([0; 4]);
            v.extend(n.to_le_bytes());
            v.extend(n.to_le_bytes());
            v.extend(f);
        }
        v
    }

    #[test]
    fn conversation_fields_survive_random_access() {
        let mut s = Session::from_bytes(&tcp_capture()).unwrap();
        let col = |name: &str| COLUMNS.iter().position(|c| *c == name).unwrap();
        let cell = |rows: &str, row: usize, name: &str| {
            let rows: Vec<Vec<String>> = rows
                .trim_matches(['[', ']'])
                .split("],[")
                .map(|r| {
                    r.trim_matches(['[', ']'])
                        .split("\",\"")
                        .map(|c| c.trim_matches('"').to_owned())
                        .collect()
                })
                .collect();
            rows[row][col(name)].clone()
        };
        // Ask for the last frame first, then the others: the stream numbers do not depend on it.
        let last = s.rows_json(&[2]);
        assert_eq!(cell(&last, 0, "tcp.stream"), "1");
        let rows = s.rows_json(&[0, 1]);
        assert_eq!(cell(&rows, 0, "tcp.stream"), "0");
        assert_eq!(cell(&rows, 1, "tcp.stream"), "0");
        assert_eq!(cell(&rows, 1, "tcp.analysis.retransmission"), "1");
        assert_eq!(
            s.apply_filter("tcp.analysis.retransmission"),
            "{\"ok\":true}"
        );
        assert_eq!(s.scan_range(0, 10), vec![1]);
        assert_eq!(s.apply_filter("tcp.stream == 1"), "{\"ok\":true}");
        assert_eq!(s.scan_range(0, 10), vec![2]);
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

    #[test]
    fn chunks_give_the_same_session_as_the_whole_buffer() {
        // Many frames, so several segments of the 200-byte test arena; a cut record at the end.
        let mut f = capture();
        let body = f.get(24..).unwrap().to_vec();
        for _ in 0..20 {
            f.extend(&body);
        }
        f.extend([1, 2, 3]);
        let whole = Session::from_bytes(&f).unwrap();
        assert!(whole.store.segs.len() > 3);
        for piece in [1, 3, 50, 100_000] {
            let mut s = Session::streaming();
            for c in f.chunks(piece) {
                s.push(c).unwrap();
            }
            s.finish().unwrap();
            assert_eq!(s.info_json(), whole.info_json(), "piece {piece}");
            let all: Vec<u32> = (0..s.frames()).collect();
            assert_eq!(s.rows_json(&all), whole.rows_json(&all), "piece {piece}");
        }
        assert!(
            whole
                .info_json()
                .contains("truncated record after frame 42")
        );
    }

    #[test]
    fn empty_input_and_garbage_are_errors() {
        let mut s = Session::streaming();
        assert_eq!(s.finish(), Err("file too short".to_owned()));
        let mut s = Session::streaming();
        assert!(s.push(b"not a capture").is_err());
    }
}
