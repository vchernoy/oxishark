//! A parsed capture held in Wasm memory, queried by the page in small steps.
//!
//! The capture is pushed in chunks ([`Session::streaming`], [`Session::push`], [`Session::finish`])
//! and only the captured bytes of each frame are kept, in segments of 1 MiB (no giant
//! reallocation, no copy of the file). In the spooled mode ([`Session::spooled`]) even those are
//! not kept: the page takes the captured bytes after each push ([`Session::take_spool`]), stores
//! them outside the Wasm heap (OPFS) and hands them back for the frames it wants to scan or draw,
//! so Wasm memory holds only the compact per-frame index. The page never receives the whole table. It opens a [`Session`], sets a display filter,
//! asks for the matching frame indices a slice of frames at a time (so a long scan can be
//! interleaved with other messages and cancelled), and fetches only the rows it draws.

mod save;

use crate::summary::{FrameInfo, Need, Summary, resolve};
use crate::{push_json_row, push_json_str};
use notes::{Blocks, NoteRef, Notes};
use oxishark_core::capture::PacketInterface;
use oxishark_core::dissect::{Compat, FieldPlan, Fields};
use oxishark_core::table::COLUMNS;
use oxishark_core::{ChunkParser, Flows, Frame, Limits, Note, Poll, Prefs};
use oxishark_filter::{ErrorKind, Filter};
use spool::{EXTRA_PRECISION, MICRO, NANO, NO_TIME, SPOOL_FORMAT, WITH_OPTIONS, spool_header};
use std::fmt::Write as _;
use wasm_bindgen::prelude::wasm_bindgen;

mod columns;
mod follow_run;
mod legend;
mod more_stats;
pub(crate) mod names;
mod notes;
mod objects;
mod overview;
mod packet;
mod problems;
pub(crate) mod rules;
mod share;
mod spool;
mod stats_run;
mod time;
mod watch;
use oxishark_core::capture::PacketMetadata;

pub(crate) fn parse_filter(text: &str) -> Result<Filter, oxishark_filter::FilterError> {
    Filter::parse_with_options(text, Compat::default())
}

/// Segment size of the frame arena; a larger frame gets a segment of its own.
const SEGMENT: usize = if cfg!(test) { 200 } else { 1024 * 1024 };

/// The smallest and the largest step in which the memory is grown ahead of its use.
const GROW_MIN: usize = 512 * 1024;
const GROW_MAX: usize = 32 * 1024 * 1024;

/// A byte offset or count as a JS number: exact below 2^53, far above any file the page can hold.
#[allow(clippy::cast_precision_loss)]
fn js_num(x: u64) -> f64 {
    x as f64
}

/// The inverse of [`js_num`] for a JS number that came from it (negative or NaN gives 0).
#[allow(clippy::cast_sign_loss)]
fn from_js(x: f64) -> u64 {
    x.max(0.0) as u64
}

/// What dissecting a frame must extract for `f` to be decided.
fn plan_of(f: &Filter) -> FieldPlan {
    let needs = f.needs();
    FieldPlan::with_protocols(
        needs.fields.iter().copied(),
        needs.protocols.iter().copied(),
    )
}

/// Everything about a stored frame except its position in the file.
struct Meta {
    // Decimal digits, NO_TIME for untimed records, None for legacy storage.
    precision: Option<u8>,
    // Frame number is always the index plus one. Use its space for the interface.
    interface: PacketInterface,
    ts_sec: u64,
    ts_nsec: u32,
    orig_len: u32,
    linktype: u32,
    /// Where the captured data is. In memory mode `seg << 32 | start` (segment and offset in it),
    /// in spooled mode the offset in the spooled stream, which holds the captured bytes of all
    /// frames back to back.
    off: u64,
    len: u32,
    /// Where `Store::notes` has what the frame's conversation adds.
    note: NoteRef,
}

impl Meta {
    /// Whether the file has a time for the frame.
    fn has_time(&self) -> bool {
        self.precision != Some(NO_TIME)
    }

    fn info(&self) -> FrameInfo {
        FrameInfo {
            interface: self.interface,
            orig_len: self.orig_len,
            cap_len: self.len,
            ts_sec: self.ts_sec,
            ts_nsec: self.ts_nsec,
        }
    }
}

/// The frames of a capture: metadata per frame, bytes in a few big segments.
#[derive(Default)]
struct Store {
    packets: packet::Index,
    first_timed: Option<usize>,
    overview: overview::CaptureFacts,
    /// The frame count at which the memory is grown again (see [`Store::grow_ahead`]).
    grow_at: usize,
    metas: Blocks<Meta>,
    segs: Vec<Vec<u8>>,
    /// Spooled mode: the captured bytes not yet taken by the page.
    spool: Option<Spool>,
    /// What the conversations add to the frames.
    notes: Notes,
    /// What filters can use without dissecting the frame (see [`crate::summary`]): one per frame.
    summaries: Blocks<Summary>,
    /// IPv6 address pairs the summaries point to.
    v6: Vec<[u8; 32]>,
    /// Frames passing the page's legend filters, counted as the frames are indexed.
    counter: legend::Counter,
}

/// Bookkeeping of the spooled mode.
#[derive(Default)]
struct Spool {
    pending: Vec<u8>,
    /// Bytes already taken by the page.
    taken: u64,
}

impl Store {
    fn add(
        &mut self,
        fr: &Frame<'_>,
        interface: PacketInterface,
        precision: Option<u8>,
        note: Option<Note>,
        summary: Summary,
        packet: PacketMetadata,
    ) {
        let block = self.packets.push(self.metas.len(), packet);
        if let Some(sp) = self.spool.as_mut() {
            let tag = match precision {
                _ if !block.is_empty() => EXTRA_PRECISION,
                Some(6) => MICRO,
                Some(9) => NANO,
                _ => EXTRA_PRECISION,
            };
            sp.pending
                .extend_from_slice(&spool_header(fr, interface, tag));
            if interface.section_number != 0 {
                sp.pending
                    .extend_from_slice(&interface.section_number.to_le_bytes());
                sp.pending
                    .extend_from_slice(&interface.interface_id.to_le_bytes());
            }
            if !block.is_empty() {
                sp.pending.push(WITH_OPTIONS | precision.unwrap_or(6));
                sp.pending.extend_from_slice(block);
            } else if tag == EXTRA_PRECISION {
                sp.pending.push(precision.unwrap_or(NO_TIME));
            }
            let off = sp.taken + sp.pending.len() as u64;
            sp.pending.extend_from_slice(fr.data);
            self.push_meta(fr, off, interface, precision, note, summary);
            return;
        }
        let fits = self
            .segs
            .last()
            .is_some_and(|s| s.len() + fr.data.len() <= SEGMENT);
        if !fits {
            // As for the index, only the first segment grows by copying. A huge frame may have the
            // segment to itself, so it gets its own size.
            let small = fr.data.len() <= SEGMENT / 4;
            let room = if small && !self.segs.is_empty() {
                SEGMENT
            } else {
                0
            };
            self.segs.push(Vec::with_capacity(room));
        }
        let seg = self.segs.len() - 1;
        let start = self.segs.last().map_or(0, Vec::len);
        if let Some(s) = self.segs.last_mut() {
            s.extend_from_slice(fr.data);
        }
        self.push_meta(
            fr,
            (seg as u64) << 32 | start as u64,
            interface,
            precision,
            note,
            summary,
        );
    }

    /// Indexes a frame whose bytes are already in the spooled stream at `off` (restoring a stored
    /// capture): nothing is queued for the page.
    fn add_stored(
        &mut self,
        fr: &Frame<'_>,
        off: u64,
        interface: PacketInterface,
        precision: Option<u8>,
        note: Option<Note>,
        summary: Summary,
    ) {
        self.push_meta(fr, off, interface, precision, note, summary);
    }

    fn push_meta(
        &mut self,
        fr: &Frame<'_>,
        off: u64,
        interface: PacketInterface,
        precision: Option<u8>,
        note: Option<Note>,
        summary: Summary,
    ) {
        if self.metas.len() >= self.grow_at {
            self.grow_ahead();
        }
        self.overview.observe(fr, precision);
        self.summaries.push(summary);
        let note = self.notes.push(note);
        if self.first_timed.is_none() && precision != Some(NO_TIME) {
            self.first_timed = Some(self.metas.len());
        }
        self.metas.push(Meta {
            precision,
            interface,
            ts_sec: fr.ts_sec,
            ts_nsec: fr.ts_nsec,
            orig_len: fr.orig_len,
            linktype: fr.linktype,
            off,
            len: fr.data.len() as u32,
            note,
        });
    }

    /// Makes room for the next eighth of the frames in one step. The index and the data grow in
    /// small blocks, and each time the allocator asks for a few more pages the browser's own
    /// garbage collector may run: hundreds of steps were a tenth of the time to open a capture (issue #804).
    fn grow_ahead(&mut self) {
        let frames = self.metas.len();
        self.grow_at = frames + (frames / 8).max(1024);
        let held = self.segs.len() * SEGMENT + self.index_bytes();
        let ahead = held / 8;
        if ahead >= GROW_MIN {
            // Freed at once: the allocator keeps the pages and serves the next blocks from them.
            // When there is not so much memory left, the blocks have to ask for themselves.
            let mut room = Vec::<u8>::new();
            let _ = room.try_reserve_exact(ahead.min(GROW_MAX));
            drop(std::hint::black_box(room));
        }
    }

    /// Bytes of the per-frame index.
    fn index_bytes(&self) -> usize {
        self.metas.bytes() + self.notes.bytes() + self.summary_bytes()
    }

    /// Bytes of the per-frame summaries, a part of it.
    fn summary_bytes(&self) -> usize {
        self.summaries.bytes() + self.v6.capacity() * size_of::<[u8; 32]>()
    }

    /// The fields of frame `i` (whose bytes are in `fr`): dissected, plus what its conversation
    /// adds.
    fn fields(&self, i: usize, fr: &Frame<'_>) -> Fields {
        self.fields_with(&FieldPlan::default(), i, fr)
    }

    /// Like [`Store::fields`], keeping only what `plan` asks for (lazy dissection, issue #35).
    fn fields_with(&self, plan: &FieldPlan, i: usize, fr: &Frame<'_>) -> Fields {
        self.dissect_record(plan, i, fr, false)
    }

    fn dissect_record(&self, plan: &FieldPlan, i: usize, fr: &Frame<'_>, taps: bool) -> Fields {
        self.dissect_taps(plan, i, fr, taps, false)
    }

    /// Like [`Store::dissect_record`]; `datagrams` keeps the defragmentation of the index for the
    /// taps too (the protocol hierarchy shows the datagram under the frame that completes it).
    fn dissect_taps(
        &self,
        plan: &FieldPlan,
        i: usize,
        fr: &Frame<'_>,
        taps: bool,
        datagrams: bool,
    ) -> Fields {
        let packet = self.packets.get(i).unwrap_or_default();
        let mut f = Fields::default();
        plan.extract_with_flags(
            fr,
            Compat::default(),
            &mut f,
            taps,
            None,
            packet.flags.unwrap_or_default(),
        );
        if let Some(a) = self
            .metas
            .get(i)
            .and_then(|m| self.notes.get(m.note))
            .filter(|a| !(taps && !datagrams && a.is_datagram()))
        {
            a.apply(&mut f);
        }
        // Annotations refer to positions in the original dissection.
        if let Some(meta) = self.metas.get(i) {
            meta.interface.add_fields(&mut f);
            packet.add_fields(&mut f);
            if meta.precision == Some(NO_TIME) {
                f.remove_time();
            }
        }
        f.add_protocols();
        f
    }

    fn len(&self) -> usize {
        self.metas.len()
    }

    fn selected<'a>(&'a self, i: usize, bytes: &'a [u8]) -> Option<Frame<'a>> {
        if self.spool.is_some() {
            self.frame_in(i, bytes, self.metas.get(i)?.off)
        } else {
            self.frame(i)
        }
    }

    /// The frame held in memory (memory mode only).
    fn frame(&self, i: usize) -> Option<Frame<'_>> {
        if self.spool.is_some() {
            return None;
        }
        let m = self.metas.get(i)?;
        let start = (m.off & 0xffff_ffff) as usize;
        let data = self
            .segs
            .get((m.off >> 32) as usize)?
            .get(start..start + m.len as usize)?;
        Some(Self::with_data(i, m, data))
    }

    /// The frame `i` whose captured bytes are at `bytes[off - base..]` (spooled mode: `bytes` is a
    /// piece of the spooled stream starting at `base`).
    fn frame_in<'a>(&'a self, i: usize, bytes: &'a [u8], base: u64) -> Option<Frame<'a>> {
        let m = self.metas.get(i)?;
        let start = usize::try_from(m.off.checked_sub(base)?).ok()?;
        let data = bytes.get(start..start.checked_add(m.len as usize)?)?;
        Some(Self::with_data(i, m, data))
    }

    fn with_data<'a>(i: usize, m: &Meta, data: &'a [u8]) -> Frame<'a> {
        Frame {
            number: i as u64 + 1,
            ts_sec: m.ts_sec,
            ts_nsec: m.ts_nsec,
            orig_len: m.orig_len,
            linktype: m.linktype,
            data,
        }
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
    /// Restoring a stored capture: the bytes of the unfinished record and the stream offset of
    /// its first byte.
    restore_buf: Vec<u8>,
    restore_pos: u64,
    /// The field names the current filter reads (what a summary must decode).
    needed: Vec<Need>,
    /// The names among them that a summary covers.
    known: Vec<&'static str>,
    /// Keeps what the current filter reads of a dissected frame (issue #35).
    probe: FieldPlan,
    /// Answer from the summaries where they can (default), or dissect every frame.
    use_summary: bool,
    /// A scan in progress in spooled mode: see [`Session::scan_begin`].
    stage: Stage,
    /// Link type, snapshot length and nanosecond flag of a pcap or snoop source (what a saved
    /// capture repeats).
    src_header: Option<(u32, u32, bool)>,
    /// A save in progress: see [`Session::write_begin`].
    save: Option<save::Job>,
    /// A statistics pass in progress (see [`stats_run`]).
    stats: Option<Box<stats_run::StatRun>>,
    /// A follow pass, or the stream it found (see [`follow_run`]).
    follow: Option<Box<follow_run::FollowRun>>,
    /// The HTTP objects of the capture (see [`objects`]).
    objects: Option<Box<objects::Run>>,
    /// The user's coloring rules and the count pass in progress (see [`rules`]).
    rules: rules::RuleSet,
    /// The columns and the time format of the rows (see [`columns`]).
    cols: columns::ColumnSet,
    /// IP names from the capture's DNS answers (see [`names`]).
    names: names::Names,
    /// The finest timestamp precision seen while parsing, then the digits the time formats use.
    digits_seen: Option<u32>,
    time_digits: Option<u32>,
}

/// The state of a staged scan.
#[derive(Default)]
struct Stage {
    hits: Vec<u32>,
    /// Frames the summaries could not decide, ascending.
    pending: Vec<u32>,
    /// How many of `pending` are done.
    done: usize,
}

/// `{"ok":false,"kind":..,"offset":N,"message":..}` for a filter that does not parse, with the
/// "did you mean" names when there are some (the page shows it under the filter box).
fn error_json(e: &oxishark_filter::FilterError, text: &str) -> String {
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
    if let Some((word, names)) = e.suggestions(text) {
        out.push_str(",\"word\":");
        push_json_str(&mut out, word);
        out.push_str(",\"suggestions\":[");
        for (i, name) in names.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            push_json_str(&mut out, name);
        }
        out.push(']');
    }
    out.push('}');
    out
}

impl Session {
    /// A session waiting for chunks.
    fn empty() -> Self {
        Self::with_store(Store::default())
    }

    fn with_store(store: Store) -> Self {
        Self {
            store,
            parser: Some(ChunkParser::new()),
            warning: None,
            filter: None,
            flows: {
                let mut flows = Flows::new(Prefs::default(), Limits::default());
                flows.set_ip_defrag(true);
                // The notes stay for as long as the capture is open.
                flows.set_plan(FieldPlan::certificates_later());
                flows
            },
            restore_buf: Vec::new(),
            restore_pos: 0,
            needed: Vec::new(),
            known: Vec::new(),
            probe: FieldPlan::default(),
            use_summary: true,
            stage: Stage::default(),
            src_header: None,
            save: None,
            stats: None,
            follow: None,
            objects: None,
            rules: rules::RuleSet::default(),
            cols: columns::ColumnSet::default(),
            names: names::Names::default(),
            digits_seen: None,
            time_digits: None,
        }
    }

    /// The frame's final fields as the dissector gives them (conversation fields applied), the
    /// conversation note, and its summary; the frame is added to the index.
    fn index_frame(
        flows: &mut Flows,
        store: &mut Store,
        fr: &Frame<'_>,
        interface: PacketInterface,
        precision: Option<u8>,
        off: Option<u64>,
        packet: PacketMetadata,
    ) {
        let mut fields = Fields::default();
        store.counter.plan.extract_with_flags(
            fr,
            Compat::default(),
            &mut fields,
            false,
            None,
            packet.flags.unwrap_or_default(),
        );
        let note = flows.annotate(fr, &fields);
        if let Some(a) = &note {
            a.apply(&mut fields);
        }
        fields.add_protocols();
        let info = FrameInfo {
            interface,
            orig_len: fr.orig_len,
            cap_len: u32::try_from(fr.data.len()).unwrap_or(u32::MAX),
            ts_sec: fr.ts_sec,
            ts_nsec: fr.ts_nsec,
        };
        if precision == Some(NO_TIME) {
            fields.remove_time();
        }
        if store.counter.interface {
            interface.add_fields(&mut fields);
        }
        if store.counter.packet {
            packet.add_fields(&mut fields);
        }
        store.counter.add(fr, &fields);
        let summary = Summary::build(&fields, info, &mut store.v6);
        match off {
            Some(off) => {
                store.packets.push(store.metas.len(), packet);
                store.add_stored(fr, off, interface, precision, note, summary);
            }
            None => store.add(fr, interface, precision, note, summary, packet),
        }
    }

    /// Indexes the records of a spooled stream that arrive in chunks, exactly as parsing the
    /// original file would have (same dissection, same conversation state).
    fn restore_chunk(&mut self, chunk: &[u8]) -> Result<(), String> {
        let mut buf = std::mem::take(&mut self.restore_buf);
        buf.extend_from_slice(chunk);
        let mut at = 0usize;
        let result = loop {
            let Some(rest) = buf.get(at..) else {
                break Ok(());
            };
            let record = match spool::read(rest, self.store.len() as u64 + 1) {
                Ok(Some(record)) => record,
                Ok(None) => break Ok(()),
                Err(error) => break Err(error),
            };
            let off = self.restore_pos + at as u64 + record.header as u64;
            Self::index_frame(
                &mut self.flows,
                &mut self.store,
                &record.frame,
                record.interface,
                record.precision,
                Some(off),
                record.packet,
            );
            at += record.header + record.frame.data.len();
        };
        buf.drain(..at.min(buf.len()));
        self.restore_pos += at as u64;
        self.restore_buf = buf;
        result
    }

    /// The end of a restored stream.
    fn finish_restore_inner(&mut self, warning: Option<String>) -> Result<(), String> {
        if !self.restore_buf.is_empty() {
            return Err("the stored capture is truncated".to_owned());
        }
        if let Some(sp) = self.store.spool.as_mut() {
            sp.taken = self.restore_pos;
        }
        self.parser = None;
        self.warning = warning;
        if self.time_digits.is_none() {
            self.time_digits = Some(
                self.store
                    .metas
                    .iter()
                    .filter_map(|m| m.precision)
                    .filter(|d| *d != NO_TIME)
                    .max()
                    .map_or_else(
                        || columns::infer_digits(self.store.metas.iter().map(|m| m.ts_nsec)),
                        u32::from,
                    ),
            );
        }
        Ok(())
    }

    /// Moves the frames the parser has complete into the store.
    fn drain(&mut self) -> Result<(), String> {
        let Some(p) = self.parser.as_mut() else {
            return Ok(());
        };
        loop {
            match p.poll() {
                Ok(Poll::Frame) => {
                    if let Some(d) = p.precision() {
                        self.digits_seen = Some(self.digits_seen.map_or(d, |x| x.max(d)));
                    }
                    if let Some(fr) = p.frame() {
                        if self.src_header.is_none() {
                            self.src_header = p.output_header();
                        }
                        Self::index_frame(
                            &mut self.flows,
                            &mut self.store,
                            &fr,
                            p.packet_interface(),
                            Some(p.precision().map_or(NO_TIME, |n| n.min(9) as u8)),
                            None,
                            p.packet_metadata(),
                        );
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
        self.time_digits = Some(self.digits_seen.unwrap_or(6));
        Ok(())
    }

    /// Parses `bytes`; the error is the reader's message.
    fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        let mut s = Self::empty();
        // Wasm already holds the input slice. Bound the additional parser
        // buffer instead of feeding it another full capture-sized copy.
        for chunk in bytes.chunks(64 * 1024) {
            s.push_chunk(chunk)?;
        }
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
        // Every field a column can show: the table's own and the endpoint selectors `-e` also takes.
        out.push_str("],\"available\":[");
        let all = COLUMNS
            .iter()
            .copied()
            .chain(oxishark_core::table::ENDPOINTS.iter().map(|e| e.0))
            .chain(oxishark_core::capture::RecordInfo::PACKET_COLUMNS);
        for (i, c) in all.enumerate() {
            if i > 0 {
                out.push(',');
            }
            push_json_str(&mut out, c);
        }
        let _ = write!(
            out,
            "],\"digits\":{},\"total\":{},\"warning\":",
            self.time_digits.unwrap_or(9),
            self.store.len()
        );
        match &self.warning {
            Some(w) => push_json_str(&mut out, w),
            None => out.push_str("null"),
        }
        out.push_str(",\"overview\":");
        self.store.overview.push_json(&mut out);
        out.push('}');
        out
    }

    fn apply_filter(&mut self, text: &str) -> String {
        if text.trim().is_empty() {
            self.filter = None;
            self.needed.clear();
            self.known.clear();
            self.probe = FieldPlan::default();
            return "{\"ok\":true}".to_owned();
        }
        match crate::session::parse_filter(text) {
            Ok(f) => {
                (self.needed, self.known) = resolve(&f.field_names());
                self.probe = plan_of(&f);
                self.filter = Some(f);
                "{\"ok\":true}".to_owned()
            }
            Err(e) => {
                // The previous filter stays active, so a scan in progress is not disturbed
                // by a half-typed expression.
                error_json(&e, text)
            }
        }
    }

    /// Does the frame `fr` (number `i + 1`, all its bytes) pass the filter? The optimized
    /// evaluator on the dissected frame (the same answer as the reference one, issue #35).
    fn full_pass(&self, i: usize, fr: &Frame<'_>) -> bool {
        self.filter
            .as_ref()
            .is_none_or(|f| self.pass_with(f, &self.probe, i, fr))
    }

    /// Does the frame `fr` (index `i`) pass `f`, dissected as `plan` (what `f` needs) says?
    fn pass_with(&self, f: &Filter, plan: &FieldPlan, i: usize, fr: &Frame<'_>) -> bool {
        f.matches(fr, &self.store.fields_with(plan, i, fr))
    }

    /// What the summary of frame `i` says about the filter: `Some(answer)` (the reference
    /// evaluator's), or `None` when the frame has to be dissected.
    fn summary_verdict(&self, i: usize) -> Option<bool> {
        let f = self.filter.as_ref()?;
        self.verdict_with(f, &self.needed, &self.known, i)
    }

    /// Like [`Session::summary_verdict`] for another filter `f` whose names are `needed` and
    /// `known`.
    fn verdict_with(
        &self,
        f: &Filter,
        needed: &[Need],
        known: &[&'static str],
        i: usize,
    ) -> Option<bool> {
        if !self.use_summary {
            return None;
        }
        self.verdict_for(i, f, needed, known)
    }

    /// What the summary of frame `i` says about `f`, whether or not summaries are in use.
    fn verdict_for(
        &self,
        i: usize,
        f: &Filter,
        needed: &[Need],
        known: &[&'static str],
    ) -> Option<bool> {
        let (m, s) = (self.store.metas.get(i)?, self.store.summaries.get(i)?);
        let fields = if s.valid() {
            s.fields(needed, m.info(), &self.store.v6, |fields| {
                if let Some(packet) = self.store.packets.get(i) {
                    packet.add_fields(fields);
                }
            })
        } else {
            Fields::default()
        };
        f.matches_partial(i as u64 + 1, &fields, &s.view(known))
    }

    /// Memory mode: indices in `[start, start + count)` that pass the filter.
    fn scan_range(&self, start: usize, count: usize) -> Vec<u32> {
        let end = start.saturating_add(count).min(self.store.len());
        let mut hits = Vec::new();
        for i in start..end {
            let pass = match self.summary_verdict(i) {
                Some(b) => b,
                None => match self.store.frame(i) {
                    Some(fr) => self.full_pass(i, &fr),
                    None => continue,
                },
            };
            if pass {
                hits.push(u32::try_from(i).unwrap_or(u32::MAX));
            }
        }
        hits
    }

    /// Indices in `[start, start + count)` whose frame (as given by `get`) passes the filter,
    /// dissecting every frame (no summary).
    fn scan_with<'a>(
        &self,
        start: usize,
        count: usize,
        get: impl Fn(usize) -> Option<Frame<'a>>,
    ) -> Vec<u32> {
        let end = start.saturating_add(count).min(self.store.len());
        let mut hits = Vec::new();
        for i in start..end {
            let Some(fr) = get(i) else {
                continue;
            };
            if self.full_pass(i, &fr) {
                hits.push(u32::try_from(i).unwrap_or(u32::MAX));
            }
        }
        hits
    }

    /// Starts a staged scan of `[start, start + count)` (spooled mode): the frames the summaries
    /// decide are settled now, the others are left for [`Session::plan_pending`] and
    /// [`Session::scan_pending`]. Returns how many are left.
    fn begin_scan(&mut self, start: usize, count: usize) -> usize {
        let end = start.saturating_add(count).min(self.store.len());
        let mut stage = Stage::default();
        for i in start..end {
            let id = u32::try_from(i).unwrap_or(u32::MAX);
            let verdict = if self.filter.is_none() {
                Some(true)
            } else {
                self.summary_verdict(i)
            };
            match verdict {
                Some(true) => stage.hits.push(id),
                Some(false) => {}
                None => stage.pending.push(id),
            }
        }
        let left = stage.pending.len();
        self.stage = stage;
        left
    }

    /// `[offset, bytes, n]` of the next run of undecided frames of the staged scan: the bytes
    /// from the first of them to the last that still fits `max_bytes` (one frame at least), `n`
    /// frames among them; `[0, 0, 0]` when none are left.
    fn plan_pending_run(&self, max_bytes: usize) -> [f64; 3] {
        self.plan_run(&self.stage.pending, self.stage.done, max_bytes)
    }

    /// Like [`Session::plan_pending_run`] for the frames `pending[done..]`.
    fn plan_run(&self, pending: &[u32], done: usize, max_bytes: usize) -> [f64; 3] {
        let mut rest = pending.iter().skip(done);
        let Some(first) = rest.next().and_then(|&i| self.store.metas.get(i as usize)) else {
            return [0.0, 0.0, 0.0];
        };
        let mut bytes = u64::from(first.len);
        let mut n = 1u64;
        for &i in rest {
            let Some(m) = self.store.metas.get(i as usize) else {
                break;
            };
            let grown = m.off + u64::from(m.len) - first.off;
            if grown > max_bytes as u64 {
                break;
            }
            bytes = grown;
            n += 1;
        }
        [js_num(first.off), js_num(bytes), js_num(n)]
    }

    /// Dissects the undecided frames whose bytes lie in `bytes` (read from `base` of the
    /// stream); returns how many it settled.
    fn resolve_pending(&mut self, bytes: &[u8], base: u64) -> usize {
        let mut settled = 0;
        while let Some(&i) = self.stage.pending.get(self.stage.done) {
            let Some(fr) = self.store.frame_in(i as usize, bytes, base) else {
                break;
            };
            if self.full_pass(i as usize, &fr) {
                self.stage.hits.push(i);
            }
            self.stage.done += 1;
            settled += 1;
        }
        settled
    }

    /// The hits of the staged scan, ascending; ends the stage.
    fn take_staged(&mut self) -> Vec<u32> {
        let mut hits = std::mem::take(&mut self.stage.hits);
        hits.sort_unstable();
        self.stage = Stage::default();
        hits
    }

    fn rows_json(&self, indices: &[u32]) -> String {
        self.rows_with(indices, |i| self.store.frame(i))
    }

    fn rows_with<'a>(&self, indices: &[u32], get: impl Fn(usize) -> Option<Frame<'a>>) -> String {
        let mut out = String::from("[");
        let mut first = true;
        for (slot, &i) in indices.iter().enumerate() {
            let Some(fr) = get(i as usize) else {
                continue;
            };
            if !first {
                out.push(',');
            }
            first = false;
            let fields = self.store.fields(i as usize, &fr);
            push_json_row(&mut out, &self.cells(i as usize, &fr, &fields, slot));
        }
        out.push(']');
        out
    }

    /// `[offset, bytes, n]` of the longest run of frames from `start` (at most `count`) whose
    /// captured bytes, contiguous in the spooled stream, are at most `max_bytes` (one frame
    /// at least); `[0, 0, 0]` past the end.
    fn plan_range(&self, start: usize, count: usize, max_bytes: usize) -> [f64; 3] {
        let Some(first) = self.store.metas.get(start) else {
            return [0.0, 0.0, 0.0];
        };
        let end = start.saturating_add(count).min(self.store.len());
        let mut last = start;
        let mut bytes = u64::from(first.len);
        while last + 1 < end {
            let Some(next) = self.store.metas.get(last + 1) else {
                break;
            };
            let grown = next.off + u64::from(next.len) - first.off;
            if grown > max_bytes as u64 {
                break;
            }
            bytes = grown;
            last += 1;
        }
        [
            js_num(first.off),
            js_num(bytes),
            js_num((last - start + 1) as u64),
        ]
    }

    /// `(offset, len)` pairs, flattened, of the known frames among `indices`.
    fn locate_all(&self, indices: &[u32]) -> Vec<f64> {
        let mut out = Vec::with_capacity(indices.len() * 2);
        for &i in indices {
            if let Some(m) = self.store.metas.get(i as usize) {
                out.push(js_num(m.off));
                out.push(f64::from(m.len));
            }
        }
        out
    }

    /// Rows for `indices` whose bytes are `blob`, the captured bytes of the known ones back to
    /// back in the order of `indices` (see [`Session::locate`]).
    fn rows_from_blob(&self, indices: &[u32], blob: &[u8]) -> String {
        let mut at = 0usize;
        let mut out = String::from("[");
        let mut first = true;
        for (slot, &i) in indices.iter().enumerate() {
            let Some(m) = self.store.metas.get(i as usize) else {
                continue;
            };
            let end = at + m.len as usize;
            let data = blob.get(at..end);
            at = end;
            let Some(data) = data else {
                continue;
            };
            if !first {
                out.push(',');
            }
            first = false;
            let fr = Store::with_data(i as usize, m, data);
            let fields = self.store.fields(i as usize, &fr);
            push_json_row(&mut out, &self.cells(i as usize, &fr, &fields, slot));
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

    /// Like [`Session::streaming`], but the captured bytes are not kept: after each
    /// [`Session::push`] (and [`Session::finish`]) the page takes them with
    /// [`Session::take_spool`] and stores them elsewhere (OPFS). Wasm memory then holds only the
    /// index (about 48 bytes per frame). Scanning and rows need the bytes handed back:
    /// [`Session::plan`] + [`Session::scan_bytes`], [`Session::locate`] + [`Session::rows_bytes`].
    #[must_use]
    pub fn spooled() -> Session {
        Self::with_store(Store {
            spool: Some(Spool::default()),
            ..Store::default()
        })
    }

    /// The oxishark version of this build (the manifest of a stored capture records it).
    #[must_use]
    pub fn version() -> String {
        env!("CARGO_PKG_VERSION").to_owned()
    }

    /// The format of the spooled stream ([`Session::take_spool`]); a stored capture of another
    /// format cannot be restored.
    #[must_use]
    pub fn spool_format() -> u32 {
        SPOOL_FORMAT
    }

    /// Spooled mode: indexes the next chunk of a stored spooled stream (what
    /// [`Session::take_spool`] produced earlier, in order) instead of parsing a capture file. The
    /// result equals the session that spooled it. Call [`Session::finish_restore`] at the end.
    ///
    /// # Errors
    ///
    /// A message when the stream is corrupt.
    pub fn restore(&mut self, chunk: &[u8]) -> Result<(), String> {
        self.restore_chunk(chunk)
    }

    /// Ends [`Session::restore`]; `warning` is the one the capture reader gave when it was
    /// first parsed.
    ///
    /// # Errors
    ///
    /// A message when the stream ended inside a record.
    pub fn finish_restore(&mut self, warning: Option<String>) -> Result<(), String> {
        self.finish_restore_inner(warning)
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

    /// Spooled mode: the captured bytes of the frames parsed since the last call (empty
    /// otherwise). Concatenated, in order, they are the spooled stream the offsets refer to.
    pub fn take_spool(&mut self) -> Vec<u8> {
        self.store.spool.as_mut().map_or_else(Vec::new, |sp| {
            let out = std::mem::take(&mut sp.pending);
            sp.taken += out.len() as u64;
            out
        })
    }

    /// Bytes the index holds in Wasm memory: per-frame metadata, summaries, conversation notes.
    #[must_use]
    pub fn index_bytes(&self) -> f64 {
        js_num(self.store.index_bytes() as u64)
    }

    /// Bytes of the per-frame summaries (part of [`Session::index_bytes`]).
    #[must_use]
    pub fn summary_bytes(&self) -> f64 {
        js_num(self.store.summary_bytes() as u64)
    }

    /// What the bounded memories of the analysis dropped so far, as JSON (#799): the counts of
    /// `tcp_conversations`, `pending_pings`, `pending_dns`, `udp_conversations` and `ip_datagrams`.
    /// All zero means the analysis fields are as complete as tshark's.
    #[must_use]
    pub fn lost_state(&self) -> String {
        let l = self.flows.lost();
        format!(
            r#"{{"tcp_conversations":{},"pending_pings":{},"pending_dns":{},"udp_conversations":{},"ip_datagrams":{}}}"#,
            l.tcp_conversations,
            l.pending_pings,
            l.pending_dns,
            l.udp_conversations,
            l.ip_datagrams
        )
    }

    /// Turns the use of the summaries on (the default) or off: off, every scan dissects every
    /// frame, as before the summaries existed. The results are the same.
    pub fn set_summary(&mut self, on: bool) {
        self.use_summary = on;
    }

    /// Spooled mode: starts a scan of the frames `[start, start + count)` and answers what the
    /// summaries can; returns how many frames are left to dissect. Then, until
    /// [`Session::plan_pending`] says `[0, 0, 0]`: read the planned bytes from the spool and pass
    /// them to [`Session::scan_pending`]; finally [`Session::scan_take`] gives the hits.
    pub fn scan_begin(&mut self, start: u32, count: u32) -> u32 {
        u32::try_from(self.begin_scan(start as usize, count as usize)).unwrap_or(u32::MAX)
    }

    /// Spooled mode: `[offset, bytes, n]`, the next run of frames [`Session::scan_begin`] left
    /// undecided, at most `max_bytes` of the spooled stream (one frame at least); `n` of them
    /// lie in it. `[0, 0, 0]` when none are left.
    #[must_use]
    pub fn plan_pending(&self, max_bytes: u32) -> Vec<f64> {
        self.plan_pending_run(max_bytes as usize).to_vec()
    }

    /// Spooled mode: dissects the undecided frames in `bytes` (read at `base` of the stream, as
    /// planned by [`Session::plan_pending`]); returns how many it settled.
    pub fn scan_pending(&mut self, bytes: &[u8], base: f64) -> u32 {
        u32::try_from(self.resolve_pending(bytes, from_js(base))).unwrap_or(u32::MAX)
    }

    /// Spooled mode: the indices that pass, ascending, of the scan [`Session::scan_begin`]
    /// started (after all its undecided frames are settled).
    pub fn scan_take(&mut self) -> Vec<u32> {
        self.take_staged()
    }

    /// Spooled mode: `[offset, bytes, n]`, the run of up to `count` frames from `start` that fits
    /// `max_bytes` (at least one frame): read `bytes` bytes at `offset` of the spooled stream and
    /// pass them to [`Session::scan_bytes`] for `start` and `n`.
    #[must_use]
    pub fn plan(&self, start: u32, count: u32, max_bytes: u32) -> Vec<f64> {
        self.plan_range(start as usize, count as usize, max_bytes as usize)
            .to_vec()
    }

    /// Spooled mode: like [`Session::scan`] for the frames `[start, start + count)`, whose
    /// bytes (as planned by [`Session::plan`]) are `bytes`, read from `base` of the stream.
    #[must_use]
    pub fn scan_bytes(&self, start: u32, count: u32, bytes: &[u8], base: f64) -> Vec<u32> {
        self.scan_with(start as usize, count as usize, |i| {
            self.store.frame_in(i, bytes, from_js(base))
        })
    }

    /// Spooled mode: `[offset, len, ...]` for each known frame of `indices`, in order.
    #[must_use]
    pub fn locate(&self, indices: &[u32]) -> Vec<f64> {
        self.locate_all(indices)
    }

    /// Spooled mode: like [`Session::rows`]; `blob` holds the bytes of the known frames of
    /// `indices` (see [`Session::locate`]) back to back.
    #[must_use]
    pub fn rows_bytes(&self, indices: &[u32], blob: &[u8]) -> String {
        self.rows_from_blob(indices, blob)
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

    /// One bounded hexadecimal preview with captured length and field spans.
    /// Supply the same spooled data as for details.
    #[must_use]
    pub fn frame_bytes(&self, index: u32, bytes: &[u8]) -> String {
        let i = index as usize;
        let frame = self.store.selected(i, bytes);
        frame
            .as_ref()
            .map_or_else(|| "null".into(), crate::bytes::preview)
    }

    /// True only for a known, valid packet timestamp. A zero epoch can be valid,
    /// even when untimed records and legacy indexes also contain zeros.
    #[must_use]
    pub fn has_timestamp(&self, index: u32) -> bool {
        let Some(meta) = self.store.metas.get(index as usize) else {
            return false;
        };
        matches!(meta.precision, Some(0..=9)) && meta.ts_nsec < 1_000_000_000
    }

    /// Original epoch for a viewport row when its layout omits or formats the time field.
    /// Read the index directly, without changing the exported cells or rereading the frame.
    #[must_use]
    pub fn reference_epoch(&self, index: u32) -> Option<String> {
        if !self.has_timestamp(index) {
            return None;
        }
        let meta = self.store.metas.get(index as usize)?;
        Some(format!("{}.{:09}", meta.ts_sec, meta.ts_nsec))
    }

    /// Present fields of one zero-based frame as [layer, name, values] triples.
    /// In spooled mode pass its captured bytes from the range given by locate.
    #[must_use]
    pub fn details(&self, index: u32, bytes: &[u8]) -> String {
        let i = index as usize;
        let frame = self.store.selected(i, bytes);
        let Some(frame) = frame else {
            return "[]".into();
        };
        let fields = self.store.fields(i, &frame);
        let mut out = String::from("[");
        for name in COLUMNS
            .iter()
            .copied()
            .chain(oxishark_core::capture::RecordInfo::PACKET_COLUMNS)
        {
            let values = oxishark_core::table::field_values(&frame, &fields, name);
            if values.is_empty() {
                continue;
            }
            if out.len() > 1 {
                out.push(',');
            }
            out.push('[');
            push_json_str(
                &mut out,
                name.split_once('.').map_or(name, |(layer, _)| layer),
            );
            out.push(',');
            push_json_str(&mut out, name);
            out.push(',');
            push_json_row(&mut out, &values);
            out.push(']');
        }
        out.push(']');
        out
    }

    /// JSON array of table rows for the given frame indices (unknown indices are skipped).
    #[must_use]
    pub fn rows(&self, indices: &[u32]) -> String {
        self.rows_json(indices)
    }
}

#[cfg(test)]
mod tests {
    use super::spool::SPOOL_HDR;
    use super::*;

    fn varied() -> Vec<u8> {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../web/examples/varied.pcap");
        std::fs::read(path).unwrap()
    }

    const BY_FIELD: &str = r#"frame.protocols contains "dns""#;

    /// The frames of `varied.pcap` that the protocol `dns` selects in the list.
    fn dns_frames(s: &mut Session) -> Vec<u32> {
        assert!(s.set_filter("dns").starts_with("{\"ok\":true"));
        let all = s.frames();
        let dns = s.scan(0, all);
        assert_ne!(dns, Vec::<u32>::new());
        dns
    }

    // A filter on the layers of a frame (`frame.protocols`) must select what the protocol's name
    // does on every path that evaluates a filter: the list, the colouring rules, the counts of
    // the legend and the statistics. One test for each.
    #[test]
    fn a_filter_on_the_layers_of_a_frame_works_in_the_list() {
        let mut s = Session::from_bytes(&varied()).unwrap();
        let dns = dns_frames(&mut s);
        assert!(s.set_filter(BY_FIELD).starts_with("{\"ok\":true"));
        let all = s.frames();
        assert_eq!(s.scan(0, all), dns);
    }

    #[test]
    fn a_filter_on_the_layers_of_a_frame_works_in_the_rules() {
        let mut s = Session::from_bytes(&varied()).unwrap();
        let dns = dns_frames(&mut s);
        assert!(s.set_rules(BY_FIELD, &[1]).contains("true"));
        let indices: Vec<u32> = (0..s.frames()).collect();
        let colours = s.rule_colors(&indices);
        let coloured: Vec<u32> = indices
            .iter()
            .copied()
            .filter(|&i| colours[i as usize] == 0)
            .collect();
        assert_eq!(coloured, dns);
    }

    #[test]
    fn a_filter_on_the_layers_of_a_frame_works_in_the_counts_of_the_legend() {
        let mut counted = Session::streaming();
        assert!(counted.set_count_filters(&format!("dns\n{BY_FIELD}")));
        for chunk in varied().chunks(4096) {
            counted.push(chunk).unwrap();
        }
        counted.finish().unwrap();
        let counts = counted.filter_counts();
        assert!(counts[0] > 0);
        assert_eq!(counts[0], counts[1]);
    }

    #[test]
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    fn a_filter_on_the_layers_of_a_frame_works_in_the_statistics() {
        let mut s = Session::from_bytes(&varied()).unwrap();
        let mut run = |filter: &str| {
            assert!(
                s.stats_begin("plen,tree", filter)
                    .starts_with("{\"ok\":true")
            );
            while s.stats_progress()[2] as u8 == 0 {
                assert!(s.stats_step(50) > 0);
            }
            s.stats_result()
        };
        let by_name = run("dns");
        assert_ne!(by_name, run("!dns"));
        assert_eq!(run(BY_FIELD), by_name);
    }

    /// pcap header (little endian, Ethernet) plus two Ethernet/IPv4/UDP frames, ports 53 and 9.
    pub(super) fn capture() -> Vec<u8> {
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
    fn reference_epoch_ignores_column_layout() {
        let mut data = capture();
        // First record in a little-endian microsecond pcap.
        data[24..28].copy_from_slice(&42u32.to_le_bytes());
        data[28..32].copy_from_slice(&123u32.to_le_bytes());
        let mut s = Session::from_bytes(&data).unwrap();
        assert!(s.set_time_format("r"));
        assert_eq!(s.reference_epoch(0).as_deref(), Some("42.000123000"));
        s.set_columns("frame.number");
        assert_eq!(s.reference_epoch(0).as_deref(), Some("42.000123000"));
    }

    /// A pcapng file with a Simple, an Enhanced and a Simple Packet Block.
    fn untimed() -> Vec<u8> {
        let block = |kind: u32, body: &[u8]| {
            let len = body.len() as u32 + 12;
            [
                &kind.to_le_bytes()[..],
                &len.to_le_bytes(),
                body,
                &len.to_le_bytes(),
            ]
            .concat()
        };
        let mut section = 0x1A2B_3C4Du32.to_le_bytes().to_vec();
        section.extend([1, 0, 0, 0]);
        section.extend([0xff; 8]);
        let simple = block(3, &[1, 0, 0, 0, 0, 0, 0, 0]);
        let mut enhanced = [0u8; 24];
        enhanced[12] = 1; // both lengths
        enhanced[16] = 1;
        [
            block(0x0A0D_0D0A, &section),
            block(1, &[1, 0, 0, 0, 0, 0, 0, 0]),
            simple.clone(),
            block(6, &enhanced),
            simple,
        ]
        .concat()
    }

    #[test]
    fn a_frame_without_a_time_has_no_time_field() {
        let mut s = Session::from_bytes(&untimed()).unwrap();
        s.set_columns("frame.number\nframe.time_epoch");
        let rows = s.rows(&[0, 1, 2]);
        assert!(
            rows.contains(r#"["1","""#) && rows.contains(r#"["3","""#),
            "{rows}"
        );
        assert!(rows.contains(r#"["2","0.000000000""#), "{rows}");
        s.set_filter("frame.time_epoch");
        assert_eq!(s.scan(0, 3), [1]);
    }

    #[test]
    fn reference_timestamp_requires_known_timing() {
        let s = Session::from_bytes(&capture()).unwrap();
        assert!(s.has_timestamp(0)); // Epoch zero in the fixture.
        assert!(!s.has_timestamp(2));
        assert_eq!(s.reference_epoch(0).as_deref(), Some("0.000000000"));
        assert_eq!(s.reference_epoch(2), None);

        let mut restored = Session::spooled();
        let mut header = [0u8; SPOOL_HDR];
        restored.restore(&header).unwrap(); // Legacy, unknown precision.
        header[20..].copy_from_slice(&EXTRA_PRECISION.to_le_bytes());
        restored.restore(&header).unwrap();
        restored.restore(&[NO_TIME]).unwrap();
        header[8..12].copy_from_slice(&1_000_000_000u32.to_le_bytes());
        restored.restore(&header).unwrap();
        restored.restore(&[9]).unwrap();
        restored.finish_restore(None).unwrap();
        assert_eq!(restored.store.len(), 3);
        assert!(!restored.has_timestamp(0));
        assert!(!restored.has_timestamp(1));
        assert!(!restored.has_timestamp(2));
        for i in 0..3 {
            assert_eq!(restored.reference_epoch(i), None);
        }
    }

    #[test]
    fn dhcpv6_header_in_indexed_and_full_scans() {
        let mut data = capture();
        for (kind, size) in [(1, 1u32), (1, 4), (12, 4), (13, 4)] {
            data.extend([0; 8]);
            data.extend((62 + size).to_le_bytes());
            data.extend(66u32.to_le_bytes());
            data.extend([0; 12]);
            data.extend([0x86, 0xdd, 0x60, 0, 0, 0, 0, 12, 17, 64]);
            data.extend([0; 32]);
            data.extend([2, 34, 2, 35, 0, 12, 0, 0]);
            data.extend([kind, 0xab, 0xcd, 0xef].into_iter().take(size as usize));
        }
        let mut session = Session::from_bytes(&data).unwrap();
        for indexed in [true, false] {
            session.set_summary(indexed);
            for (expr, hits) in [
                ("dhcpv6", vec![2, 3, 4, 5]),
                ("dhcpv6.msgtype == 1", vec![2, 3]),
                ("dhcpv6.xid == 0xabcdef", vec![3]),
                ("dhcpv6 && !dhcpv6.xid", vec![2, 4, 5]),
            ] {
                assert_eq!(session.apply_filter(expr), r#"{"ok":true}"#);
                assert_eq!(session.scan_range(0, 6), hits);
            }
        }
    }

    /// A message over TCP is put together when the capture is read, before there is a filter.
    #[test]
    fn bytes_of_dns_over_tcp() {
        let data = std::fs::read("../../corpus/synthetic/dns_match.pcap").unwrap();
        let mut session = Session::from_bytes(&data).unwrap();
        let count = session.store.len();
        for indexed in [true, false] {
            session.set_summary(indexed);
            session.apply_filter("dns[-4:] == 00:01:00:01");
            let hits = session.scan_range(0, count);
            assert_eq!(hits.len(), 49);
            assert!(hits.contains(&95), "the one over TCP");
        }
    }

    #[test]
    fn dhcp_header_in_indexed_and_full_scans() {
        let mut data = capture();
        for size in [3u32, 33, 34, 240, 244] {
            let mut body = vec![1, 1, 6, 1, 1, 34, 51, 68, 0, 0, 0, 0, 10, 0, 0, 1];
            body.resize(236, 0);
            body.extend([99, 130, 83, 99, 53, 1, 1, 255]);
            data.extend([0; 8]);
            data.extend((42 + size).to_le_bytes());
            data.extend(286u32.to_le_bytes());
            data.extend([0; 12]);
            data.extend([8, 0, 0x45, 0, 1, 16, 0, 0, 0, 0, 64, 17]);
            data.extend([0; 10]);
            data.extend([0, 68, 0, 67, 0, 252, 0, 0]);
            data.extend(body.iter().take(size as usize));
        }
        let mut session = Session::from_bytes(&data).unwrap();
        for indexed in [true, false] {
            session.set_summary(indexed);
            for (expr, hits) in [
                ("dhcp", vec![4, 5, 6]),
                ("dhcp.type == 1 && dhcp.id == 0x01223344", vec![4, 6]),
                ("dhcp.ip.client == 10.0.0.1", vec![4, 6]),
                ("dhcp && !dhcp.hops", vec![5]),
            ] {
                assert_eq!(session.apply_filter(expr), r#"{"ok":true}"#);
                assert_eq!(session.scan_range(0, 7), hits);
            }
        }
    }

    #[test]
    fn ntp_flags_in_indexed_and_full_scans() {
        let mut data = capture();
        for (flags, extra) in [
            (0x23, None),
            (0x24, Some([1, 6, 236])),
            (0xff, Some([1, 6, 236])),
        ] {
            let n = 3 * u8::from(extra.is_some());
            data.extend([0; 8]);
            data.extend(u32::from(43 + n).to_le_bytes());
            data.extend(u32::from(43 + n).to_le_bytes());
            data.extend([0; 12]);
            data.extend([8, 0, 0x45, 0, 0, 29 + n, 0, 0, 0, 0, 64, 17]);
            data.extend([0; 10]);
            data.extend([0xa4, 0x10, 0, 123, 0, 9 + n, 0, 0, flags]);
            data.extend(extra.into_iter().flatten());
        }
        let mut session = Session::from_bytes(&data).unwrap();
        for indexed in [true, false] {
            session.set_summary(indexed);
            for (expr, hits) in [
                ("ntp", vec![2, 3, 4]),
                ("ntp.stratum == 1", vec![3]),
                ("ntp.ppoll == 6 && ntp.precision == -20", vec![3]),
                ("ntp.precision < 0", vec![3]),
                ("ntp && !ntp.stratum", vec![2, 4]),
                ("ntp.flags == 0x23", vec![2]),
                ("ntp.flags.vn == 4 && ntp.flags.mode == 4", vec![3]),
                ("ntp && !ntp.flags.li", vec![4]),
            ] {
                assert_eq!(session.apply_filter(expr), r#"{"ok":true}"#);
                assert_eq!(session.scan_range(0, 5), hits);
            }
        }
    }

    #[test]
    fn http_message_kinds_filter_frames() {
        let data = include_bytes!("../../../web/examples/reassembly.pcap");
        let mut session = Session::from_bytes(data).unwrap();
        for (expr, hits) in [
            ("http.request", vec![6, 20]),
            ("http.response == 1", vec![15, 23]),
            ("http.request && http.response", vec![]),
        ] {
            assert_eq!(session.apply_filter(expr), r#"{"ok":true}"#);
            assert_eq!(session.scan_range(0, 28), hits, "{expr}");
        }
    }

    #[test]
    fn ssdp_without_http_fields_survives_indexing() {
        let mut data = capture();
        // A header line selects SSDP without supplying any exported http.* fields.
        for body in [b"X: y\r\n\r\n", b"12345678"] {
            data.extend([0; 8]);
            data.extend(50u32.to_le_bytes());
            data.extend(50u32.to_le_bytes());
            data.extend([0; 12]);
            data.extend([8, 0, 0x45, 0, 0, 36, 0, 0, 0, 0, 64, 17]);
            data.extend([0; 10]);
            data.extend([0xee, 0x48, 7, 0x6c, 0, 16, 0, 0]);
            data.extend(body);
        }
        let mut session = Session::from_bytes(&data).unwrap();
        for indexed in [false, true] {
            session.set_summary(indexed);
            for (expr, hits) in [
                ("ssdp", vec![2]),
                ("http", vec![]),
                ("udp.port == 1900 && !ssdp", vec![3]),
            ] {
                assert_eq!(session.apply_filter(expr), r#"{"ok":true}"#);
                assert_eq!(session.scan_range(0, 4), hits, "{expr}, summary={indexed}");
            }
        }
    }

    #[test]
    fn data_behind_an_ssdp_message_survives_indexing() {
        let mut data = capture();
        let search = b"M-SEARCH * HTTP/1.1\r\n\r\n";
        let bodies = [&b"hello"[..], search, b"hello", b"\r\nhello", b"hello"];
        // The last one has another port, so it is in another conversation.
        for (body, port) in bodies.into_iter().zip([0x48, 0x48, 0x48, 0x48, 0x49]) {
            let length = u8::try_from(body.len()).unwrap();
            data.extend([0; 8]);
            data.extend((42 + u32::from(length)).to_le_bytes());
            data.extend((42 + u32::from(length)).to_le_bytes());
            data.extend([0; 12]);
            data.extend([8, 0, 0x45, 0, 0, 28 + length, 0, 0, 0, 0, 64, 17]);
            data.extend([0; 10]);
            data.extend([0xee, port, 7, 0x6c, 0, 8 + length, 0, 0]);
            data.extend(body);
        }
        let mut session = Session::from_bytes(&data).unwrap();
        for indexed in [false, true] {
            session.set_summary(indexed);
            for (expr, hits) in [
                ("ssdp", vec![3, 4, 5]),
                ("_ws.malformed", vec![5]),
                ("ssdp && !_ws.malformed", vec![3, 4]),
                ("udp.port == 1900 && !ssdp", vec![2, 6]),
            ] {
                assert_eq!(session.apply_filter(expr), r#"{"ok":true}"#);
                assert_eq!(session.scan_range(0, 7), hits, "{expr}, summary={indexed}");
            }
        }
    }

    fn header_cuts(protocol: u8, length: u8, header: &[u8], sizes: [u32; 5]) -> Session {
        let mut data = capture();
        for size in sizes {
            data.extend([0; 8]);
            data.extend((34 + size).to_le_bytes());
            data.extend((34 + u32::from(length)).to_le_bytes());
            data.extend([0; 12]);
            data.extend([8, 0, 0x45, 0, 0, 20 + length, 0, 0, 0, 0, 64, protocol]);
            data.extend([0; 10]);
            data.extend(header.iter().take(size as usize));
        }
        Session::from_bytes(&data).unwrap()
    }

    #[test]
    fn lldp_survives_indexing() {
        let mut data = capture();
        let body = [2, 3, 7, 65, 66, 4, 3, 7, 67, 68, 6, 2, 0, 120, 0, 0];
        for size in [0u32, 2, 5, 10, 13, 16] {
            data.extend([0; 8]);
            data.extend((14 + size).to_le_bytes());
            data.extend(30u32.to_le_bytes());
            data.extend([0; 12]);
            data.extend([0x88, 0xcc]);
            data.extend(body.iter().take(size as usize));
        }
        let mut session = Session::from_bytes(&data).unwrap();
        for indexed in [true, false] {
            session.use_summary = indexed;
            for (expr, expected) in [
                ("lldp", vec![2, 3, 4, 5, 6, 7]),
                ("lldp.chassis.subtype == 7", vec![4, 5, 6, 7]),
                ("lldp.port.subtype == 7", vec![5, 6, 7]),
                ("lldp.time_to_live == 120", vec![7]),
            ] {
                assert_eq!(session.apply_filter(expr), r#"{"ok":true}"#);
                assert_eq!(
                    session.scan_range(0, 8),
                    expected,
                    "{expr}, summary={indexed}"
                );
            }
        }
    }

    #[test]
    fn mpls_stack_survives_indexing() {
        let mut data = capture();
        let stack = [0x03, 0x03, 0x9c, 0x40, 0xff, 0xff, 0xf1, 0x03];
        for size in [0u32, 3, 4, 7, 8] {
            data.extend([0; 8]);
            data.extend((14 + size).to_le_bytes());
            data.extend(22u32.to_le_bytes());
            data.extend([0; 12]);
            data.extend([0x88, 0x47]);
            data.extend(stack.iter().take(size as usize));
        }
        let mut session = Session::from_bytes(&data).unwrap();
        for indexed in [true, false] {
            session.use_summary = indexed;
            for (expr, expected) in [
                ("mpls", vec![4, 5, 6]),
                ("mpls.label == 12345 && mpls.exp == 6", vec![4, 5, 6]),
                ("mpls.bottom == 1 && mpls.ttl == 3", vec![6]),
                ("mpls.label == 1048575", vec![6]),
            ] {
                assert_eq!(session.apply_filter(expr), r#"{"ok":true}"#);
                assert_eq!(
                    session.scan_range(0, 7),
                    expected,
                    "{expr}, summary={indexed}"
                );
            }
        }
    }

    #[test]
    fn dccp_common_header_survives_indexing() {
        let header = [0x11, 0xd7, 0x26, 0x94, 3, 0xab, 1, 0x23, 4, 0, 0, 0];
        let mut session = header_cuts(33, 12, &header, [3, 4, 6, 8, 12]);
        for indexed in [true, false] {
            session.use_summary = indexed;
            for (expr, expected) in [
                ("dccp", vec![3, 4, 5, 6]),
                (
                    "dccp.port == 4567 && dccp.dstport == 9876",
                    vec![3, 4, 5, 6],
                ),
                (
                    "dccp.data_offset == 3 && dccp.ccval == 10 && dccp.cscov == 11",
                    vec![4, 5, 6],
                ),
                ("dccp.checksum == 0x0123", vec![5, 6]),
                ("dccp.type == 2", vec![6]),
            ] {
                assert_eq!(session.apply_filter(expr), r#"{"ok":true}"#);
                assert_eq!(
                    session.scan_range(0, 7),
                    expected,
                    "{expr}, summary={indexed}"
                );
            }
        }
    }

    #[test]
    fn ospf_common_header_survives_indexing() {
        let header = [2, 1, 0, 44, 192, 0, 2, 1, 10, 0, 0, 1];
        let mut session = header_cuts(89, 44, &header, [0, 3, 4, 8, 12]);
        for indexed in [true, false] {
            session.use_summary = indexed;
            for (expr, expected) in [
                ("ospf", vec![4, 5, 6]),
                (
                    "ospf.version == 2 && ospf.msg == 1 && ospf.packet_length == 44",
                    vec![4, 5, 6],
                ),
                ("ospf.srcrouter == 192.0.2.1", vec![5, 6]),
                ("ospf.area_id == 10.0.0.1", vec![6]),
            ] {
                assert_eq!(session.apply_filter(expr), r#"{"ok":true}"#);
                assert_eq!(
                    session.scan_range(0, 7),
                    expected,
                    "{expr}, summary={indexed}"
                );
            }
        }
    }

    #[test]
    fn sctp_common_header_survives_indexing() {
        let header = [0x11, 0xd7, 0x26, 0x94, 0x12, 0x34, 0x56, 0x78, 0, 0, 0, 0];
        let mut session = header_cuts(132, 12, &header, [0, 4, 8, 11, 12]);
        for indexed in [true, false] {
            session.use_summary = indexed;
            for expr in [
                "sctp",
                "sctp.port == 4567",
                "sctp.port == 9876",
                "sctp.srcport == 4567 && sctp.dstport == 9876",
                "sctp.verification_tag == 0x12345678",
            ] {
                assert_eq!(session.apply_filter(expr), r#"{"ok":true}"#);
                assert_eq!(
                    session.scan_range(0, 7),
                    vec![6],
                    "{expr}, summary={indexed}"
                );
            }
        }
    }

    #[test]
    fn vrrp_prefix_and_fields_survive_indexing() {
        let mut data = capture();
        for size in 0u32..=4 {
            data.extend([0; 8]);
            data.extend((34 + size).to_le_bytes());
            data.extend(42u32.to_le_bytes());
            data.extend([0; 12]);
            data.extend([8, 0, 0x45, 0, 0, 28, 0, 0, 0, 0, 255, 112]);
            data.extend([0; 10]);
            data.extend([0x31, 7, 255, 1].into_iter().take(size as usize));
        }
        let mut session = Session::from_bytes(&data).unwrap();
        for indexed in [true, false] {
            session.use_summary = indexed;
            for (expr, hits) in [
                ("vrrp", vec![3, 4, 5, 6]),
                ("vrrp && !vrrp.version", vec![3, 4, 5]),
                (
                    "vrrp.typever == 0x31 && vrrp.version == 3 && vrrp.type == 1",
                    vec![6],
                ),
                (
                    "vrrp.virt_rtr_id == 7 && vrrp.prio == 255 && vrrp.addr_count == 1",
                    vec![6],
                ),
            ] {
                assert_eq!(session.apply_filter(expr), r#"{"ok":true}"#);
                assert_eq!(session.scan_range(0, 7), hits, "{expr}, summary={indexed}");
            }
        }
    }

    #[test]
    fn igmp_membership_filters_survive_indexing() {
        let mut data = capture();
        for (kind, length) in [(0x11, 35u32), (0x11, 36), (0x16, 42)] {
            data.extend([0; 8]);
            data.extend(length.to_le_bytes());
            data.extend(42u32.to_le_bytes());
            data.extend([0; 12]);
            data.extend([8, 0, 0x45, 0, 0, 28, 0, 0, 0, 0, 64, 2]);
            data.extend([0; 10]);
            data.extend(
                [kind, 0, 0, 0, 233, 1, 2, 3]
                    .into_iter()
                    .take(length as usize - 34),
            );
        }
        let mut session = Session::from_bytes(&data).unwrap();
        for indexed in [true, false] {
            session.use_summary = indexed;
            for (expr, hits) in [
                ("igmp", vec![3, 4]),
                ("igmp && !igmp.maddr", vec![3]),
                ("igmp.type == 0x16", vec![4]),
                ("igmp.version == 1", vec![3]),
                ("igmp.maddr == 233.1.2.3", vec![4]),
            ] {
                assert_eq!(session.apply_filter(expr), r#"{"ok":true}"#);
                assert_eq!(session.scan_range(0, 5), hits, "{expr}, summary={indexed}");
            }
        }
    }

    #[test]
    fn esp_presence_without_fields_survives_indexing() {
        let mut data = capture();
        for length in [34u32, 38, 42] {
            data.extend([0; 8]);
            data.extend(length.to_le_bytes());
            data.extend(42u32.to_le_bytes());
            data.extend([0; 12]);
            data.extend([8, 0, 0x45, 0, 0, 28, 0, 0, 0, 0, 64, 50]);
            data.extend([0; 10]);
            if length >= 38 {
                data.extend(1u32.to_be_bytes());
            }
            if length == 42 {
                data.extend(u32::MAX.to_be_bytes());
            }
        }
        let mut session = Session::from_bytes(&data).unwrap();
        session.apply_filter("esp");
        assert_eq!(session.summary_verdict(2), Some(true));
        for indexed in [true, false] {
            session.use_summary = indexed;
            for (expr, hits) in [
                ("esp", vec![2, 3, 4]),
                ("esp && !esp.spi", vec![2]),
                ("esp.spi == 1", vec![3, 4]),
                ("esp.sequence == 4294967295", vec![4]),
            ] {
                assert_eq!(session.apply_filter(expr), r#"{"ok":true}"#);
                assert_eq!(session.scan_range(0, 5), hits);
            }
        }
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
    fn spooled_session_matches_the_in_memory_one() {
        let mut f = capture();
        let body = f.get(24..).unwrap().to_vec();
        for _ in 0..30 {
            f.extend(&body);
        }
        let whole = Session::from_bytes(&f).unwrap();
        for piece in [1, 7, 100_000] {
            let mut s = Session::spooled();
            let mut stream = Vec::new();
            for c in f.chunks(piece) {
                s.push(c).unwrap();
                stream.extend(s.take_spool());
            }
            s.finish().unwrap();
            stream.extend(s.take_spool());
            assert_eq!(s.info_json(), whole.info_json());
            assert!(s.store.segs.is_empty(), "no frame bytes kept in Wasm");
            // Rows through locate + blob, in a shuffled order with an unknown index.
            let ids = [5u32, 0, 61, 5, 99, 30];
            let pairs = s.locate_all(&ids);
            let mut blob = Vec::new();
            for p in pairs.chunks(2) {
                let (off, len) = (from_js(p[0]) as usize, from_js(p[1]) as usize);
                blob.extend(&stream[off..off + len]);
            }
            assert_eq!(s.rows_from_blob(&ids, &blob), whole.rows_json(&ids));
            let details = whole.details(5, &[]);
            assert!(details.contains(r#"["frame","frame.number",["6"]]"#));
            assert_eq!(s.details(5, &blob), details);
            assert_eq!(s.frame_bytes(5, &blob), whole.frame_bytes(5, &[]));
            assert_eq!(s.frame_bytes(5, &[]), "null");
            assert_eq!(s.details(5, &[]), "[]");
            assert_eq!(whole.details(u32::MAX, &[]), "[]");
            // Filtered scan in planned runs of at most 150 bytes.
            for text in ["udp.dstport == 53", "udp.dstport == 9"] {
                s.apply_filter(text);
                let mut w = Session::from_bytes(&f).unwrap();
                w.apply_filter(text);
                let mut hits = Vec::new();
                let mut at = 0;
                while at < s.store.len() {
                    let [off, bytes, n] = s.plan_range(at, 1000, 150);
                    assert!(n >= 1.0);
                    let n = from_js(n) as usize;
                    let (off, bytes) = (from_js(off) as usize, from_js(bytes) as usize);
                    let run = &stream[off..off + bytes];
                    hits.extend(s.scan_with(at, n, |i| s.store.frame_in(i, run, off as u64)));
                    at += n;
                }
                assert_eq!(hits, w.scan_range(0, usize::MAX), "{text}");
            }
        }
    }

    #[test]
    fn packet_option_restore_checks_bounds_and_keeps_the_index_sparse() {
        let mut header = vec![0u8; 24];
        header[23] = 0x60;
        header.push(WITH_OPTIONS | 6);
        for mask in [0, 16, 255] {
            let mut bad = header.clone();
            bad.push(mask);
            assert!(Session::spooled().restore(&bad).is_err());
        }
        header.push(4);
        header.extend(u64::MAX.to_le_bytes());
        for n in 1..header.len() {
            let mut partial = Session::spooled();
            partial.restore(&header[..n]).unwrap();
            assert!(partial.finish_restore(None).is_err());
        }
        // A format 3 record has no packet options and takes no index space.
        let mut session = Session::spooled();
        session.restore(&header).unwrap();
        session.restore(&header[..24]).unwrap();
        session.restore(&[6]).unwrap();
        session.finish_restore(None).unwrap();
        session.set_filter("frame.packet_id > 4294967295");
        assert_eq!(session.summary_verdict(0), Some(true));
        assert_eq!(session.summary_verdict(1), Some(false));
    }

    #[test]
    fn restore_legacy_record_and_extended_header_in_single_bytes() {
        // A format 1 record (seconds, nanos, wire length, link type, length).
        let mut stream = vec![0u8; 24];
        stream[12] = 1;
        stream[16] = 1;
        stream[20] = 1;
        stream.push(42);
        let mut second = stream[..24].to_vec();
        second[23] = 0x80;
        stream.extend(second);
        stream.extend(2u32.to_le_bytes());
        stream.extend(7u32.to_le_bytes());
        stream.push(43);
        let mut session = Session::spooled();
        assert!(session.set_count_filters("frame.interface_id == 7\n!frame.section_number"));
        for chunk in stream.chunks(1) {
            session.restore(chunk).unwrap();
        }
        session.finish_restore(None).unwrap();
        let store = &session.store;
        let first = store.frame_in(0, &stream, 0).unwrap();
        let last = store.frame_in(1, &stream, 0).unwrap();
        assert_eq!(first.data, [42]);
        assert_eq!(last.data, [43]);
        assert_eq!(store.fields(0, &first).get("frame.interface_id"), None);
        let fields = store.fields(1, &last);
        assert_eq!(fields.get("frame.section_number"), Some("2"));
        assert_eq!(fields.get("frame.interface_id"), Some("7"));
        assert_eq!(session.filter_counts(), [1, 1]);
        session.set_filter(
            "frame.interface_id == 7 && frame.section_number == 2 && frame.cap_len == 1",
        );
        assert_eq!(session.summary_verdict(1), Some(true));
        assert_eq!(session.summary_verdict(0), Some(false));
        assert_eq!(session.scan_bytes(0, 2, &stream, 0.0), [1]);
    }

    #[test]
    fn restored_session_equals_the_original() {
        // UDP and TCP frames (the TCP ones carry conversation fields), a cut record at the end.
        let mut f = capture();
        let body = f.get(24..).unwrap().to_vec();
        for _ in 0..10 {
            f.extend(&body);
        }
        let tcp = tcp_capture();
        for _ in 0..5 {
            f.extend(tcp.get(24..).unwrap());
        }
        f.extend([1, 2, 3]);
        let mut orig = Session::spooled();
        orig.push(&f).unwrap();
        orig.finish().unwrap();
        let stream = orig.take_spool();
        let all: Vec<u32> = (0..orig.frames()).collect();
        let pairs = orig.locate_all(&all);
        let want_rows = {
            let mut blob = Vec::new();
            for p in pairs.chunks(2) {
                let (off, len) = (from_js(p[0]) as usize, from_js(p[1]) as usize);
                blob.extend(&stream[off..off + len]);
            }
            orig.rows_from_blob(&all, &blob)
        };
        for piece in [1, 5, 31, 100_000] {
            let mut r = Session::spooled();
            for c in stream.chunks(piece) {
                r.restore(c).unwrap();
            }
            r.finish_restore(orig.warning.clone()).unwrap();
            assert_eq!(r.info_json(), orig.info_json(), "piece {piece}");
            assert_eq!(r.store.len(), orig.store.len());
            for (a, b) in r.store.metas.iter().zip(orig.store.metas.iter()) {
                assert_eq!(
                    (a.interface, a.ts_sec, a.ts_nsec, a.orig_len),
                    (b.interface, b.ts_sec, b.ts_nsec, b.orig_len)
                );
                assert_eq!(
                    (a.linktype, a.off, a.len, a.note),
                    (b.linktype, b.off, b.len, b.note)
                );
            }
            let mut blob = Vec::new();
            for p in r.locate_all(&all).chunks(2) {
                let (off, len) = (from_js(p[0]) as usize, from_js(p[1]) as usize);
                blob.extend(&stream[off..off + len]);
            }
            assert_eq!(r.rows_from_blob(&all, &blob), want_rows, "piece {piece}");
        }
        // A stream cut inside a record is refused.
        let mut r = Session::spooled();
        r.restore(stream.get(..stream.len() - 1).unwrap()).unwrap();
        assert!(r.finish_restore(None).is_err());
    }

    #[test]
    fn empty_input_and_garbage_are_errors() {
        let mut s = Session::streaming();
        assert_eq!(s.finish(), Err("file too short".to_owned()));
        let mut s = Session::streaming();
        assert!(s.push(b"not a capture").is_err());
    }

    /// Capture files the differential test runs on: the committed corpus and the web examples
    /// (and the generated corpus when `make corpus` has made it).
    fn corpus_files() -> Vec<std::path::PathBuf> {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let mut out = Vec::new();
        for dir in [
            "corpus/synthetic",
            "corpus/loopback",
            "corpus/reasm",
            "corpus/reasm_edge",
            "corpus/generated",
            "web/examples",
        ] {
            let Ok(rd) = std::fs::read_dir(root.join(dir)) else {
                continue;
            };
            let mut v: Vec<_> = rd
                .filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|e| e == "pcap" || e == "pcapng"))
                .collect();
            v.sort();
            out.extend(v);
        }
        out
    }

    /// A tiny deterministic generator (xorshift), so the test has no dependencies.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    /// Filter atoms built from the fields and values the capture really has, plus every
    /// protocol and field on its own. The fields it does not have are compared with literals in
    /// turns (`turn` counts the captures): one capture in 16 tries those of a field.
    fn atoms(s: &Session, turn: usize) -> Vec<String> {
        use oxishark_filter::registry::{PROTOCOLS, fields};
        use oxishark_filter::value::FieldType;
        let mut pool: std::collections::BTreeMap<&'static str, Vec<String>> =
            std::collections::BTreeMap::new();
        for (i, m) in s.store.metas.iter().enumerate() {
            // Some value of every kind of frame: the first few distinct values per field.
            let _ = m;
            if i % 7 != 0 && i > 200 {
                continue;
            }
            // The summary-less route: the metadata and notes are enough for `fields` only with
            // the bytes, which the memory mode keeps.
            let Some(fr) = s.store.frame(i) else {
                continue;
            };
            for (n, v) in s.store.fields(i, &fr).0 {
                let e = pool.entry(n).or_default();
                if e.len() < 5 && !e.contains(&v) {
                    e.push(v);
                }
            }
        }
        let mut out: Vec<String> = PROTOCOLS.iter().map(|p| (*p).to_owned()).collect();
        // What no summary holds, so every frame is read.
        for e in [
            "frame contains 00:00",
            "frame ~ \"get.*http\"",
            "frame[0:6] == eth.dst",
        ] {
            out.push(e.to_owned());
        }
        for (k, d) in fields().iter().enumerate() {
            out.push(d.name.to_owned());
            let mut deps = Vec::new();
            d.each_dependency(|n| deps.push(n));
            let has = deps.is_empty() || deps.iter().any(|n| pool.contains_key(n));
            if !has && (k + turn) % 16 != 0 {
                continue;
            }
            let values: Vec<String> = deps
                .iter()
                .flat_map(|n| pool.get(n).cloned().unwrap_or_default())
                .collect();
            // Bits and unions: the values of the dependencies are not values of the field; the
            // plain numbers 0 and 1 and a few common ones cover them.
            let lits: Vec<String> = match d.ty {
                _ if d.has_no_value() => Vec::new(),
                FieldType::Str => values.iter().take(3).map(|v| format!("\"{v}\"")).collect(),
                FieldType::Bytes => values.iter().take(3).map(|v| format!("{v}:")).collect(),
                FieldType::Bool => vec!["1".into(), "0".into()],
                FieldType::Time => Vec::new(),
                _ => values
                    .iter()
                    .take(4)
                    .cloned()
                    .chain(["0".to_owned(), "1".to_owned(), "80".to_owned()])
                    .collect(),
            };
            for l in lits {
                let ops: &[&str] = match d.ty {
                    FieldType::Str => &["==", "!=", "contains"],
                    FieldType::Bool | FieldType::Mac | FieldType::Ipv4 | FieldType::Ipv6 => {
                        &["==", "!="]
                    }
                    _ => &["==", "!=", ">", "<=", "in"],
                };
                for op in ops {
                    out.push(if *op == "in" {
                        format!("{} in {{{l}}}", d.name)
                    } else {
                        format!("{} {op} {l}", d.name)
                    });
                }
            }
        }
        out
    }

    /// Whatever the summaries decide is what the reference evaluator says on the dissected
    /// frame, for filters built from every field and protocol and random combinations, on every
    /// committed capture, on its mutations (random byte changes: truncated, corrupt, odd
    /// frames) and in the staged scan of the spooled mode.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn summaries_agree_with_the_reference_evaluator() {
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        let mut inputs: Vec<(String, Vec<u8>)> = Vec::new();
        for path in corpus_files() {
            let Ok(bytes) = std::fs::read(&path) else {
                continue;
            };
            let name = path
                .file_name()
                .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
            if bytes.len() < 4_000_000 {
                for k in 0..3 {
                    let mut m = bytes.clone();
                    for _ in 0..(10 + 40 * k) {
                        let at = 24 + rng.below(m.len().saturating_sub(24).max(1));
                        if let Some(b) = m.get_mut(at) {
                            *b = rng.next() as u8;
                        }
                    }
                    inputs.push((format!("{name} mutated {k}"), m));
                }
            }
            inputs.push((name, bytes));
        }
        let (mut frames, mut valid, mut decided, mut asked) = (0usize, 0usize, 0usize, 0usize);
        for (turn, (name, bytes)) in inputs.iter().enumerate() {
            let Ok(mut s) = Session::from_bytes(bytes) else {
                continue; // a mutation that is no longer a capture
            };
            let atoms = atoms(&s, turn);
            let mut exprs = atoms.clone();
            for _ in 0..400 {
                let (a, b, c) = (
                    rng.below(atoms.len()),
                    rng.below(atoms.len()),
                    rng.below(atoms.len()),
                );
                let (ops, nots) = ([" and ", " or ", " xor "], ["", "not "]);
                exprs.push(format!(
                    "{}({}) {} {}({}){}",
                    nots[rng.below(2)],
                    atoms[a],
                    ops[rng.below(3)].trim(),
                    nots[rng.below(2)],
                    atoms[b],
                    if rng.below(3) == 0 {
                        format!(" {} ({})", ["and", "or"][rng.below(2)], atoms[c])
                    } else {
                        String::new()
                    }
                ));
            }
            // The reference answer needs every frame dissected once, not once per filter.
            // Filters on summarised fields (and protocols) are always decided for a usable summary.
            // The protocol bits equal the registry's answer for every protocol.
            for (i, m) in s.store.metas.iter().enumerate().take(3000) {
                let _ = m;
                let fr = s.store.frame(i).unwrap();
                let f = s.store.fields(i, &fr);
                let view = s.store.summaries.get(i).expect("a summary").view(&[]);
                for p in oxishark_filter::registry::PROTOCOLS {
                    assert_eq!(
                        oxishark_filter::partial::View::protocol(&view, p),
                        Some(oxishark_filter::registry::protocol_present(p, &f)),
                        "{name}: frame {} protocol {p}",
                        i + 1
                    );
                }
            }
            for e in [
                "tcp.port == 443",
                "udp.srcport in {53, 123}",
                "ip.addr == 10.0.0.0/8 and not ip.ttl < 5",
                "ipv6.dst",
                "tcp.flags.syn == 1 and tcp.flags.ack == 0",
                "tcp.stream == 1 or icmp.type == 8",
                "frame.len > 100 and frame.cap_len < 1500",
                "tcp.analysis.retransmission or tcp.analysis.flags",
                "ip.proto == 6 and tcp.len > 0",
                "udp and not dns",
                "http or tcp",
            ] {
                s.apply_filter(e);
                for i in 0..s.store.len() {
                    if s.store.summaries.get(i).is_some_and(Summary::valid) {
                        assert!(
                            s.summary_verdict(i).is_some(),
                            "{name}: frame {} filter {e} not decided",
                            i + 1
                        );
                    }
                }
            }
            let n = s.store.len().min(3000);
            let dissected: Vec<Fields> = (0..n)
                .map(|i| s.store.fields(i, &s.store.frame(i).unwrap()))
                .collect();
            frames += s.store.len();
            let v = s.store.summaries.iter().filter(|x| x.valid()).count();
            valid += v;
            if v * 100 < s.store.len() * 95 {
                eprintln!("{name}: {v} of {} usable", s.store.len());
            }
            for (k, e) in exprs.iter().enumerate() {
                if !s.apply_filter(e).contains("\"ok\":true") {
                    continue;
                }
                let filter = crate::session::parse_filter(e).unwrap();
                let mut want = Vec::new();
                for (i, f) in dissected.iter().enumerate() {
                    let reference = filter.matches_reference(&s.store.frame(i).unwrap(), f);
                    if reference {
                        want.push(i as u32);
                    }
                    if let Some(b) = s.summary_verdict(i) {
                        decided += 1;
                        assert_eq!(b, reference, "{name}: frame {} filter {e}", i + 1);
                    }
                    asked += 1;
                }
                // The scan as the page runs it (summaries first, then the optimized evaluator, checked against the reference).
                if k % 25 == 0 && n == s.store.len() {
                    assert_eq!(s.scan_range(0, usize::MAX), want, "{name}: filter {e}");
                    // And every frame dissected lazily, keeping only what the filter reads.
                    s.use_summary = false;
                    assert_eq!(s.scan_range(0, usize::MAX), want, "{name}: lazy {e}");
                    s.use_summary = true;
                }
            }
        }
        // The summaries are really used: most frames are usable and most questions are decided.
        assert!(
            valid * 100 >= frames * 85,
            "only {valid} of {frames} summaries are usable"
        );
        eprintln!(
            "{frames} frames, {valid} usable summaries; {decided} of {asked} answers from summaries"
        );
    }

    /// The staged scan of the spooled mode gives the same hits as dissecting everything, in the
    /// same order, for chunked runs, and reads only the bytes of the frames it could not decide.
    #[test]
    fn staged_scan_equals_full_dissection() {
        let mut f = capture();
        let body = f.get(24..).unwrap().to_vec();
        for _ in 0..30 {
            f.extend(&body);
        }
        let tcp = tcp_capture();
        for _ in 0..10 {
            f.extend(tcp.get(24..).unwrap());
        }
        let mut s = Session::spooled();
        let mut stream = Vec::new();
        for c in f.chunks(777) {
            s.push(c).unwrap();
            stream.extend(s.take_spool());
        }
        s.finish().unwrap();
        stream.extend(s.take_spool());
        let mut whole = Session::from_bytes(&f).unwrap();
        for text in [
            "udp.dstport == 53",
            "tcp",
            "tcp.analysis.retransmission",
            "udp.port == 9 or dns.qry.name contains \"x\"",
            "tcp and dns.qry.name contains \"x\"",
            "ip.addr == 10.0.0.0/8 and not tcp.flags.syn",
        ] {
            whole.apply_filter(text);
            let want = whole.scan_range(0, usize::MAX);
            for on in [true, false] {
                s.apply_filter(text);
                s.use_summary = on;
                let mut hits = Vec::new();
                let mut read = 0u64;
                let mut at = 0;
                while at < s.store.len() {
                    let n = 17.min(s.store.len() - at);
                    let mut left = s.begin_scan(at, n);
                    while left > 0 {
                        let [off, bytes, k] = s.plan_pending_run(150);
                        assert!(k >= 1.0);
                        let (off, len) = (from_js(off) as usize, from_js(bytes) as usize);
                        read += len as u64;
                        let done =
                            s.resolve_pending(stream.get(off..off + len).unwrap(), off as u64);
                        assert!(done >= 1);
                        left -= done;
                    }
                    hits.extend(s.take_staged());
                    at += n;
                }
                assert_eq!(hits, want, "{text} summary {on}");
                if on && text.starts_with("udp.dstport") {
                    assert_eq!(
                        read, 0,
                        "a filter on summarised fields reads no frame bytes"
                    );
                }
            }
        }
    }
}
