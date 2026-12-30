//! `oxiwatch`: Zeek-style logs from pcap/pcapng captures, built on `oxishark-core`.
//!
//! An independent project: not part of the Zeek Project, nor affiliated with it or endorsed by it.
//!
//! The first log is `conn.log`: one row per connection, with its endpoints, duration, byte and
//! packet counts, `conn_state` and `history`. Captures are read through `oxishark-input`, the same
//! way the `oxishark` CLI reads them (files, standard input, FIFOs, gzip/LZ4/zstd).

pub mod analyzer;
pub mod analyzers;
mod conn;
mod dtoa;
mod frag;
pub mod log;
pub mod overview;
mod packet;
pub mod read;
pub mod rules;
pub mod save;
mod stream;
mod tcp;
pub mod writer;

pub use conn::{Conn, Proto, Seen, Table, Uid};
use oxishark_core::{Compat, Fields, Frame, dissect::FieldPlan, dissect_as};
pub use stream::{Finished, Stream, in_file_order};

/// Every log of a capture: the connection table and the protocol analyzers.
pub struct Logs {
    /// The connection table behind `conn.log`.
    pub conn: Table,
    analyzers: Vec<Box<dyn analyzer::Analyzer>>,
    /// The dissected fields that the logs read, and the buffer for them.
    plan: FieldPlan,
    fields: Fields,
    /// The services that only their analyzer decides ([`analyzer::Analyzer::decides_service`]).
    decided: Vec<&'static str>,
    /// The time of the packet being read, or of a later one before it (Zeek's clock does not go
    /// back).
    now: u64,
    /// The time of the packet before it.
    before: u64,
    /// The rows that are finished, for a [`Stream`].
    finished: Option<Vec<Finished>>,
}

impl Default for Logs {
    fn default() -> Self {
        Logs::with(Table::default())
    }
}

/// One finished log: its name (`conn`, `dns`, ...) and its rows.
pub struct Output {
    /// The log's columns and file name.
    pub spec: &'static writer::LogSpec,
    /// The rows, cells in the order of `spec.fields`.
    pub rows: Vec<writer::Row>,
}

impl Logs {
    /// Every log, with TCP and UDP checksums checked as Zeek does without `-C` (see
    /// [`Table::checking_checksums`]).
    #[must_use]
    pub fn checking_checksums() -> Self {
        Logs::with(Table::checking_checksums())
    }

    /// Adds the columns of [`analyzers::FINGERPRINTS`] to `ssl.log` and `ssh.log`. To be called before
    /// the first frame.
    #[must_use]
    pub fn with_fingerprints(mut self) -> Self {
        self.analyzers = analyzers::all(true);
        self
    }

    fn with(conn: Table) -> Self {
        let analyzers = analyzers::all(false);
        Logs {
            conn,
            decided: analyzers
                .iter()
                .filter_map(|a| a.decides_service())
                .collect(),
            analyzers,
            plan: FieldPlan::new(packet::FIELDS.into_iter()),
            fields: Fields::default(),
            now: 0,
            before: 0,
            finished: None,
        }
    }

    /// Adds one captured frame.
    pub fn frame(&mut self, frame: &Frame<'_>) {
        let mut fields = std::mem::take(&mut self.fields);
        self.plan
            .extract(frame, Compat::default(), &mut fields, false);
        self.frame_fields(frame, &fields);
        self.fields = fields;
    }

    /// Adds one frame that the caller has already dissected, in full.
    pub fn frame_fields(&mut self, frame: &Frame<'_>, fields: &Fields) {
        let _ = self.frame_fields_seen(frame, fields);
    }

    /// Like [`Logs::frame_fields`], returning the connection the packet was counted under.
    /// A frame without a usable IP packet (or an incomplete fragment) returns no connection.
    pub fn frame_fields_seen(&mut self, frame: &Frame<'_>, fields: &Fields) -> Option<Seen> {
        let p = packet::extract(frame, fields).and_then(|p| self.conn.defrag(p))?;
        let seen = self.conn.add(&p);
        self.before = self.now;
        self.now = self.now.max(p.ts);
        self.ended(self.now);
        if seen.ignored {
            return Some(seen);
        }
        let ctx = analyzer::Ctx {
            frame,
            fields,
            conn: &seen,
            packet: &p,
            streaming: self.finished.is_some(),
            clock: analyzer::Clock {
                now: self.now,
                before: self.before,
                due: self.now,
            },
            keep: std::cell::Cell::new(false),
        };
        for a in &mut self.analyzers {
            a.packet(&ctx);
        }
        if ctx.keep.get() {
            self.conn.keep(seen.index);
        }
        if self.finished.is_some() {
            self.collect(seen.index, false);
        }
        Some(seen)
    }

    /// The connections so far, as `conn.log` would list them now (the browser's Connections tab).
    #[must_use]
    pub fn conns(&self) -> Vec<Conn> {
        self.conn.snapshot_with(|c| {
            let found = self.analyzers.iter().find_map(|a| a.service(c.index));
            service(&self.decided, c, found);
        })
    }

    /// Tells the analyzers at the time `now` which connections have ended, and completes their
    /// `service`.
    fn ended(&mut self, now: u64) {
        for i in 0..self.conn.ended().len() {
            let Some(&(index, at)) = self.conn.ended().get(i) else {
                return;
            };
            let clock = analyzer::Clock {
                // The first packet after that moment; when it was not this one, its time is not
                // known.
                now: if self.before < at { now } else { at },
                before: self.before,
                due: at,
            };
            let mut found = None;
            for a in &mut self.analyzers {
                let service = a.ended(index, clock);
                found = found.or(service);
            }
            if let Some(c) = self.conn.row_mut(index) {
                service(&self.decided, c, found);
            }
            if self.finished.is_some() {
                self.collect(index, true);
            }
        }
    }

    /// Connections seen so far (open and finished).
    #[must_use]
    pub fn len(&self) -> usize {
        self.conn.len()
    }

    /// Whether no connection was seen.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.conn.is_empty()
    }

    /// Ends the capture: `conn.log` first, then every protocol log that has rows.
    #[must_use]
    pub fn finish(self) -> Vec<Output> {
        self.finish_with_conns().1
    }

    /// [`Logs::finish`], also giving the connections behind `conn.log` (the browser builds a
    /// display filter for each, see [`log::selector`]).
    #[must_use]
    pub fn finish_with_conns(mut self) -> (Vec<Conn>, Vec<Output>) {
        self.before = self.now;
        self.conn.end_all(self.now);
        self.ended(self.now);
        let mut logs = Vec::new();
        let mut files = Vec::new();
        for mut a in self.analyzers {
            logs.push(Output {
                spec: a.spec(),
                rows: a.finish(),
            });
            logs.extend(a.finish_others());
            files.extend(a.finish_files());
        }
        files.sort_by_key(|(ts, _)| *ts);
        logs.push(Output {
            spec: &analyzers::files::SPEC,
            rows: files.into_iter().map(|(_, row)| row).collect(),
        });
        let conns = self.conn.finish();
        let mut row = writer::Builder::default();
        let mut out = vec![Output {
            spec: &log::SPEC,
            rows: conns.iter().map(|c| log::row_in(&mut row, c)).collect(),
        }];
        out.extend(logs.into_iter().filter(|o| !o.rows.is_empty()));
        (conns, out)
    }
}

/// Completes the `service` of a connection: an analyzer that decides a service alone (`decided`
/// lists those services) replaces what oxishark's dissection found, and the first service that an
/// analyzer `found` fills a connection that has none.
fn service(decided: &[&'static str], c: &mut Conn, found: Option<&'static str>) {
    if c.service.is_some_and(|s| decided.contains(&s)) {
        c.service = None;
    }
    c.service = c.service.or(found);
}

impl Table {
    /// Adds one captured frame; frames without an IP packet are ignored.
    pub fn frame(&mut self, frame: &Frame<'_>) {
        let fields = dissect_as(frame, Compat::default());
        self.frame_fields(frame, &fields);
    }

    /// Adds one frame that the caller has already dissected (the browser dissects every frame
    /// once for its own tables).
    pub fn frame_fields(&mut self, frame: &Frame<'_>, fields: &Fields) {
        if let Some(p) = packet::extract(frame, fields).and_then(|p| self.defrag(p)) {
            self.add(&p);
        }
    }
}
