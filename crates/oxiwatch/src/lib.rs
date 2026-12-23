//! `oxiwatch`: Zeek-style logs from pcap/pcapng captures, built on `oxishark-core`.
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
mod packet;
pub mod rules;
mod tcp;
pub mod writer;

pub use conn::{Conn, Proto, Seen, Table};
use oxishark_core::{Compat, Fields, Frame, dissect_as};

/// Every log of a capture: the connection table and the protocol analyzers.
pub struct Logs {
    /// The connection table behind `conn.log`.
    pub conn: Table,
    analyzers: Vec<Box<dyn analyzer::Analyzer>>,
}

impl Default for Logs {
    fn default() -> Self {
        Logs {
            conn: Table::default(),
            analyzers: analyzers::all(),
        }
    }
}

/// One finished log: its name (`conn`, `dns`, ...) and its rows.
pub struct Output {
    /// The log's columns and file name.
    pub spec: &'static writer::LogSpec,
    /// The rows, cells in the order of `spec.fields`.
    pub rows: Vec<Vec<String>>,
}

impl Logs {
    /// Every log, with TCP and UDP checksums checked as Zeek does without `-C` (see
    /// [`Table::checking_checksums`]).
    #[must_use]
    pub fn checking_checksums() -> Self {
        Logs {
            conn: Table::checking_checksums(),
            analyzers: analyzers::all(),
        }
    }

    /// Adds one captured frame.
    pub fn frame(&mut self, frame: &Frame<'_>) {
        let fields = dissect_as(frame, Compat::default());
        self.frame_fields(frame, &fields);
    }

    /// Adds one frame that the caller has already dissected.
    pub fn frame_fields(&mut self, frame: &Frame<'_>, fields: &Fields) {
        let Some(p) = packet::extract(frame, fields).and_then(|p| self.conn.defrag(p)) else {
            return;
        };
        let seen = self.conn.add(&p);
        let ctx = analyzer::Ctx {
            frame,
            fields,
            conn: &seen,
            packet: &p,
        };
        for a in &mut self.analyzers {
            a.packet(&ctx);
        }
    }

    /// The connections so far, as `conn.log` would list them now (the browser's Connections tab).
    #[must_use]
    pub fn conns(&self) -> Vec<Conn> {
        let mut conns = self.conn.snapshot();
        services(&self.analyzers, &mut conns);
        conns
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
        let mut conns = self.conn.finish();
        let mut out = Vec::new();
        let mut logs = Vec::new();
        for a in &mut self.analyzers {
            logs.push(Output {
                spec: a.spec(),
                rows: a.finish(),
            });
            logs.extend(a.finish_others());
        }
        services(&self.analyzers, &mut conns);
        out.push(Output {
            spec: &log::SPEC,
            rows: conns.iter().map(log::values).collect(),
        });
        out.extend(logs.into_iter().filter(|o| !o.rows.is_empty()));
        (conns, out)
    }
}

/// The `service` of each connection: an analyzer that decides a service alone replaces what
/// oxishark's dissection found, and analyzers fill the connections that have none.
fn services(analyzers: &[Box<dyn analyzer::Analyzer>], conns: &mut [Conn]) {
    for c in conns {
        if analyzers
            .iter()
            .any(|a| a.decides_service().is_some_and(|s| c.service == Some(s)))
        {
            c.service = None;
        }
        if c.service.is_none() {
            c.service = analyzers.iter().find_map(|a| a.service(&c.uid));
        }
    }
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
