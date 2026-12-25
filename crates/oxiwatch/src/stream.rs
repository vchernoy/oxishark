//! The logs of a capture that has not ended yet: each row is given away once it is finished,
//! instead of all of them sorted at the end.
//!
//! Every row of every log passes [`Stream::finished`], in the order in which the rows were finished.
//! What works on rows while packets arrive belongs there.
use crate::analyzer::Analyzer;
use crate::rules::micros;
use crate::writer::{LogSpec, Row, ascii_cell};
use crate::{Logs, Output, Table, analyzers, log, writer};
use oxishark_core::Frame;

/// A row that will not change any more.
#[derive(Debug, Clone)]
pub struct Finished {
    /// Its log.
    pub spec: &'static LogSpec,
    /// Its cells.
    pub row: Row,
    /// The order among rows of one log and time in a file ([`in_file_order`]): the number of the
    /// connection that ended with it, or the place of the analyzer for `files.log`.
    order: u64,
}

impl Finished {
    /// A row that comes from no packet, such as an alert.
    #[must_use]
    pub fn new(spec: &'static LogSpec, row: Row) -> Self {
        Self {
            spec,
            row,
            order: 0,
        }
    }

    fn time(&self) -> Option<i64> {
        micros(&ascii_cell("time", self.row.get(0)?))
    }
}

/// The logs of a capture that is being read, row by row. The rows are those of [`Logs::finish`].
/// What they are and the order in which they come depend on the packets alone, except after
/// [`Stream::idle`]. The memory follows the open connections.
pub struct Stream(Logs);

impl Stream {
    /// `checksums`: as [`Logs::checking_checksums`].
    #[must_use]
    pub fn new(checksums: bool) -> Self {
        let mut table = if checksums {
            Table::checking_checksums()
        } else {
            Table::default()
        };
        table.give_rows_away();
        Self(Logs {
            finished: Some(Vec::new()),
            ..Logs::with(table)
        })
    }

    /// Adds one captured frame.
    pub fn frame(&mut self, frame: &Frame<'_>) {
        self.0.frame(frame);
    }

    /// The latest time of a packet, in nanoseconds since the Unix epoch, 0 before the first one.
    #[must_use]
    pub fn now(&self) -> u64 {
        self.0.now
    }

    /// Nothing has arrived for a while, and packets from before `now` will not come any more:
    /// finishes the rows that the next packet would finish first. Only for a live capture: a pause
    /// says nothing about the times in a file. `timed_out` in `files.log` may differ from the same
    /// packets read from a file, as those do not tell how long it was quiet after the last one.
    pub fn idle(&mut self, now: u64) {
        if now > self.0.now {
            self.0.before = self.0.now;
            self.0.conn.idle(now);
            self.0.ended(now);
        }
    }

    /// The capture is over: finishes all other rows.
    pub fn end(&mut self) {
        let logs = &mut self.0;
        logs.before = logs.now;
        logs.conn.end_all(logs.now);
        logs.ended(logs.now);
        logs.collect_with(0, |a| a.finish());
    }

    /// Takes the rows finished since the last call, in the order in which they were finished.
    pub fn finished(&mut self) -> std::vec::Drain<'_, Finished> {
        self.0.finished.get_or_insert_default().drain(..)
    }

    /// Whether [`Stream::finished`] has rows.
    #[must_use]
    pub fn has_finished(&self) -> bool {
        self.0.finished.as_ref().is_some_and(|f| !f.is_empty())
    }
}

impl Logs {
    /// Collects the rows that are finished, after a packet (`ended` is 0) or the end of a connection.
    pub(crate) fn collect(&mut self, ended: u64) {
        self.collect_with(ended, |a| a.finished());
    }

    fn collect_with(&mut self, ended: u64, take: impl Fn(&mut dyn Analyzer) -> Vec<Row>) {
        let Some(out) = &mut self.finished else {
            return;
        };
        let mut add = |spec, order, rows: Vec<Row>| {
            out.extend(rows.into_iter().map(|row| Finished { spec, row, order }));
        };
        if let Some(conn) = self.conn.take(ended) {
            let row = log::row_in(&mut writer::Builder::default(), &conn);
            add(&log::SPEC, ended, vec![row]);
        }
        for (place, a) in (0..).zip(&mut self.analyzers) {
            add(a.spec(), ended, take(a.as_mut()));
            for Output { spec, rows } in a.finish_others() {
                add(spec, 0, rows);
            }
            let files = a.finish_files().into_iter().map(|(_, row)| row);
            add(&analyzers::files::SPEC, place, files.collect());
        }
    }
}

/// Puts the rows of one log in the order that they have in the log of a capture that was read to its
/// end ([`Logs::finish`]).
pub fn in_file_order(rows: &mut [Finished]) {
    // Sorting keeps the order in which rows of one time came.
    match rows.first().map(|r| r.spec.path) {
        None => {}
        Some("dns" | "ssh") => {
            rows.sort_by(|a, b| (a.time(), &a.row).cmp(&(b.time(), &b.row)));
        }
        Some("conn" | "http" | "ssl" | "files") => {
            rows.sort_by_cached_key(|r| (r.time(), r.order));
        }
        _ => rows.sort_by_cached_key(Finished::time),
    }
}
