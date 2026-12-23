//! `files.log`: one row per file that another analyzer saw go over a connection (HTTP bodies and
//! their parts, FTP transfers).
//!
//! What makes a file, when it is over and what its columns mean follow Zeek 9.0.2's scripts
//! (`base/frameworks/files/main.zeek`, `base/protocols/http/{files,entities}.zeek`,
//! `base/protocols/ftp/files.zeek`) and, where they are silent (gaps, inactive files), its file
//! analysis (`src/file_analysis/{Manager,File,FileTimer}.cc`), read for the behaviour only.
use super::http::magic;
use super::text::{flag, string};
use crate::analyzer::Clock;
use crate::conn::Uid;
use crate::log::{interval, is_local, random_id, seconds};
use crate::writer::{LogSpec, Row, UNSET};
use std::net::IpAddr;

/// Zeek 9's default `files.log` columns.
pub(crate) static SPEC: LogSpec = LogSpec {
    path: "files",
    fields: &[
        ("ts", "time"),
        ("fuid", "string"),
        ("uid", "string"),
        ("id.orig_h", "addr"),
        ("id.orig_p", "port"),
        ("id.resp_h", "addr"),
        ("id.resp_p", "port"),
        ("source", "string"),
        ("depth", "count"),
        ("analyzers", "set[string]"),
        ("mime_type", "string"),
        ("filename", "string"),
        ("duration", "interval"),
        ("local_orig", "bool"),
        ("is_orig", "bool"),
        ("seen_bytes", "count"),
        ("total_bytes", "count"),
        ("missing_bytes", "count"),
        ("overflow_bytes", "count"),
        ("timedout", "bool"),
        ("parent_fuid", "string"),
        ("md5", "string"),
        ("sha1", "string"),
        ("sha256", "string"),
        ("extracted", "string"),
        ("extracted_cutoff", "bool"),
        ("extracted_size", "count"),
    ],
};

/// Zeek's `default_file_timeout_interval`: a file is given up after this long without data.
const TIMEOUT: u64 = 120 * 1_000_000_000;

/// A file going over a connection.
#[derive(Debug, Default, Clone)]
pub(super) struct Transfer {
    /// The time of its first and of its latest bytes (missing ones included).
    first: u64,
    last: u64,
    /// When Zeek next checks whether the file is still active.
    check: u64,
    seen: u64,
    missing: u64,
    /// Its latest bytes are missing.
    gap: bool,
    pub(super) total: Option<u64>,
    pub(super) timed_out: bool,
    /// The first bytes, until the type is judged.
    head: Vec<u8>,
    judged: bool,
    pub(super) mime: Option<&'static str>,
    pub(super) name: Option<Vec<u8>>,
}

impl Transfer {
    pub(super) fn new(now: u64) -> Self {
        Self {
            first: now,
            last: now,
            check: now.saturating_add(TIMEOUT),
            ..Self::default()
        }
    }

    /// Whether Zeek has given the file up by now: it checks every two minutes whether the file
    /// has been inactive for two minutes.
    pub(super) fn is_over(&mut self, clock: Clock) -> bool {
        while self.check <= clock.due {
            // The check ran at the first packet after it was due: this one, or an earlier one
            // whose time is not known (taken to have come at once).
            let ran = if clock.before < self.check {
                clock.now
            } else {
                self.check
            };
            if ran.saturating_sub(self.last) >= TIMEOUT {
                return true;
            }
            let next = ran.saturating_add(TIMEOUT);
            if next <= self.check {
                return false;
            }
            self.check = next;
        }
        false
    }

    /// The next bytes of the file. Gives the type if it was judged now, as [`Transfer::judge`].
    pub(super) fn data(&mut self, data: &[u8], now: u64) -> Option<&'static str> {
        self.last = now;
        self.gap = false;
        self.seen += data.len() as u64;
        if !self.judged {
            let room = magic::HEAD.saturating_sub(self.head.len());
            self.head
                .extend_from_slice(data.get(..room).unwrap_or(data));
            if self.head.len() >= magic::HEAD {
                return self.judge(false);
            }
        }
        None
    }

    /// `n` more bytes that nobody kept.
    pub(super) fn more(&mut self, n: u64) {
        self.seen += n;
    }

    /// `n` bytes of the file are missing. The type is judged by what came before.
    pub(super) fn gap(&mut self, n: u64, now: u64) -> Option<&'static str> {
        self.last = now;
        self.gap = true;
        self.missing += n;
        self.judge(true)
    }

    /// Whether the file was over with its latest bytes, by the length announced for it. Zeek does
    /// not check that at a gap.
    pub(super) fn complete(&self) -> bool {
        !self.gap && self.total.is_some_and(|n| self.seen + self.missing >= n)
    }

    /// The file is over: its type is judged if it was not yet (`whole`: the first bytes are all
    /// there is). Gives the type found by this call.
    pub(super) fn judge(&mut self, whole: bool) -> Option<&'static str> {
        if !self.judged {
            self.judged = true;
            let head = std::mem::take(&mut self.head);
            if !head.is_empty() {
                self.mime = magic::mime(&head, whole);
                return self.mime;
            }
        }
        None
    }
}

/// The connection a file went over, for its row.
#[derive(Debug, Clone, Copy)]
pub(super) struct Over {
    pub(super) uid: Uid,
    pub(super) orig: (IpAddr, u16),
    pub(super) resp: (IpAddr, u16),
    /// Zeek's name of the analyzer: `HTTP` or `FTP_DATA`.
    pub(super) source: &'static str,
}

impl Over {
    /// A file id: `F` and 17 characters, always the same for the same file of a connection. As in
    /// Zeek, it is made from the direction, the number of the transaction and the part of its body.
    pub(super) fn id(&self, is_orig: bool, transaction: u32, part: usize) -> Uid {
        random_id(
            b'F',
            format!("{} {is_orig} {transaction} {part}", self.uid).as_bytes(),
        )
    }

    /// The file's row, with its time.
    pub(super) fn row(&self, is_orig: bool, id: Uid, file: &Transfer) -> (u64, Row) {
        let unset = || UNSET.to_string();
        let sender = if is_orig { self.orig.0 } else { self.resp.0 };
        let cells = vec![
            seconds(file.first),
            id.to_string(),
            self.uid.to_string(),
            self.orig.0.to_string(),
            self.orig.1.to_string(),
            self.resp.0.to_string(),
            self.resp.1.to_string(),
            self.source.to_string(),
            "0".to_string(),
            "(empty)".to_string(),
            file.mime.map_or_else(unset, str::to_string),
            file.name
                .as_deref()
                .map_or_else(unset, |n| string(n, false)),
            interval(file.first, file.last),
            flag(is_local(sender)),
            flag(is_orig),
            file.seen.to_string(),
            file.total.map_or_else(unset, |t| t.to_string()),
            file.missing.to_string(),
            "0".to_string(),
            flag(file.timed_out),
            unset(),
            unset(),
            unset(),
            unset(),
            unset(),
            unset(),
            unset(),
        ];
        (file.first, cells.into())
    }
}
