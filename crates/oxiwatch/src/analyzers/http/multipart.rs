//! The parts of a `multipart/*` body, each a file of its own, followed line by line as they come.
//!
//! As in Zeek 9.0.2 (observed, and read in its `HTTP.cc`, `MIME.cc` and `ContentLine.cc`, for the
//! behaviour only), such a body is taken by lines, chunked or not. In the content of a part only
//! CR LF ends a line; elsewhere a bare CR or LF does too. The line break before a delimiter is not
//! content. The body ends with the line of the closing delimiter, or with the line that reaches
//! its announced length (every line counts two bytes for its end).
use super::super::files::Transfer;
use super::body::{filename, length, trim};
use super::magic;
use crate::analyzer::Clock;

/// The most bytes of one header of a part that are kept.
const MAX_HEADER: usize = 16 * 1024;

/// Whether the first part to begin is wanted, and that part's time and number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Watch {
    Off,
    On,
    Part(u64, usize),
}

/// Where the parser is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum At {
    /// Before the first delimiter.
    Before,
    /// In a part's headers.
    Headers,
    Content,
    /// After the closing delimiter.
    After,
}

#[derive(Debug)]
pub(super) struct Parts {
    /// `--` and the boundary: a line that begins with it ends a part.
    delimiter: Vec<u8>,
    at: At,
    /// The length of the lines so far, and the length announced for the body.
    total: u64,
    announced: Option<u64>,
    /// The line being received: its first bytes, and its length so far.
    line: Vec<u8>,
    len: u64,
    /// The previous byte was a CR.
    cr: bool,
    /// The previous line ended with a CR: an LF that comes next belongs to it.
    skip_lf: bool,
    /// The number of the part, the header line that may still go on in the next line, the file name
    /// in the headers and the part's length in them.
    number: usize,
    header: Vec<u8>,
    name: Option<Vec<u8>>,
    length: Option<u64>,
    /// The bytes still to come of a part of known length: they are not taken by lines.
    left: u64,
    /// The time and the number of the first part that began since [`Parts::watch`].
    watched: Watch,
    /// The file of the part, once content came.
    file: Option<Transfer>,
    /// A line of the content is complete: its line break is content too if another line follows.
    line_break: bool,
    done: Vec<(usize, Transfer)>,
}

impl Parts {
    pub(super) fn new(boundary: &[u8], announced: Option<u64>) -> Self {
        Self {
            delimiter: [b"--", boundary].concat(),
            announced,
            total: 0,
            at: At::Before,
            line: Vec::new(),
            len: 0,
            cr: false,
            skip_lf: false,
            number: 0,
            header: Vec::new(),
            name: None,
            length: None,
            left: 0,
            watched: Watch::Off,
            file: None,
            line_break: false,
            done: Vec::new(),
        }
    }

    /// The length of the lines so far.
    pub(super) fn total(&self) -> u64 {
        self.total
    }

    /// Whether the body has ended.
    pub(super) fn over(&self) -> bool {
        self.at == At::After
    }

    /// Whether the last line ended with a CR.
    pub(super) fn after_cr(&self) -> bool {
        self.skip_lf
    }

    /// Whether a line has begun and not ended.
    pub(super) fn in_line(&self) -> bool {
        self.len > 0
    }

    /// The next bytes of the body. Gives those behind its end.
    pub(super) fn push<'a>(&mut self, mut data: &'a [u8], clock: Clock) -> &'a [u8] {
        if self.left > 0 && !data.is_empty() {
            // As in Zeek, a late LF of the line that ended the headers is content here.
            self.skip_lf = false;
        }
        while !data.is_empty() && self.at != At::After {
            if std::mem::take(&mut self.skip_lf) {
                if let Some(rest) = data.strip_prefix(b"\n") {
                    data = rest;
                    continue;
                }
            }
            if self.left > 0 {
                let n = usize::try_from(self.left).unwrap_or(usize::MAX);
                let (piece, rest) = data.split_at_checked(n).unwrap_or((data, &[]));
                self.piece(piece, clock);
                data = rest;
                continue;
            }
            let content = self.at == At::Content;
            let end = data
                .iter()
                .position(|c| *c == b'\n' || (!content && *c == b'\r'));
            let Some((line, rest)) = end.and_then(|i| data.split_at_checked(i)) else {
                self.keep(data);
                return &[];
            };
            self.keep(line);
            self.skip_lf = rest.first() == Some(&b'\r');
            data = rest.get(1..).unwrap_or_default();
            if content && !self.cr {
                self.keep(b"\n");
                continue;
            }
            if content {
                self.len -= 1;
                self.line
                    .truncate(usize::try_from(self.len).unwrap_or(usize::MAX));
            }
            self.end_line(clock);
        }
        data
    }

    /// More bytes of the line being received.
    fn keep(&mut self, data: &[u8]) {
        let Some(last) = data.last() else {
            return;
        };
        self.cr = *last == b'\r';
        self.len += data.len() as u64;
        // Enough to tell a delimiter and to judge the type of a file.
        let most = magic::HEAD.max(self.delimiter.len() + 2);
        let room = most.saturating_sub(self.line.len());
        self.line
            .extend_from_slice(data.get(..room).unwrap_or(data));
    }

    /// The line being received is complete.
    fn end_line(&mut self, clock: Clock) {
        let line = std::mem::take(&mut self.line);
        let len = std::mem::take(&mut self.len);
        self.cr = false;
        self.total += len + 2;
        if !self.boundary(&line, clock) {
            match self.at {
                At::Before | At::After => {}
                At::Headers => self.header_line(&line, clock),
                At::Content => self.content(&line, len, clock),
            }
        }
        // The next line needs the space again.
        self.line = line;
        self.line.clear();
        self.check_length(clock);
    }

    /// Whether `line` is a delimiter, which ends a part and may begin another one.
    fn boundary(&mut self, line: &[u8], clock: Clock) -> bool {
        let Some(rest) = line.strip_prefix(self.delimiter.as_slice()) else {
            return false;
        };
        self.end_part(clock);
        if rest.starts_with(b"--") {
            self.at = At::After;
        } else {
            self.at = At::Headers;
            self.number += 1;
            if self.watched == Watch::On {
                self.watched = Watch::Part(clock.now, self.number);
            }
        }
        true
    }

    /// The body ends when its announced length is reached.
    fn check_length(&mut self, clock: Clock) {
        if self.announced.is_some_and(|n| n > 0 && self.total >= n) {
            self.end_part(clock);
            self.at = At::After;
        }
    }

    /// Bytes of a part of known length.
    fn piece(&mut self, data: &[u8], clock: Clock) {
        let len = data.len() as u64;
        self.total += len;
        self.left -= len;
        if self.boundary(data, clock) {
            self.left = 0;
        } else {
            self.file(clock).data(data, clock.now);
            self.end_of_piece(clock);
        }
        self.check_length(clock);
    }

    /// A part of known length may be complete.
    fn end_of_piece(&mut self, clock: Clock) {
        if self.left == 0 {
            self.end_file(clock);
            self.at = At::Before;
        }
    }

    /// `n` missing bytes. Whether the reading goes on behind them: inside a part of known length
    /// that has begun, as in Zeek, which counts them for the part and not for the body.
    pub(super) fn gap(&mut self, n: u64, clock: Clock) -> bool {
        if self.left < n || self.length.is_none_or(|all| all == self.left) {
            return false;
        }
        self.file(clock).gap(n, clock.now);
        self.left -= n;
        self.end_of_piece(clock);
        true
    }

    /// A line of a part's headers.
    fn header_line(&mut self, line: &[u8], clock: Clock) {
        if matches!(line.first(), Some(b' ' | b'\t')) && !self.header.is_empty() {
            if self.header.len() < MAX_HEADER {
                self.header.extend_from_slice(line);
            }
            return;
        }
        let header = std::mem::replace(&mut self.header, line.to_vec());
        if let Some(colon) = header.iter().position(|c| *c == b':') {
            let (field, value) = header.split_at_checked(colon).unwrap_or_default();
            let (field, value) = (trim(field), value.get(1..).unwrap_or_default());
            if field.eq_ignore_ascii_case(b"content-length") {
                self.length = Some(length(value));
            } else if let Some(name) = filename(field, value) {
                self.name = Some(name);
            }
        }
        if line.is_empty() {
            self.at = At::Content;
            if let Some(n) = self.length {
                self.left = n;
                if n == 0 {
                    self.end_part(clock);
                    self.at = At::Before;
                }
            }
        }
    }

    /// A line of a part's content (`len` bytes, the first ones in `line`).
    fn content(&mut self, line: &[u8], len: u64, clock: Clock) {
        let line_break = std::mem::replace(&mut self.line_break, true);
        if len == 0 && !line_break {
            return;
        }
        let file = self.file(clock);
        if line_break {
            file.data(b"\r\n", clock.now);
        }
        file.data(line, clock.now);
        file.more(len - line.len() as u64);
    }

    /// The file being received, or a new one.
    fn file(&mut self, clock: Clock) -> &mut Transfer {
        let mut total = self.length;
        if self.file.as_mut().is_some_and(|f| f.is_over(clock)) {
            self.end_file(clock);
            // Only the first file is told its length.
            total = None;
        }
        let name = &self.name;
        self.file.get_or_insert_with(|| {
            let mut file = Transfer::new(clock.now);
            file.name.clone_from(name);
            file.total = total;
            file
        })
    }

    /// From now on, notes when a part begins.
    pub(super) fn watch(&mut self) {
        self.watched = Watch::On;
    }

    /// The time and number of the first part since [`Parts::watch`].
    pub(super) fn first_watched(&self) -> Option<(u64, usize)> {
        match self.watched {
            Watch::Part(at, number) => Some((at, number)),
            _ => None,
        }
    }

    /// The part is over.
    fn end_part(&mut self, clock: Clock) {
        self.end_file(clock);
        self.name = None;
        self.header.clear();
        self.length = None;
        self.line_break = false;
    }

    fn end_file(&mut self, clock: Clock) {
        if let Some(mut file) = self.file.take() {
            file.timed_out = file.is_over(clock);
            file.judge(true);
            self.done.push((self.number, file));
        }
    }

    /// `n` missing bytes, which end the reading of the body.
    pub(super) fn lost(&mut self, n: u64, clock: Clock) {
        if self.file.as_mut().is_some_and(|f| f.is_over(clock)) {
            self.end_file(clock);
        }
        if let Some(file) = &mut self.file {
            file.gap(n, clock.now);
        }
        self.at = At::After;
        self.line.clear();
        self.len = 0;
    }

    /// The files so far, each with the number of its part.
    pub(super) fn files(&self) -> Vec<(usize, &Transfer)> {
        let open = self.file.iter().map(|f| (self.number, f));
        self.done.iter().map(|(n, f)| (*n, f)).chain(open).collect()
    }

    /// The files of the body, which is over. A line that has not ended does not count.
    pub(super) fn finish(mut self, clock: Clock) -> Vec<(usize, Transfer)> {
        self.end_file(clock);
        self.done
    }
}
