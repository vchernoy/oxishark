//! The parts of a `multipart/*` body, each a file of its own, followed line by line as they come.
//!
//! As in Zeek 9.0.2 (observed, and read in its `HTTP.cc`, `MIME.cc` and `ContentLine.cc`, for the
//! behaviour only), such a body is taken by lines, chunked or not. In the content of a part only
//! CR LF ends a line; elsewhere a bare CR or LF does too. The line break before a delimiter is not
//! content. The body ends with the line of the closing delimiter, or with the line that reaches
//! its announced length (every line counts two bytes for its end).
use super::super::files::Transfer;
use super::body::filename;
use super::magic;
use crate::analyzer::Clock;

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
    delimiter: Option<Vec<u8>>,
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
    /// The number of the part and its file name.
    number: usize,
    name: Option<Vec<u8>>,
    /// The file of the part, once content came.
    file: Option<Transfer>,
    /// A line of the content is complete: its line break is content too if another line follows.
    line_break: bool,
    done: Vec<(usize, Transfer)>,
}

impl Parts {
    pub(super) fn new(boundary: Option<&[u8]>, announced: Option<u64>) -> Self {
        Self::by(boundary.map(|b| [b"--", b].concat()), announced)
    }

    /// A parser for the same body from its start.
    pub(super) fn again(&self) -> Self {
        Self::by(self.delimiter.clone(), self.announced)
    }

    fn by(delimiter: Option<Vec<u8>>, announced: Option<u64>) -> Self {
        Self {
            delimiter,
            announced,
            total: 0,
            at: At::Before,
            line: Vec::new(),
            len: 0,
            cr: false,
            skip_lf: false,
            number: 0,
            name: None,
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
        while !data.is_empty() && self.at != At::After {
            if std::mem::take(&mut self.skip_lf) {
                if let Some(rest) = data.strip_prefix(b"\n") {
                    data = rest;
                    continue;
                }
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
        let delimiter = self.delimiter.as_ref().map_or(0, Vec::len);
        let most = magic::HEAD.max(delimiter + 2);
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
        let delimiter = self.delimiter.as_deref();
        if let Some(rest) = delimiter.and_then(|d| line.strip_prefix(d)) {
            self.end_part(clock);
            self.at = if rest.starts_with(b"--") {
                At::After
            } else {
                self.number += 1;
                At::Headers
            };
        } else {
            match self.at {
                At::Before | At::After => {}
                At::Headers => self.header(&line),
                At::Content => self.content(&line, len, clock),
            }
            // The next line needs the space again.
            self.line = line;
            self.line.clear();
        }
        if self.announced.is_some_and(|n| n > 0 && self.total >= n) {
            self.end_part(clock);
            self.at = At::After;
        }
    }

    fn header(&mut self, line: &[u8]) {
        if line.is_empty() {
            self.at = At::Content;
        } else if let Some(colon) = line.iter().position(|c| *c == b':') {
            let (field, value) = line.split_at_checked(colon).unwrap_or_default();
            if let Some(name) = filename(field, value.get(1..).unwrap_or_default()) {
                self.name = Some(name);
            }
        }
    }

    /// A line of a part's content (`len` bytes, the first ones in `line`).
    fn content(&mut self, line: &[u8], len: u64, clock: Clock) {
        let line_break = std::mem::replace(&mut self.line_break, true);
        if len == 0 && !line_break {
            return;
        }
        if self.file.as_mut().is_some_and(|f| f.is_over(clock)) {
            self.end_file(clock);
        }
        let name = &self.name;
        let file = self.file.get_or_insert_with(|| {
            let mut file = Transfer::new(clock.now);
            file.name.clone_from(name);
            file
        });
        if line_break {
            file.data(b"\r\n", clock.now);
        }
        file.data(line, clock.now);
        file.more(len - line.len() as u64);
    }

    /// The part is over.
    fn end_part(&mut self, clock: Clock) {
        self.end_file(clock);
        self.name = None;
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
