//! A message body: its length after transfer and content decoding, and the types and names of
//! the files in it.
use super::super::files::Transfer;
use super::inflate::Inflate;
use super::magic;
use super::multipart::Parts;
use crate::analyzer::Clock;

/// How far back deflate data can refer.
const WINDOW: u64 = 32 * 1024;

/// Where decoded bytes go: counted, and followed as a file.
#[derive(Debug, Default)]
struct Sink {
    len: u64,
    clock: Clock,
    /// What `Content-Length` says of the file.
    total: Option<u64>,
    file: Option<Transfer>,
    /// Files given up because nothing came for too long (more bytes begin another one).
    given_up: Vec<Transfer>,
    /// The files of a `multipart/*` body, in place of `file`.
    parts: Option<Box<Parts>>,
    /// Observed with Zeek 9.0.2: a compressed `multipart/*` body has no files.
    no_files: bool,
}

impl Sink {
    /// The file being received, or a new one.
    fn file(&mut self) -> &mut Transfer {
        if let Some(mut old) = self.file.take() {
            old.timed_out = old.is_over(self.clock);
            // Bytes beyond the announced length are another file too.
            if old.timed_out || old.complete() {
                old.judge(true);
                self.given_up.push(old);
            } else {
                self.file = Some(old);
            }
        }
        let now = self.clock.now;
        // Only the first file is told its length.
        let total = self.total.filter(|_| self.given_up.is_empty());
        self.file.get_or_insert_with(|| {
            let mut file = Transfer::new(now);
            file.total = total;
            file
        })
    }

    /// Decoded bytes.
    fn write(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        self.len += data.len() as u64;
        if !self.no_files {
            let now = self.clock.now;
            self.file().data(data, now);
        }
    }

    /// `n` bytes that are missing.
    fn gap(&mut self, n: u64) {
        if !self.no_files {
            let now = self.clock.now;
            self.file().gap(n, now);
        }
    }

    /// `n` more bytes of a line too long to be kept.
    fn more(&mut self, n: u64) {
        if n > 0 {
            self.len += n;
            if !self.no_files {
                self.file().more(n);
            }
        }
    }
}

/// The content coding of the body (`Content-Encoding`).
#[derive(Debug)]
enum Coding {
    Identity,
    Compressed(Box<Inflate>),
}

/// What the end of a body reports.
#[derive(Debug, Default)]
pub(super) struct Files {
    /// Body length after decoding.
    pub(super) len: u64,
    /// The files in the body, each with the number of its part (`multipart/*` bodies have several).
    pub(super) list: Vec<(usize, Transfer)>,
}

/// A body being received.
#[derive(Debug)]
pub(super) struct Body {
    coding: Coding,
    sink: Sink,
    /// The file name from the message's `Content-Disposition`.
    name: Option<Vec<u8>>,
    /// Line counting for a body that runs to the end of the connection, if on.
    lines: Option<Lines>,
}

/// Observed with Zeek 9.0.2: a reply body without `Content-Length` or chunking (it ends with the
/// connection) is taken line by line, each line followed by CR LF, whatever ended it (CR LF, a
/// bare LF or a bare CR); a last line without a line break gets one at a FIN but is dropped at a
/// RST. Length and MIME type are those of the rewritten data.
#[derive(Debug, Default)]
struct Lines {
    /// The line being received (its first bytes; `len` counts all of them).
    line: Vec<u8>,
    len: u64,
    /// The previous byte was a CR (it ends a line, with the LF if one follows).
    cr: bool,
}

impl Lines {
    fn push(&mut self, data: &[u8], sink: &mut Sink) {
        for &c in data {
            if self.cr {
                self.cr = false;
                if c == b'\n' {
                    continue;
                }
            }
            match c {
                b'\r' => {
                    self.end(sink);
                    self.cr = true;
                }
                b'\n' => self.end(sink),
                _ => {
                    if self.line.len() < magic::HEAD {
                        self.line.push(c);
                    }
                    self.len += 1;
                }
            }
        }
    }

    /// The current line is complete.
    fn end(&mut self, sink: &mut Sink) {
        sink.write(&self.line);
        sink.more(self.len - self.line.len() as u64);
        sink.write(b"\r\n");
        self.line.clear();
        self.len = 0;
    }
}

impl Body {
    /// A body with the message's `Content-Encoding` and `Content-Type`, the file name in its headers
    /// and its announced length.
    pub(super) fn new(
        encoding: Option<&[u8]>,
        content_type: Option<&[u8]>,
        name: Option<Vec<u8>>,
        length: Option<u64>,
    ) -> Body {
        let boundary = content_type.and_then(boundary);
        let coding = encoding
            .and_then(token)
            .map(|(name, _)| name.to_ascii_lowercase());
        let coding = match coding.as_deref() {
            Some(b"gzip" | b"x-gzip" | b"deflate") => Coding::Compressed(Box::new(Inflate::new())),
            _ => Coding::Identity,
        };
        // The length of a compressed body is that of the compressed data.
        let plain = boundary.is_none() && matches!(coding, Coding::Identity);
        let (parts, no_files) = match (&coding, boundary) {
            (Coding::Identity, Some(b)) => (Some(Box::new(Parts::new(&b, length))), false),
            (_, b) => (None, b.is_some()),
        };
        Body {
            coding,
            sink: Sink {
                total: length.filter(|n| *n > 0 && plain),
                parts,
                no_files,
                ..Sink::default()
            },
            name,
            lines: None,
        }
    }

    /// The parts of a body that is taken by its own lines, whatever its framing says.
    pub(super) fn parts(&mut self) -> Option<&mut Parts> {
        self.sink.parts.as_deref_mut()
    }

    /// Measures the body line by line (see [`Lines`]); only for a body without content coding.
    pub(super) fn by_lines(&mut self) {
        if matches!(self.coding, Coding::Identity) {
            self.lines = Some(Lines::default());
        }
    }

    /// Adds body bytes (after transfer decoding) that came just now.
    pub(super) fn feed(&mut self, data: &[u8], clock: Clock) {
        if data.is_empty() {
            return;
        }
        let sink = &mut self.sink;
        sink.clock = clock;
        match &mut self.coding {
            Coding::Identity => match &mut self.lines {
                Some(lines) => lines.push(data, sink),
                None => sink.write(data),
            },
            Coding::Compressed(d) => d.push(data, |out| sink.write(out)),
        }
    }

    /// `n` bytes of the body were never captured: they count toward its length. As in Zeek a
    /// compressed body is decoded on, until the decoder finds it damaged. That happens at once
    /// (Zeek's zlib checks it, the decoder here does not) as long as less than its window has
    /// come out: what follows soon refers to bytes from before the start.
    pub(super) fn gap(&mut self, n: u64, clock: Clock) {
        let sink = &mut self.sink;
        sink.clock = clock;
        if let Coding::Compressed(d) = &mut self.coding {
            if sink.len < WINDOW {
                d.damaged();
            }
        }
        sink.len += n;
        sink.gap(n);
    }

    /// `n` missing bytes that end the reading of the body: Zeek only counts them for the file.
    pub(super) fn lost(&mut self, n: u64, clock: Clock) {
        let sink = &mut self.sink;
        sink.clock = clock;
        if let Some(parts) = &mut sink.parts {
            parts.lost(n, clock);
        } else if sink.len > 0 {
            sink.gap(n);
        }
    }

    /// Whether anything of the body, decoded, has come. The parts of a `multipart/*` body are read
    /// one by one: it never counts as begun.
    pub(super) fn begun(&mut self) -> bool {
        let sink = &mut self.sink;
        sink.parts.is_none() && sink.len > 0
    }

    /// The rest of the body is lost. A line begun is not counted (see [`Lines`]).
    pub(super) fn cut(&mut self) {
        self.lines = None;
    }

    /// The files of the body so far, each with the number of its part.
    pub(super) fn begun_files(&mut self) -> Vec<(usize, &Transfer)> {
        let name = &self.name;
        let sink = &mut self.sink;
        if let Some(parts) = &sink.parts {
            return parts.files();
        }
        if let Some(file) = &mut sink.file {
            file.name.clone_from(name);
        }
        for file in &mut sink.given_up {
            file.name.clone_from(name);
        }
        sink.given_up
            .iter()
            .chain(&sink.file)
            .map(|f| (0, f))
            .collect()
    }

    /// Ends the body (complete or cut short; `reset`: by a TCP reset).
    pub(super) fn finish(mut self, reset: bool, clock: Clock) -> Files {
        self.sink.clock = clock;
        if let Some(l) = self.lines.as_mut().filter(|l| !reset && l.len > 0) {
            l.end(&mut self.sink);
        }
        let complete = match &self.coding {
            Coding::Identity => true,
            Coding::Compressed(d) => d.whole(),
        };
        let mut sink = self.sink;
        let mut files = Files {
            len: sink.len,
            list: Vec::new(),
        };
        if let Some(parts) = sink.parts.take() {
            files.len = parts.total();
            files.list = parts.finish(clock);
            return files;
        }
        let whole = complete && sink.len <= magic::HEAD as u64;
        if let Some(file) = &mut sink.file {
            file.timed_out = file.is_over(clock);
            file.judge(whole);
        }
        for mut file in sink.given_up.into_iter().chain(sink.file) {
            file.name.clone_from(&self.name);
            files.list.push((0, file));
        }
        files
    }
}

/// Leading and trailing spaces and tabs removed.
pub(super) fn trim(b: &[u8]) -> &[u8] {
    let start = b.iter().take_while(|c| matches!(c, b' ' | b'\t')).count();
    let rest = b.get(start..).unwrap_or_default();
    let end = rest.len()
        - rest
            .iter()
            .rev()
            .take_while(|c| matches!(c, b' ' | b'\t'))
            .count();
    rest.get(..end).unwrap_or_default()
}

/// The value of `Content-Length`; one that is no number or too large counts as 0.
pub(super) fn length(value: &[u8]) -> u64 {
    let value = trim(value);
    let n = value.iter().take_while(|c| c.is_ascii_digit()).count();
    std::str::from_utf8(value.get(..n).unwrap_or_default())
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|n| i64::try_from(*n).is_ok())
        .unwrap_or(0)
}

/// The token, or the text in quotes, that a header value begins with, and what follows it; `None`
/// without either.
fn token(value: &[u8]) -> Option<(&[u8], &[u8])> {
    let value = value.trim_ascii_start();
    if let Some(quoted) = value.strip_prefix(b"\"") {
        let end = quoted.iter().position(|c| *c == b'"')?;
        return Some((quoted.get(..end)?, quoted.get(end + 1..)?));
    }
    let in_token = |c: &&u8| c.is_ascii_graphic() && !b"()<>@,;:\\\"/[]?=".contains(c);
    let len = value.iter().take_while(in_token).count();
    value.split_at_checked(len).filter(|_| len > 0)
}

/// The longest file name that is kept (a file system allows 255 bytes).
const MAX_NAME: usize = 1024;

/// The file name that a header gives, as Zeek's script `base/protocols/http/entities.zeek` takes it:
/// what follows the last `name=`.
pub(super) fn filename(field: &[u8], value: &[u8]) -> Option<Vec<u8>> {
    let disposition = field.eq_ignore_ascii_case(b"content-disposition");
    if !disposition && !field.eq_ignore_ascii_case(b"content-type") {
        return None;
    }
    let blanks = |b: &[u8]| b.iter().take_while(|c| matches!(c, b' ' | b'\t')).count();
    // The value of `name` where that word begins at `at`, and whether `*` stands before its `=`.
    let after = |at: usize| {
        let (word, rest) = value.get(at..)?.split_at_checked(4)?;
        if !word.eq_ignore_ascii_case(b"name") {
            return None;
        }
        let rest = rest.get(blanks(rest)..)?;
        let starred = rest.strip_prefix(b"*");
        Some((
            starred.unwrap_or(rest).strip_prefix(b"=")?,
            starred.is_some(),
        ))
    };
    let mut names = (0..value.len()).filter_map(|at| Some((at, after(at)?)));
    let counts = |&(at, (_, starred)): &(usize, (&[u8], bool))| {
        let file = |at: usize| value.get(at.checked_sub(4)?..at);
        if disposition {
            file(at).is_some_and(|w| w.eq_ignore_ascii_case(b"file"))
        } else {
            !starred
        }
    };
    let first = names.next()?;
    let mut last = first;
    let mut counted = counts(&first);
    for name in names {
        counted |= counts(&name);
        last = name;
    }
    if !counted {
        return None;
    }
    let name = trim(last.1.0);
    let name = match name.strip_prefix(b"\"") {
        Some(quoted) => quoted.split(|c| *c == b'"').next().unwrap_or_default(),
        None => name,
    };
    // Character set and language (RFC 5987) before two apostrophes.
    let plain = |c: &u8| {
        c.is_ascii_alphanumeric()
            || matches!(c, b'!' | b'#'..=b'&' | b'+'..=b'`' | b'{' | b'}' | b'~')
    };
    let mut words = name.split(|c| *c == b'\'');
    let charset = words
        .next()
        .is_some_and(|w| !w.is_empty() && w.iter().all(plain));
    let language = words.next().is_some_and(|w| w.iter().all(plain));
    let start = if charset && language && words.next().is_some() {
        name.iter().rposition(|c| *c == b'\'').map_or(0, |i| i + 1)
    } else {
        0
    };
    let mut name = super::unescape(name.get(start..).unwrap_or_default());
    name.truncate(MAX_NAME);
    Some(name)
}

/// The boundary of a `multipart/*` body. `None` when the header is malformed before it: as in Zeek
/// that body is then an ordinary one.
fn boundary(content_type: &[u8]) -> Option<Vec<u8>> {
    let (kind, rest) = content_type.trim_ascii_start().split_at_checked(10)?;
    if !kind.eq_ignore_ascii_case(b"multipart/") {
        return None;
    }
    let (_, mut rest) = token(rest)?;
    loop {
        rest = rest.trim_ascii_start().strip_prefix(b";")?;
        let Some((name, after)) = token(rest) else {
            continue;
        };
        rest = after;
        let Some(value) = rest.trim_ascii_start().strip_prefix(b"=") else {
            continue;
        };
        let value = value.trim_ascii_start();
        if !name.eq_ignore_ascii_case(b"boundary") {
            (_, rest) = token(value)?;
        } else if value.starts_with(b"\"") {
            return token(value).map(|(quoted, _)| quoted.to_vec());
        } else {
            // Observed with Zeek 9.0.2: up to a blank, a semicolon included.
            let end = value.iter().position(u8::is_ascii_whitespace);
            let value = value.get(..end.unwrap_or(value.len()))?;
            return (!value.is_empty()).then(|| value.to_vec());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    fn clock() -> Clock {
        Clock {
            now: 1,
            before: 1,
            due: 1,
        }
    }

    /// The types and names of the files.
    fn found(f: &Files) -> (Vec<&str>, Vec<String>) {
        let name = |n: &Vec<u8>| String::from_utf8_lossy(n).into_owned();
        (
            f.list.iter().filter_map(|(_, f)| f.mime).collect(),
            f.list
                .iter()
                .filter_map(|(_, f)| f.name.as_ref().map(name))
                .collect(),
        )
    }

    #[test]
    fn file_names() {
        let name = |field: &str, value: &str| {
            filename(field.as_bytes(), value.as_bytes())
                .map(|n| String::from_utf8_lossy(&n).into_owned())
        };
        let disposition = |v| name("Content-Disposition", v);
        assert_eq!(
            disposition("form-data; name=\"x\"; filename=\"a b.txt\"; size=3").as_deref(),
            Some("a b.txt")
        );
        assert_eq!(
            disposition("attachment; FileName = a.txt").as_deref(),
            Some("a.txt")
        );
        assert_eq!(
            disposition("attachment; filename*=UTF-8''%41%20b").as_deref(),
            Some("A b")
        );
        assert_eq!(disposition("form-data; name=x"), None);
        assert_eq!(
            name("content-type", "text/plain; name=t").as_deref(),
            Some("t")
        );
        assert_eq!(name("content-type", "text/plain; charset=x"), None);
        assert_eq!(name("x", "name=t"), None);
        for (value, want) in [
            ("name=utf-8'en'a'b", "b"),
            ("name=''a", "''a"),
            ("name=a(b'c'd", "a(b'c'd"),
        ] {
            assert_eq!(name("content-type", value).as_deref(), Some(want));
        }
        let long = format!("filename={}", "x".repeat(5000));
        assert_eq!(disposition(&long).map(|n| n.len()), Some(MAX_NAME));
    }

    #[test]
    fn boundaries() {
        for (rest, want) in [
            ("mixed; boundary=b", Some("b")),
            ("mixed ; a=\"x;y\"; Boundary = \"b c\"; d", Some("b c")),
            ("mixed; boundary=b(c;; d=e", Some("b(c;;")),
            ("mixed;; x; boundary=\"\"", Some("")),
            ("mixed; boundary=", None),
            ("mixed; boundary=\"b", None),
            ("mixed x; boundary=b", None),
            ("; boundary=b", None),
        ] {
            let got = boundary(format!("multipart/{rest}").as_bytes());
            assert_eq!(got.as_deref(), want.map(str::as_bytes), "{rest}");
        }
        assert_eq!(boundary(b"text/plain; boundary=b"), None);
    }

    #[test]
    fn a_compressed_multipart_body_has_only_a_length() {
        let mut z = GzEncoderHelper::new();
        z.push(b"--XX\r\n\r\nplain words here\r\n--XX--\r\n");
        let kind = Some(&b"multipart/form-data; boundary=XX"[..]);
        let mut b = Body::new(Some(b"gzip"), kind, None, None);
        b.feed(&z.done(), clock());
        let f = b.finish(false, clock());
        assert_eq!((f.len, f.list.len()), (34, 0));
    }

    #[test]
    fn parts_of_a_known_length() {
        let body = b"--XX\r\nContent-Length : 3\r\n\r\nabcdef\r\n--XX\r\nContent-Disposition: x;\r\n filename=n\r\nContent-Length: 0\r\n\r\nabc\r\n--XX--\r\n";
        let mut b = Body::new(None, Some(b"multipart/mixed; boundary=XX"), None, None);
        assert_eq!(b.parts().unwrap().push(body, clock()), b"\n");
        let f = b.finish(false, clock());
        let row = |(part, f): &(usize, Transfer)| (*part, f.total);
        let rows: Vec<_> = f.list.iter().map(row).collect();
        assert_eq!(rows, [(1, Some(3))]);
        assert_eq!(f.len, body.len() as u64);
    }

    #[test]
    fn a_hole_in_a_part_of_known_length() {
        let kind = Some(&b"multipart/mixed; boundary=XX"[..]);
        let mut b = Body::new(None, kind, None, None);
        let parts = b.parts().unwrap();
        // Before the content and beyond its end the reading does not go on.
        assert!(!parts.gap(1, clock()));
        parts.push(b"--XX\r\nContent-Length: 9\r\n\r\n", clock());
        assert!(!parts.gap(1, clock()));
        parts.push(b"abc", clock());
        assert!(!parts.gap(7, clock()));
        assert!(parts.gap(4, clock()));
        parts.push(b"hi\r\n--XX\r\n\r\nnext\r\n--XX--", clock());
        let f = b.finish(false, clock());
        let rows: Vec<_> = f.list.iter().map(|(n, f)| (*n, f.total)).collect();
        assert_eq!(rows, [(1, Some(9)), (2, None)]);
    }

    #[test]
    fn multipart_parts() {
        let body = b"--XX\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\nplain words here\r\n--XX\r\nContent-Disposition: form-data; name=\"g\"\r\n\r\n{\"a\": 1}\r\n--XX--\r\n";
        let mut b = Body::new(None, Some(b"multipart/form-data; boundary=XX"), None, None);
        assert!(b.parts().unwrap().push(body, clock()).is_empty());
        let f = b.finish(false, clock());
        assert_eq!(f.len, body.len() as u64);
        let want = (vec!["text/plain", "text/json"], vec!["a.txt".to_string()]);
        assert_eq!(found(&f), want);
    }

    #[test]
    fn bodies_to_the_end_of_the_connection_are_counted_by_lines() {
        let mut b = Body::new(None, None, None, None);
        b.by_lines();
        b.feed(b"ab\rcd\r", clock());
        b.feed(b"\nef\nlast", clock());
        assert_eq!(b.finish(false, clock()).len, 18);
        let mut b = Body::new(None, None, None, None);
        b.by_lines();
        b.feed(b"[1, 2, 3]", clock());
        let f = b.finish(false, clock());
        assert_eq!((f.len, found(&f).0), (11, vec!["text/ini"]));
        let mut b = Body::new(None, None, None, None);
        b.by_lines();
        b.feed(b"line one\nline two", clock());
        assert_eq!(b.finish(true, clock()).len, 10);
    }

    #[test]
    fn gzip_is_decoded() {
        let mut z = GzEncoderHelper::new();
        z.push(b"<html><body>hello</body></html>");
        let data = z.done();
        let mut b = Body::new(Some(b"gzip"), None, None, None);
        for piece in data.chunks(3) {
            b.feed(piece, clock());
        }
        let f = b.finish(false, clock());
        assert_eq!(f.len, 31);
        assert_eq!(found(&f).0, vec!["text/html"]);
    }

    struct GzEncoderHelper(flate2::write::GzEncoder<Vec<u8>>);
    impl GzEncoderHelper {
        fn new() -> Self {
            Self(flate2::write::GzEncoder::new(
                Vec::new(),
                flate2::Compression::default(),
            ))
        }
        fn push(&mut self, d: &[u8]) {
            self.0.write_all(d).unwrap();
        }
        fn done(self) -> Vec<u8> {
            self.0.finish().unwrap()
        }
    }
}
