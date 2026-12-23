//! A message body: its length after transfer and content decoding, and the types and names of
//! the files in it.
use super::super::files::Transfer;
use super::magic;
use super::multipart::Parts;
use crate::analyzer::Clock;
use flate2::write::{DeflateDecoder, GzDecoder, ZlibDecoder};
use std::io::{self, Write};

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
}

impl Sink {
    /// The file being received, or a new one.
    fn file(&mut self) -> &mut Transfer {
        if let Some(mut old) = self.file.take() {
            if old.is_over(self.clock) {
                old.timed_out = true;
                old.judge(true);
                self.given_up.push(old);
            } else {
                self.file = Some(old);
            }
        }
        let now = self.clock.now;
        self.file.get_or_insert_with(|| Transfer::new(now))
    }

    /// `n` bytes that are missing.
    fn gap(&mut self, n: u64) {
        let now = self.clock.now;
        self.file().gap(n, now);
    }

    /// `n` more bytes of a line too long to be kept.
    fn more(&mut self, n: u64) {
        if n > 0 {
            self.len += n;
            self.file().more(n);
        }
    }

    /// An empty sink for the same body.
    fn again(&self) -> Self {
        Self {
            clock: self.clock,
            total: self.total,
            parts: self.parts.as_ref().map(|p| Box::new(p.again())),
            ..Self::default()
        }
    }
}

impl Write for Sink {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        self.len += data.len() as u64;
        if let Some(parts) = &mut self.parts {
            let _ = parts.push(data, self.clock);
        } else {
            let now = self.clock.now;
            self.file().data(data, now);
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The content coding of the body (`Content-Encoding`).
enum Decoder {
    Identity(Sink),
    Gzip(Box<GzDecoder<Sink>>),
    /// `deflate`: a zlib stream, or a raw deflate stream when the first bytes are no zlib
    /// header.
    Zlib(Box<ZlibDecoder<Sink>>),
    Deflate(Box<DeflateDecoder<Sink>>),
    /// The decoder failed; what it gave before stays counted.
    Failed(Sink),
}

impl std::fmt::Debug for Decoder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Decoder")
    }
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
    decoder: Decoder,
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
        let _ = sink.write_all(&self.line);
        sink.more(self.len - self.line.len() as u64);
        let _ = sink.write_all(b"\r\n");
        self.line.clear();
        self.len = 0;
    }
}

impl Decoder {
    fn sink(&mut self) -> &mut Sink {
        match self {
            Decoder::Identity(s) | Decoder::Failed(s) => s,
            Decoder::Gzip(d) => d.get_mut(),
            Decoder::Zlib(d) => d.get_mut(),
            Decoder::Deflate(d) => d.get_mut(),
        }
    }

    /// Has what is decoded so far written to the sink. An error shows up at the next bytes too.
    fn flush(&mut self) {
        let _ = match self {
            Decoder::Identity(_) | Decoder::Failed(_) => Ok(()),
            Decoder::Gzip(d) => d.flush(),
            Decoder::Zlib(d) => d.flush(),
            Decoder::Deflate(d) => d.flush(),
        };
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
        let parts = content_type
            .filter(|v| multipart(v))
            .map(|v| Box::new(Parts::new(param(v, b"boundary").as_deref(), length)));
        let mut sink = Sink {
            total: length.filter(|n| *n > 0 && parts.is_none()),
            parts,
            ..Sink::default()
        };
        let coding = encoding.map(|e| trim(e).to_ascii_lowercase());
        if matches!(coding.as_deref(), Some(b"gzip" | b"x-gzip" | b"deflate")) {
            // The length is that of the compressed data.
            sink.total = None;
        }
        let decoder = match coding.as_deref() {
            Some(b"gzip" | b"x-gzip") => Decoder::Gzip(Box::new(GzDecoder::new(sink))),
            Some(b"deflate") => Decoder::Zlib(Box::new(ZlibDecoder::new(sink))),
            _ => Decoder::Identity(sink),
        };
        Body {
            decoder,
            name,
            lines: None,
        }
    }

    /// The parts of a body that is taken by its own lines, whatever its framing says.
    pub(super) fn parts(&mut self) -> Option<&mut Parts> {
        match &mut self.decoder {
            Decoder::Identity(sink) => sink.parts.as_deref_mut(),
            _ => None,
        }
    }

    /// Measures the body line by line (see [`Lines`]); only for a body without content coding.
    pub(super) fn by_lines(&mut self) {
        if matches!(self.decoder, Decoder::Identity(_)) {
            self.lines = Some(Lines::default());
        }
    }

    /// Adds body bytes (after transfer decoding) that came just now.
    pub(super) fn feed(&mut self, data: &[u8], clock: Clock) {
        if data.is_empty() {
            return;
        }
        self.decoder.sink().clock = clock;
        if let (Some(l), Decoder::Identity(sink)) = (&mut self.lines, &mut self.decoder) {
            l.push(data, sink);
            return;
        }
        let decoder = std::mem::replace(&mut self.decoder, Decoder::Failed(Sink::default()));
        self.decoder = match decoder {
            Decoder::Identity(mut s) => {
                let _ = s.write_all(data);
                Decoder::Identity(s)
            }
            Decoder::Gzip(mut d) => match d.write_all(data) {
                Ok(()) => Decoder::Gzip(d),
                Err(_) => Decoder::Failed(rest(d.flush(), d.get_mut())),
            },
            Decoder::Zlib(mut d) => {
                let fresh = d.total_in() == 0 && d.get_ref().len == 0;
                match d.write_all(data) {
                    Ok(()) => Decoder::Zlib(d),
                    // Not a zlib stream: try raw deflate from the start.
                    Err(_) if fresh => {
                        let mut raw = Box::new(DeflateDecoder::new(d.get_ref().again()));
                        match raw.write_all(data) {
                            Ok(()) => Decoder::Deflate(raw),
                            Err(_) => Decoder::Failed(rest(raw.flush(), raw.get_mut())),
                        }
                    }
                    Err(_) => Decoder::Failed(rest(d.flush(), d.get_mut())),
                }
            }
            Decoder::Deflate(mut d) => match d.write_all(data) {
                Ok(()) => Decoder::Deflate(d),
                Err(_) => Decoder::Failed(rest(d.flush(), d.get_mut())),
            },
            Decoder::Failed(s) => Decoder::Failed(s),
        };
        // What came out belongs to this packet's time.
        self.decoder.flush();
    }

    /// `n` bytes of the body were never captured: they count toward its length. As in Zeek a
    /// compressed body is decoded on, until the decoder finds it damaged. That happens at once
    /// (Zeek's zlib checks it, the decoder here does not) as long as less than its window has
    /// come out: what follows soon refers to bytes from before the start.
    pub(super) fn gap(&mut self, n: u64, clock: Clock) {
        self.decoder.sink().clock = clock;
        let decoder = std::mem::replace(&mut self.decoder, Decoder::Failed(Sink::default()));
        self.decoder = match decoder {
            Decoder::Gzip(mut d) if d.get_ref().len < WINDOW => {
                Decoder::Failed(rest(d.flush(), d.get_mut()))
            }
            Decoder::Zlib(mut d) if d.get_ref().len < WINDOW => {
                Decoder::Failed(rest(d.flush(), d.get_mut()))
            }
            Decoder::Deflate(mut d) if d.get_ref().len < WINDOW => {
                Decoder::Failed(rest(d.flush(), d.get_mut()))
            }
            d => d,
        };
        let sink = self.decoder.sink();
        sink.len += n;
        sink.gap(n);
    }

    /// `n` missing bytes that end the reading of the body: Zeek only counts them for the file.
    pub(super) fn lost(&mut self, n: u64, clock: Clock) {
        let sink = self.decoder.sink();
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
        let sink = self.decoder.sink();
        sink.parts.is_none() && sink.len > 0
    }

    /// The rest of the body is lost. A line begun is not counted (see [`Lines`]).
    pub(super) fn cut(&mut self) {
        self.lines = None;
    }

    /// The files of the body so far, each with the number of its part.
    pub(super) fn begun_files(&mut self) -> Vec<(usize, &Transfer)> {
        let name = &self.name;
        let sink = self.decoder.sink();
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
        self.decoder.sink().clock = clock;
        if let (Some(l), Decoder::Identity(sink)) = (&mut self.lines, &mut self.decoder) {
            if !reset && l.len > 0 {
                l.end(sink);
            }
        }
        let by_lines = self.parts().is_some();
        let (mut sink, complete) = match self.decoder {
            Decoder::Identity(s) => (s, true),
            Decoder::Gzip(mut d) => (rest(d.try_finish(), d.get_mut()), true),
            Decoder::Zlib(mut d) => (rest(d.try_finish(), d.get_mut()), true),
            Decoder::Deflate(mut d) => (rest(d.try_finish(), d.get_mut()), true),
            Decoder::Failed(s) => (s, false),
        };
        let mut files = Files {
            len: sink.len,
            list: Vec::new(),
        };
        if let Some(parts) = sink.parts.take() {
            if by_lines {
                files.len = parts.total();
            }
            files.list = parts.finish(clock);
            return files;
        }
        let whole = complete && sink.len <= magic::HEAD as u64;
        if let Some(file) = &mut sink.file {
            file.timed_out = file.is_over(clock);
            file.judge(whole);
        }
        // Only the first file is told its length.
        if let Some(first) = sink.given_up.first_mut().or(sink.file.as_mut()) {
            first.total = sink.total;
        }
        for mut file in sink.given_up.into_iter().chain(sink.file) {
            file.name.clone_from(&self.name);
            files.list.push((0, file));
        }
        files
    }
}

/// What a decoder has given so far. An error means that the data is damaged or cut short: what
/// came out before it still counts.
fn rest(_flushed: std::io::Result<()>, sink: &mut Sink) -> Sink {
    std::mem::take(sink)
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

/// The value of parameter `name` in a header value such as `form-data; name="f"; filename=a`.
fn param(value: &[u8], name: &[u8]) -> Option<Vec<u8>> {
    for piece in value.split(|c| *c == b';').skip(1) {
        let piece = trim(piece);
        let Some(eq) = piece.iter().position(|c| *c == b'=') else {
            continue;
        };
        let (key, val) = (trim(piece.get(..eq)?), trim(piece.get(eq + 1..)?));
        if !key.eq_ignore_ascii_case(name) {
            continue;
        }
        let val = match val.strip_prefix(b"\"") {
            Some(q) => q.split(|c| *c == b'"').next().unwrap_or_default(),
            None => val,
        };
        return Some(val.to_vec());
    }
    None
}

/// The file name that a header gives, as Zeek's script `base/protocols/http/entities.zeek` takes it:
/// what follows the last `name=`.
pub(super) fn filename(field: &[u8], value: &[u8]) -> Option<Vec<u8>> {
    let word: &[u8] = if field.eq_ignore_ascii_case(b"content-disposition") {
        b"filename"
    } else if field.eq_ignore_ascii_case(b"content-type") {
        b"name"
    } else {
        return None;
    };
    let blanks = |b: &[u8]| b.iter().take_while(|c| matches!(c, b' ' | b'\t')).count();
    // The value of `word` that begins at `at`, if one does.
    let after = |word: &[u8], star: bool, at: usize| {
        let rest = value.get(at..)?;
        let (head, rest) = rest.split_at_checked(word.len())?;
        let rest = rest.get(blanks(rest)..)?;
        let rest = match rest.strip_prefix(b"*") {
            Some(rest) if star => rest,
            _ => rest,
        };
        head.eq_ignore_ascii_case(word)
            .then(|| rest.strip_prefix(b"="))?
    };
    let disposition = word.len() > 4;
    (0..value.len()).find(|&at| after(word, disposition, at).is_some())?;
    let name = (0..value.len())
        .rev()
        .find_map(|at| after(b"name", true, at))?;
    let name = trim(name);
    let name = match name.strip_prefix(b"\"") {
        Some(quoted) => quoted.split(|c| *c == b'"').next().unwrap_or_default(),
        None => name,
    };
    // Character set and language (RFC 5987).
    let mut quotes = name.iter().enumerate().filter(|(_, c)| **c == b'\'');
    let start = match (quotes.next(), quotes.next_back()) {
        (Some((first, _)), Some((last, _))) if first > 0 => last + 1,
        _ => 0,
    };
    Some(super::unescape(name.get(start..).unwrap_or_default()))
}

/// Whether a `Content-Type` is `multipart/*`.
fn multipart(content_type: &[u8]) -> bool {
    trim(content_type)
        .get(..10)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"multipart/"))
}

#[cfg(test)]
mod tests {
    use super::*;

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
    }

    #[test]
    fn multipart_parts() {
        let body = b"--XX\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\nplain words here\r\n--XX\r\nContent-Disposition: form-data; name=\"g\"\r\n\r\n{\"a\": 1}\r\n--XX--\r\n";
        let mut b = Body::new(None, Some(b"multipart/form-data; boundary=XX"), None, None);
        b.feed(body, clock());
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
