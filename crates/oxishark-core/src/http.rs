//! `HTTP/1.x` messages inside one TCP segment (no stream reassembly, like tshark with
//! `tcp.desegment_tcp_streams` off): request line, status code, `Host` and `Content-Length`.

use crate::dissect::{Compat, Fields};
use std::borrow::Cow;

mod chunked;
mod media;
mod msgs;
mod note;
mod open_line;
mod ports;
mod state;
pub(crate) use chunked::{
    Chunks, Walk, WalkFrom, chunk_checkpoint, chunk_data_end, chunked_end, dechunk,
    first_chunk_is_empty,
};
use chunked::{chunk_walk, size_line};
use media::{Media, PNG, body_throws, is_picture, media_name};
#[cfg(test)]
use media::{TAKEN, gif_throws, listed, png_throws};
use msgs::name_kind;
pub(crate) use msgs::{Msg, Target, msgs_size};
use note::note_body;
pub(crate) use open_line::OpenLine;
#[cfg(test)]
use ports::heuristic;
pub(crate) use ports::{
    Hart, Owner, by_heuristic, claimed, hart_reached, owns, segment_owner, tcp_owner,
};
pub(crate) use state::{Asked, Authority, Preface, Read, Switch};

/// The start of every HTTP/2 connection, sent in the clear (RFC 9113, section 3.4).
const H2_MAGIC: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
/// Its first line.
const H2_LINE: &[u8] = b"PRI * HTTP/2.0\r\n";

/// Whether tshark's HTTP dissector takes `d` for the start of an HTTP/2 connection and hands the
/// conversation on: all 24 bytes of the preface in 4.2, only its first line (`PRI * HTTP/2.0`
/// and a CRLF) from 4.4 on.
fn h2_start(d: &[u8], compat: Compat) -> bool {
    d.starts_with(h2_magic(compat))
}

fn h2_magic(compat: Compat) -> &'static [u8] {
    if compat.is_40_or_42() {
        H2_MAGIC
    } else {
        H2_LINE
    }
}

/// How the body of a response is read, by the request it answers.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reply {
    #[default]
    Plain,
    /// To HEAD: no body.
    Head,
    /// To CONNECT: no body if the code is 2xx (observed, #304).
    Connect,
}

impl Reply {
    /// Whether nothing is waited for behind the headers of a response with this code.
    fn no_body(self, code: Option<u32>) -> bool {
        match self {
            Self::Plain => false,
            Self::Head => true,
            Self::Connect => code.is_some_and(|c| (200..300).contains(&c)),
        }
    }
}

/// Request methods tshark recognises (identical on 4.2 and 4.6), see also [`method`].
const METHODS: &[&str] = &[
    "GET",
    "HEAD",
    "POST",
    "PUT",
    "DELETE",
    "TRACE",
    "CONNECT",
    "OPTIONS",
    "PATCH",
    "COPY",
    "LOCK",
    "MKCOL",
    "MOVE",
    "PROPFIND",
    "PROPPATCH",
    "UNLOCK",
    "REPORT",
    "NOTIFY",
    "SUBSCRIBE",
    "UNSUBSCRIBE",
    "M-SEARCH",
    "BCOPY",
    "BDELETE",
    "BMOVE",
    "BPROPFIND",
    "BPROPPATCH",
    "POLL",
    "SEARCH",
    "CHECKIN",
    "CHECKOUT",
    "UNCHECKOUT",
    "VERSION-CONTROL",
    "LABEL",
    "MERGE",
    "MKACTIVITY",
    "MKWORKSPACE",
    "UPDATE",
    "BASELINE-CONTROL",
    // RPC over HTTP ([MS-RPCH]) and Configuration Manager clients (observed: 4.2.2 and 4.6.4).
    "RPC_CONNECT",
    "RPC_IN_DATA",
    "RPC_OUT_DATA",
    "CCM_POST",
    "SSTP_DUPLEX_POST",
];

/// Sets a field to the text of an ASCII string.
pub(crate) fn ascii(f: &mut Fields, name: &'static str, b: &[u8]) {
    f.7.found = true;
    f.set_text(name, || plain(b));
}

/// The text of an ASCII string: up to a NUL, with U+FFFD for each byte above 0x7f. Control
/// characters stay as they are: what writes the value escapes them, as each release does.
fn plain(b: &[u8]) -> String {
    plain_text(b).into_owned()
}

/// The same, borrowed when the bytes are the text.
fn plain_text(b: &[u8]) -> Cow<'_, str> {
    let b = b.split(|&c| c == 0).next().unwrap_or_default();
    match std::str::from_utf8(b) {
        Ok(text) if text.is_ascii() => Cow::Borrowed(text),
        _ => b
            .iter()
            .map(|&c| {
                if c.is_ascii() {
                    char::from(c)
                } else {
                    char::REPLACEMENT_CHARACTER
                }
            })
            .collect(),
    }
}

/// One line without its terminator, and the offset after it. The line ends at the first CR or LF
/// (CRLF counts as one terminator) or at the end of the data.
pub(crate) fn line(d: &[u8], at: usize) -> Option<(&[u8], usize)> {
    let rest = d.get(at..).filter(|r| !r.is_empty())?;
    let end = memchr::memchr2(b'\r', b'\n', rest);
    let text = rest.get(..end.unwrap_or(rest.len()))?;
    let next = match end {
        None => rest.len(),
        Some(e) if rest.get(e..e + 2) == Some(b"\r\n") => e + 2,
        Some(e) => e + 1,
    };
    Some((text, at + next))
}

/// At least the length of every entry of [`METHODS`] (a test checks it).
const LONGEST_METHOD: usize = 32;

/// Request method of a request line: the token before the first space (or the whole line).
pub(crate) fn method(l: &[u8]) -> Option<&[u8]> {
    // (a body may be one long line: only its start can hold a method)
    let head = l.get(..=LONGEST_METHOD).unwrap_or(l);
    let m = match head.iter().position(|&c| c == b' ') {
        Some(end) => l.get(..end)?,
        None if l.len() <= LONGEST_METHOD => l,
        None => return None,
    };
    let known = |m: &[u8]| METHODS.iter().any(|k| k.as_bytes() == m);
    // (a mandatory request of RFC 2774 has `M-` in front of its method)
    let mandatory = |m: &[u8]| m != b"M-SEARCH" && known(m);
    (known(m) || m.strip_prefix(b"M-").is_some_and(mandatory)).then_some(m)
}

/// Whether a line opens a new message (request or status line).
fn is_start(l: &[u8]) -> bool {
    method(l).is_some() || l.starts_with(b"HTTP/") || l.starts_with(b"ICY")
}

/// Request line `METHOD SP URI SP VERSION`; the fields are split at the first two spaces and the
/// URI can be present and empty even when there is no version field.
fn request_line(l: &[u8], rest: &[u8], truncated: bool, f: &mut Fields) -> bool {
    let Some(m) = method(l) else { return false };
    let mut parts = l.splitn(3, |&c| c == b' ');
    parts.next();
    ascii(f, "http.request.method", m);
    let uri = parts.next().unwrap_or(&[]);
    ascii(f, "http.request.uri", uri);
    uri_parts(f, uri, rest.get(m.len()..).unwrap_or_default());
    if f.tracks_uris() {
        f.5.http.push(Msg::Request {
            target: Target::new(plain(uri)),
            tracked: !untracked(l),
        });
    }
    // tshark emits an empty URI but no version when the payload ends in the
    // request before the URI starts (edge_seed100 frames 767, 768, 1113).
    if !truncated || l.len() > m.len() + 1 {
        ascii(f, "http.request.version", parts.next().unwrap_or(&[]));
    }
    true
}

/// Names of the fields [`uri_parts`] makes.
pub(crate) const URI_PART_FIELDS: [&str; 4] = [
    "http.request.uri.path",
    "http.request.uri.path.segment",
    "http.request.uri.query",
    "http.request.uri.query.parameter",
];

/// Whether `c` splits the segments of a path and the parameters of a query: the sub-delimiters of
/// RFC 3986 but `=` (observed on 4.0.17, 4.2.6, 4.4.19 and 4.6.10).
fn splits(c: u8) -> bool {
    matches!(
        c,
        b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';'
    )
}

/// The parts of `text` between separators, and whether there was a separator. A part ends at the
/// first separator behind its first byte (so `&a` is one part), and an empty rest is no part.
fn parts(text: &[u8]) -> (Vec<&[u8]>, bool) {
    let (mut out, mut found, mut start) = (Vec::new(), false, 0);
    while start < text.len() {
        let next = text
            .get(start + 1..)
            .and_then(|r| r.iter().position(|&c| splits(c)));
        if let Some(i) = next {
            out.push(text.get(start..start + 1 + i).unwrap_or_default());
            found = true;
            start += i + 2;
        } else {
            out.push(text.get(start..).unwrap_or_default());
            break;
        }
    }
    (out, found)
}

/// The fields of the parts of a request URI: `http.request.uri.path` and `.query` when the URI
/// has a `?` (either may be empty), the segments of the path and the parameters of the query, cut
/// at the separators of [`splits`]. Without a `?` the path is there only when it has segments,
/// and then it is the whole URI. An empty URI has a path, also empty, when a separator follows
/// anywhere in the data. 4.0 differs. A response to the request shows none of them (observed on
/// 4.0.17, 4.2.6, 4.4.19 and 4.6.10, `.path.segment` from 4.2 on). The URI is cut into its parts
/// first and each part then ends at a NUL, as the whole URI does for `http.request.uri`.
fn uri_parts(f: &mut Fields, uri: &[u8], tail: &[u8]) {
    // (nothing reads them in a summary or a statistic)
    // (the top bit of the gates of a plan: one of the four is kept)
    if !f.wants_on_request() || f.letters(&HASHED) >> 63 == 0 {
        return;
    }
    let (path, query) = match uri.iter().position(|&c| c == b'?') {
        Some(at) => (uri.get(..at).unwrap_or_default(), uri.get(at + 1..)),
        None => (uri, None),
    };
    if f.compat() == Compat::V40 {
        // 4.0 has no segments, needs a query with something in it, cuts the parameters at every
        // `&` without the empty ones, and cuts the URI at a NUL before it splits it.
        let text = plain_text(uri);
        let query = text.split_once('?').filter(|(_, q)| !q.is_empty());
        if let Some((path, query)) = query {
            f.set_text("http.request.uri.path", || path.to_owned());
            f.set_text("http.request.uri.query", || query.to_owned());
            for parameter in query.split('&').filter(|p| !p.is_empty()) {
                f.set_text("http.request.uri.query.parameter", || parameter.to_owned());
            }
        }
        return;
    }
    if uri.is_empty() {
        // Observed: a separator anywhere in the rest of the data, in a header, in the body or in
        // the messages that follow, gives the path of a URI with nothing in it.
        if tail.iter().any(|&c| splits(c)) {
            f.set_text("http.request.uri.path", String::new);
        }
        return;
    }
    let (segments, found) = parts(path);
    if query.is_some() || found {
        f.set_text("http.request.uri.path", || plain(path));
        if found {
            for segment in segments {
                f.set_text("http.request.uri.path.segment", || plain(segment));
            }
        }
    }
    if let Some(query) = query {
        f.set_text("http.request.uri.query", || plain(query));
        for parameter in parts(query).0 {
            f.set_text("http.request.uri.query.parameter", || plain(parameter));
        }
    }
}

/// `http.request.full_uri` of a request whose headers were read: the last `Host` with the URI behind
/// it, or the URI alone when it names its host or the method is CONNECT. Without a `Host` there is
/// none. From 4.4 on NOTIFY and its kin do not show it, only the response to them (observed, #1241).
/// It is noted for that response whether or not this dissection keeps the field: another one, of the
/// frame that passes a filter, may.
fn full_uri(d: &[u8], l: &[u8], tracked: bool, f: &mut Fields) {
    const NAME: &str = "http.request.full_uri";
    let (at, len) = f.7.host;
    if at == 0 || !f.tracks_uris() && !f.wants_field(NAME) {
        return;
    }
    let host = d.get(at as usize..).and_then(|v| v.get(..len as usize));
    let host = host.unwrap_or_default().trim_ascii();
    // (among the methods only these two start so)
    let connect = l.starts_with(b"CONNECT") || l.starts_with(b"M-CONNECT");
    let set = |target: &mut Target, host: &str| {
        if connect || target.names_host() {
            target.is_full();
        } else {
            target.at_host(host);
        }
    };
    if f.tracks_uris() {
        let shown = tracked && f.wants_field(NAME);
        let Some(Msg::Request { target, .. }) = f.5.http.last_mut() else {
            return;
        };
        set(target, &plain_text(host));
        let text = target.full().filter(|_| shown).map(str::to_owned);
        if let Some(text) = text {
            f.set_text(NAME, || text);
        }
    } else {
        let uri = l.split(|&c| c == b' ').nth(1).unwrap_or_default();
        let mut target = Target::new(plain(uri));
        if f.compat() == Compat::V40 {
            // 4.0 writes the bytes of the host as they are.
            set(&mut target, &String::from_utf8_lossy(host));
        } else {
            set(&mut target, &plain_text(host));
        }
        f.set_text(NAME, || target.text);
    }
}

/// Status line `HTTP/x.y SP code ...` (or shoutcast `ICY code`). Any such line starts a response
/// and its headers are read (the result says whether the code means no body: 1xx, 204, 304); the code is `strtoul` of the three characters after the first space
/// (spaces skipped), and a space among them (a code shorter than three digits) means no code field.
pub(crate) fn status_line(l: &[u8], f: &mut Fields) -> Option<bool> {
    let code = status_code(l)?;
    set_code(code, f);
    Some(code.is_some_and(no_body))
}

fn set_code(code: Option<u32>, f: &mut Fields) {
    if let Some(code) = code {
        f.7.found = true;
        f.set("http.response.code", code);
    }
}

/// Whether a response with this code has no body.
pub(crate) fn no_body(code: u32) -> bool {
    (100..200).contains(&code) || code == 204 || code == 304
}

/// The code of a status line, if it has one; `None` for any other line (see [`status_line`]).
#[allow(clippy::option_option)]
fn status_code(l: &[u8]) -> Option<Option<u32>> {
    let prefix = if l.starts_with(b"HTTP/") {
        5
    } else if l.starts_with(b"ICY") {
        3
    } else {
        return None;
    };
    let rest = l.get(prefix..).unwrap_or(&[]);
    let rest = rest
        .iter()
        .position(|&c| c == b' ')
        .map_or(&[][..], |i| rest.get(i..).unwrap_or(&[]));
    let skipped = rest.iter().take_while(|&&c| c == b' ').count();
    let Some(code) = rest
        .get(skipped..skipped + 3)
        .filter(|c| !c.contains(&b' '))
    else {
        return Some(None);
    };
    let (negative, digits) = match code.split_first() {
        Some((b'-', tail)) => (true, tail),
        Some((b'+', tail)) => (false, tail),
        _ => (false, code),
    };
    let value = digits
        .iter()
        .take_while(|c| c.is_ascii_digit())
        .fold(0u32, |acc, &c| acc * 10 + u32::from(c - b'0'));
    Some(Some(if negative {
        value.wrapping_neg()
    } else {
        value
    }))
}

/// The first line of a message with no request or status line: `name:` with a non-empty name of
/// the characters tshark accepts in header names. 4.0 takes any line with a colon that starts with
/// printable ASCII.
fn valid_header_start(l: &[u8], compat: Compat) -> bool {
    let Some(colon) = memchr::memchr(b':', l) else {
        return false;
    };
    if compat == Compat::V40 {
        return l.first().is_some_and(|b| (0x20..0x7f).contains(b));
    }
    colon > 0
        && l.get(..colon).is_some_and(|n| {
            n.iter()
                .all(|&c| c.is_ascii_alphanumeric() || b"!#$%&*+-.\\^_`|~".contains(&c))
        })
}

/// Whether the line that starts at `at` and ends before `next` is terminated for a dissector that
/// can ask for more data: a lone CR at the very end may be the start of a CRLF.
fn terminated(d: &[u8], at: usize, text: &[u8], next: usize) -> bool {
    next > at + text.len() && !(next == d.len() && d.last() == Some(&b'\r'))
}

/// How a header section ended.
enum End {
    /// A blank line; the offset after it.
    Blank(usize),
    /// A request or status line: a new message starts at this offset.
    Next(usize),
    /// A line that is no header, or the end of the data.
    Stop,
    /// The data ends in a line that has neither a terminator nor a colon.
    Cut,
    /// Only when reassembling: a line with no colon (a request or status line included), which
    /// the headers do not end at for the reassembly, or a length it reads differently (see
    /// [`awaited`]).
    Odd,
}

/// A `Content-Length` value as the fields show it: decimal digits (a plus sign may stand before
/// them, a minus sign before zero) up to the end or to white space, at most the greatest signed
/// 64-bit number.
fn content_length(value: &[u8]) -> Option<u64> {
    let first = value.trim_ascii().split(u8::is_ascii_whitespace).next()?;
    let digits = match first.split_first() {
        Some((b'+', d)) => d,
        Some((b'-', d)) if d.iter().all(|&c| c == b'0') => d,
        _ => first,
    };
    std::str::from_utf8(digits)
        .ok()
        .filter(|s| s.bytes().all(|c| c.is_ascii_digit()))
        .and_then(|s| s.parse::<i64>().ok())
        .and_then(|n| u64::try_from(n).ok())
}

/// The `Content-Length` headers as the reassembly reads them, not always as the fields show them.
/// Observed on 4.2.2: only a number below 2^31 counts as a length, but once there was one, the
/// last header decides: one that is no number is 0, a bigger number never ends, and a negative one
/// makes the packet malformed. One of -2^31 or below never ends either, nor does one that is above
/// that by no more than the bytes that are there behind the headers (#870).
#[derive(Debug, Default, Clone, Copy)]
struct Awaited {
    seen: bool,
    length: u64,
    /// How much a negative number is above -2^31.
    negative: Option<u64>,
}

impl Awaited {
    fn header(&mut self, value: &[u8]) {
        let value = value.trim_ascii();
        let (minus, digits) = match value.split_first() {
            Some((b'-', d)) => (true, d),
            Some((b'+', d)) => (false, d),
            _ => (false, value),
        };
        let number = !digits.is_empty() && digits.iter().all(u8::is_ascii_digit);
        let small = content_length(digits).filter(|&n| n < 1 << 31);
        self.length = match small {
            _ if !number => 0,
            Some(n) if !minus || n == 0 => n,
            _ => u64::MAX,
        };
        self.negative = small
            .filter(|&n| number && minus && n > 0)
            .map(|n| (1 << 31) - n);
        self.seen |= number && small.is_some_and(|n| !minus || n == 0);
    }

    fn get(self) -> Option<u64> {
        self.seen.then_some(self.length)
    }
}

/// What the `Transfer-Encoding` header of a message says of its body (4.2.2, 4.4.7 and 4.6.4; 25
/// values with and without a `Content-Length`). What is shown and what is waited for differ.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum Coding {
    /// There is no such header.
    #[default]
    Unsaid,
    /// An item of the list starts with `chunked` in lower case: the chunks are walked.
    Chunked,
    /// Anything else: the body takes the rest of the data, whatever length the headers promise.
    Other,
}

/// Strips HTTP optional whitespace (SP and HTAB only, not form feed `\x0c`, #1110).
pub(crate) fn trim_ows_start(value: &[u8]) -> &[u8] {
    let lead = value
        .iter()
        .take_while(|&&c| c == b' ' || c == b'\t')
        .count();
    value.get(lead..).unwrap_or(&[])
}

impl Coding {
    pub(crate) fn of(value: &[u8]) -> Self {
        let chunked = |item: &[u8]| trim_ows_start(item).starts_with(b"chunked");
        if value.split(|&c| c == b',').any(chunked) {
            Self::Chunked
        } else {
            Self::Other
        }
    }
}

/// Whether the reassembly waits for chunks after this `Transfer-Encoding` value: it starts with
/// `chunked`, in any case.
fn awaits_chunks(value: &[u8]) -> bool {
    let value = trim_ows_start(value);
    value
        .get(..7)
        .is_some_and(|v| v.eq_ignore_ascii_case(b"chunked"))
}

/// Reads lines from `pos` to the blank line, whatever they are: the offset after the blank line,
/// the `Content-Length` lines and whether a `Transfer-Encoding` line says chunked; `None` while the
/// blank line is missing.
fn blank_line(d: &[u8], mut pos: usize) -> Option<(usize, Awaited, bool)> {
    let (mut length, mut chunked) = (Awaited::default(), false);
    loop {
        let (t, n) = line(d, pos).filter(|(t, n)| terminated(d, pos, t, *n))?;
        pos = n;
        if t.is_empty() {
            return Some((pos, length, chunked));
        }
        let Some(colon) = t.iter().position(|&c| c == b':') else {
            continue;
        };
        let (name, value) = (t.get(..colon)?, t.get(colon + 1..)?);
        if name.eq_ignore_ascii_case(b"content-length") {
            length.header(value);
        } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
            chunked |= awaits_chunks(value);
        }
    }
}

/// Whether `d` starts with a status line that carries no body (1xx, 204, 304, or a reply to HEAD
/// or CONNECT), so reassembly does not wait for a body even if a later start line asks for chunks.
pub(crate) fn starts_no_body(d: &[u8], reply: Reply) -> bool {
    line(d, 0)
        .and_then(|(first, _)| status_code(first))
        .is_some_and(|code| reply.no_body(code) || code.is_some_and(no_body))
}

/// What the reassembly waits for in the message whose first line is at `start`, and where its
/// body starts. Observed on 4.2.2 (#853, #88): only the first line says what kind of message it
/// is; every line up to the blank one is a header line, so a line with no colon or a second start
/// line is passed over and a `Content-Length` or `Transfer-Encoding` behind it counts. The fields
/// are read separately (they stop at a line with no colon, and a second start line begins anew).
fn awaited(d: &[u8], start: usize, reply: Reply) -> Option<(Need, usize)> {
    let (first, after) = line(d, start)?;
    let status = status_code(first);
    if status.is_none() && method(first).is_none() {
        return None; // header lines alone are not waited for
    }
    let Some((body, length, chunked)) = blank_line(d, after) else {
        return Some((Need::OneMore, 0));
    };
    if status.is_some_and(|code| reply.no_body(code) || code.is_some_and(no_body)) {
        return None;
    }
    if chunked {
        return match chunked_end(d, body, WalkFrom::Start) {
            Chunks::More => Some((Need::Chunks, body)),
            Chunks::Broken => Some((Need::Nothing, body)),
            Chunks::End(_) => None,
        };
    }
    if let Some(n) = length.get() {
        if length.negative.is_some_and(|n| n > (d.len() - body) as u64) {
            return Some((Need::Nothing, 0)); // hides the message, but is no exception
        }
        let end = body.saturating_add(usize::try_from(n).unwrap_or(usize::MAX));
        return (end > d.len()).then_some((Need::Bytes(end.saturating_sub(start)), body));
    }
    status
        .is_some()
        .then_some((Need::Fin(body.saturating_sub(start)), body))
}

/// Headers of one message. Returns the content length (the first valid one), the transfer coding,
/// and how the section ended.
fn headers(
    d: &[u8],
    mut pos: usize,
    mut first: Option<&[u8]>,
    desegment: bool,
    carry: Carry,
    f: &mut Fields,
) -> (Option<u64>, Coding, End) {
    let (mut length, mut coding) = carry;
    let mut awaited = Awaited::default();
    // (the header names that give a field that is kept)
    let wanted = wanted_texts(f);
    // (a run that keeps none of the newer fields reads the lines as it always did)
    let any_new = wanted as u32 != 0;
    // (each time the second of the two headers is read, whatever comes behind it)
    let both = |length: Option<u64>, coding, f: &mut Fields| {
        if length.is_some() && coding != Coding::Unsaid {
            f.malformed_item();
        }
    };
    loop {
        let start = pos;
        let (text, next) = match first.take() {
            Some(t) => (t, pos),
            None => match line(d, pos) {
                // A reassembling dissector waits for the end of a line it has only part of.
                Some((t, n)) if !desegment || terminated(d, pos, t, n) => (t, n),
                _ => return (length, coding, End::Stop),
            },
        };
        pos = next;
        if text.is_empty() {
            let end = if desegment && length != awaited.get() {
                End::Odd
            } else {
                End::Blank(pos)
            };
            return (length, coding, end);
        }
        if is_start(text) {
            let end = if desegment {
                End::Odd
            } else {
                End::Next(start)
            };
            return (length, coding, end);
        }
        let Some(colon) = text.iter().position(|&c| c == b':') else {
            // Not a header: the headers end here and the body starts at this very line.
            if desegment {
                return (length, coding, End::Odd);
            }
            if next == start + text.len() {
                return (length, coding, End::Cut);
            }
            return (length, coding, End::Blank(start));
        };
        // A continuation line (it starts with a space or a tab) is no header of its own: the white
        // space is part of its name. The lines after it are read as headers (observed, #759).
        let (name, value) = (text.get(..colon).unwrap_or(&[]), text.get(colon + 1..));
        let value = value.unwrap_or(&[]);
        let lead = value
            .iter()
            .take_while(|&&c| c == b' ' || c == b'\t')
            .count();
        let value = value.get(lead..).unwrap_or(&[]);
        let shown = if any_new {
            header_text(name, wanted)
        } else {
            text_field(name)
        };
        if let Some(field) = shown {
            f.7.found = true;
            f.set_text(field, || plain(value));
        }
        if name.eq_ignore_ascii_case(b"host") {
            ascii(f, "http.host", value);
            let at = (value.as_ptr() as usize).wrapping_sub(d.as_ptr() as usize);
            f.7.host = (at as u32, value.len() as u32);
        } else if name.eq_ignore_ascii_case(b"content-length") {
            let parsed = content_length(value);
            if desegment {
                awaited.header(value);
            }
            if let Some(n) = parsed {
                f.7.found = true;
                f.set("http.content_length", n);
            }
            length = parsed; // a bad value cancels an earlier good one
            both(length, coding, f);
        } else if name.eq_ignore_ascii_case(b"content-encoding") {
            f.7.coded = !value.trim_ascii().eq_ignore_ascii_case(b"identity");
            f.7.gzip = value.trim_ascii().eq_ignore_ascii_case(b"gzip");
        } else if name.eq_ignore_ascii_case(b"content-type") {
            let at = (value.as_ptr() as usize).wrapping_sub(d.as_ptr() as usize);
            f.7.media = (at as u32, value.len() as u32);
            f.7.ctype = if value
                .get(..5)
                .is_some_and(|v| v.eq_ignore_ascii_case(b"text/"))
            {
                1
            } else {
                2
            };
        } else if is_sign_in(name, value) {
            // Not followed: the token has a dissector that adds to the line.
            f.note_line("(http.odd)", String::new);
        } else if name.eq_ignore_ascii_case(b"upgrade") {
            f.7.upgrade = !value.is_empty();
        } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
            let says = Coding::of(value);
            if desegment && !(says == Coding::Chunked && awaits_chunks(value)) {
                return (length, coding, End::Odd);
            }
            if coding != Coding::Chunked {
                coding = says;
            }
            both(length, coding, f);
        }
    }
}

/// The fields of [`new_text_field`].
const TEXT_FIELDS: [&str; 18] = [
    "http.accept",
    "http.accept_encoding",
    "http.accept_language",
    "http.cache_control",
    "http.connection",
    "http.content_range",
    "http.last_modified",
    "http.proxy_authenticate",
    "http.proxy_authorization",
    "http.range",
    "http.sec_websocket_accept",
    "http.sec_websocket_extensions",
    "http.sec_websocket_key",
    "http.sec_websocket_protocol",
    "http.sec_websocket_version",
    "http.transfer_encoding",
    "http.upgrade",
    "http.www_authenticate",
];

/// The fields of [`TEXT_FIELDS`] that are kept, one bit each by their place there: all of them for
/// a message with no field found yet (any field found makes something of it). Made once for a plan.
fn wanted_texts(f: &Fields) -> u64 {
    if !f.7.found {
        return !0;
    }
    f.letters(&HASHED)
}

/// The hash and the bit of each field of [`TEXT_FIELDS`], then of the [`URI_PART_FIELDS`].
const HASHED: [(u32, u64); 22] = hashed();

#[allow(clippy::indexing_slicing)] // (a loop over the fixed length of the table)
const fn hashed() -> [(u32, u64); 22] {
    let hashes = crate::dissect::hashes(&TEXT_FIELDS);
    let uri = crate::dissect::hashes(&URI_PART_FIELDS);
    let mut out = [(0, 0); 22];
    let mut i = 0;
    while i < 18 {
        // (and in the upper half the bit of the first letter, `a` being the lowest)
        let letter = TEXT_FIELDS[i].as_bytes()[5] - b'a';
        out[i] = (hashes[i], 1 << i | 1 << (32 + letter));
        i += 1;
    }
    while i < 22 {
        out[i] = (uri[i - 18], 1 << 63);
        i += 1;
    }
    out
}

/// The field that shows the value of a header as text, when the run keeps it (the eleven older
/// ones are always found, they cost no more than they did).
fn header_text(name: &[u8], wanted: u64) -> Option<&'static str> {
    text_field(name).or_else(|| {
        looks(wanted, name)
            .then(|| new_text_field(name, wanted as u32))
            .flatten()
    })
}

/// Whether a header of this name can give a field that is kept, by its first letter.
fn looks(wanted: u64, name: &[u8]) -> bool {
    name.first().is_some_and(|&c| {
        let at = c.to_ascii_lowercase().wrapping_sub(b'a');
        at < 26 && wanted >> (32 + at) & 1 != 0
    })
}

/// The field that shows the value of a header as [`plain`] text.
#[inline(always)]
#[allow(clippy::inline_always)] // one call for each header line, as it was before the newer ones
fn text_field(name: &[u8]) -> Option<&'static str> {
    const FIELDS: [(&[u8], &str); 11] = [
        (b"user-agent", "http.user_agent"),
        (b"content-type", "http.content_type"),
        (b"content-encoding", "http.content_encoding"),
        (b"server", "http.server"),
        (b"referer", "http.referer"),
        (b"cookie", "http.cookie"),
        (b"set-cookie", "http.set_cookie"),
        (b"location", "http.location"),
        (b"date", "http.date"),
        (b"authorization", "http.authorization"),
        (b"x-forwarded-for", "http.x_forwarded_for"),
    ];
    let field = FIELDS.iter().find(|(n, _)| name.eq_ignore_ascii_case(n));
    field.map(|&(_, field)| field)
}

/// The fields for the headers that were added later than the eleven of [`text_field`]: the lines
/// of a run that keeps none of them are not compared with these names at all.
fn new_text_field(name: &[u8], wanted: u32) -> Option<&'static str> {
    type Group = &'static [(&'static [u8], &'static str, u8)];
    const A: Group = &[
        (b"accept", "http.accept", 0),
        (b"accept-encoding", "http.accept_encoding", 1),
        (b"accept-language", "http.accept_language", 2),
    ];
    const C: Group = &[
        (b"cache-control", "http.cache_control", 3),
        (b"connection", "http.connection", 4),
        (b"content-range", "http.content_range", 5),
    ];
    const L: Group = &[(b"last-modified", "http.last_modified", 6)];
    const P: Group = &[
        (b"proxy-authenticate", "http.proxy_authenticate", 7),
        (b"proxy-authorization", "http.proxy_authorization", 8),
    ];
    const R: Group = &[(b"range", "http.range", 9)];
    const S: Group = &[
        (b"sec-websocket-accept", "http.sec_websocket_accept", 10),
        (
            b"sec-websocket-extensions",
            "http.sec_websocket_extensions",
            11,
        ),
        (b"sec-websocket-key", "http.sec_websocket_key", 12),
        (b"sec-websocket-protocol", "http.sec_websocket_protocol", 13),
        (b"sec-websocket-version", "http.sec_websocket_version", 14),
    ];
    const T: Group = &[(b"transfer-encoding", "http.transfer_encoding", 15)];
    const U: Group = &[(b"upgrade", "http.upgrade", 16)];
    const W: Group = &[(b"www-authenticate", "http.www_authenticate", 17)];
    let group: Group = match name.first()?.to_ascii_lowercase() {
        b'a' => A,
        b'c' => C,
        b'l' => L,
        b'p' => P,
        b'r' => R,
        b's' => S,
        b't' => T,
        b'u' => U,
        b'w' => W,
        _ => return None,
    };
    let field = group.iter().find(|&&(n, _, at)| {
        n.len() == name.len() && wanted >> at & 1 != 0 && name.eq_ignore_ascii_case(n)
    });
    field.map(|&(_, field, _)| field)
}

/// Whether the header carries a token of NTLM or Kerberos.
fn is_sign_in(name: &[u8], value: &[u8]) -> bool {
    let starts = |word: &[u8]| {
        value
            .get(..word.len())
            .is_some_and(|v| v.eq_ignore_ascii_case(word))
    };
    let names: [&[u8]; 4] = [
        b"authorization",
        b"proxy-authorization",
        b"www-authenticate",
        b"proxy-authenticate",
    ];
    names.iter().any(|n| name.eq_ignore_ascii_case(n))
        && (starts(b"NTLM") || starts(b"Negotiate") || starts(b"Kerberos"))
}

/// The content length and the transfer coding read so far in a header section.
type Carry = (Option<u64>, Coding);

/// What one step over a message found.
enum Step {
    /// Not an HTTP message: the rest is payload.
    NotMessage,
    /// A message start was found at the offset (a request or status line cut the headers short),
    /// with the length and the coding the headers in front of it said: the last message of the
    /// header section has them (observed, #1035).
    Next(usize, Carry),
    /// Only when reassembling: see [`End::Odd`].
    Odd,
    /// The data ends before the message does and the rest is not a known length.
    Incomplete(Need),
    /// The message ends at this offset (which may lie beyond the data: a body not yet received).
    Done(usize),
    /// The body has no length: it runs to the end of the stream (a response) or of the data.
    Rest { response: bool, body: usize },
}

/// What the dissector asks of the TCP reassembly when a message is incomplete.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Need {
    /// One more segment, then ask again (headers or chunks not complete).
    OneMore,
    /// The chunks of a chunked body are not complete: one more segment, then ask again.
    Chunks,
    /// The message is this many bytes in all (from its start).
    Bytes(usize),
    /// Until the sender's FIN; the body starts at this offset of the message.
    Fin(usize),
    /// Nothing: the packet is malformed ([`Chunks::Broken`]).
    Nothing,
}

/// Whether the first line of `d` is all there is and ends in a CR, so that the LF may be missing
/// (4.0 takes the line as it is).
pub(crate) fn ends_in_first_line(d: &[u8], compat: Compat) -> bool {
    compat != Compat::V40
        && d.ends_with(b"\r")
        && line(d, 0).is_some_and(|(_, next)| next == d.len())
}

/// One message starting at `pos`: its fields go to `f`.
#[allow(clippy::too_many_lines)]
fn message(
    d: &[u8],
    pos: usize,
    (cut, desegment, reply): (bool, bool, Reply),
    carry: Carry,
    f: &mut Fields,
) -> Step {
    let Some((first, after_first)) = line(d, pos) else {
        return Step::NotMessage;
    };
    if cut && ends_in_first_line(d.get(pos..).unwrap_or_default(), f.compat()) {
        return Step::Incomplete(Need::OneMore); // the line may go on with the missing LF
    }
    if desegment && !terminated(d, pos, first, after_first) {
        // A line cut short is waited for, with or without a blank line in front of it (#854),
        // unless it starts with a byte that is not printable ASCII (found with the oracle: binary
        // data is not held back, whatever the port).
        let printable = d.get(pos).is_some_and(|b| (0x20..0x7f).contains(b));
        return if printable {
            Step::Incomplete(Need::OneMore)
        } else {
            Step::NotMessage
        };
    }
    f.7.no_headers_yet();
    let fields_before = f.0.len();
    let rest = d.get(pos..).unwrap_or_default();
    let kind_request = request_line(first, rest, pos + first.len() == d.len(), f);
    let status = status_code(first);
    let kind_response = status.is_some();
    let code = status.flatten();
    set_code(code, f);
    // (data that starts no message leaves what was read in front of it)
    let before = f.7.read.interim && !kind_request;
    f.7.read.interim = status.map_or(before, |c| c.unwrap_or(0) < 200);
    let switching =
        f.0.get(fields_before)
            .is_some_and(|(n, v)| *n == "http.response.code" && v == "101");
    if kind_response && !f.7.read.interim {
        f.7.read.finals = f.7.read.finals.saturating_add(1);
        // The code that opens a tunnel: any 2xx on 4.6.4, only 200 on 4.2.2 and 4.4.7.
        let any = f.compat().is_46();
        f.7.read.ok = code == Some(200) || any && code.is_some_and(|c| (200..300).contains(&c));
    } else if kind_request {
        match Asked::from_line(first) {
            Asked::Nothing => {}
            asked => f.7.read.asked = asked,
        }
    }
    // A response to a HEAD request has no body whatever its headers say, nor has one that grants
    // a CONNECT request.
    let head_reply = kind_response && reply.no_body(code);
    let no_body = code.is_some_and(no_body);
    let notify = kind_request && untracked(first);
    f.7.read.begins |= if f.compat() == Compat::V40 {
        kind_request
    } else {
        kind_request && !notify || kind_response || first.starts_with(b"HTTP/")
    };
    // (a single captured byte is not looked at)
    let header = !(cut && d.len() == 1) && valid_header_start(first, f.compat());
    if !(kind_request || kind_response || header) {
        // Observed: any first line that starts with `HTTP/` is taken for a reply, whatever
        // follows, but yields no field.
        if first.starts_with(b"HTTP/") {
            f.proto("http");
        }
        return Step::NotMessage;
    }
    f.proto("http");
    if (kind_request || kind_response) && !std::mem::take(&mut f.7.within) {
        f.note_line("(http.line)", || {
            String::from_utf8_lossy(first).into_owned()
        });
    }
    let (length, coding, end) = if kind_request || kind_response {
        headers(d, after_first, None, desegment, carry, f)
    } else if desegment {
        // Header lines with no request or status line before them are not waited for.
        return Step::Odd;
    } else {
        headers(d, after_first, Some(first), desegment, carry, f)
    };
    if matches!(end, End::Odd) {
        return Step::Odd;
    }
    f.7.left |= switching && f.7.upgrade;
    f.7.switched |= f.7.left;
    // Observed (#757): tshark names the kind of a message after its headers, once per header
    // section: a start line among the headers changes the kind (`End::Next`, the flag comes with
    // that line), and `NOTIFY` and its like are neither. A message whose data ends in the method
    // or in a header line with no colon yet gets no flag.
    let in_method =
        pos + first.len() == d.len() && method(first).is_some_and(|m| first.len() <= m.len() + 1);
    f.7.broken |= in_method && f.compat() != Compat::V40;
    let cut_short = matches!(end, End::Cut) || in_method;
    let whole = !cut_short && !matches!(end, End::Next(_));
    name_kind(f, (kind_request && !notify, kind_response), whole, code);
    // (4.0 shows it for a method the data ends in too, behind the `Host` of another start line)
    if kind_request && (whole || in_method && f.compat() == Compat::V40) {
        full_uri(d, first, !notify, f);
    }
    let body = match end {
        End::Stop => return Step::Incomplete(Need::OneMore),
        // Only without reassembly: tshark takes the packet for malformed.
        End::Cut => {
            f.7.broken = true;
            return Step::Done(d.len());
        }
        End::Next(at) => {
            // One header section is one layer, however many start lines it has.
            f.7.within = true;
            f.note_line("(http.odd)", String::new);
            if f.11.last() == Some(&"http") {
                f.11.pop();
            }
            return Step::Next(at, (length, coding));
        }
        End::Odd => return Step::Odd,
        End::Blank(body) => body,
    };
    // Header lines with no request or status line before them take what is there, whatever length
    // they promise (observed on 4.2.2: no reassembly starts at such a segment).
    let bare = !(kind_request || kind_response);
    let kind = if head_reply {
        Body::Ignored { no_body }
    } else if no_body || kind_request && !notify {
        Body::None {
            waits: !no_body && !stays_open(first, length, coding),
        }
    } else {
        Body::ToTheEnd {
            response: kind_response,
            waits: !bare,
        }
    };
    let step = body_step(d, body, (cut, desegment), (kind, length, coding), f);
    look_into(d, body, (coding, desegment), &step, f);
    note_body(
        d,
        body,
        (coding, desegment, head_reply || no_body),
        &step,
        f,
    );
    step
}

/// Looks at the body between `body` and the end of the message as the dissector that gets it does:
/// whether it hands the conversation to HTTP/2, or takes the packet for malformed.
fn look_into(
    d: &[u8],
    body: usize,
    (coding, desegment): (Coding, bool),
    step: &Step,
    f: &mut Fields,
) {
    // Where it ends, and whether tshark reads it now or when the rest has come.
    let (end, now) = match *step {
        Step::Done(end) => (end, !desegment || end <= d.len()),
        Step::Rest { response, .. } => (d.len(), !(desegment && response)),
        Step::Incomplete(Need::Chunks) => (d.len(), false),
        _ => return,
    };
    let compat = f.compat();
    let part = d.get(body..end.min(d.len())).unwrap_or_default();
    if f.7.coded || end <= body && now {
        return;
    }
    let (preface, throws, picture) = match coding {
        Coding::Unsaid => {
            let first = part.first();
            let picture = is_picture(part);
            if part.len() > 1 && !picture && first != H2_MAGIC.first() {
                return; // (nearly every body)
            }
            (
                Preface::of(part, compat),
                part.len() == 1 || picture,
                picture,
            )
        }
        Coding::Chunked => {
            // (what the first byte of the data, if it is here, and its length say)
            let size = line(part, 0);
            let first = size.and_then(|(_, at)| part.get(at));
            let one = size.is_some_and(|(text, _)| size_line(text).size == Some(1));
            // (the first byte only: the first chunk may be shorter than the signature, and
            // `body_throws` looks at the whole data)
            let picture = first == PNG.first() || first == Some(&b'G');
            // (nothing gets the body when the walk over the chunks failed)
            let preface = if f.7.broken || first.is_some_and(|b| Some(b) != H2_MAGIC.first()) {
                Preface::No
            } else {
                Preface::of_chunks(part, compat)
            };
            (preface, one || picture, picture)
        }
        Coding::Other => return,
    };
    if picture || preface == Preface::Yes {
        f.note_line("(http.media)", String::new);
    }
    // (rarely, and with the PNG or the XML all there)
    let throws = throws && matches!(*step, Step::Done(end) if end <= d.len());
    if preface == Preface::No && !throws {
        return;
    }
    let at = u32::try_from(body).unwrap_or(0);
    if preface == Preface::Maybe && !throws {
        f.7.preface = (preface, at);
        return;
    }
    let media = f.7.media_of(d, compat);
    if throws && (media == Media::Xml || media == Media::Open && picture) {
        f.7.broken |= match coding {
            Coding::Chunked => body_throws(media, &dechunk(part)),
            _ => body_throws(media, part),
        };
    }
    if media == Media::Open {
        f.7.preface = (preface, at);
        f.7.switched |= now && preface == Preface::Yes;
    }
}

/// Whether the method is one of the event notifications, whose requests no response takes.
fn untracked(first: &[u8]) -> bool {
    let method = method(first).map(|m| m.strip_prefix(b"M-").unwrap_or(m));
    matches!(method, Some(b"NOTIFY" | b"SUBSCRIBE" | b"UNSUBSCRIBE"))
}

/// Whether a request opens a channel of RPC over HTTP: it promises up to 2 GiB and stays open, and its
/// body is not waited for (observed: from 128 KiB on, 4.2.2 and 4.6.4).
fn stays_open(first: &[u8], length: Option<u64>, coding: Coding) -> bool {
    coding != Coding::Chunked
        && length.is_some_and(|n| n >= 128 * 1024)
        && matches!(method(first), Some(b"RPC_IN_DATA" | b"RPC_OUT_DATA"))
}

/// What the headers say about the body when they give neither a length nor chunks.
enum Body {
    /// Nothing is waited for: the reply to a HEAD request, or the one that grants a CONNECT one.
    /// `no_body`: its code never has a body.
    Ignored { no_body: bool },
    /// There is none. `waits`: a length is waited for (not for a code that has no body).
    None { waits: bool },
    /// It runs to the end of the stream (a response) or of the data.
    ToTheEnd { response: bool, waits: bool },
}

/// The end of the message whose headers end at `body`.
fn body_step(
    d: &[u8],
    body: usize,
    (cut, desegment): (bool, bool),
    (kind, length, coding): (Body, Option<u64>, Coding),
    f: &mut Fields,
) -> Step {
    let walked = |walk: Walk, f: &mut Fields| {
        f.7.broken |= walk.is_malformed(f.compat());
        f.7.lost |= walk.short;
        Step::Done(walk.end)
    };
    let chunked = coding == Coding::Chunked;
    let here = d.len().max(body);
    let end = length.map(|n| body.saturating_add(usize::try_from(n).unwrap_or(usize::MAX)));
    if let Body::Ignored { no_body } = kind {
        // Nothing is waited for, but what is there is taken: the bytes a length promises, or with
        // no length the rest of the data (observed: a message after them is not read), also when
        // the headers say chunked. A code with no body (1xx, 204, 304) takes the bytes a length
        // promises too, but no others.
        if chunked && !no_body && body < d.len() {
            // The chunks are walked all the same.
            f.7.differs = true;
            return walked(chunk_walk(d, body, false), f);
        }
        return Step::Done(match end {
            Some(end) if !chunked => end.min(here),
            _ if no_body => body,
            _ => here,
        });
    }
    // A 1xx, 204 or 304 response has no body even when it says it is chunked (observed: the next
    // message starts right after its headers).
    if chunked && !matches!(kind, Body::None { waits: false }) {
        if cut && f.compat().is_40_or_42() {
            // The capture is cut short: the chunks are not walked, the body takes the rest.
            return Step::Incomplete(Need::Chunks);
        }
        f.7.body = body;
        if !desegment {
            return walked(chunk_walk(d, body, false), f);
        }
        return match chunked_end(d, body, WalkFrom::Start) {
            Chunks::More => Step::Incomplete(Need::Chunks),
            Chunks::Broken => {
                f.7.broken = true;
                Step::Incomplete(Need::Nothing)
            }
            Chunks::End(walk) => walked(walk, f),
        };
    }
    if coding == Coding::Other {
        match kind {
            Body::ToTheEnd { response, .. } => return Step::Rest { response, body },
            Body::None { waits: true } => return Step::Done(here),
            _ => {}
        }
    }
    // A length is honoured also for the codes that carry no body (1xx, 204, 304): it takes the
    // bytes that follow, but nothing is waited for. Not when they say chunked too (observed).
    match (kind, end.filter(|_| !chunked)) {
        (Body::None { waits } | Body::ToTheEnd { waits, .. }, Some(end)) => {
            Step::Done(if waits { end } else { end.min(here) })
        }
        (Body::ToTheEnd { response, .. }, None) => Step::Rest { response, body },
        _ => Step::Done(body),
    }
}

/// Stands among the fields for an expert item of HTTP in the group "malformed", which `_ws.malformed`
/// matches although the protocol hierarchy does not show it (#726): a blank line in front of a
/// message, or a message with both `Content-Length` and `Transfer-Encoding`.
pub(crate) const MALFORMED: &str = "(http.malformed)";

/// Whether tshark objects to the blank line in front of the message or the data at `pos`: not in
/// front of a single byte, nor of one that is not printable ASCII (all 256 values; 4.2.2, 4.4.19,
/// 4.6.4 and 4.6.10).
fn blank_before(d: &[u8], start: usize, pos: usize, cut: bool) -> bool {
    pos > start
        && match d.get(pos..) {
            Some([0x20..0x7f]) => cut,
            Some([0x20..0x7f, ..]) => true,
            _ => false,
        }
}

/// Skips one blank line in front of a message. Only a CRLF: after a lone line feed (or a lone CR)
/// tshark sees no message at all (observed, #301).
fn skip_blank(d: &[u8], pos: usize) -> usize {
    if d.get(pos..).is_some_and(|r| r.starts_with(b"\r\n")) {
        pos + 2
    } else {
        pos
    }
}

/// `single`: only the first message (a UDP datagram, SSDP); TCP segments may hold several.
/// `cut`: the capture ends before the end of the payload (snaplen).
pub(crate) fn dissect(d: &[u8], single: bool, cut: bool, f: &mut Fields) {
    let mut pos = 0usize;
    let mut carry: Carry = (None, Coding::Unsaid);
    while pos < d.len() {
        let start = pos;
        pos = skip_blank(d, pos);
        let blank = blank_before(d, start, pos, cut);
        if d.get(pos..).is_some_and(|r| h2_start(r, f.compat())) {
            f.7.switched = true;
            f.7.read.rest |= pos <= 2; // (as behind a blank line)
            return;
        }
        let layers = f.11.len();
        let step = message(d, pos, (cut, false, Reply::Plain), carry, f);
        if blank && (f.11.len() > layers || matches!(step, Step::Next(..))) {
            f.malformed_item();
        }
        match step {
            Step::NotMessage => {
                // (a single captured byte is not looked at)
                f.7.read.rest = !cut || d.len() > 1;
                f.7.read.blank = blank;
                return;
            }
            Step::Rest { .. } | Step::Incomplete(_) | Step::Odd => return,
            Step::Next(at, said) => {
                pos = at;
                carry = said;
            }
            Step::Done(end) => {
                carry = (None, Coding::Unsaid);
                if single {
                    return;
                }
                if f.7.broken {
                    return f.exception(cut);
                }
                if f.7.left {
                    return;
                }
                pos = end;
            }
        }
    }
}

/// Where the first message in `d` ends, or what the dissector wants before it can say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Extent {
    /// Not HTTP: no fields, no reassembly.
    NotMessage,
    /// The message is complete and ends at this offset.
    Complete(usize),
    /// More data is needed.
    More(Need),
}

/// The extent of the message at the start of `d` (a reassembled PDU or a segment), with its fields
/// added to `f`. `reply`: how a response answers the last request on the connection. Several `Next`
/// steps (a message cut short by another) are skipped. The offsets in [`Extent`] count from the
/// start of `d`, the ones in [`Need`] from the start of the message, which is the second value:
/// after a blank line, but before the start lines that were cut short (they belong to the message).
/// The third is where the last start line is, whose headers and body the message has.
pub(crate) fn extent(d: &[u8], reply: Reply, f: &mut Fields) -> (Extent, usize, usize) {
    let start = skip_blank(d, 0);
    // (observed on 4.2.2: a single byte behind a blank line is not waited for)
    if start >= d.len() || start > 0 && start + 1 == d.len() {
        return (Extent::NotMessage, start, start);
    }
    if d.get(start..).is_some_and(|r| h2_start(r, f.compat())) {
        f.7.switched = true;
        return (Extent::NotMessage, start, start);
    }
    f.7.read.blank = blank_before(d, 0, start, false);
    let (fields, layers, before) = (f.0.len(), f.11.len(), f.7);
    let msgs = f.5.http.len();
    let none: Carry = (None, Coding::Unsaid);
    let extent = match message(d, start, (false, true, reply), none, f) {
        Step::NotMessage | Step::Next(..) => Extent::NotMessage,
        Step::Incomplete(need) => Extent::More(need),
        Step::Done(end) if end > d.len() => Extent::More(Need::Bytes(end - start)),
        Step::Done(end) => Extent::Complete(end),
        Step::Rest {
            response: true,
            body,
        } => Extent::More(Need::Fin(body.saturating_sub(start))),
        Step::Rest {
            response: false, ..
        } => Extent::Complete(d.len()),
        Step::Odd => {
            // Rare: what is waited for and what is shown differ. Read the lines again, for each.
            f.0.truncate(fields);
            f.11.truncate(layers);
            f.5.http.truncate(msgs);
            f.7 = before;
            let need = awaited(d, start, reply);
            if let Some((need @ (Need::OneMore | Need::Nothing), body)) = need {
                f.7.broken = body > 0;
                f.note_line("(http.odd)", String::new);
                return (Extent::More(need), start, start);
            }
            f.note_line("(http.odd)", String::new);
            f.7.differs = true;
            let mut pos = start;
            let mut said = none;
            let end = loop {
                match message(d, pos, (false, false, reply), said, f) {
                    Step::Next(at, now) => {
                        pos = at;
                        said = now;
                    }
                    Step::Done(end) => break end.min(d.len()),
                    _ => break d.len(),
                }
            };
            let extent = need.map_or(Extent::Complete(end), |(need, body)| {
                f.7.last = f.7.body != body;
                f.7.body = body;
                Extent::More(need)
            });
            return (extent, start, pos);
        }
    };
    (extent, start, start)
}

#[cfg(test)]
mod open_line_tests;
#[cfg(test)]
mod payload_port_tests;
#[cfg(test)]
mod pin_tests;
#[cfg(test)]
mod state_pin_tests;
#[cfg(test)]
mod tests;
