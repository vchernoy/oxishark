//! `HTTP/1.x` messages inside one TCP segment (no stream reassembly, like tshark with
//! `tcp.desegment_tcp_streams` off): request line, status code, `Host` and `Content-Length`.

use crate::dissect::{Compat, Fields, bool_text};
use crate::info::body::{Kind, Packed, Start};
use std::borrow::Cow;
use std::num::NonZeroU32;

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

/// Whether a body is the start of an HTTP/2 connection. Such a body ends HTTP, like the preface
/// behind a message, when no dissector takes it by its `Content-Type` (observed on 4.2.2, 4.4.7 and
/// 4.6.4, #890).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Preface {
    /// It is not, or a dissector takes it.
    #[default]
    No,
    /// The bytes that are there may start one, but there are not enough of them.
    Maybe,
    Yes,
}

impl Preface {
    fn of(d: &[u8], compat: Compat) -> Self {
        let magic = h2_magic(compat);
        if d.starts_with(magic) {
            Self::Yes
        } else if magic.starts_with(d) {
            Self::Maybe
        } else {
            Self::No
        }
    }

    /// The same for the data of the chunks in `d`, which starts at a size line.
    pub(crate) fn of_chunks(d: &[u8], compat: Compat) -> Self {
        let mut magic = h2_magic(compat);
        let mut pos = 0;
        while let Some((text, next)) = line(d, pos).filter(|(t, n)| terminated(d, pos, t, *n)) {
            let Some(size) = size_line(text).size.filter(|&n| n > 0) else {
                return Self::No;
            };
            let end = next.saturating_add(size);
            let data = d.get(next..end.min(d.len())).unwrap_or_default();
            if data.starts_with(magic) {
                return Self::Yes;
            }
            let Some(rest) = magic.strip_prefix(data) else {
                return Self::No;
            };
            if end > d.len() {
                break;
            }
            magic = rest;
            pos = end + 2;
        }
        Self::Maybe
    }

    /// Whether a body that has `d` at offset `at` may still be one; the bytes in front of it may.
    pub(crate) fn goes_on(d: &[u8], at: usize, compat: Compat) -> bool {
        let rest = h2_magic(compat).get(at..).unwrap_or_default();
        rest.iter().zip(d).all(|(a, b)| a == b)
    }

    /// How long a body has to be.
    pub(crate) fn len(compat: Compat) -> usize {
        h2_magic(compat).len()
    }
}

/// What the messages of one payload say about the conversation: tshark's HTTP dissector hands a
/// conversation to HTTP/2 when it meets the connection preface, and after a `101` response with
/// an `Upgrade` header to the protocol named there (`h2c`, `websocket`; for any other value
/// nothing dissects it). Either way HTTP fields stop for the rest of the conversation.
#[derive(Debug, Default, Clone, Copy)]
#[allow(clippy::struct_excessive_bools)] // independent facts about the conversation
pub(crate) struct Switch {
    /// The last `Upgrade` header of the message being read has a value.
    upgrade: bool,
    /// The conversation is no longer HTTP from the next segment on.
    pub(crate) switched: bool,
    /// The `Content-Type` of the message read last: 0 none, 1 `text/...`, 2 anything else.
    pub(crate) ctype: u8,
    /// Where the value of the last `Content-Type` of the message being read is, and whether a
    /// `Content-Encoding` keeps the dissector of the body from seeing the bytes as they are.
    media: (u32, u32),
    /// Where the value of the last `Host` of the message being read is.
    host: (u32, u32),
    coded: bool,
    /// It is packed with gzip.
    gzip: bool,
    /// For the packet list: where the body starts of a message that goes on behind the data (0: none
    /// does), and whether it is in chunks.
    open_body: u32,
    chunked: bool,
    /// The conversation goes to the protocol of a `101`: what is behind it in the data is not read.
    pub(crate) left: bool,
    /// Whether the body of the message read last, at this offset, starts an HTTP/2 connection
    /// (when it may, see `open_preface`).
    pub(crate) preface: (Preface, u32),
    /// Offset of the body of the last chunked message whose headers were read.
    pub(crate) body: usize,
    /// A UDP datagram was handed to HTTP (SSDP), for the HTTP object export.
    pub(crate) udp: bool,
    /// A field was found, whether or not the plan keeps it.
    pub(crate) found: bool,
    /// Data follows a reply to HEAD that says it is chunked, or the reassembly and the fields saw
    /// different ends of the headers: a dissection without the conversation's state reads
    /// something else.
    pub(crate) differs: bool,
    /// The packet is malformed from here on: nothing after it is read, and when it was put
    /// together from several segments the `tcp.reassembled` fields are not shown (observed).
    pub(crate) broken: bool,
    /// See [`Walk::short`].
    pub(crate) lost: bool,
    /// The messages read.
    pub(crate) read: Read,
    /// The start line to come is one among the headers of the message, not its first.
    pub(crate) within: bool,
    /// Only when reassembling a chunked body: what is shown ends at a line with no colon, so
    /// nothing after the body is read.
    pub(crate) last: bool,
}

/// Which dissector gets a body, by its `Content-Type`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Media {
    /// None, or one that leaves it when it is no picture of its kind: the first bytes decide
    /// (HTTP/2, PNG).
    Open,
    Xml,
    /// One that takes any body.
    Taken,
}

/// The types whose dissector takes any body, in order, one per line: found by sending the HTTP/2
/// preface as a body of each type tshark lists (`-G decodes`), on 4.2.2, 4.4.7 and 4.6.4.
const TAKEN: &[u8] = include_bytes!("media_types.txt");

/// The type in a `Content-Type` header, without what follows it.
fn media_name(value: &[u8]) -> &[u8] {
    let value = value.trim_ascii();
    let end = value.iter().position(|b| matches!(b, b';' | b' ' | b'\t'));
    value.get(..end.unwrap_or(value.len())).unwrap_or(value)
}

impl Media {
    /// (observed: the type ends at a semicolon or a space, not at a comma)
    fn of(value: &[u8], compat: Compat) -> Self {
        let name = media_name(value);
        let is = |names: &[&str]| {
            names
                .iter()
                .any(|n| name.eq_ignore_ascii_case(n.as_bytes()))
        };
        if is(&["text/xml", "application/xml", "image/svg+xml"]) {
            return Self::Xml;
        }
        if listed(name) {
            return Self::Taken;
        }
        let all_of_them = name
            .get(..10)
            .is_some_and(|f| f.eq_ignore_ascii_case(b"multipart/"));
        let by_release = if is(&["application/senml+cbor", "application/sensml+cbor"]) {
            !compat.is_46()
        } else if is(&["application/x-protobuf"]) {
            !compat.is_40_or_42()
        } else {
            compat.is_46()
                && is(&[
                    "application/cid-edhoc+cbor-seq",
                    "application/cwt",
                    "application/edhoc+cbor-seq",
                    "application/pem-certificate-chain",
                    "application/pkcs8",
                    "application/vnd.3gpp.lpp",
                    "message/bhttp",
                ])
        };
        if all_of_them || by_release {
            Self::Taken
        } else {
            Self::Open
        }
    }
}

/// Where the lines of [`TAKEN`] begin, plus one, each at its [`slot`] or the next free one behind it.
static LINES: [u16; SLOTS] = lines();
const SLOTS: usize = 1024;

/// A number below [`SLOTS`] for the name in `d` from `from` to `end`, the same in any case. Some of its
/// bytes tell the names well enough apart.
#[allow(clippy::indexing_slicing)] // (from + len / 2 and end - back are in the name)
const fn slot(d: &[u8], from: usize, end: usize) -> usize {
    let len = end - from;
    let mut sum = len * 37 + if len > 0 { d[from + len / 2] | 0x20 } else { 0 } as usize;
    let backs = [1, 2, 4, 7, 11];
    let mut n = 0;
    while n < backs.len() && backs[n] <= len {
        // (the bit that tells the case of a letter is always set)
        sum = (sum * 37 + (d[end - backs[n]] | 0x20) as usize) % (1 << 24);
        n += 1;
    }
    sum % SLOTS
}

#[allow(clippy::indexing_slicing)] // evaluated by the compiler
const fn lines() -> [u16; SLOTS] {
    let mut lines = [0; SLOTS];
    let (mut from, mut at) = (0, 0);
    while at < TAKEN.len() {
        if TAKEN[at] == b'\n' {
            let mut slot = slot(TAKEN, from, at);
            while lines[slot] != 0 {
                slot = (slot + 1) % SLOTS;
            }
            lines[slot] = from as u16 + 1;
            from = at + 1;
        }
        at += 1;
    }
    lines
}

/// Whether `name`, in any case, is a line of [`TAKEN`].
fn listed(name: &[u8]) -> bool {
    let mut slot = slot(name, 0, name.len());
    while let Some(at) = LINES.get(slot).and_then(|n| n.checked_sub(1)) {
        let line = TAKEN.get(usize::from(at)..).unwrap_or_default();
        let same = line
            .split_at_checked(name.len())
            .is_some_and(|(l, rest)| rest.first() == Some(&b'\n') && l.eq_ignore_ascii_case(name));
        if same {
            return true;
        }
        slot = (slot + 1) % SLOTS;
    }
    false
}

/// Whether tshark takes the packet for malformed when it dissects this body, so that nothing behind
/// the message is read (observed on 4.2.2, 4.4.7 and 4.6.4, #719; the GIF on 4.4.19): XML of one byte, a PNG with a
/// chunk that is not all there or too short for its type, and a GIF cut inside a block.
fn body_throws(media: Media, body: &[u8]) -> bool {
    match media {
        Media::Xml => body.len() == 1,
        Media::Open => png_throws(body) || gif_throws(body),
        Media::Taken => false,
    }
}

const PNG: &[u8] = b"\x89PNG\r\n\x1a\n";

/// Whether `d` starts as one of the pictures whose cut or broken files end the packet.
fn is_picture(d: &[u8]) -> bool {
    d.starts_with(PNG) || d.starts_with(b"GIF87a") || d.starts_with(b"GIF89a")
}

/// A GIF (the signature `GIF87a` or `GIF89a`, 20 bytes or more) that ends inside a block: the
/// screen descriptor and its palette, an extension or an image with its palette, or the sub-blocks
/// of either. Observed on 4.2.2, 4.4.19 and 4.6.4 by cutting valid files at every length: only a cut
/// at the start of a block (or the whole file) is read. A byte that starts no block is skipped, the
/// trailer ends the file, and what is behind it is not looked at.
fn gif_throws(d: &[u8]) -> bool {
    if d.len() < 20 || !(d.starts_with(b"GIF87a") || d.starts_with(b"GIF89a")) {
        return false;
    }
    let palette = |flags: u8| 3usize << (usize::from(flags & 7) + 1);
    // The sub-blocks (a length and that many bytes each) up to the one with length 0.
    let sub_blocks = |mut at: usize| -> Option<usize> {
        loop {
            let size = usize::from(*d.get(at)?);
            at += 1 + size;
            if size == 0 {
                return Some(at);
            }
            if at > d.len() {
                return None;
            }
        }
    };
    let screen = d.get(10).copied().unwrap_or(0);
    let mut at = 13
        + if screen & 0x80 != 0 {
            palette(screen)
        } else {
            0
        };
    if at > d.len() {
        return true;
    }
    while let Some(&block) = d.get(at) {
        let next = match block {
            0x3b => return false,
            // An extension: its label, then sub-blocks.
            0x21 => sub_blocks(at + 2),
            // An image: the descriptor with its flags, a local palette, the code size, then sub-blocks.
            0x2c => d.get(at + 9).and_then(|&flags| {
                let local = if flags & 0x80 != 0 { palette(flags) } else { 0 };
                sub_blocks(at + 11 + local)
            }),
            _ => Some(at + 1),
        };
        match next {
            Some(n) if n <= d.len() => at = n,
            _ => return true,
        }
    }
    false
}

fn png_throws(d: &[u8]) -> bool {
    // (a shorter one is not taken for a PNG)
    if d.len() < 20 {
        return false;
    }
    let Some(mut rest) = d.strip_prefix(PNG) else {
        return false;
    };
    while !rest.is_empty() {
        // The length of the data, the type, the data and a checksum of four bytes.
        let Some((length, after)) = rest.split_first_chunk() else {
            return true;
        };
        let Some((kind, behind)) = after.split_first_chunk::<4>() else {
            return true;
        };
        let length = u32::from_be_bytes(*length);
        if length > 1 << 31 {
            return false; // not the same on all releases, and no PNG
        }
        let length = length as usize;
        let least = match kind {
            b"IHDR" => 13,
            b"tIME" => 7,
            b"pHYs" => 9,
            b"sRGB" => 1,
            b"gAMA" => 4,
            b"cHRM" => 32,
            _ => 0,
        };
        let Some(next) = behind.get(length.saturating_add(4)..) else {
            return true;
        };
        if length < least {
            return true;
        }
        rest = next;
    }
    false
}

impl Switch {
    /// Which dissector gets the body of the message read last, whose data was `d`.
    fn media_of(&self, d: &[u8], compat: Compat) -> Media {
        let (at, len) = self.media;
        let value = d.get(at as usize..).and_then(|v| v.get(..len as usize));
        Media::of(value.unwrap_or_default(), compat)
    }

    /// `preface` for a message in `d` that goes on: a body that may still start an HTTP/2 connection
    /// does not when a dissector takes it.
    pub(crate) fn open_preface(&self, d: &[u8], compat: Compat) -> (Preface, u32) {
        let (preface, at) = self.preface;
        if preface == Preface::Maybe && self.media_of(d, compat) != Media::Open {
            return (Preface::No, at);
        }
        (preface, at)
    }

    /// What the headers of the message read last, whose data was `d`, say of its body.
    fn body_kind(&self, d: &[u8]) -> Kind {
        let (at, len) = self.media;
        let value = d.get(at as usize..).and_then(|v| v.get(..len as usize));
        let name = value.map(|v| String::from_utf8_lossy(media_name(v)).to_ascii_lowercase());
        Kind {
            name: name.filter(|_| at > 0),
            chunked: self.chunked,
            packed: match (self.coded, self.gzip) {
                (false, _) => Packed::No,
                (_, true) => Packed::Gzip,
                (_, false) => Packed::Other,
            },
        }
    }

    /// The start of a body that goes on behind the data `d`; the message starts at `start` in it.
    pub(crate) fn body_start(&self, d: &[u8], start: usize) -> Option<Box<Start>> {
        let at = self.open_body as usize;
        let bytes = d.get(at..).unwrap_or_default();
        (at > 0).then(|| {
            Box::new(Start::new(
                self.body_kind(d),
                at.saturating_sub(start),
                bytes,
            ))
        })
    }

    /// A message begins: forgets what the headers of the last one said.
    fn no_headers_yet(&mut self) {
        self.upgrade = false;
        self.ctype = 0;
        self.media = (0, 0);
        // (a start line among the headers keeps the `Host` in front of it)
        if !self.within {
            self.host = (0, 0);
        }
        self.coded = false;
        self.gzip = false;
        self.open_body = 0;
        self.chunked = false;
        self.preface = (Preface::No, 0);
    }
}

/// What the conversation needs to know of the messages in a payload.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // independent facts
pub(crate) struct Read {
    /// The message read last is a `1xx` response or one with no code, which answers no request.
    pub(crate) interim: bool,
    /// How many responses other than `1xx` ones were read, and whether the code of the last one
    /// opens a tunnel when it answers a CONNECT request.
    pub(crate) finals: u8,
    pub(crate) ok: bool,
    /// The last request read.
    pub(crate) asked: Asked,
    /// A message was read that makes a UDP conversation SSDP. 4.0 takes requests for that, the later
    /// releases also responses, whatever follows `HTTP/`, but not NOTIFY or a subscription.
    pub(crate) begins: bool,
    /// The payload goes on with data that starts no message.
    pub(crate) rest: bool,
    /// There is a blank line in front of that data that tshark objects to (see [`MALFORMED`]).
    pub(crate) blank: bool,
}

impl Read {
    /// Whether a request or a response was read.
    pub(crate) fn any_message(self) -> bool {
        self.finals > 0 || self.interim || self.asked != Asked::Nothing
    }
}

/// The newest request, as far as the reading of the responses depends on it. NOTIFY, SUBSCRIBE and
/// UNSUBSCRIBE are not tracked.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Asked {
    #[default]
    Nothing,
    Other,
    Head,
    /// CONNECT, and what its URI names (`None` without a colon).
    Connect(Option<Authority>),
}

/// The host and the port in the URI of a CONNECT request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Authority {
    pub(crate) port: u16,
    /// A hash of both, in place of a host name of any length: tshark compares them (see
    /// `flow::Tunnel`).
    pub(crate) id: u64,
}

impl Asked {
    /// The request a request line makes.
    fn from_line(l: &[u8]) -> Self {
        match method(l) {
            None | Some(b"NOTIFY" | b"SUBSCRIBE" | b"UNSUBSCRIBE") => Self::Nothing,
            Some(b"HEAD") => Self::Head,
            Some(b"CONNECT") => Self::Connect(authority(l.split(|&c| c == b' ').nth(1))),
            Some(_) => Self::Other,
        }
    }
}

/// The host and the port in the URI of a CONNECT request: what is in front of the first colon and
/// the digits behind it (observed, #304: `[::1]:443` and `h:x` count as port 0). The host is
/// compared as text: `a` is not `A`, but all bytes above 0x7f are alike. The
/// URI ends at a NUL.
fn authority(uri: Option<&[u8]>) -> Option<Authority> {
    use std::hash::Hasher;
    let uri = uri?.split(|&c| c == 0).next()?;
    let colon = uri.iter().position(|&c| c == b':')?;
    let (host, at) = (uri.get(..colon)?, colon + 1);
    let digits = uri.get(at..)?.iter().take_while(|c| c.is_ascii_digit());
    let value = digits.fold(0u32, |n, &c| {
        n.wrapping_mul(10).wrapping_add(u32::from(c - b'0'))
    });
    let mut hash = std::hash::DefaultHasher::new();
    for &c in host {
        hash.write_u8(c.min(0x80));
    }
    hash.write_u32(value);
    Some(Authority {
        port: u16::try_from(value).unwrap_or(0),
        id: hash.finish(),
    })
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

/// A message the dissector read in a frame, in the order of the frame, for the conversation's
/// request matching: tshark 4.4 and later put the URI of the request a response answers on the
/// response (observed on 4.4.19, 4.6.4 and 4.6.10; 4.0 and 4.2 do not).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Msg {
    /// A request line, with what it asks for.
    /// `tracked`: a response can answer it (`NOTIFY` and its kin are not).
    Request { target: Target, tracked: bool },
    /// A status line. `shown`: its header section was read to the end, the only response that
    /// takes a request. `interim`: a 1xx code, which leaves the request for the next response.
    /// `at`: where the URI goes among the fields (the end of the message's).
    Response {
        interim: bool,
        shown: bool,
        at: usize,
    },
}

/// The URI of a request as the field has it, and its `http.request.full_uri` if the headers name a
/// host. Both are parts of one text, so that noting the second one costs no string of its own.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Target {
    text: String,
    /// Where the URI starts.
    uri: usize,
    /// Where the full URI ends, which starts the text.
    full: Option<usize>,
}

impl Target {
    fn new(uri: String) -> Self {
        Self {
            text: uri,
            uri: 0,
            full: None,
        }
    }

    pub(crate) fn uri(&self) -> &str {
        self.text.get(self.uri..).unwrap_or_default()
    }

    pub(crate) fn full(&self) -> Option<&str> {
        self.full.and_then(|end| self.text.get(..end))
    }

    /// The fields of a response to the request.
    pub(crate) fn fields(&self) -> impl Iterator<Item = (&'static str, &str)> {
        let full = self.full().map(|text| ("http.request.full_uri", text));
        std::iter::once(("http.request.uri", self.uri())).chain(full)
    }

    /// Whether the URI starts with a scheme that has a host behind it.
    fn names_host(&self) -> bool {
        let starts = |scheme: &str| {
            self.uri()
                .get(..scheme.len())
                .is_some_and(|v| v.eq_ignore_ascii_case(scheme))
        };
        starts("http://") || starts("https://")
    }

    /// The URI is the full one.
    fn is_full(&mut self) {
        self.full = Some(self.text.len());
    }

    /// The full URI is the one of `host`.
    fn at_host(&mut self, host: &str) {
        const SCHEME: &str = "http://";
        let mut text = String::with_capacity(SCHEME.len() + host.len() + self.text.len());
        text.push_str(SCHEME);
        text.push_str(host);
        self.uri = text.len();
        text.push_str(&self.text);
        self.text = text;
        self.is_full();
    }

    /// The request comes in the place of `other`, whose full URI stays when it has none.
    pub(crate) fn in_place_of(self, other: &Self) -> Self {
        match other.full() {
            Some(full) if self.full.is_none() => Self {
                text: format!("{full}{}", self.uri()),
                uri: full.len(),
                full: Some(full.len()),
            },
            _ => self,
        }
    }

    /// Heap bytes it owns (the capacity).
    pub(crate) fn owned(&self) -> usize {
        self.text.capacity()
    }
}

impl Msg {
    /// Heap bytes the strings of the message own (their capacities).
    fn owned(&self) -> usize {
        match self {
            Self::Request { target, .. } => target.owned(),
            Self::Response { .. } => 0,
        }
    }
}

/// Memory a list of messages takes, for the table's accounting: the vector's capacity and what
/// the messages own (a `Response` owns nothing on the heap, by design).
pub(crate) fn msgs_size(msgs: &Vec<Msg>) -> usize {
    msgs.capacity() * size_of::<Msg>() + msgs.iter().map(Msg::owned).sum::<usize>()
}

/// Sets `http.request` or `http.response` once the headers are whole, and notes a status line.
fn name_kind(f: &mut Fields, (request, response): (bool, bool), whole: bool, code: Option<u32>) {
    if whole {
        if response {
            f.set("http.response", bool_text(true, f.compat()));
        } else if request {
            f.set("http.request", bool_text(true, f.compat()));
        }
    }
    if response {
        note_response(f, code, whole);
    }
}

/// Notes a status line for the matching of responses with requests; the URI of the request goes
/// behind the fields of the message.
fn note_response(f: &mut Fields, code: Option<u32>, shown: bool) {
    if f.tracks_uris() {
        let at = f.0.len();
        let interim = code.is_none_or(|c| c < 200);
        f.5.http.push(Msg::Response { interim, shown, at });
    }
}

impl Msg {
    /// The message with its fields `by` places further on.
    pub(crate) fn moved_by(mut self, by: usize) -> Self {
        if let Self::Response { at, .. } = &mut self {
            *at += by;
        }
        self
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
fn request_line(l: &[u8], truncated: bool, f: &mut Fields) -> bool {
    let Some(m) = method(l) else { return false };
    let mut parts = l.splitn(3, |&c| c == b' ');
    parts.next();
    ascii(f, "http.request.method", m);
    let uri = parts.next().unwrap_or(&[]);
    ascii(f, "http.request.uri", uri);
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

/// The last line of headers whose blank line is still to come. Small, as many messages may wait.
#[derive(Debug, Clone, Copy)]
pub(crate) struct OpenLine {
    /// Where it starts.
    start: u32,
    /// How many bytes were there; it does not end in them (the last one may be a CR).
    seen: NonZeroU32,
}

impl OpenLine {
    /// The headers of the message at the start of `d`, which [`extent`] found cut short
    /// ([`Need::OneMore`]). As long as the first line is not finished, or it is and no blank line
    /// comes, `extent` says so again when more bytes follow (see [`awaited`]).
    pub(crate) fn of_headers(d: &[u8]) -> Option<Self> {
        let first = skip_blank(d, 0);
        let (text, next) = line(d, first)?;
        let finished = terminated(d, first, text, next);
        Self::from(d, if finished { next } else { first }, 0)
    }

    /// The same after more bytes came: `None` when one of the lines behind it is blank, or when it
    /// was the first line and is finished.
    pub(crate) fn still_open(self, d: &[u8]) -> Option<Self> {
        Self::from(d, self.start as usize, self.seen.get() as usize)
    }

    fn from(d: &[u8], mut start: usize, seen: usize) -> Option<Self> {
        // (a long line that comes in many pieces is not searched from its start again)
        let new = d.get(seen.saturating_sub(1).max(start)..)?;
        if memchr::memchr2(b'\r', b'\n', new).is_some() {
            while let Some((t, n)) = line(d, start).filter(|(t, n)| terminated(d, start, t, *n)) {
                // (the first line starts at 0 or behind a CRLF, and has three bytes or more)
                if t.is_empty() || start <= 2 {
                    return None;
                }
                start = n;
            }
        }
        Some(Self {
            start: u32::try_from(start).ok()?,
            seen: u32::try_from(d.len()).ok().and_then(NonZeroU32::new)?,
        })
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
        if let Some(field) = text_field(name) {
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

/// The field that shows the value of a header as [`plain`] text.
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

/// What the reassembly makes of the chunks that are there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Chunks {
    /// The body is not complete: one more segment.
    More,
    /// The body is complete.
    End(Walk),
    /// The packet is malformed: nothing of the message is shown and nothing is waited for.
    Broken,
}

/// Where the dissection of a chunked body ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Walk {
    /// What comes after it is the next message.
    pub(crate) end: usize,
    /// The packet is malformed (see [`Walk::is_malformed`]): nothing more is read.
    pub(crate) broken: bool,
    /// It is so because a chunk is not all there: the data, or the two bytes behind it.
    pub(crate) lost: bool,
    /// The data of a chunk is not all there, so the message has no body for the export; with
    /// the data there and the two bytes behind it cut, the chunks so far are the body (observed
    /// with sizes that the reassembly does not wait for: `+1\r\na`).
    pub(crate) short: bool,
}

impl Walk {
    /// Whether tshark takes the packet for malformed. A last chunk with at most one byte behind
    /// it is an error up to 4.2 only (observed on 4.2.2, 4.4.7 and 4.6.4).
    pub(crate) fn is_malformed(self, compat: Compat) -> bool {
        self.broken && (self.lost || compat.is_40_or_42())
    }

    fn at(end: usize) -> Self {
        Self {
            end,
            broken: false,
            lost: false,
            short: false,
        }
    }
}

/// A finished chunk size line as tshark reads it (observed the same on 4.2.2, 4.4.7 and 4.6.4 with
/// one size line per capture).
struct SizeLine {
    /// The size in front of the line, `None` if it is too big for tshark (above 0x80000000). It is
    /// what C's `strtoll` reads in base 16 (white space, a sign and `0x` are fine, no digits are
    /// 0, the greatest or least signed 64-bit number for one beyond them), cut to 32 bits: `-1` and
    /// `8000000000000005` are too big, `100000002` is 2, `-8000000000000005` is 0.
    size: Option<usize>,
    /// The reassembly takes the line for a size too. It is stricter: digits, with `0x` or not, and
    /// behind them the end of the line, a space, a tab, a semicolon or a NUL. At any other line
    /// the body is complete.
    awaited: bool,
}

fn size_line(l: &[u8]) -> SizeLine {
    let blank = |c: &u8| matches!(c, b' ' | 9..=13);
    let text = l.get(l.iter().take_while(|c| blank(c)).count()..);
    let text = text.unwrap_or(&[]);
    let (minus, unsigned) = match text.split_first() {
        Some((b'-', t)) => (true, t),
        Some((b'+', t)) => (false, t),
        _ => (false, text),
    };
    let digits = match unsigned {
        [b'0', b'x' | b'X', t @ ..] if t.first().is_some_and(u8::is_ascii_hexdigit) => t,
        _ => unsigned,
    };
    let (mut value, mut count) = (Some(0u64), 0usize);
    while let Some(digit) = digits.get(count).and_then(|&c| char::from(c).to_digit(16)) {
        value = value
            .and_then(|v| v.checked_mul(16))
            .map(|v| v | u64::from(digit));
        count += 1;
    }
    let number = match value.and_then(|v| i64::try_from(v).ok()) {
        Some(v) if minus => -v,
        Some(v) => v,
        None if minus => i64::MIN,
        None => i64::MAX,
    };
    let fits = |v: u64| v <= 0x8000_0000;
    SizeLine {
        size: usize::try_from(number & 0xffff_ffff)
            .ok()
            .filter(|&n| fits(n as u64)),
        awaited: count > 0
            && unsigned.len() == l.len()
            && value.is_some_and(fits)
            && matches!(digits.get(count), None | Some(b' ' | b'\t' | b';' | 0)),
    }
}

/// Offset after the lines from `at` to a blank one, or to the last finished line.
fn trailers(d: &[u8], mut at: usize) -> usize {
    while let Some((t, after)) = line(d, at).filter(|(t, n)| terminated(d, at, t, *n)) {
        at = after;
        if t.is_empty() {
            break;
        }
    }
    at
}

/// Where in a chunked body a walk over the chunks begins.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum WalkFrom {
    /// At its first size line.
    #[default]
    Start,
    /// At a size line behind a chunk.
    Size,
    /// At the end of a chunk's data, before its line end.
    DataEnd,
}

/// Whether the chunked body is complete, and where it ends, walking the chunks from `start`.
pub(crate) fn chunked_end(d: &[u8], start: usize, from: WalkFrom) -> Chunks {
    let mut pos = start;
    let mut data_ends = from == WalkFrom::DataEnd;
    loop {
        if data_ends {
            // Two bytes follow the chunk data, whatever they are (observed: `5\r\nhelloXX0\r\n` is
            // read like `5\r\nhello\r\n0\r\n`).
            pos = pos.saturating_add(2);
            if pos > d.len() {
                return Chunks::More;
            }
        }
        // A size line that is not finished yet is waited for.
        let Some((text, next)) = line(d, pos).filter(|(t, n)| terminated(d, pos, t, *n)) else {
            return Chunks::More;
        };
        let of = size_line(text);
        match of.size.filter(|_| of.awaited) {
            Some(0) => {
                // Trailer lines up to a blank line. One finished line is enough, whatever it
                // says; no finished line is waited for, but a CR with nothing behind it makes the
                // packet malformed (observed on 4.2.2).
                return match line(d, next) {
                    Some((t, after)) if terminated(d, next, t, after) => {
                        Chunks::End(chunk_walk(d, pos, true))
                    }
                    Some((t, after)) if after > next + t.len() => Chunks::Broken,
                    _ => Chunks::More,
                };
            }
            Some(size) => pos = next.saturating_add(size),
            None => {
                return Chunks::End(chunk_walk(d, pos, pos > start || from != WalkFrom::Start));
            }
        }
        data_ends = true;
    }
}

/// Where the dissection of the chunks from `start` ends, once the reassembly takes the body for
/// complete or does not ask (`more`: there is a chunk in front of `start`). Observed: chunk data
/// that is not all there, or its size too big, makes the packet malformed, and on 4.2.2 a last
/// chunk with at most one byte behind it does too. An empty or unfinished line in place of a size
/// ends the body.
fn chunk_walk(d: &[u8], start: usize, more: bool) -> Walk {
    let mut pos = start;
    loop {
        let found = line(d, pos).filter(|(t, n)| !t.is_empty() && terminated(d, pos, t, *n));
        let Some((text, next)) = found else {
            // Behind a chunk the rest is read as the start of a message, in front of the first one
            // it is all body.
            return Walk::at(if more || pos > start { pos } else { d.len() });
        };
        let size = size_line(text).size;
        if size == Some(0) {
            return Walk {
                broken: next + 1 >= d.len(),
                ..Walk::at(trailers(d, next))
            };
        }
        match size.and_then(|n| next.checked_add(n)) {
            Some(data_end) if data_end.saturating_add(2) <= d.len() => pos = data_end + 2,
            data_end => {
                return Walk {
                    end: d.len(),
                    broken: true,
                    lost: true,
                    short: data_end.is_none_or(|end| end > d.len()),
                };
            }
        }
    }
}

/// Where the data of the chunk at the start of `d` ends.
pub(crate) fn chunk_data_end(d: &[u8]) -> Option<usize> {
    let (text, next) = line(d, 0).filter(|(t, n)| terminated(d, 0, t, *n))?;
    let of = size_line(text);
    next.checked_add(of.size.filter(|_| of.awaited)?)
}

/// Offset in `d` up to which `chunked_end` from `from` has surely passed whole chunks: after each
/// chunk (size line, data, two bytes) that no later byte can change. Bytes before it need not be
/// kept to find the end of the body.
pub(crate) fn chunk_checkpoint(d: &[u8], from: usize) -> usize {
    let mut pos = from;
    while let Some((text, next)) = line(d, pos).filter(|(t, n)| terminated(d, pos, t, *n)) {
        let of = size_line(text);
        let size = of.size.filter(|&n| of.awaited && n > 0);
        match size.and_then(|n| next.checked_add(n)?.checked_add(2)) {
            Some(end) if end <= d.len() => pos = end,
            _ => break,
        }
    }
    pos
}

/// The data of a chunked body, joined. Reads the chunks as [`chunk_walk`] does, and takes what is
/// there of a chunk that is cut short.
pub(crate) fn dechunk(d: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 0;
    while let Some((text, next)) = line(d, pos).filter(|(t, n)| terminated(d, pos, t, *n)) {
        let Some(size) = size_line(text).size.filter(|&n| n > 0) else {
            break;
        };
        let end = next.saturating_add(size).min(d.len());
        out.extend_from_slice(d.get(next..end).unwrap_or(&[]));
        pos = end + 2;
    }
    out
}

/// Whether the chunks end at the first one, if its line is there.
pub(crate) fn first_chunk_is_empty(d: &[u8]) -> Option<bool> {
    let (text, _) = line(d, 0).filter(|(text, _)| !text.is_empty())?;
    Some(size_line(text).size == Some(0))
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
    let kind_request = request_line(first, pos + first.len() == d.len(), f);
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

/// Notes for the packet list what the body adds, or that it is still to come.
fn note_body(
    d: &[u8],
    body: usize,
    (coding, desegment, ignored): (Coding, bool, bool),
    step: &Step,
    f: &mut Fields,
) {
    if !f.has_lines() {
        return;
    }
    let chunked = coding == Coding::Chunked && !ignored;
    let (end, whole) = match *step {
        Step::Incomplete(Need::Chunks) => (None, false),
        Step::Rest { response: true, .. } if desegment => (None, false),
        Step::Done(end) if desegment && end > d.len() => (None, false),
        Step::Done(end) => (Some(end.min(d.len())), end <= d.len()),
        Step::Rest { .. } => (Some(d.len()), true),
        _ => return,
    };
    let Some(end) = end else {
        f.7.open_body = u32::try_from(body).unwrap_or(0);
        f.7.chunked = chunked;
        return;
    };
    let raw = d.get(body..end).unwrap_or_default();
    f.7.chunked = chunked;
    let kind = f.7.body_kind(d);
    crate::info::body::add(kind.notes(raw, whole), f);
    if ignored && !raw.is_empty() {
        f.note_line("(http.odd)", String::new);
    }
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

/// TCP ports that other tshark dissectors own (found by scanning tshark 4.2.2 and 4.6.10 with one
/// request per port): the HTTP heuristic does not run there.
const OTHER_PORTS: &[u16] = &[
    7, 9, 13, 19, 20, 21, 22, 23, 25, 37, 42, 43, 49, 53, 70, 79, 88, 102, 110, 111, 119, 123, 139,
    143, 161, 162, 210, 323, 389, 427, 445, 464, 502, 512, 513, 514, 515, 524, 547, 548, 554, 564,
    587, 639, 647, 674, 705, 854, 862, 873, 925, 988, 1080, 1090, 1099, 1102, 1153, 1194, 1213,
    1433, 1533, 1547, 1723, 1755, 1861, 1863, 1883, 1935, 2099, 2123, 2126, 2152, 2234, 2240, 2269,
    2321, 2322, 2345, 2401, 2404, 2433, 2501, 2502, 2571, 2575, 2812, 2905, 2944, 2945, 3014, 3016,
    3017, 3018, 3019, 3200, 3245, 3246, 3247, 3248, 3268, 3288, 3300, 3306, 3357, 3369, 3452, 3478,
    3632, 3671, 3724, 3804, 3860, 3863, 3868, 3918, 4002, 4059, 4155, 4189, 4223, 4342, 4420, 4551,
    4555, 4556, 4712, 4730, 4739, 4788, 4840, 4880, 5010, 5060, 5084, 5201, 5222, 5253, 5353, 5432,
    5445, 5500, 5501, 5534, 5672, 5683, 5701, 5900, 5901, 5997, 6000, 6001, 6002, 6003, 6004, 6005,
    6006, 6007, 6008, 6009, 6010, 6011, 6012, 6013, 6014, 6015, 6016, 6017, 6018, 6019, 6020, 6021,
    6022, 6023, 6024, 6025, 6026, 6027, 6028, 6029, 6030, 6031, 6032, 6033, 6034, 6035, 6036, 6037,
    6038, 6039, 6040, 6041, 6042, 6043, 6044, 6045, 6046, 6047, 6048, 6049, 6050, 6051, 6052, 6053,
    6054, 6055, 6056, 6057, 6058, 6059, 6060, 6061, 6062, 6063, 6068, 6084, 6121, 6160, 6346, 6379,
    6417, 6566, 6653, 6667, 6668, 6881, 6882, 6883, 6884, 6885, 6886, 6887, 6888, 6889, 7000, 7075,
    7171, 7172, 7236, 7275, 7276, 7680, 7871, 7911, 8009, 8023, 8074, 8554, 8567, 8600, 9009, 9042,
    9092, 9300, 9389, 9418, 9956, 10288, 10809, 11211, 13400, 14001, 15740, 16321, 17500, 17755,
    17756, 19006, 19042, 19043, 19506, 19543, 21064, 22222, 24800, 29418, 34980, 40000, 44321,
    44322, 44818, 48049, 48898, 57000,
];

/// Ports whose dissector takes a segment by its payload, so that a segment it does not take goes on
/// to the next port and to HTTP (found with the oracle, identical on 4.2.2, 4.4.19 and 4.6.10;
/// #210): 500 (ISAKMP) takes 28 bytes and more, 199 (SMUX) takes a payload that starts with 0x41
/// to 0x44 (the tags of the close, register and commit PDUs; of HTTP's first letters `B`, `C` and
/// `D` are among them).
fn takes_payload(port: u16, d: &[u8]) -> bool {
    match port {
        500 => d.len() >= 28,
        199 => matches!(d.first(), Some(0x41..=0x44)),
        _ => false,
    }
}

/// TCP ports tshark hands to its HTTP dissector; elsewhere it guesses, see [`heuristic`].
const HTTP_TCP_PORTS: [u16; 10] = [80, 3128, 3132, 5985, 8080, 8088, 11371, 1900, 2869, 2710];

/// Which dissector tshark gives a TCP segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Owner {
    Http,
    Dns,
    Ntp,
    /// 4.4 and later: the HTTP/2 heuristic takes the connection preface on any free port.
    Http2,
    /// A dissector this crate does not have: nothing is added.
    Other,
    /// Port 9955 and a payload `AllJoyn` takes: like [`Owner::Other`], and the conversation stays
    /// with that dissector, so later segments are not HTTP either.
    Alljoyn,
}

/// Whether another dissector owns `port` of a segment (`dst`: it is the destination port). The
/// table is the union over releases; found by scanning all ports (`tools/oracle/scan_tcp.py`) on
/// 4.2.2, 4.4.19 and 4.6.10: a few ports belong to some releases only, one only as source port.
pub(crate) fn claimed(port: u16, dst: bool, compat: Compat) -> bool {
    if OTHER_PORTS.binary_search(&port).is_err() {
        return false;
    }
    let (v42, v44, v46) = (
        compat.is_40_or_42(),
        compat == Compat::V44,
        matches!(compat, Compat::V46 | Compat::V46Early),
    );
    match port {
        502 | 4059 | 8600 | 9042 | 10809 => v46,
        2905 | 3300 | 6566 => v44 || v46,
        925 | 4420 | 8009 => v42 || v44,
        29418 => v42,
        1755 => !dst,
        _ => true,
    }
}

/// The TCP port of HART-IP.
const HART_IP_PORT: u16 = 5094;

/// Whether the port search of [`tcp_owner`] gets as far as HART-IP's port: no lower port of the
/// segment belongs to HTTP, DNS or another dissector. Its dissector then decides first (see
/// `hart::feed`); a segment it does not take goes on to the next port.
pub(crate) fn hart_reached(src: u16, dst: u16, compat: Compat) -> Hart {
    let order = if src < dst {
        [(src, false), (dst, true)]
    } else {
        [(dst, true), (src, false)]
    };
    for (port, is_dst) in order {
        if port == HART_IP_PORT {
            // HTTP by port is tried after HART-IP; HTTP by the heuristic binds the conversation,
            // which is looked up before any port.
            let other = if port == src { dst } else { src };
            return if HTTP_TCP_PORTS.contains(&other) {
                Hart::Always
            } else {
                Hart::UntilBound
            };
        }
        if HTTP_TCP_PORTS.contains(&port)
            || matches!(port, 53 | 5353)
            || claimed(port, is_dst, compat)
        {
            return Hart::No;
        }
    }
    Hart::No
}

/// Whether and when HART-IP looks at a segment first (see `hart_reached`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum Hart {
    /// Its port is not reached.
    #[default]
    No,
    /// Every segment; the other port is one of HTTP's.
    Always,
    /// Until the HTTP heuristic has bound the conversation.
    UntilBound,
}

/// The TCP port of `AllJoyn` (ARDP) that takes some payloads before HTTP can see them.
const ALLJOYN_PORT: u16 = 9955;

/// Whether the dissector of [`ALLJOYN_PORT`] takes a payload: found by trying every value of the
/// first two bytes (tshark 4.2.2, 4.4.19, 4.6.4, 4.6.10 agree): the first byte is even and not 0, the
/// second one is at least 17 without its top bit. Nothing else in the payload matters, not even
/// its length beyond the two bytes. Any HTTP method that starts with an even letter (`POST`, `HEAD`,
/// `PUT`, `DELETE`, ...) is taken; `GET` and `OPTIONS` start with an odd one.
fn alljoyn_takes(d: &[u8]) -> bool {
    matches!(d, [b0, b1, ..] if b0 % 2 == 0 && *b0 != 0 && b1 & 0x7f >= 17)
}

/// Whether the HTTP dissector owns the TCP port.
pub(crate) fn owns(port: u16) -> bool {
    HTTP_TCP_PORTS.contains(&port)
}

/// Whether the HTTP that [`tcp_owner`] found was found by the heuristic (neither port is HTTP's):
/// only then does tshark bind the conversation to HTTP. A segment of a conversation that went to
/// HTTP by its port is looked up by port again, so another dissector's port can still take it.
#[inline]
pub(crate) fn by_heuristic(src: u16, dst: u16) -> bool {
    !HTTP_TCP_PORTS.contains(&src) && !HTTP_TCP_PORTS.contains(&dst)
}

/// The dissector for a segment with these ports: the lower port is tried first, then the higher
/// one, each against the table of ports; a port owned by another dissector ends the search. Only
/// when neither port is owned does the HTTP heuristic look at the payload.
pub(crate) fn tcp_owner(src: u16, dst: u16, d: &[u8], compat: Compat) -> Owner {
    segment_owner(src, dst, d, compat, true)
}

pub(crate) fn segment_owner(src: u16, dst: u16, d: &[u8], compat: Compat, ntp: bool) -> Owner {
    let order = if src < dst {
        [(src, false), (dst, true)]
    } else {
        [(dst, true), (src, false)]
    };
    for (port, is_dst) in order {
        if HTTP_TCP_PORTS.contains(&port) {
            // The lower port may be one of TLS, which takes everything but text (observed, #304).
            let lower = src.min(dst);
            let tls = port != lower
                && crate::protoports::name(crate::protoports::TCP, lower, lower == dst, compat)
                    == Some("tls")
                && !d.is_empty()
                && !crate::tls::is_text(d);
            return if tls { Owner::Other } else { Owner::Http };
        }
        if matches!(port, 53 | 5353) {
            return Owner::Dns;
        }
        if port == 123 {
            if !ntp {
                continue;
            }
            return Owner::Ntp;
        }
        if port == ALLJOYN_PORT && alljoyn_takes(d) {
            return Owner::Alljoyn;
        }
        if claimed(port, is_dst, compat) || takes_payload(port, d) {
            return Owner::Other;
        }
    }
    if heuristic(d) {
        Owner::Http
    } else if !compat.is_40_or_42() && d.starts_with(H2_MAGIC) {
        Owner::Http2
    } else {
        Owner::Other
    }
}

/// Whether tshark's heuristic takes a TCP segment on a port nobody owns for HTTP: the first line
/// is terminated and ends in `HTTP/1.x` (a request, or anything that looks like one) or starts with
/// `HTTP/1.` (a status line).
fn heuristic(d: &[u8]) -> bool {
    let Some(end) = memchr::memchr2(b'\r', b'\n', d) else {
        return false;
    };
    // a CR at the very end may be the start of CRLF: tshark waits for more
    if d.get(end) == Some(&b'\r') && end + 1 == d.len() {
        return false;
    }
    let Some(l) = d.get(..end) else { return false };
    // Observed on 4.2.2: behind an empty first line (or one of one byte) the last eight (seven)
    // bytes of the segment are looked at instead of the end of that line.
    if let 0 | 1 = l.len() {
        return d
            .len()
            .checked_sub(8 - l.len())
            .and_then(|at| d.get(at..at + 7))
            .is_some_and(|t| t.eq_ignore_ascii_case(b"HTTP/1."));
    }
    // Found with the oracle: no method is needed. A line that ends in `HTTP/1.x` (any case, any
    // last character) and is longer than that is taken, a bare `HTTP/1.x` is not; otherwise a
    // line starting with `HTTP/1.` (any case) is.
    let tail = l.len().checked_sub(8).and_then(|at| l.get(at..));
    if tail.is_some_and(|t| {
        t.get(..7)
            .is_some_and(|h| h.eq_ignore_ascii_case(b"HTTP/1."))
    }) {
        return l.len() > 8;
    }
    l.get(..7)
        .is_some_and(|h| h.eq_ignore_ascii_case(b"HTTP/1."))
}

#[cfg(test)]
mod pin_tests;

#[cfg(test)]
mod payload_port_tests {
    use super::*;

    #[test]
    fn a_blank_line_and_two_lengths_are_malformed_items() {
        let malformed = |d: &[u8], cut| {
            let mut f = Fields::default();
            dissect(d, false, cut, &mut f);
            assert!(!f.chain().contains(&"_ws.malformed"));
            f.fieldless_protocol("_ws.malformed")
        };
        for (data, expected) in [
            (&b"GET / HTTP/1.1\r\n\r\n"[..], false),
            (b"\r\nGET / HTTP/1.1\r\n\r\n", true),
            (b"\nGET / HTTP/1.1\r\n\r\n", false),
            (b"GET / HTTP/1.1\r\n\r\n\r\nGET / HTTP/1.1\r\n\r\n", true),
            (b"GET / HTTP/1.1\r\n\r\n\r\n", false),
            (
                b"GET / HTTP/1.1\r\nContent-Length: 2\r\nTransfer-Encoding: gzip\r\n\r\nab",
                true,
            ),
            (
                b"GET / HTTP/1.1\r\nTransfer-Encoding: gzip\r\nContent-Length: 2\r\n\r\nab",
                true,
            ),
            (
                b"GET / HTTP/1.1\r\nTransfer-Encoding: gzip\r\nContent-Length: x\r\n\r\nab",
                false,
            ),
            (
                b"GET / HTTP/1.1\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\nab",
                false,
            ),
        ] {
            assert_eq!(malformed(data, false), expected, "{}", data.escape_ascii());
        }
        // Only in front of printable bytes, and of one only when more of them were not captured.
        assert!(blank_before(b"\r\nab", 0, 2, false) && !blank_before(b"\r\n\0b", 0, 2, false));
        assert!(blank_before(b"\r\na", 0, 2, true) && !blank_before(b"\r\na", 0, 2, false));
    }

    #[test]
    fn every_method_is_found_at_the_start_of_a_line() {
        for name in METHODS {
            assert!(name.len() <= LONGEST_METHOD);
            assert_eq!(method(name.as_bytes()), Some(name.as_bytes()));
            let line = format!("{name} {}", "x".repeat(100));
            assert_eq!(method(line.as_bytes()), Some(name.as_bytes()));
        }
        assert_eq!(method(&[b'x'; 100]), None);
        assert_eq!(method(b"GETS / HTTP/1.1"), None);
    }

    #[test]
    fn long_lines_still_use_the_first_terminator() {
        for len in [15, 16, 31, 32, 63, 64, 1000, 65536] {
            let mut data = vec![b'x'; len];
            data.extend_from_slice(b" HTTP/1.1");
            let end = data.len();
            assert!(!heuristic(&data));
            data.push(b'\r');
            assert!(!heuristic(&data));
            data.extend_from_slice(b"\nHost: test\n\r");
            assert!(heuristic(&data));
            assert_eq!(
                line(&data, 0).map(|(l, n)| (l.len(), n)),
                Some((end, end + 2))
            );
            assert_eq!(
                line(&data, end + 2),
                Some((b"Host: test".as_slice(), end + 13))
            );
            assert_eq!(line(&data, end + 13), Some((b"".as_slice(), end + 14)));
        }
    }

    #[test]
    fn ports_500_and_199_take_a_segment_by_its_payload() {
        let get = b"GET /a HTTP/1.1\r\nHost: \r\n\r\n"; // 27 bytes
        let long = b"GET /a HTTP/1.1\r\nHost: a\r\n\r\n"; // 28 bytes
        for (src, dst) in [(40001, 500), (500, 40001)] {
            assert_eq!(tcp_owner(src, dst, get, Compat::V42), Owner::Http);
            assert_eq!(tcp_owner(src, dst, long, Compat::V42), Owner::Other);
        }
        let delete = b"DELETE /a HTTP/1.1\r\nHost: a\r\n\r\n";
        assert_eq!(tcp_owner(40001, 199, long, Compat::V46), Owner::Http);
        assert_eq!(tcp_owner(40001, 199, delete, Compat::V46), Owner::Other);
        // The next port is looked at when the first one does not take the segment.
        assert_eq!(tcp_owner(199, 8080, long, Compat::V46), Owner::Http);
        assert_eq!(tcp_owner(199, 8080, delete, Compat::V46), Owner::Other);
        assert!(by_heuristic(199, 40001));
        assert!(!by_heuristic(199, 8080));
    }
}

#[cfg(test)]
mod open_line_tests {
    use super::*;

    /// The headers so far, split anywhere, wait for [`OpenLine`] only when they do for [`extent`],
    /// which reads all of them again (#893).
    #[test]
    fn an_open_line_waits_as_long_as_the_whole_message_does() {
        let heads: &[&[u8]] = &[
            b"no message",
            b"GET / HTTP/1.1",
            b"HTTP/1.1 200 OK",
            b"\r\nPOST /a",
            b"ICY 200",
        ];
        let ends: &[&[u8]] = &[b"\r\n", b"\n", b"\r", b"\r\r\n", b"\n\r"];
        let lines: &[&[u8]] = &[
            b"X: y",
            b"no colon",
            b"GET / HTTP/1.1",
            b"Content-Length: 3",
            b" ",
        ];
        let wait = |d: &[u8]| {
            let mut f = Fields::scratch(Compat::V46);
            extent(d, Reply::Plain, &mut f).0 == Extent::More(Need::OneMore)
        };
        let mut waits = 0;
        for (n, head) in heads.iter().enumerate() {
            for pick in 0..ends.len() * lines.len() * ends.len() {
                let (one, two) = (pick % ends.len(), pick / ends.len() / lines.len());
                let mut d = head.to_vec();
                d.extend_from_slice(ends[one]);
                d.extend_from_slice(lines[pick / ends.len() % lines.len()]);
                d.extend_from_slice(ends[two]);
                d.extend_from_slice(b"A: b\r\n\r\n");
                for step in 1..5 {
                    let mut open: Option<OpenLine> = None;
                    for at in (n % 3 + 1..=d.len()).step_by(step) {
                        let part = &d[..at];
                        open = open.and_then(|line| line.still_open(part));
                        let known = open.is_some();
                        assert!(!known || wait(part), "{}", part.escape_ascii());
                        // Otherwise all of it is read again, as the reassembly does.
                        open = open.or_else(|| {
                            let more = wait(part);
                            more.then(|| OpenLine::of_headers(part)).flatten()
                        });
                        assert_eq!(open.is_some(), wait(part), "{}", part.escape_ascii());
                        waits += u32::from(known);
                    }
                }
            }
        }
        assert!(waits > 5000);
    }
}

#[cfg(test)]
mod tests {
    use super::{TAKEN, gif_throws, listed};

    /// Cut at every length, a GIF is read only where a block ends (observed on tshark 4.2.2,
    /// 4.4.19 and 4.6.4, #719): after the palette (25), the extension (33), the image (48), the file (49).
    #[test]
    fn gif_is_cut_between_blocks() {
        let mut gif = b"GIF89a\x01\0\x01\0\x81\0\0".to_vec();
        gif.extend_from_slice(&[0, 0x11, 0x22].repeat(4));
        gif.extend_from_slice(b"\x21\xf9\x04\0\0\0\0\0");
        gif.extend_from_slice(b"\x2c\0\0\0\0\x01\0\x01\0\0\x02\x02\x44\x01\0\x3b");
        assert_eq!(gif.len(), 49);
        let ends: Vec<usize> = (0..=gif.len())
            .filter(|&n| !gif_throws(&gif[..n]))
            .collect();
        assert_eq!(
            ends,
            [
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 25, 33, 48,
                49
            ]
        );
        // A byte that starts no block is skipped, and nothing behind the trailer is read.
        assert!(!gif_throws(&[&gif[..33], b"\x99\x01"].concat()));
        assert!(!gif_throws(&[&gif[..], b"JUNKJUNK"].concat()));
        // Not the signature of a GIF.
        gif[3] = b'9';
        assert!(!gif_throws(&gif[..30]));
    }

    #[test]
    fn every_type_is_found_in_any_case() {
        let names: Vec<&[u8]> = TAKEN.split(|b| *b == b'\n').collect();
        let (last, names) = names.split_last().unwrap();
        assert_eq!((last.len(), names.len()), (0, 303));
        for name in names {
            assert!(listed(name) && listed(&name.to_ascii_uppercase()));
            let mut longer = name.to_vec();
            longer.push(b'x');
            for other in [&longer[..], &name[1..], &name[..name.len() - 1]] {
                assert_eq!(listed(other), names.contains(&other));
            }
        }
        for other in [&b""[..], b"\n", b"/", b"text/none", b"application/json\n"] {
            assert!(!listed(other));
        }
    }
}
