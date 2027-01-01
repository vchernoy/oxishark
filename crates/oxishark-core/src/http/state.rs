//! What the dissector keeps of the messages it read, from one to the next and for the reassembly
//! and the flows: the HTTP/2 preface of a body (`Preface`), what the headers of the message read
//! last said (`Switch`), the messages of a payload (`Read`), and the request a response answers
//! (`Asked`, `Authority`).

use super::{Compat, Media, h2_magic, line, media_name, method, size_line, terminated};
use crate::info::body::{Kind, Packed, Start};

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
    pub(super) fn of(d: &[u8], compat: Compat) -> Self {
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
    pub(super) upgrade: bool,
    /// The conversation is no longer HTTP from the next segment on.
    pub(crate) switched: bool,
    /// The `Content-Type` of the message read last: 0 none, 1 `text/...`, 2 anything else.
    pub(crate) ctype: u8,
    /// Where the value of the last `Content-Type` of the message being read is, and whether a
    /// `Content-Encoding` keeps the dissector of the body from seeing the bytes as they are.
    pub(super) media: (u32, u32),
    /// Where the value of the last `Host` of the message being read is.
    pub(super) host: (u32, u32),
    pub(super) coded: bool,
    /// It is packed with gzip.
    pub(super) gzip: bool,
    /// For the packet list: where the body starts of a message that goes on behind the data (0: none
    /// does), and whether it is in chunks.
    pub(super) open_body: u32,
    pub(super) chunked: bool,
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
    /// See [`super::Walk::short`].
    pub(crate) lost: bool,
    /// The messages read.
    pub(crate) read: Read,
    /// The start line to come is one among the headers of the message, not its first.
    pub(crate) within: bool,
    /// Only when reassembling a chunked body: what is shown ends at a line with no colon, so
    /// nothing after the body is read.
    pub(crate) last: bool,
}

impl Switch {
    /// Which dissector gets the body of the message read last, whose data was `d`.
    pub(super) fn media_of(&self, d: &[u8], compat: Compat) -> Media {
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
    pub(super) fn body_kind(&self, d: &[u8]) -> Kind {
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
    pub(super) fn no_headers_yet(&mut self) {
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
    /// There is a blank line in front of that data that tshark objects to (see [`super::MALFORMED`]).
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
    pub(super) fn from_line(l: &[u8]) -> Self {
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
