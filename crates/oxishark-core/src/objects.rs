//! HTTP objects: the message bodies `tshark --export-objects http,<dir>` writes to files.
//!
//! [`HttpObjects`] takes every frame in file order and puts the HTTP messages of each TCP
//! conversation together the way tshark's reassembly does (the message boundaries come from the
//! same code as the HTTP fields, `http::extent`); each finished message whose body is not
//! empty becomes an [`HttpObject`]: the body with its chunked transfer coding and its content
//! coding undone, the frame where the message ended, the host and content type, and the file name
//! tshark proposes for it. [`names::Names`] then numbers the names that repeat.
//!
//! What was observed (tshark 4.2.2, the cases are in `docs/tshark-behaviour.md`, "Export objects"):
//!
//! - Requests with a body (a POST) are objects too, named after their own URI.
//! - A response is named after the newest request of its conversation that no response took yet;
//!   one request answers one response (with pipelined requests the first response takes the last
//!   request, the others have none). A `1xx` response takes no request.
//! - Data that starts no message (a "continuation") is an object of its own when it starts with a
//!   printable ASCII byte; it is named after the request that a message earlier in the same frame
//!   had (a request, or a response's request), if any.
//! - An object with no request is `object<frame>` plus `.<content type>`.
//! - A message that is not complete (a lost segment, the capture ends, a body to the end of the
//!   connection that ends with a RST) gives no object, and neither does an empty body or a body
//!   whose content coding cannot be undone.

mod decode;
pub mod names;

use crate::capture::Frame;
use crate::dissect::{Compat, FieldPlan, Fields};
use crate::flow::{Addr, Flows, Limits, Prefs};
use crate::http::{self, Extent, Need, Reply};
use crate::note::Note;
use crate::reasm::{self, Heads, Input, Pending};
use std::collections::{HashMap, VecDeque};

/// The largest message kept, in bytes; a bigger one is given up (and counted, see
/// [`HttpObjects::dropped`]).
pub const MAX_MESSAGE: usize = 256 << 20;
/// The most conversations followed at once; frames of further ones are ignored (and counted).
pub const MAX_CONVERSATIONS: usize = 1 << 20;

/// One exported object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpObject {
    /// The frame in which the message ended.
    pub frame: u64,
    /// The `Host` header of the request, as bytes (empty when there is no request).
    pub host: Vec<u8>,
    /// The message's `Content-Type` header, as it is (empty when there is none).
    pub content_type: Vec<u8>,
    /// The file name tshark proposes, before [`names::Names`] numbers repeated names.
    pub name: Vec<u8>,
    /// The body.
    pub data: Vec<u8>,
}

/// Request URI and host: what names a response's object.
#[derive(Debug, Clone, Default)]
struct Request {
    uri: Vec<u8>,
    host: Vec<u8>,
}

/// One direction of a conversation: the state of [`reasm::feed`].
#[derive(Debug, Clone, Default)]
struct Dir {
    pending: Option<Box<Pending>>,
    stash: Vec<Pending>,
    done: Option<reasm::Built>,
}

/// What both directions share.
#[derive(Debug, Clone, Default)]
struct Shared {
    /// The newest request no response took yet.
    slot: Option<Request>,
    /// The request of the last message read in frame `info_frame`.
    info: Option<Request>,
    info_frame: u64,
    /// A response in frame `info_frame` answers no request: `info` is `None`, but a NOTIFY behind it
    /// takes the place (observed). `Some(true)`: it is a `1xx` response, so the next one is named
    /// after the NOTIFY too.
    info_open: Option<bool>,
    /// How the responses are read (see `reasm::Heads`).
    heads: Heads,
    /// The conversation went over to another protocol (HTTP/2, an upgrade).
    switched: bool,
}

impl Shared {
    /// How a message that starts like `d` is read, if it is a response.
    fn reply(&self, response: bool) -> Reply {
        if response {
            self.heads.front()
        } else {
            Reply::Plain
        }
    }

    fn info(&self, frame: u64) -> Option<&Request> {
        self.info.as_ref().filter(|_| self.info_frame == frame)
    }
}

#[derive(Debug, Clone, Default)]
struct Conv {
    /// The endpoint whose segments are direction 0.
    first: Option<(Addr, u16)>,
    dirs: [Dir; 2],
    shared: Shared,
}

/// Whether `d` starts a response.
fn is_response(d: &[u8]) -> bool {
    d.starts_with(b"HTTP/") || d.starts_with(b"ICY")
}

/// Collects the HTTP objects of a capture. Feed it every frame in file order with
/// [`HttpObjects::frame`] (or [`HttpObjects::add`] with a dissection already made), and take the
/// finished objects with [`HttpObjects::pop`] as they come.
#[derive(Debug)]
pub struct HttpObjects {
    /// The sequence analysis and the conversation numbers (`tcp.stream`).
    flows: Flows,
    /// By `tcp.stream`, and how many CONNECT tunnels the segments are inside of.
    convs: HashMap<(u32, u8), Conv>,
    /// HTTP over UDP (SSDP): the request matching of each pair of endpoints.
    udp: HashMap<(Addr, u16, Addr, u16), Shared>,
    ready: VecDeque<HttpObject>,
    /// No field is wanted, only the messages.
    plan: FieldPlan,
    compat: Compat,
    dropped: u64,
    max_message: usize,
}

impl HttpObjects {
    /// An exporter that imitates the given tshark release.
    #[must_use]
    pub fn new(compat: Compat) -> Self {
        Self::with_limit(compat, MAX_MESSAGE)
    }

    /// The same with another limit on the size of one message.
    #[must_use]
    pub fn with_limit(compat: Compat, max_message: usize) -> Self {
        let mut flows = Flows::new(Prefs::default(), Limits::default());
        flows.tap_http();
        Self {
            flows,
            convs: HashMap::new(),
            udp: HashMap::new(),
            ready: VecDeque::new(),
            plan: FieldPlan::new(std::iter::empty()),
            compat,
            dropped: 0,
            max_message,
        }
    }

    /// Messages given up because they were too big, or conversations ignored because there were
    /// too many.
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    /// The next finished object, in the order tshark finds them.
    pub fn pop(&mut self) -> Option<HttpObject> {
        self.ready.pop_front()
    }

    /// Dissects `fr` and takes its TCP segment.
    pub fn frame(&mut self, fr: &Frame<'_>) {
        let f = crate::dissect::dissect_as(fr, self.compat);
        self.add(fr, &f);
    }

    /// Takes the TCP segment of `fr`, dissected (by [`crate::dissect()`]) into `f`.
    pub fn add(&mut self, fr: &Frame<'_>, f: &Fields) {
        if f.7.udp {
            self.datagram(fr, f);
        }
        let Some(Note::Segment(ann)) = self.flows.annotate(fr, f) else {
            return;
        };
        let Some(seg) = f.segment().filter(|s| !s.in_error) else {
            return;
        };
        // What the reassembly of the HTTP fields is fed: the segment's payload, or what HTTP
        // gets of it, with the analysis flags (none when another protocol took the segment).
        let takes = self.takes_request(&ann, f);
        let Some(input) = self.flows.take_http_input() else {
            // (a piece the flows keep for the reassembly: it shows what it holds of HTTP)
            if takes {
                if let Some(conv) = self.convs.get_mut(&(ann.stream_number(), 0)) {
                    conv.shared.slot = None;
                }
            }
            return;
        };
        let stream = (ann.stream_number(), input.tunnel);
        if !self.convs.contains_key(&stream) && self.convs.len() >= MAX_CONVERSATIONS {
            self.dropped += 1;
            return;
        }
        let conv = self.convs.entry(stream).or_default();
        let first = *conv.first.get_or_insert((seg.src, seg.sport));
        let d = usize::from(first != (seg.src, seg.sport));
        if conv.shared.switched {
            return;
        }
        if input.alone {
            let mut out = Out {
                ready: &mut self.ready,
                compat: self.compat,
            };
            let mut rest = &input.payload[..];
            while !rest.is_empty() && !conv.shared.switched {
                let end = out.alone(&mut conv.shared, rest, fr.number, true);
                rest = rest.get(end.max(1)..).unwrap_or_default();
            }
            // (the cut response ends the frame: the messages in front of it had the request)
            if takes {
                conv.shared.slot = None;
            }
            return;
        }
        let input = Input {
            frame: 0, // (only for the fields)
            seq: input.seq,
            fin: input.fin,
            payload: &input.payload,
            candidate: input.candidate,
            role: input.role,
            keep: self.max_message,
        };
        let mut out = Out {
            ready: &mut self.ready,
            compat: self.compat,
        };
        let Conv { dirs, shared, .. } = conv;
        if let Some(dir) = dirs.get_mut(d) {
            let mode = (self.compat, &self.plan);
            let heads = &mut shared.heads;
            let (slot, stash, done) = (&mut dir.pending, &mut dir.stash, &mut dir.done);
            let o = reasm::feed(slot, stash, done, &input, mode, heads);
            self.dropped += o.too_big;
            for t in o.taken {
                if t.message {
                    out.track_ahead(shared, &t.ahead, fr.number);
                    out.message(shared, &t.data, fr.number, (&t.ahead, t.reply, t.lost));
                } else {
                    // The HTTP/2 connection preface too is an object (observed), then the
                    // conversation is HTTP/2's.
                    out.continuation(shared, &t.data, fr.number);
                }
            }
            shared.switched |= o.switched;
        }
        if takes {
            shared.slot = None;
        }
    }
}

impl HttpObjects {
    /// 4.4 and later: a response whose headers end inside a line takes the request of its
    /// conversation, though it shows nothing (the rule of `Conv::show_uris`, #64), so the object
    /// that ends later is named after its frame (observed, #1036).
    fn takes_request(&self, ann: &crate::flow::Annotation, f: &Fields) -> bool {
        !self.compat.is_40_or_42()
            && ann.shows_plain()
            && f.5.http.iter().any(|m| {
                matches!(
                    m,
                    http::Msg::Response {
                        interim: false,
                        shown: false,
                        ..
                    }
                )
            })
    }

    /// A UDP datagram that went to HTTP (SSDP): its first message, with no reassembly.
    fn datagram(&mut self, fr: &Frame<'_>, f: &Fields) {
        let Some((one, other, payload)) = crate::stats::udp_datagrams(fr, f).last() else {
            return;
        };
        let (low, high) = if one <= other {
            (one, other)
        } else {
            (other, one)
        };
        let key = (low.0, low.1, high.0, high.1);
        if !self.udp.contains_key(&key) && self.udp.len() >= MAX_CONVERSATIONS {
            self.dropped += 1;
            return;
        }
        let sh = self.udp.entry(key).or_default();
        let mut out = Out {
            ready: &mut self.ready,
            compat: self.compat,
        };
        out.alone(sh, payload, fr.number, false);
    }
}

/// Where finished objects go, and the settings the reading needs.
struct Out<'a> {
    ready: &'a mut VecDeque<HttpObject>,
    compat: Compat,
}

impl Out<'_> {
    /// Reads the first message of data that is not reassembled, and returns where it ends. `cut`: the
    /// capture has only the start of the data.
    fn alone(&mut self, sh: &mut Shared, payload: &[u8], frame: u64, cut: bool) -> usize {
        let mut tmp = Fields::scratch(self.compat);
        let response = is_response(payload.trim_ascii_start());
        let reply = sh.reply(response);
        let (ext, start, line) = http::extent(payload, reply, &mut tmp);
        let end = match ext {
            Extent::NotMessage => {
                self.continuation(sh, payload, frame);
                return payload.len();
            }
            Extent::Complete(e) => e.min(payload.len()),
            Extent::More(Need::Bytes(e)) => start.saturating_add(e).min(payload.len()),
            Extent::More(_) => payload.len(),
        };
        sh.heads.note(tmp.7.read);
        let chunks = tmp.7.body > 0;
        let cut_short = match ext {
            // The headers or a chunk do not end here.
            Extent::More(Need::OneMore | Need::Chunks) => true,
            // Chunks are not looked at then (4.2.2; 4.4.7 and 4.6.4 read them).
            _ => chunks && self.compat.is_40_or_42(),
        };
        if cut && cut_short {
            let (first, _) = http::line(payload, 0).unwrap_or_default();
            let message = response || http::method(first).is_some() || first.contains(&b':');
            if !message && payload.len() > 1 {
                self.continuation(sh, payload, frame);
            }
            return payload.len();
        }
        let ahead = payload.get(..line).unwrap_or_default();
        self.track_ahead(sh, ahead, frame);
        let m = payload.get(line..end).unwrap_or_default();
        self.message(sh, m, frame, (ahead, reply, tmp.7.lost));
        end
    }

    /// Data that starts no message: after one CRLF, if it starts with one, an object when it
    /// starts with a printable ASCII byte and has more than one (observed: a bare LF in front is not
    /// skipped here).
    fn continuation(&mut self, sh: &Shared, data: &[u8], frame: u64) {
        let data = data.strip_prefix(b"\r\n").unwrap_or(data);
        if data.len() < 2 || !data.first().is_some_and(|c| (0x20..0x7f).contains(c)) {
            return;
        }
        let (name, host) = match sh.info(frame) {
            Some(r) => (names::from_uri(&r.uri), r.host.clone()),
            None => (names::from_frame(frame, None), Vec::new()),
        };
        self.ready.push_back(HttpObject {
            frame,
            host,
            content_type: Vec::new(),
            name,
            data: data.to_vec(),
        });
    }

    /// Updates the request matching for the message `m`, read as `parsed`.
    fn track(sh: &mut Shared, m: &[u8], parsed: &mut Parsed, frame: u64) {
        if sh.info_frame != frame {
            sh.info = None;
            sh.info_open = None;
            sh.info_frame = frame;
        }
        // NOTIFY and its kin are not tracked: no response takes them, and their own bodies are
        // named like those of messages with no request (observed). Behind another request or a
        // response in the same frame they take its place, though (4.2.2, 4.4.7 and 4.6.4).
        if matches!(
            request_method(m),
            Some(b"NOTIFY" | b"SUBSCRIBE" | b"UNSUBSCRIBE")
        ) {
            if let (Kind::Request(uri), Some(info)) = (&parsed.kind, &mut sh.info) {
                info.uri.clone_from(uri);
                info.host.clone_from(&parsed.host);
                if let Some(slot) = &mut sh.slot {
                    slot.clone_from(info);
                }
            } else if let (Kind::Request(uri), Some(interim)) = (&parsed.kind, sh.info_open) {
                sh.info = Some(Request {
                    uri: uri.clone(),
                    host: parsed.host.clone(),
                });
                if interim && sh.slot.is_none() {
                    sh.slot.clone_from(&sh.info);
                }
            }
            parsed.kind = Kind::Headers;
        }
        match &parsed.kind {
            Kind::Request(uri) => {
                let request = Request {
                    uri: uri.clone(),
                    host: parsed.host.clone(),
                };
                sh.info = Some(request.clone());
                sh.slot = Some(request);
            }
            Kind::Response(code) if (100..200).contains(code) => sh.info.clone_from(&sh.slot),
            Kind::Response(_) => sh.info = sh.slot.take(),
            Kind::Headers => {}
        }
        if let Kind::Response(code) = parsed.kind {
            sh.info_open = Some((100..200).contains(&code));
        }
    }

    /// The start lines that come in front of the last one of a message (`ahead`, in the same
    /// frame) take their turn in the request matching, one after the other, but have no body
    /// (observed: `GET /a`, then `200 OK` with a body, names the object `a`).
    fn track_ahead(&self, sh: &mut Shared, ahead: &[u8], frame: u64) {
        let mut starts = Vec::new();
        let mut pos = 0;
        while let Some((line, next)) = http::line(ahead, pos) {
            if http::method(line).is_some() || is_response(line) {
                starts.push(pos);
            }
            pos = next;
        }
        for (i, &at) in starts.iter().enumerate() {
            let to = starts.get(i + 1).copied().unwrap_or(ahead.len());
            let part = ahead.get(at..to).unwrap_or_default();
            let mut parsed = Parsed::new(part, self.compat);
            Self::track(sh, part, &mut parsed, frame);
        }
    }

    /// One complete message (from its first line): updates the request matching, and its body,
    /// if any, becomes an object.
    ///
    /// `reply`: the request a response answers. One to a HEAD request that says it is chunked has
    /// no body for the reassembly, but tshark still walks chunks in the bytes after it (they are
    /// in `m`): they are its body, an object even when it is empty (observed). `lost`: the chunks
    /// run past the end of the data, the packet is malformed and has no object.
    fn message(
        &mut self,
        sh: &mut Shared,
        m: &[u8],
        frame: u64,
        (ahead, reply, lost): (&[u8], Reply, bool),
    ) {
        let mut parsed = Parsed::new(m, self.compat);
        // The coding the lines of the start lines in front of it said is the last message's too
        // (observed, #1035).
        // (a message that has no complete chunk size line behind its headers is no chunked body
        // and no other: the reassembly did not wait for chunks after a first line with no body,
        // and what comes in a later segment is read on its own — whether the chunked coding was
        // carried from ahead, #1035, or is the last message's own, #1151)
        let said = Parsed::coding_of(ahead);
        let carried = said.0 && !matches!(parsed.kind, Kind::Headers);
        parsed.chunked |= carried;
        parsed.packed |= said.1;
        Self::track(sh, m, &mut parsed, frame);
        if (carried || parsed.chunked && http::starts_no_body(ahead, reply))
            && !parsed.body.contains(&b'\n')
        {
            return;
        }
        // A body read as chunked is an object even when it holds no data (an empty file); any
        // other body only when it is not empty. A response to HEAD and the codes with no body
        // (1xx, 204, 304) are not read as chunked.
        let no_body = matches!(parsed.kind, Kind::Response(c) if http::no_body(c));
        let chunked =
            parsed.chunked && !no_body && !(reply != Reply::Plain && parsed.body.is_empty());
        // (a body whose first size line is empty has no chunks at all: no object, not even an
        // empty one, observed on 4.2.2 and 4.6.4)
        let no_chunks = chunked && http::line(&parsed.body, 0).is_some_and(|(t, _)| t.is_empty());
        if lost || parsed.packed || no_chunks || parsed.body.is_empty() && !chunked {
            return;
        }
        let body = if chunked {
            http::dechunk(&parsed.body)
        } else {
            parsed.body
        };
        if body.is_empty() && matches!(parsed.kind, Kind::Headers) {
            return;
        }
        let Some(data) = decode::decode(parsed.encoding.as_deref(), &body, self.compat.is_46())
        else {
            return;
        };
        let (name, host) = match (&parsed.kind, sh.info(frame)) {
            (Kind::Request(uri), _) => (names::from_uri(uri), parsed.host.clone()),
            (_, Some(r)) => (names::from_uri(&r.uri), r.host.clone()),
            (_, None) => (
                names::from_frame(frame, parsed.content_type.as_deref()),
                Vec::new(),
            ),
        };
        self.ready.push_back(HttpObject {
            frame,
            host,
            content_type: parsed.content_type.unwrap_or_default(),
            name,
            data,
        });
    }
}

/// The method of a request line at the start of `m`.
fn request_method(m: &[u8]) -> Option<&[u8]> {
    let (first, _) = http::line(m, 0)?;
    http::method(first)
}

/// Whether a `Transfer-Encoding` value names a compression, which tshark does not undo: the message
/// is no object then. The first item of the list that starts with a name it knows decides
/// (24 values on 4.2.2, 4.4.7 and 4.6.4).
fn packed(value: &[u8]) -> bool {
    let codings: [(&[u8], bool); 6] = [
        (b"gzip", true),
        (b"x-gzip", true),
        (b"deflate", true),
        (b"compress", true),
        (b"x-compress", true),
        (b"identity", false),
    ];
    value
        .split(|&c| c == b',')
        .map(http::trim_ows_start)
        .find_map(|item| codings.iter().find(|(name, _)| item.starts_with(name)))
        .is_some_and(|&(_, packed)| packed)
}

#[derive(Debug)]
enum Kind {
    /// A request, with its URI.
    Request(Vec<u8>),
    /// A response, with its status code.
    Response(u32),
    /// Header lines with no request or status line.
    Headers,
}

/// What an object needs from a complete message.
#[derive(Debug)]
struct Parsed {
    kind: Kind,
    host: Vec<u8>,
    content_type: Option<Vec<u8>>,
    encoding: Option<Vec<u8>>,
    chunked: bool,
    /// See [`packed`].
    packed: bool,
    body: Vec<u8>,
}

impl Parsed {
    /// Whether the header lines of `ahead` (the messages in front of the last one) say chunked, and
    /// say a compression.
    fn coding_of(ahead: &[u8]) -> (bool, bool) {
        let (mut chunked, mut packs) = (false, false);
        let mut pos = 0;
        while let Some((text, next)) = http::line(ahead, pos) {
            pos = next;
            let Some(colon) = text.iter().position(|&c| c == b':') else {
                continue;
            };
            let name = text.get(..colon).unwrap_or_default();
            let value = text.get(colon + 1..).unwrap_or_default();
            if name.eq_ignore_ascii_case(b"transfer-encoding") {
                let value = http::trim_ows_start(value);
                chunked |= http::Coding::of(value) == http::Coding::Chunked;
                packs |= packed(value);
            }
        }
        (chunked, packs)
    }

    fn new(m: &[u8], compat: Compat) -> Self {
        let mut parsed = Self {
            kind: Kind::Headers,
            host: Vec::new(),
            content_type: None,
            encoding: None,
            chunked: false,
            packed: false,
            body: Vec::new(),
        };
        let Some((first, after)) = http::line(m, 0) else {
            return parsed;
        };
        let mut pos = after;
        if http::method(first).is_some() {
            let uri = first.splitn(3, |&c| c == b' ').nth(1).unwrap_or_default();
            parsed.kind = Kind::Request(uri.to_vec());
        } else if is_response(first) {
            let mut tmp = Fields::scratch(compat);
            http::status_line(first, &mut tmp);
            let code = tmp
                .get("http.response.code")
                .and_then(|c| c.parse().ok())
                .unwrap_or(0);
            parsed.kind = Kind::Response(code);
        } else {
            pos = 0;
        }
        loop {
            let Some((text, next)) = http::line(m, pos) else {
                // No blank line: nothing after the headers.
                parsed.chunked &= !matches!(parsed.kind, Kind::Headers);
                return parsed;
            };
            if text.is_empty() {
                pos = next;
                break;
            }
            let Some(colon) = text.iter().position(|&c| c == b':') else {
                let cut = next >= m.len() && m.last() != Some(&b'\n');
                if cut && pos > 0 && matches!(parsed.kind, Kind::Headers) {
                    // Headers with no start line: a last line that is cut short is no body.
                    parsed.chunked = false;
                    return parsed;
                }
                // Not a header: the body starts at this line.
                break;
            };
            pos = next;
            // The name of a continuation line starts with its white space: no header matches it.
            let name = text.get(..colon).unwrap_or_default();
            let value = text.get(colon + 1..).unwrap_or_default();
            let lead = value
                .iter()
                .take_while(|&&c| c == b' ' || c == b'\t')
                .count();
            let value = value.get(lead..).unwrap_or_default();
            if name.eq_ignore_ascii_case(b"host") {
                parsed.host = value.to_vec();
            } else if name.eq_ignore_ascii_case(b"content-type") {
                parsed.content_type = Some(value.to_vec());
            } else if name.eq_ignore_ascii_case(b"content-encoding") {
                parsed.encoding = Some(value.to_vec());
            } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
                parsed.chunked |= http::Coding::of(value) == http::Coding::Chunked;
                parsed.packed |= packed(value);
            }
        }
        parsed.body = m.get(pos..).unwrap_or_default().to_vec();
        // (headers alone, with no body behind them)
        parsed.chunked &= !matches!(parsed.kind, Kind::Headers) || !parsed.body.is_empty();
        parsed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::dechunk;

    #[test]
    fn chunked_bodies() {
        assert_eq!(dechunk(b"3;ext=1\r\nabc\r\n0\r\nX-T: 1\r\n\r\n"), b"abc");
        assert_eq!(
            dechunk(b"1a\r\nfirst chunk of the stream\n\r\n6\r\nthird\n\r\n0\r\n\r\n"),
            b"first chunk of the stream\nthird\n"
        );
        assert_eq!(dechunk(b"zz\r\nabc\r\n"), b"");
        assert_eq!(dechunk(b"10\r\nshort"), b"short");
    }

    #[test]
    fn parsed_messages() {
        let m = b"POST /a?b HTTP/1.1\r\nHost: h:8080\r\nContent-Type: text/plain\r\n\
            Transfer-Encoding: chunked\r\nContent-Encoding: gzip\r\n\r\nBODY";
        let p = Parsed::new(m, Compat::default());
        assert!(matches!(&p.kind, Kind::Request(u) if u == b"/a?b"));
        assert_eq!(p.host, b"h:8080");
        assert_eq!(p.content_type.as_deref(), Some(&b"text/plain"[..]));
        assert_eq!(p.encoding.as_deref(), Some(&b"gzip"[..]));
        assert!(p.chunked);
        assert_eq!(p.body, b"BODY");
        let p = Parsed::new(
            b"HTTP/1.1 404 Not Found\nContent-Length: 2\n\nNO",
            Compat::default(),
        );
        assert!(matches!(p.kind, Kind::Response(404)));
        assert_eq!(p.body, b"NO");
        let p = Parsed::new(b"X-Foo: bar\r\n\r\nBODY", Compat::default());
        assert!(matches!(p.kind, Kind::Headers));
        assert_eq!(p.body, b"BODY");
    }
}
