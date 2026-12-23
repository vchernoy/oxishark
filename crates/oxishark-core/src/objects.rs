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
use crate::dissect::{Compat, Fields};
use crate::flow::{Addr, Flows, Limits, Prefs, flag};
use crate::http::{self, Extent, Need};
use crate::note::Note;
use std::collections::{BTreeMap, HashMap, VecDeque};

/// The largest message kept, in bytes; a bigger one is given up (and counted, see
/// [`HttpObjects::dropped`]).
pub const MAX_MESSAGE: usize = 256 << 20;
/// The most conversations followed at once; frames of further ones are ignored (and counted).
pub const MAX_CONVERSATIONS: usize = 1 << 20;
/// Messages left waiting per direction behind a newer one (a segment after a hole begins another).
const MAX_STASH: usize = 8;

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
    /// A CONNECT request: a 2xx response to it opens a tunnel.
    connect: bool,
}

/// A message being put together from several segments.
#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)]
struct Message {
    /// Sequence number of its first byte.
    start: u32,
    /// The bytes received in order from the start.
    data: Vec<u8>,
    /// Segments that came early, by offset from the start.
    early: BTreeMap<usize, Vec<u8>>,
    /// End of the highest byte received.
    top: usize,
    need: Need,
    /// A response to a HEAD request (no body).
    head: bool,
    response: bool,
    /// The headers were completed by a segment after the first one.
    late: bool,
    /// Data came after the segment that completed the headers.
    later_data: bool,
    /// The headers are read and the body is chunked: where the chunks that are surely complete end.
    chunks: Option<usize>,
}

impl Message {
    fn held(&self) -> usize {
        self.data.len() + self.early.values().map(Vec::len).sum::<usize>()
    }

    /// Whether a segment of `len` bytes at offset `rel` belongs to it (as in the reassembly of the
    /// HTTP fields, `reasm.rs`).
    fn takes(&self, rel: i64, len: usize) -> bool {
        if rel == 0 {
            return matches!(self.need, Need::OneMore | Need::Chunks) && len > self.data.len();
        }
        let Ok(rel) = usize::try_from(rel) else {
            return false;
        };
        match self.need {
            Need::Fin(_) => true,
            Need::Bytes(total) => rel < total,
            Need::OneMore | Need::Chunks => rel <= self.top,
        }
    }

    fn add(&mut self, off: usize, bytes: &[u8]) {
        let end = off + bytes.len();
        self.top = self.top.max(end);
        let contig = self.data.len();
        if end <= contig {
            return;
        }
        if off > contig {
            let slot = self.early.entry(off).or_default();
            if slot.len() < bytes.len() {
                *slot = bytes.to_vec();
            }
            return;
        }
        self.data
            .extend_from_slice(bytes.get(contig - off..).unwrap_or_default());
        while let Some((&o, _)) = self.early.first_key_value() {
            if o > self.data.len() {
                break;
            }
            let piece = self.early.remove(&o).unwrap_or_default();
            if let Some(new) = piece.get(self.data.len() - o..) {
                self.data.extend_from_slice(new);
            }
        }
    }
}

/// One direction of a conversation.
#[derive(Debug, Clone, Default)]
struct Dir {
    pending: Option<Box<Message>>,
    stash: Vec<Message>,
    /// The sequence numbers of the last message put together from several segments.
    done: Option<(u32, u32)>,
}

/// What both directions share.
#[derive(Debug, Clone, Default)]
struct Shared {
    /// The newest request no response took yet.
    slot: Option<Request>,
    /// The request of the last message read in frame `info_frame`.
    info: Option<Request>,
    info_frame: u64,
    /// Responses still to be read as answers to a HEAD request (see `reasm::Heads`).
    heads: u8,
    /// The conversation went over to another protocol (HTTP/2, an upgrade).
    switched: bool,
}

impl Shared {
    fn note_method(&mut self, method: &[u8]) {
        if !matches!(method, b"NOTIFY" | b"SUBSCRIBE" | b"UNSUBSCRIBE") {
            self.heads = if method == b"HEAD" { 2 } else { 0 };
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

/// A segment as the exporter sees it.
#[allow(clippy::struct_excessive_bools)]
struct Segment<'a> {
    frame: u64,
    seq: u32,
    fin: bool,
    payload: &'a [u8],
    candidate: bool,
    /// The sequence analysis marked it a retransmission, out of order, a keep-alive or a zero
    /// window probe: it counts only inside a message in the making, and a message it completes is
    /// not read (observed, as in the reassembly of the HTTP fields).
    flagged: bool,
    /// The analysis marked it a spurious retransmission.
    spurious: bool,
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
    convs: HashMap<u32, Conv>,
    /// HTTP over UDP (SSDP): the request matching of each pair of endpoints.
    udp: HashMap<(Addr, u16, Addr, u16), Shared>,
    ready: VecDeque<HttpObject>,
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
        let Some(input) = self.flows.take_http_input() else {
            return;
        };
        let stream = ann.stream_number();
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
        let input = Segment {
            frame: fr.number,
            seq: input.seq,
            fin: input.fin,
            payload: &input.payload,
            candidate: input.candidate,
            flagged: input.flagged,
            spurious: input.ta & flag::SPURIOUS_RETRANSMISSION != 0,
        };
        let mut out = Out {
            ready: &mut self.ready,
            compat: self.compat,
            dropped: &mut self.dropped,
            max_message: self.max_message,
        };
        let Conv { dirs, shared, .. } = conv;
        if let Some(dir) = dirs.get_mut(d) {
            out.feed(dir, shared, &input);
        }
    }
}

impl HttpObjects {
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
            dropped: &mut self.dropped,
            max_message: self.max_message,
        };
        let mut tmp = Fields::scratch(self.compat);
        let response = is_response(payload.trim_ascii_start());
        let head = response && sh.heads > 0;
        let (ext, start) = http::extent(payload, head, &mut tmp);
        let end = match ext {
            Extent::NotMessage => {
                out.continuation(sh, payload, fr.number);
                return;
            }
            Extent::Complete(e) | Extent::More(Need::Bytes(e)) => e.min(payload.len()),
            Extent::More(_) => payload.len(),
        };
        if response {
            sh.heads = sh.heads.saturating_sub(1);
        }
        let m = payload.get(start..end).unwrap_or_default();
        if let Some(method) = request_method(m) {
            sh.note_method(method);
        }
        out.message(sh, m, fr.number, (head, payload.get(end..)));
    }
}

/// Where finished objects go, and the settings the reading needs.
struct Out<'a> {
    ready: &'a mut VecDeque<HttpObject>,
    compat: Compat,
    dropped: &'a mut u64,
    max_message: usize,
}

impl Out<'_> {
    /// One segment of a direction (the reassembly of `reasm::feed`, keeping the bytes).
    #[allow(clippy::too_many_lines)]
    fn feed(&mut self, dir: &mut Dir, sh: &mut Shared, i: &Segment<'_>) {
        let ends_body = i.fin
            && dir
                .pending
                .as_ref()
                .is_some_and(|p| matches!(p.need, Need::Fin(_)));
        if i.payload.is_empty() && !ends_body {
            return;
        }
        #[allow(clippy::cast_possible_wrap)]
        let rel_of = |p: &Message| i64::from(i.seq.wrapping_sub(p.start) as i32);
        if !dir
            .pending
            .as_ref()
            .is_some_and(|p| p.takes(rel_of(p), i.payload.len()))
        {
            if let Some(k) = dir
                .stash
                .iter()
                .rposition(|p| p.takes(rel_of(p), i.payload.len()))
            {
                let back = dir.stash.remove(k);
                if let Some(old) = dir.pending.replace(Box::new(back)) {
                    dir.stash.push(*old);
                }
            }
        }
        let rel = dir.pending.as_ref().map(|p| rel_of(p));
        let joins = dir
            .pending
            .as_ref()
            .zip(rel)
            .is_some_and(|(p, r)| p.takes(r, i.payload.len()));
        if !joins {
            if rel.is_some_and(|r| r < 0) || i.flagged {
                return;
            }
            if let Some(old) = dir
                .pending
                .take()
                .filter(|p| !matches!(p.need, Need::Fin(_)))
            {
                if dir.stash.len() >= MAX_STASH {
                    dir.stash.remove(0);
                }
                dir.stash.push(*old);
            }
            // A segment (one the analysis did not flag, so a one-byte overlap) that starts inside
            // the last message put together from several segments: its first bytes belong to
            // that message, the rest is read as the start of the next (as `reasm::feed`).
            let (mut payload, mut seq) = (i.payload, i.seq);
            #[allow(clippy::cast_possible_wrap)]
            if let Some((start, end)) = dir.done {
                let from_start = i.seq.wrapping_sub(start) as i32;
                let to_end = end.wrapping_sub(i.seq) as i32;
                if let Some(over) = usize::try_from(to_end)
                    .ok()
                    .filter(|&n| from_start >= 0 && n > 0)
                {
                    let cut = over.min(payload.len());
                    payload = payload.get(cut..).unwrap_or_default();
                    seq = seq.wrapping_add(u32::try_from(cut).unwrap_or(0));
                }
            }
            if i.candidate {
                self.scan(dir, sh, payload, seq, i.frame, i.fin);
            }
            return;
        }
        let Some(mut p) = dir.pending.take() else {
            return;
        };
        let off = usize::try_from(i.seq.wrapping_sub(p.start)).unwrap_or(0);
        let contig_before = p.data.len();
        // Where a message put together here ends, for a segment that overlaps it later.
        let start = p.start;
        let forget = i.flagged && self.compat.is_46();
        let ended = |dir: &mut Dir, len: usize| {
            // tshark 4.6 puts the message together at a flagged segment too, but forgets it.
            dir.done =
                (!forget).then(|| (start, start.wrapping_add(u32::try_from(len).unwrap_or(0))));
        };
        p.add(off, i.payload);
        if p.held() > self.max_message {
            *self.dropped += 1;
            return;
        }
        let mut length = None;
        match p.need {
            Need::Bytes(total) => {
                if p.data.len() >= total {
                    length = Some(total);
                }
            }
            Need::Fin(_) => {
                p.later_data |= !i.payload.is_empty();
                if i.fin {
                    if p.late && !p.later_data {
                        // Observed: the headers came in a later segment and no data after it:
                        // the FIN does not end the message.
                        return;
                    }
                    if p.data.len() >= p.top {
                        length = Some(p.top);
                    }
                }
            }
            Need::OneMore | Need::Chunks
                if i.flagged && !i.spurious && p.data.len() > contig_before =>
            {
                // A flagged segment is no subdissector's: the message ends here, unread.
                return;
            }
            Need::OneMore | Need::Chunks if p.data.len() > contig_before => {
                if let Some(from) = p.chunks {
                    if let (e, true) = http::chunked_end(&p.data, from) {
                        ended(dir, p.data.len());
                        if i.flagged {
                            return;
                        }
                        // The message ends at `e`; what follows in the bytes held is read again.
                        let data = std::mem::take(&mut p.data);
                        if p.response {
                            sh.heads = sh.heads.saturating_sub(1);
                        }
                        if let Some(m) = request_method(&data) {
                            sh.note_method(m);
                        }
                        let m = data.get(..e).unwrap_or_default();
                        if self.message(sh, m, i.frame, (p.head, data.get(e..))) {
                            return;
                        }
                        let rest = data.get(e..).unwrap_or_default();
                        let at = p.start.wrapping_add(u32::try_from(e).unwrap_or(0));
                        self.scan(dir, sh, rest, at, i.frame, false);
                        return;
                    }
                    p.chunks = Some(http::chunk_checkpoint(&p.data, from));
                } else if let Some((start, end)) = tunnel(sh, &p.data, self.compat) {
                    if !i.flagged {
                        let m = p.data.get(start..end).unwrap_or_default();
                        self.message(sh, m, i.frame, (false, None));
                        sh.switched = true;
                    }
                    return;
                } else {
                    let mut tmp = Fields::scratch(self.compat);
                    p.response = is_response(p.data.trim_ascii_start());
                    p.head = p.response && sh.heads > 0;
                    match http::extent(&p.data, p.head, &mut tmp).0 {
                        Extent::Complete(_) | Extent::NotMessage => {
                            // The whole segment joined: read the bytes held again.
                            ended(dir, p.data.len());
                            if !i.flagged {
                                self.scan(dir, sh, &p.data, p.start, i.frame, false);
                            }
                            return;
                        }
                        Extent::More(Need::Chunks) if tmp.7.body > 0 => {
                            p.chunks = Some(http::chunk_checkpoint(&p.data, tmp.7.body));
                        }
                        // A flagged segment is not read by HTTP: it learns no length.
                        Extent::More(_) if i.flagged => {}
                        Extent::More(Need::OneMore | Need::Chunks) => {}
                        Extent::More(n) => {
                            p.need = n;
                            p.late = true;
                            if p.response {
                                sh.heads = sh.heads.saturating_sub(1);
                            }
                            if let Some(m) = request_method(&p.data) {
                                sh.note_method(m);
                            }
                            match n {
                                Need::Bytes(total) if p.data.len() >= total => {
                                    length = Some(total);
                                }
                                Need::Fin(_) if i.fin && p.data.len() >= p.top => {
                                    length = Some(p.top);
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
            Need::OneMore | Need::Chunks => {}
        }
        let Some(length) = length else {
            dir.pending = Some(p);
            return;
        };
        ended(dir, length);
        if i.flagged && !i.spurious {
            // Put together, but not read: no object, and nothing after it in this segment. A
            // spurious retransmission that completes the message is read (observed).
            return;
        }
        let off_end = length.saturating_sub(off).min(i.payload.len());
        let m = p.data.get(..length).unwrap_or(&p.data);
        let stop = self.message(sh, m, i.frame, (p.head, i.payload.get(off_end..)));
        if i.flagged || stop {
            return;
        }
        // The rest of this segment begins the next message.
        let cut = length.saturating_sub(off).min(i.payload.len());
        let rest = i.payload.get(cut..).unwrap_or_default();
        let seq = i.seq.wrapping_add(u32::try_from(cut).unwrap_or(0));
        self.scan(dir, sh, rest, seq, i.frame, i.fin);
    }

    /// Reads the messages in `data` (first byte at sequence number `seq`): each complete one is
    /// taken, one that is cut short becomes the direction's pending message (as `reasm::scan`).
    fn scan(
        &mut self,
        dir: &mut Dir,
        sh: &mut Shared,
        data: &[u8],
        seq: u32,
        frame: u64,
        fin: bool,
    ) {
        let mut off = 0usize;
        while let Some(rest) = data.get(off..).filter(|r| !r.is_empty()) {
            if sh.switched {
                return;
            }
            if let Some((start, end)) = tunnel(sh, rest, self.compat) {
                self.message(
                    sh,
                    rest.get(start..end).unwrap_or_default(),
                    frame,
                    (false, None),
                );
                sh.switched = true;
                return;
            }
            let mut tmp = Fields::scratch(self.compat);
            let response = is_response(rest.trim_ascii_start());
            let head = response && sh.heads > 0;
            let (ext, start) = http::extent(rest, head, &mut tmp);
            let at = |end: usize| rest.get(start..end).unwrap_or_default();
            match ext {
                Extent::NotMessage => {
                    // The HTTP/2 connection preface too is an object (observed), then the
                    // conversation is HTTP/2's.
                    self.continuation(sh, rest, frame);
                    sh.switched |= tmp.7.switched;
                    return;
                }
                Extent::Complete(e) => {
                    if response {
                        sh.heads = sh.heads.saturating_sub(1);
                    }
                    if let Some(m) = request_method(at(e)) {
                        sh.note_method(m);
                    }
                    if self.message(sh, at(e), frame, (head, rest.get(e..))) {
                        return;
                    }
                    sh.switched |= tmp.7.switched;
                    off += e.max(1);
                }
                Extent::More(Need::Fin(_)) if fin => {
                    if response {
                        sh.heads = sh.heads.saturating_sub(1);
                    }
                    if let Some(m) = request_method(at(rest.len())) {
                        sh.note_method(m);
                    }
                    self.message(sh, at(rest.len()), frame, (head, None));
                    return;
                }
                Extent::More(need) => {
                    if !matches!(need, Need::OneMore | Need::Chunks) {
                        if response {
                            sh.heads = sh.heads.saturating_sub(1);
                        }
                        if let Some(m) = request_method(at(rest.len())) {
                            sh.note_method(m);
                        }
                    }
                    let tail = at(rest.len());
                    if tail.len() > self.max_message {
                        *self.dropped += 1;
                        return;
                    }
                    let begin = off.saturating_add(start);
                    dir.pending = Some(Box::new(Message {
                        start: seq.wrapping_add(u32::try_from(begin).unwrap_or(0)),
                        data: tail.to_vec(),
                        early: BTreeMap::new(),
                        top: tail.len(),
                        need,
                        head,
                        response,
                        late: false,
                        later_data: false,
                        chunks: None,
                    }));
                    return;
                }
            }
        }
    }

    /// Data that starts no message: after one CRLF, if it starts with one, an object when it
    /// starts with a printable ASCII byte (observed: a bare LF in front is not skipped here).
    fn continuation(&mut self, sh: &Shared, data: &[u8], frame: u64) {
        let data = data.strip_prefix(b"\r\n").unwrap_or(data);
        if !data.first().is_some_and(|c| (0x20..0x7f).contains(c)) {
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

    /// One complete message (from its first line): updates the request matching, and its body,
    /// if any, becomes an object.
    ///
    /// `head`: the message is a response to a HEAD request; `tail`, the bytes after it in the
    /// segment. Returns whether those are not read: a response to HEAD that says it is chunked has
    /// no body for the reassembly, but tshark still walks chunks in the bytes after it. When they
    /// end in a last chunk, they are its body (an object, even an empty one) and are used up; when
    /// they do not, the packet is malformed and nothing more is read (observed).
    fn message(
        &mut self,
        sh: &mut Shared,
        m: &[u8],
        frame: u64,
        (head, tail): (bool, Option<&[u8]>),
    ) -> bool {
        let mut parsed = Parsed::new(m, self.compat);
        // NOTIFY and its kin are not tracked: no response takes them, and their own bodies are
        // named like those of messages with no request (observed).
        if matches!(
            request_method(m),
            Some(b"NOTIFY" | b"SUBSCRIBE" | b"UNSUBSCRIBE")
        ) {
            parsed.kind = Kind::Headers;
        }
        if sh.info_frame != frame {
            sh.info = None;
            sh.info_frame = frame;
        }
        match &parsed.kind {
            Kind::Request(uri) => {
                let request = Request {
                    uri: uri.clone(),
                    host: parsed.host.clone(),
                    connect: request_method(m) == Some(b"CONNECT"),
                };
                sh.info = Some(request.clone());
                sh.slot = Some(request);
            }
            Kind::Response(code) if (100..200).contains(code) => sh.info.clone_from(&sh.slot),
            Kind::Response(_) => sh.info = sh.slot.take(),
            Kind::Headers => {}
        }
        // A body read as chunked is an object even when it holds no data (an empty file); any
        // other body only when it is not empty. A response to HEAD and the codes with no body
        // (1xx, 204, 304) are not read as chunked.
        let mut stop = false;
        if head && parsed.chunked {
            match head_chunks(tail.unwrap_or_default()) {
                Some(data) => parsed.body = data,
                None => return true,
            }
            parsed.chunked = false;
            stop = true;
        }
        let no_body = (head && !stop)
            || matches!(parsed.kind, Kind::Response(c) if (100..200).contains(&c) || c == 204 || c == 304);
        let chunked = parsed.chunked && !no_body;
        if parsed.body.is_empty() && !chunked && !stop {
            return false;
        }
        let body = if chunked {
            dechunk(&parsed.body)
        } else {
            parsed.body
        };
        let Some(data) = decode::decode(parsed.encoding.as_deref(), &body, self.compat.is_46())
        else {
            return stop;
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
        stop
    }
}

/// A 2xx response to a CONNECT request at the start of `d` (after one blank line, as
/// [`http::extent`] skips), with its headers complete: where it starts and where its headers end.
/// The conversation is a tunnel from there on (observed: nothing after it is HTTP).
fn tunnel(sh: &Shared, d: &[u8], compat: Compat) -> Option<(usize, usize)> {
    if !sh.slot.as_ref().is_some_and(|r| r.connect) {
        return None;
    }
    let start = if d.starts_with(b"\r\n") {
        2
    } else {
        usize::from(d.starts_with(b"\n"))
    };
    let (first, mut pos) = http::line(d, start)?;
    if !is_response(first) {
        return None;
    }
    let mut tmp = Fields::scratch(compat);
    http::status_line(first, &mut tmp);
    let code: u32 = tmp.get("http.response.code")?.parse().ok()?;
    if !(200..300).contains(&code) {
        return None;
    }
    loop {
        let (text, next) = http::line(d, pos)?;
        // A line cut short at the end of the data may go on in the next segment.
        if next == d.len() && !d.ends_with(b"\n") {
            return None;
        }
        pos = next;
        if text.is_empty() {
            return Some((start, pos));
        }
    }
}

/// The chunks tshark reads after a response to HEAD that says it is chunked: their data up to a
/// chunk of size 0 (a size line with no hex digits counts as 0; what follows it is not needed), or
/// `None` when a size line or a chunk's data runs past the end (a malformed packet).
fn head_chunks(tail: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let (size_line, next) = http::line(tail, pos)?;
        let size = size_line
            .iter()
            .map_while(|&c| char::from(c).to_digit(16))
            .try_fold(0usize, |acc, v| {
                acc.checked_mul(16)?.checked_add(v as usize)
            })?;
        if size == 0 {
            return Some(out);
        }
        out.extend_from_slice(tail.get(next..next.checked_add(size)?)?);
        pos = http::line(tail, next + size)?.1;
    }
}

/// The method of a request line at the start of `m`.
fn request_method(m: &[u8]) -> Option<&[u8]> {
    let (first, _) = http::line(m, 0)?;
    http::method(first)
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
    body: Vec<u8>,
}

impl Parsed {
    fn new(m: &[u8], compat: Compat) -> Self {
        let mut parsed = Self {
            kind: Kind::Headers,
            host: Vec::new(),
            content_type: None,
            encoding: None,
            chunked: false,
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
        let mut folded = false;
        loop {
            let Some((text, next)) = http::line(m, pos) else {
                // No blank line: nothing after the headers.
                return parsed;
            };
            if text.is_empty() {
                pos = next;
                break;
            }
            let Some(colon) = text.iter().position(|&c| c == b':') else {
                // Not a header: the body starts at this line.
                break;
            };
            pos = next;
            folded |= text.first().is_some_and(|c| *c == b' ' || *c == b'\t');
            if folded {
                continue;
            }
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
                parsed.chunked |= value
                    .to_ascii_lowercase()
                    .windows(7)
                    .any(|w| w == b"chunked");
            }
        }
        parsed.body = m.get(pos..).unwrap_or_default().to_vec();
        parsed
    }
}

/// The data of a chunked body: each chunk is a size line (leading hex digits; extensions are
/// ignored), the data and a line end, up to a chunk of size 0 (or a size line with no digits).
fn dechunk(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len());
    let mut pos = 0usize;
    while let Some((size_line, next)) = http::line(body, pos) {
        let size = size_line
            .iter()
            .map_while(|&c| char::from(c).to_digit(16))
            .try_fold(0usize, |acc, v| {
                acc.checked_mul(16)?.checked_add(v as usize)
            });
        let Some(size) = size.filter(|&n| n > 0) else {
            break;
        };
        let end = next.saturating_add(size).min(body.len());
        out.extend_from_slice(body.get(next..end).unwrap_or_default());
        pos = match http::line(body, end) {
            Some((_, after)) => after,
            None => break,
        };
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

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
            Transfer-Encoding: Chunked\r\nContent-Encoding: gzip\r\n\r\nBODY";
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
