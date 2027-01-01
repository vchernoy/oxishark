//! TCP segment reassembly for HTTP, the part of tshark's `tcp.desegment_tcp_streams` this
//! implementation covers.
//!
//! The HTTP dissector tells the TCP layer when a message is not complete (the headers are cut
//! short, the body has a `Content-Length` bigger than what is there, a chunked body has no last
//! chunk yet, a response with no length runs to the FIN). The TCP layer then holds the segments
//! of that message back: the frames that carry them show no HTTP fields, and the frame that
//! completes the message shows the fields of the whole message plus `tcp.reassembled.length`,
//! `tcp.segment.count`, `tcp.segment` (every frame that took part) and `tcp.segments`.
//!
//! The state per direction is the [`Pending`] message in the making and a few left waiting behind
//! it (segments were lost or late; [`place`] finds the one a segment belongs to). What a segment
//! that was sent again or came late may do is its [`Role`]. A message does not keep a body it does
//! not need: once the headers are complete only a byte count (and the frame list) is kept, which
//! is all `Content-Length` and "until FIN" need. Bytes are only held while the headers or the
//! chunks are being read, and then at most [`MAX_HELD`] of them.

use crate::dissect::{Compat, Fields};
use crate::http::{self, Asked, Authority, Chunks, Extent, Need, Preface, Reply, WalkFrom};
use crate::info::body::Start;
use std::collections::BTreeMap;
use std::num::NonZeroU32;

/// Field name and value pairs, as in [`Fields`].
pub(crate) type Pairs = Vec<(&'static str, String)>;

/// The segments of a message: the offset of the data and the frame of each, and how many took part.
pub(crate) type Segments = (Vec<(usize, u32)>, u32);

/// The most bytes held for one message while its headers (or chunks) are not complete. A message
/// that needs more is given up (its segments then show no HTTP fields).
const MAX_HELD: usize = 256 * 1024;
/// The most bytes read, and shown, anew with every segment (see `Pending::goes_on`): many small
/// messages in them would cost much time per segment.
const MAX_AGAIN: usize = 16 * 1024;
/// The most bytes of a chunked body kept because they may start an HTTP/2 connection (which takes 24,
/// in chunks of any size).
const MAX_UNKNOWN: usize = 1024;
/// The most segments listed for one message (`tcp.segment`); the count keeps going.
const MAX_FRAMES: usize = 1 << 16;
/// The most messages left waiting per direction behind the one in the making.
const MAX_STASH: usize = 8;

/// A message that is not complete yet.
#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)]
pub(crate) struct Pending {
    /// Sequence number of its first byte.
    start: u32,
    /// Bytes received in order from the start.
    contig: usize,
    /// End of the highest byte received.
    top: usize,
    /// Byte ranges received beyond the ones in order (merged, sorted): segments that came early.
    ahead: Vec<(usize, usize)>,
    /// Segments that took part.
    count: u32,
    need: Need,
    /// The request the message is, once its headers are read.
    asked: Asked,
    /// The headers were completed by a segment after the first one.
    late: bool,
    /// Data came after the segment that completed the headers.
    later_data: bool,
    /// The message is a response.
    response: bool,
    /// Bytes of the message that are no longer in `held` (chunks already walked).
    base: usize,
    /// The headers are read (`fields`, `chain`, `ctype` hold them) and the body is chunked:
    /// `held` starts at a chunk boundary, `base` bytes into the message.
    chunked: bool,
    /// Bytes of the current chunk's data still to come that are not kept (`held` is empty then):
    /// the chunk is bigger than [`MAX_HELD`].
    skip: usize,
    /// Nothing after the body is read (`Switch::last`).
    last: bool,
    /// What `held` starts with, once the headers are read.
    from: WalkFrom,
    /// All bytes are kept in `held`, also those of a message whose length is known (DNS).
    whole: bool,
    /// The bytes in order, while the dissector still has to read them (headers, chunks).
    held: Vec<u8>,
    /// Bytes that came early, with their offsets, while the dissector still has to read them.
    early: Vec<(usize, Vec<u8>)>,
    /// The frames that took part, by offset of their data (a repeated segment follows the first).
    frames: Vec<(usize, u32)>,
    /// A segment after the first brought bytes, and the dissector asked for one more.
    grown: bool,
    /// The first message in it is complete and shown (chunked: its bytes are no longer held), and it
    /// goes on with the next (see [`Pending::goes_on`]).
    shown: bool,
    /// Where the bytes held are put together and read again, when that is not the end of whatever
    /// segment comes next (0).
    until: usize,
    /// The headers' fields, once the headers are complete.
    fields: Pairs,
    /// The messages the headers read, for the matching of responses with requests.
    events: Vec<http::Msg>,
    /// The protocols of the headers, and the `Content-Type` kind (see `Switch::ctype`).
    chain: Vec<&'static str>,
    ctype: u8,
    /// How it is read, if it is a response, and where its last start line is (a start line among
    /// the headers begins the message anew).
    reply: Reply,
    line: u32,
    /// The headers are not complete: the lines of `held` read so far have no blank one among them
    /// (see [`Pending::still_open`]). `None`: not known.
    open_line: Option<http::OpenLine>,
    /// Whether its body starts an HTTP/2 connection, as far as it has come, and where the body
    /// starts. (The bytes of a body are not kept, so each segment is looked at as it comes.)
    preface: Preface,
    body_at: u32,
    /// All its bytes, for the HTTP object export ([`Input::keep`]).
    body: Option<Box<Body>>,
    /// Its start lines, for the packet list (kept only for one).
    head: Pairs,
    /// Bytes of it came more than once or out of order.
    odd: bool,
    /// The start of its body, for the packet list.
    start_of_body: Option<Box<Start>>,
}

/// The bytes of a message, repeated ones once.
#[derive(Debug, Clone, Default)]
struct Body {
    /// Those received in order from the start.
    data: Vec<u8>,
    /// Segments that came early, by offset from the start.
    early: BTreeMap<usize, Vec<u8>>,
    /// The bytes in `early`.
    ahead: usize,
}

impl Body {
    fn add(&mut self, off: usize, bytes: &[u8]) {
        let contig = self.data.len();
        if off + bytes.len() <= contig {
            return;
        }
        if off > contig {
            let slot = self.early.entry(off).or_default();
            if slot.len() < bytes.len() {
                self.ahead += bytes.len() - slot.len();
                *slot = bytes.to_vec();
            }
            return;
        }
        self.data
            .extend_from_slice(bytes.get(contig - off..).unwrap_or_default());
        while let Some(piece) = self.early.first_entry() {
            let at = *piece.key();
            if at > self.data.len() {
                break;
            }
            let piece = piece.remove();
            self.ahead -= piece.len();
            if let Some(new) = piece.get(self.data.len() - at..) {
                self.data.extend_from_slice(new);
            }
        }
    }
}

/// A message (or data that starts none) that was read, for the HTTP object export.
#[derive(Debug, Clone)]
pub(crate) struct Taken {
    /// From its last start line on.
    pub data: Vec<u8>,
    /// What is in front of `data` (earlier start lines, blank lines).
    pub ahead: Vec<u8>,
    /// How it is read, if it is a response.
    pub reply: Reply,
    /// It starts with a start line or a header.
    pub message: bool,
    /// Its chunks run past the end of the data.
    pub lost: bool,
}

impl Pending {
    /// Memory this message takes, for the table's accounting.
    pub(crate) fn size(&self) -> usize {
        size_of::<Self>()
            + self.held.capacity()
            + self
                .early
                .iter()
                .map(|(_, d)| d.capacity() + 32)
                .sum::<usize>()
            + self.ahead.capacity() * size_of::<(usize, usize)>()
            + self.frames.capacity() * size_of::<(usize, u32)>()
            + self.fields.capacity() * size_of::<(&str, String)>()
            + self.fields.iter().map(|(_, v)| v.capacity()).sum::<usize>()
            + http::msgs_size(&self.events)
    }

    fn keeps_bytes(&self) -> bool {
        self.whole || matches!(self.need, Need::OneMore | Need::Chunks)
    }

    /// A message that begins with `tail` at sequence number `start`, in `frame`.
    fn begin(start: u32, tail: &[u8], frame: u32, need: Need, whole: bool) -> Self {
        let keep = whole || matches!(need, Need::OneMore | Need::Chunks);
        Self {
            start,
            contig: tail.len(),
            top: tail.len(),
            ahead: Vec::new(),
            count: 1,
            need,
            asked: Asked::default(),
            late: false,
            later_data: false,
            response: false,
            base: 0,
            chunked: false,
            skip: 0,
            last: false,
            from: WalkFrom::Start,
            whole,
            held: if keep { tail.to_vec() } else { Vec::new() },
            early: Vec::new(),
            frames: vec![(0, frame)],
            grown: false,
            shown: false,
            until: 0,
            fields: Vec::new(),
            events: Vec::new(),
            chain: Vec::new(),
            ctype: 0,
            reply: Reply::Plain,
            line: 0,
            open_line: None,
            preface: Preface::No,
            body_at: 0,
            body: None,
            head: Vec::new(),
            odd: false,
            start_of_body: None,
        }
    }

    /// For the packet list: what the body adds to the line, when the message is `length` bytes long.
    fn settle_type(&mut self, length: usize) {
        if let Some(start) = self.start_of_body.take() {
            self.fields.extend(start.notes(length));
        }
    }

    /// Notes what the headers and the bytes behind them say of an HTTP/2 connection in the body,
    /// which starts at `base` in the data that was read.
    fn note_preface(&mut self, (preface, at): (Preface, u32), base: usize) {
        self.preface = preface;
        self.body_at = at.saturating_sub(u32::try_from(base).unwrap_or(0));
    }

    /// Looks at a segment of a message whose length is known for the start of the body.
    fn check_preface(&mut self, off: usize, data: &[u8], compat: Compat) {
        let at = self.body_at as usize;
        let part = data.get(at.saturating_sub(off)..).unwrap_or_default();
        if !Preface::goes_on(part, off.saturating_sub(at), compat) {
            self.preface = Preface::No;
        }
    }

    /// Whether the message, `length` bytes long and all there, hands the conversation to HTTP/2.
    fn hands_over(&self, length: usize, compat: Compat) -> bool {
        match self.preface {
            Preface::No => false,
            Preface::Yes => true,
            // (each byte was looked at)
            Preface::Maybe => {
                !self.chunked && length >= self.body_at as usize + Preface::len(compat)
            }
        }
    }

    /// The bytes from `start` on, read as one segment, came in several. Returns whether they are
    /// those of this message.
    pub(crate) fn came_in(&mut self, start: u32, segments: Segments) -> bool {
        let same = self.start == start;
        if same {
            (self.frames, self.count) = segments;
        }
        same
    }

    /// The bytes of the message up to `end`, for the export.
    fn taken(&self, end: usize, lost: bool) -> Option<Taken> {
        let data = &self.body.as_deref()?.data;
        let line = self.line as usize;
        Some(Taken {
            data: data.get(line..end.min(data.len()))?.to_vec(),
            ahead: data.get(..line).unwrap_or_default().to_vec(),
            reply: self.reply,
            message: true,
            lost,
        })
    }

    /// `tcp.reassembled.length`, `tcp.segment.count`, `tcp.segment` and `tcp.segments` of a message
    /// put together from `length` bytes.
    fn tcp_fields(&self, length: usize) -> Pairs {
        let mut tcp = Vec::with_capacity(self.frames.len() + 3);
        tcp.push(("tcp.reassembled.length", length.to_string()));
        tcp.push(("tcp.segment.count", self.count.to_string()));
        let frames = self.frames.iter();
        tcp.extend(frames.map(|(_, n)| ("tcp.segment", n.to_string())));
        tcp.push(("tcp.segments", "1".to_string()));
        tcp
    }

    /// Takes the next bytes in order.
    fn append(&mut self, new: &[u8]) {
        let passed = self.skip.min(new.len());
        self.skip -= passed;
        self.base += passed;
        self.held
            .extend_from_slice(new.get(passed..).unwrap_or(&[]));
    }

    /// Lets go of the bytes `chunked_end` need not see again. Returns whether what is left is not
    /// too much: of a big chunk only the length of its rest is kept (#810).
    fn shrink(&mut self, compat: Compat) -> bool {
        if self.preface == Preface::Maybe {
            // The first bytes of the body are kept until it is known what they are.
            self.preface = Preface::of_chunks(&self.held, compat);
            if self.preface == Preface::Maybe && self.held.len() <= MAX_UNKNOWN {
                return true;
            }
            if self.preface == Preface::Maybe {
                self.preface = Preface::No;
            }
        }
        let line_end = match (self.from, self.held.len()) {
            (WalkFrom::DataEnd, 0 | 1) => return true,
            (WalkFrom::DataEnd, _) => 2,
            _ => 0,
        };
        let passed = http::chunk_checkpoint(&self.held, line_end);
        if passed > 0 {
            self.held.drain(..passed);
            self.base += passed;
            self.from = WalkFrom::Size;
        }
        if self.held.len() <= MAX_HELD {
            return true;
        }
        let Some(end) = http::chunk_data_end(&self.held) else {
            return false;
        };
        let here = end.min(self.held.len());
        self.held = self.held.split_off(here);
        self.base += here;
        self.skip = end - here;
        self.from = WalkFrom::DataEnd;
        self.held.len() <= MAX_HELD
    }

    /// Whether the segment of `len` bytes at offset `rel` of the message belongs to it.
    fn takes(&self, rel: i64, len: usize) -> bool {
        // A segment at the very start is looked up as the end of whatever came before it, so a
        // repeat of the first segment is not part of the message, unless the message is still
        // waiting for its headers and the repeat brings more bytes than are held (observed: it
        // joins, and completes the message when the analysis flags it).
        if rel == 0 {
            return match self.need {
                // (a message that waits for one more segment is said to end at the next byte)
                Need::OneMore | Need::Chunks => len > self.contig + 1,
                // (past the end of the message: observed on 4.2.2, 4.4.7 and 4.6.4)
                Need::Bytes(total) => len > total,
                Need::Fin(_) | Need::Nothing => false,
            };
        }
        if rel < 0 {
            return false;
        }
        let rel = usize::try_from(rel).unwrap_or(usize::MAX);
        match self.need {
            Need::Fin(_) => true,
            Need::Bytes(total) => rel < total,
            // The dissector asked for one more segment: the one right after what is there.
            Need::OneMore | Need::Chunks => rel <= self.top || rel < self.until,
            Need::Nothing => false,
        }
    }

    /// Adds the bytes of a segment at offset `off`.
    fn add(&mut self, off: usize, data: &[u8], frame: u32) {
        let end = off + data.len();
        self.count += 1;
        if let Some(body) = &mut self.body {
            body.add(off, data);
        }
        if let Some(start) = &mut self.start_of_body {
            start.add(off, data);
        }
        // A segment whose bytes differ from the ones already held (a conflicting overlap) is counted
        // but not listed in `tcp.segment`. Only the bytes still held can be compared.
        let conflict = self.keeps_bytes() && {
            let n = self.contig.saturating_sub(off).min(data.len());
            // (bytes already walked are not held and not compared)
            let from = off.max(self.base);
            from < off + n
                && self.held.get(from - self.base..off + n - self.base) != data.get(from - off..n)
        };
        if !conflict && self.frames.len() < MAX_FRAMES {
            let at = self.frames.partition_point(|(o, _)| *o <= off);
            self.frames.insert(at, (off, frame));
        }
        self.top = self.top.max(end);
        if end <= self.contig {
            return; // a repeat of what is there
        }
        if off <= self.contig {
            let new = data.get(self.contig - off..).unwrap_or(&[]);
            if self.keeps_bytes() {
                self.append(new);
            }
            self.contig = end;
            // Pieces that came early may now follow on.
            while let Some(&(s, e)) = self.ahead.first() {
                if s > self.contig {
                    break;
                }
                self.ahead.remove(0);
                if self.keeps_bytes() {
                    while let Some(k) = self
                        .early
                        .iter()
                        .position(|(o, d)| o + d.len() > self.contig && *o <= self.contig)
                    {
                        let (o, d) = self.early.remove(k);
                        self.append(d.get(self.contig - o..).unwrap_or(&[]));
                        self.contig = o + d.len();
                    }
                }
                self.contig = self.contig.max(e);
            }
            return;
        }
        // Beyond the end of what is in order: a segment arrived early.
        if self.keeps_bytes() {
            self.early.push((off, data.to_vec()));
        }
        let at = self.ahead.partition_point(|(_, e)| *e < off);
        let (mut s, mut e) = (off, end);
        while let Some(&(os, oe)) = self.ahead.get(at) {
            if os > e {
                break;
            }
            s = s.min(os);
            e = e.max(oe);
            self.ahead.remove(at);
        }
        self.ahead.insert(at, (s, e));
    }
}

/// What the bytes held of a message say after a segment joined it.
#[derive(Debug, Clone, Copy)]
enum Step {
    /// The message is dropped.
    GiveUp,
    /// More is needed.
    Wait,
    /// The bytes held are read again from the start, or from this offset in `held` on when the
    /// chunks before it were walked.
    Whole(usize),
    /// The message ends after this many bytes.
    Ends(usize),
}

impl Pending {
    /// Whether the end of a message whose headers are read is here.
    fn ends(&self, fin: bool) -> Step {
        match self.need {
            Need::Bytes(total) if self.contig >= total => Step::Ends(total),
            Need::Fin(_) if fin && self.contig >= self.top => Step::Ends(self.top),
            _ => Step::Wait,
        }
    }

    /// The messages in the bytes held were read, and `next` was left waiting. When that one began
    /// before the last segment (at `off`) did, no message begins there: the reassembly goes on with
    /// all the bytes held, and shows the messages in them anew with every segment (observed). `tail`:
    /// what of the segment was not read yet; it is counted and listed as one more.
    fn goes_on(&mut self, next: Option<&Self>, off: usize, (tail, frame): (&[u8], u32)) -> bool {
        let Some(next) = next else {
            return false;
        };
        let from = next.start.wrapping_sub(self.start) as usize;
        if from > off || self.held.len() > MAX_AGAIN {
            return false;
        }
        if !tail.is_empty() {
            self.grown = false;
            self.add(self.contig, tail, frame);
        }
        self.until = match next.need {
            Need::Bytes(total) => from.saturating_add(total),
            Need::Fin(_) => usize::MAX,
            _ => 0,
        };
        self.need = Need::OneMore;
        self.later_data = false;
        true
    }

    /// Whether the headers held, which were not complete when they were read last, still are not:
    /// only the lines that came since are looked at. Reading all of them with every segment took
    /// quadratic time when each line has a segment of its own (#893).
    fn still_open(&mut self) -> bool {
        self.open_line = self.open_line.and_then(|line| line.still_open(&self.held));
        self.open_line.is_some()
    }

    /// Reads the bytes held as the last ones of the message.
    fn read_as_is(&mut self, mode: Mode<'_>, heads: &mut Heads) -> Step {
        let mut tmp = scratch(mode);
        http::dissect(&self.held, false, false, &mut tmp);
        heads.note(tmp.7.read);
        self.asked = Asked::default();
        self.fields = tmp.0;
        self.events = std::mem::take(&mut tmp.5.http);
        self.chain = tmp.11;
        if tmp.7.read.rest && heads.seen {
            self.chain.push("http");
            if tmp.7.read.blank {
                self.fields.push((http::MALFORMED, String::new()));
            }
            if mode.1.has_lines() {
                self.fields.push(("(http.rest)", String::new()));
            }
        }
        self.ctype = 0;
        Step::Ends(self.contig)
    }

    /// The bytes held do not end the headers.
    fn wait_for_line(&self) -> Step {
        if self.held.len() > MAX_HELD {
            Step::GiveUp
        } else {
            Step::Wait
        }
    }

    /// Reads the bytes held, after new ones came in order.
    #[allow(clippy::too_many_lines)]
    fn read(
        &mut self,
        muted: bool,
        mode: Mode<'_>,
        heads: &mut Heads,
        out: &mut Outcome,
        fin: bool,
    ) -> Step {
        if muted {
            // The segment is no subdissector's: nobody asks for another one, the message ends here
            // (observed: it shows the reassembly fields, no HTTP).
            self.fields = Vec::new();
            self.events = Vec::new();
            self.chain = Vec::new();
            self.ctype = 0;
            return Step::Ends(self.contig);
        }
        if self.shown && self.chunked {
            return Step::Whole(0);
        }
        if self.chunked {
            // The headers are read: walk the chunks, and let go of the ones passed.
            let step = if self.skip > 0 {
                Chunks::More
            } else {
                http::chunked_end(&self.held, 0, self.from)
            };
            return match step {
                Chunks::End(walk) => {
                    out.broken = walk.is_malformed(mode.0);
                    out.lost = walk.short;
                    if self.preface == Preface::Maybe {
                        self.preface = Preface::of_chunks(&self.held, mode.0);
                    }
                    Step::Whole(walk.end)
                }
                Chunks::More if self.shrink(mode.0) => {
                    if mode.1.has_lines() {
                        out.note_head(self, mode);
                    }
                    Step::Wait
                }
                Chunks::More => Step::GiveUp,
                Chunks::Broken => {
                    out.malformed();
                    Step::GiveUp
                }
            };
        }
        if self.still_open() {
            if mode.1.has_lines() {
                out.note_head(self, mode);
            }
            return self.wait_for_line();
        }
        let mut tmp = scratch(mode);
        // Whether it is a response (and so what the last request was) shows only once enough of the
        // first line is here.
        self.response = is_response(self.held.trim_ascii_start());
        let reply = if self.response {
            heads.front()
        } else {
            Reply::Plain
        };
        let (extent, _, line) = http::extent(&self.held, reply, &mut tmp);
        self.asked = tmp.7.read.asked;
        self.reply = reply;
        self.line = u32::try_from(line).unwrap_or(0); // (in what is held)
        if mode.1.has_lines() {
            self.head = head(&tmp.0);
        }
        match extent {
            Extent::Complete(_) | Extent::NotMessage => Step::Whole(0),
            Extent::More(Need::Chunks) if tmp.7.body > 0 => {
                // Headers done, body chunked: keep the headers' result, walk on.
                self.chunked = true;
                self.last = tmp.7.last;
                self.ctype = tmp.7.ctype;
                self.chain = tmp.11;
                self.fields = tmp.0;
                if mode.1.has_lines() {
                    self.start_of_body = tmp.7.body_start(&self.held, 0);
                }
                self.events = std::mem::take(&mut tmp.5.http);
                self.preface = tmp.7.open_preface(&self.held, mode.0).0;
                let body = tmp.7.body.min(self.held.len());
                self.held.drain(..body);
                self.base = body;
                if self.shrink(mode.0) {
                    if mode.1.has_lines() {
                        out.note_head(self, mode);
                    }
                    Step::Wait
                } else {
                    Step::GiveUp
                }
            }
            Extent::More(need @ (Need::OneMore | Need::Chunks)) => {
                if need == Need::OneMore {
                    self.open_line = http::OpenLine::of_headers(&self.held);
                }
                if mode.1.has_lines() {
                    out.note_head(self, mode);
                }
                self.wait_for_line()
            }
            Extent::More(Need::Nothing) => Step::GiveUp,
            Extent::More(need) => {
                self.need = need;
                self.late = true;
                if self.response {
                    heads.pop(false);
                }
                self.ctype = tmp.7.ctype;
                self.chain = tmp.11;
                self.fields = tmp.0;
                if mode.1.has_lines() {
                    self.start_of_body = tmp.7.body_start(&self.held, 0);
                }
                self.events = std::mem::take(&mut tmp.5.http);
                self.note_preface(tmp.7.open_preface(&self.held, mode.0), 0);
                for (off, data) in std::mem::take(&mut self.early) {
                    if self.preface != Preface::No {
                        self.check_preface(off, &data, mode.0);
                    }
                }
                self.held = Vec::new();
                // (with the FIN in the segment that completes the headers the message ends there)
                let step = self.ends(fin);
                if mode.1.has_lines() && matches!(step, Step::Wait) {
                    out.note_head(self, mode);
                }
                step
            }
        }
    }
}

/// The reply that grants a CONNECT request with this in its URI.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Grant {
    pub(crate) to: Option<Authority>,
}

/// What the dissector remembers of the requests of a connection: a HEAD request makes the next
/// two responses bodyless (observed on 4.2.2 and 4.6.10: a third response after one HEAD is read
/// with a body, and on 4.2.2 a `1xx` response in front of them does not count; a newer request,
/// HEAD or not, starts the count again). CONNECT does the same for responses with a 2xx code.
/// NOTIFY and its kin do not count: they are not tracked.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Heads {
    /// How the next `left` responses are read.
    reply: Reply,
    left: u8,
    /// The newest request, until a response takes it.
    asked: Asked,
    /// A request or a response was read to its end: from then on data that starts no message is
    /// HTTP to tshark too, with no field (observed on 4.2.2, 4.4.7 and 4.6.4, #264).
    pub(crate) seen: bool,
    /// The response read last opens a tunnel.
    granted: Option<Grant>,
}

impl Heads {
    /// A request was read.
    pub(crate) fn push(&mut self, asked: Asked) {
        let (reply, left) = match asked {
            Asked::Nothing => return,
            Asked::Other => (Reply::Plain, 0),
            Asked::Head => (Reply::Head, 2),
            Asked::Connect(_) => (Reply::Connect, 2),
        };
        (self.reply, self.left, self.asked) = (reply, left, asked);
        self.seen = true;
        self.granted = None; // a request behind the 200 in one segment (observed on 4.2.2)
    }

    /// How a response now is read.
    pub(crate) fn front(self) -> Reply {
        if self.left > 0 {
            self.reply
        } else {
            Reply::Plain
        }
    }

    /// A response (not a `1xx` one) was matched with the newest request. `ok`: its code grants a
    /// CONNECT request.
    pub(crate) fn pop(&mut self, ok: bool) {
        self.left = self.left.saturating_sub(1);
        self.granted = match std::mem::take(&mut self.asked) {
            Asked::Connect(to) if ok => Some(Grant { to }),
            _ => None,
        };
    }

    /// The messages read in `s` are complete.
    pub(crate) fn note(&mut self, s: http::Read) {
        self.seen |= s.interim || s.finals > 0;
        if s.finals == 0 && s.interim && self.asked == Asked::Nothing {
            // A 1xx response leaves the request to the next one, but once a response has taken
            // the request it counts like any other.
            self.left = self.left.saturating_sub(1);
        }
        for n in (0..s.finals).rev() {
            self.pop(n == 0 && s.ok);
        }
        self.push(s.asked);
    }

    /// Whether the messages read last opened a tunnel.
    pub(crate) fn tunnel(&mut self) -> Option<Grant> {
        self.granted.take()
    }
}

/// What the reassembly may do with a segment, by what the sequence analysis found (observed on
/// 4.2.2, 4.4.7 and 4.6.4, #87). `rest`: the bytes behind a message that ends in the segment.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum Role {
    /// Any segment: it joins a message in the making, or is read on its own.
    #[default]
    Plain,
    /// Marked as sent again, yet its data is new (the ACK for it was captured first): read like any
    /// other, but not its rest behind a message in the making.
    New,
    /// Sent again: it joins a message in the making and is read as part of it. It is not read on
    /// its own, nor is its rest.
    Repeat,
    /// It joins a message in the making, and nothing dissects what it completes.
    Muted,
}

impl Input<'_> {
    /// The segment without its first `n` bytes.
    fn after(self, n: usize) -> Self {
        Self {
            seq: self.seq.wrapping_add(u32::try_from(n).unwrap_or(0)),
            payload: self.payload.get(n..).unwrap_or(&[]),
            ..self
        }
    }
}

impl Role {
    /// `flags`: the findings of the analysis; `known`: data past the start of the segment was seen
    /// before it.
    pub(crate) fn of(flags: u16, known: bool, compat: Compat) -> Self {
        use crate::flow::flag::{
            FAST_RETRANSMISSION, KEEP_ALIVE, OUT_OF_ORDER, RETRANSMISSION, SPURIOUS_RETRANSMISSION,
        };
        let (muted, again) = if compat.is_46() {
            (
                KEEP_ALIVE,
                RETRANSMISSION | FAST_RETRANSMISSION | SPURIOUS_RETRANSMISSION,
            )
        } else {
            (
                KEEP_ALIVE | RETRANSMISSION | OUT_OF_ORDER,
                SPURIOUS_RETRANSMISSION,
            )
        };
        if flags & muted != 0 {
            Self::Muted
        } else if flags & again == 0 {
            Self::Plain
        } else if known {
            Self::Repeat
        } else {
            Self::New
        }
    }

    /// What may be done with the bytes behind a message that ends in the segment.
    fn behind(self) -> Self {
        if self == Self::New {
            Self::Repeat
        } else {
            self
        }
    }

    /// Whether the segment is read when it belongs to no message in the making.
    pub(crate) fn alone(self) -> bool {
        matches!(self, Self::Plain | Self::New)
    }
}

/// One TCP segment as the reassembly sees it.
#[derive(Clone, Copy)]
pub(crate) struct Input<'a> {
    pub frame: u32,
    /// Relative to the first byte of the direction (see `Dir::relative` in `flow.rs`).
    pub seq: u32,
    pub fin: bool,
    pub payload: &'a [u8],
    /// The payload starts like HTTP to tshark (a port it owns, or its heuristic).
    pub candidate: bool,
    pub role: Role,
    /// Keep the bytes of the messages and hand them out ([`Outcome::taken`]), unless one has more
    /// than so many (0: do not).
    pub keep: usize,
}

/// What the reassembly says about a segment.
#[derive(Default)]
#[allow(clippy::struct_excessive_bools)] // independent facts about the segment
pub(crate) struct Outcome {
    /// The segment took part in a message (started, continued or ended it): the HTTP fields the
    /// plain dissection found in it are replaced by `http`.
    pub touched: bool,
    /// It belongs to a message that was in the making, or goes on behind the last one: its data
    /// counts as handed to a dissector.
    pub joined: bool,
    /// `tcp.reassembled.*` and `tcp.segment*`, when the segment ends a message.
    pub tcp: Pairs,
    /// The segment starts inside the last message put together.
    pub late: Late,
    /// The HTTP fields of the messages that end in this segment.
    pub http: Pairs,
    /// The messages behind `http`, in order.
    pub events: Vec<http::Msg>,
    /// A message that begins and ends in this segment has HTTP fields, kept by the plan or not.
    pub found: bool,
    /// The segment is flagged by the analysis, yet it shows the message it completes.
    pub show_flagged: bool,
    /// Its FIN ends a message that was waiting for it.
    pub by_fin: bool,
    /// The conversation is no longer HTTP from the next segment on (`Switch::switched`).
    pub switched: bool,
    /// A chunked message was read from this data: a `101` behind it changes nothing (observed on
    /// 4.2.2, 4.4.7 and 4.6.4, with reassembly on only).
    chunked: bool,
    /// The packet is malformed (`Switch::broken`).
    broken: bool,
    /// The chunks of the message that ends run past the end of the data (`Walk::short`).
    lost: bool,
    /// [`Input::keep`], the messages read, and how many were given up because they were too big.
    keep: usize,
    pub taken: Vec<Taken>,
    pub too_big: u64,
    /// The protocols tshark shows for them, `tcp.segments` where the reassembly ends.
    pub chain: Vec<&'static str>,
    /// Some of its bytes came before, or the message has segments out of order. What the packet
    /// list of tshark shows then is not followed.
    pub odd: bool,
}

impl Outcome {
    /// Adds the fields of messages, and the messages behind them.
    fn add(&mut self, fields: Pairs, events: Vec<http::Msg>) {
        let base = self.http.len();
        self.http.extend(fields);
        self.events
            .extend(events.into_iter().map(|m| m.moved_by(base)));
    }

    /// Notes for the packet list the start line of a message that waits for its body: tshark shows
    /// it in the segment that asks for more.
    fn note_head(&mut self, message: &Pending, mode: Mode<'_>) {
        if message.head.is_empty() && mode.1.has_lines() && !mode.0.is_40_or_42() {
            // Not followed: how 4.4 and later name what waits for the end of a first line.
            self.http.push(("(http.odd)", String::new()));
        }
        self.http.extend(message.head.iter().cloned());
    }

    /// Notes for the packet list that the dissector read the message again and wants more.
    fn note_again(&mut self, step: &Step, mode: Mode<'_>) {
        if mode.1.has_lines() && matches!(step, Step::Wait) {
            self.http.push(("(http.again)", String::new()));
        }
    }

    /// The packet ends here with an exception.
    fn malformed(&mut self) {
        self.broken = true;
        if self.chain.last() != Some(&"_ws.malformed") {
            self.chain.push("_ws.malformed");
        }
    }

    /// The messages read from all the bytes held are done: the reassembly is shown behind them,
    /// or not at all when they turned out malformed.
    fn end_of_joined(&mut self) {
        if self.broken {
            self.tcp = Vec::new();
            self.malformed();
        } else {
            self.chain.push("tcp.segments");
        }
    }
}

/// The release to follow and the fields to keep.
type Mode<'a> = (Compat, &'a crate::dissect::FieldPlan);

/// The start lines among the notes of a message, as those of one that is not complete.
fn head(fields: &Pairs) -> Pairs {
    fields
        .iter()
        .filter_map(|(name, line)| match *name {
            "(http.line)" => Some(("(http.head)", line.clone())),
            "(http.odd)" => Some(("(http.odd)", String::new())),
            _ => None,
        })
        .collect()
}

fn scratch((compat, plan): Mode<'_>) -> Fields {
    Fields::scratch_for(compat, plan)
}

/// Whether `d` starts a response (a status line).
fn is_response(d: &[u8]) -> bool {
    d.starts_with(b"HTTP/") || d.starts_with(b"ICY")
}

/// Reads the messages in `data`, whose first byte has sequence number `seq`: the complete ones
/// give their fields to `out`, and one that is cut short becomes the pending message of `slot`.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn scan(
    slot: &mut Option<Box<Pending>>,
    data: &[u8],
    seq: u32,
    frame: u32,
    mode: Mode<'_>,
    heads: &mut Heads,
    out: &mut Outcome,
    fin: bool,
) {
    let mut off = 0usize;
    while let Some(rest) = data.get(off..).filter(|r| !r.is_empty()) {
        let mut tmp = scratch(mode);
        let response = is_response(rest.trim_ascii_start());
        let reply = if response {
            heads.front()
        } else {
            Reply::Plain
        };
        let (ext, start, line) = http::extent(rest, reply, &mut tmp);
        if out.keep > 0 {
            let end = match ext {
                Extent::NotMessage => Some((0, rest.len())),
                Extent::Complete(e) => Some((line, e.min(rest.len()))),
                Extent::More(Need::Fin(_)) if fin => Some((line, rest.len())),
                Extent::More(_) => None,
            };
            if let Some((from, to)) = end {
                out.taken.push(Taken {
                    data: rest.get(from..to).unwrap_or_default().to_vec(),
                    ahead: rest.get(..from).unwrap_or_default().to_vec(),
                    reply,
                    message: !matches!(ext, Extent::NotMessage),
                    lost: tmp.7.lost,
                });
            }
        }
        let shown = match ext {
            Extent::NotMessage => heads.seen,
            Extent::Complete(_) => true,
            Extent::More(need) => fin && matches!(need, Need::Fin(_)),
        };
        // (a message that goes on in the next segment is put together without the blank line)
        if tmp.7.read.blank && shown {
            out.http.push((http::MALFORMED, String::new()));
        }
        // (the type of the body that such a reply does not have)
        out.touched |= mode.1.has_lines() && response && !matches!(reply, Reply::Plain);
        let left = tmp.7.left && !out.chunked;
        out.touched |= tmp.7.left && !left; // (what is behind it is read)
        out.chunked |= tmp.7.body > 0;
        match ext {
            Extent::NotMessage => {
                if heads.seen {
                    out.touched = true;
                    out.chain.push("http");
                    if mode.1.has_lines() {
                        out.http.push(("(http.rest)", String::new()));
                    }
                    if tmp.7.switched {
                        out.chain.push("http2");
                    }
                }
                out.switched |= tmp.7.switched;
                break;
            }
            Extent::Complete(e) => {
                // Headers with no start line belong to nothing tshark knows of.
                if mode.1.has_lines()
                    && heads.seen
                    && !tmp.0.iter().any(|(n, _)| *n == "(http.line)")
                {
                    tmp.0.push(("(http.rest)", String::new()));
                }
                // (what is behind chunks may be a message or not)
                out.odd |= tmp.7.body > 0 && e < rest.len();
                heads.note(tmp.7.read);
                out.chain.extend(tmp.11.iter().copied());
                out.found |= tmp.7.found;
                out.touched |= tmp.7.differs;
                out.add(tmp.0, std::mem::take(&mut tmp.5.http));
                if tmp.7.broken {
                    out.malformed();
                    break;
                }
                out.switched |= left || tmp.7.preface.0 == Preface::Yes;
                if left {
                    break;
                }
                off += e.max(1);
            }
            Extent::More(Need::Nothing) => {
                out.touched = true;
                out.broken = true;
                // (not for a negative length, which hides the message without an exception)
                if tmp.7.broken {
                    out.malformed();
                }
                break;
            }
            // A response that runs to the FIN, and the FIN is in this very segment: it ends here.
            Extent::More(Need::Fin(_)) if fin => {
                if let Some(body) = tmp.7.body_start(rest, 0) {
                    tmp.0.extend(body.notes(rest.len()));
                }
                heads.note(tmp.7.read);
                out.chain.extend(tmp.11.iter().copied());
                out.found |= tmp.7.found;
                out.add(tmp.0, std::mem::take(&mut tmp.5.http));
                out.switched |= tmp.7.preface.0 == Preface::Yes;
                break;
            }
            Extent::More(need) => {
                // A request waits for its body: it counts as the newest request only when it is
                // complete (observed on 4.2.2: a HEAD request followed by a PUT whose body is
                // still missing leaves the response bodyless).
                if response && !matches!(need, Need::OneMore | Need::Chunks) {
                    heads.pop(false);
                }
                let tail = rest.get(start..).unwrap_or(&[]);
                let start_in_rest = start;
                let start = seq.wrapping_add(u32::try_from(off + start).unwrap_or(0));
                let mut p = Pending::begin(start, tail, frame, need, false);
                p.asked = tmp.7.read.asked;
                p.response = response;
                p.reply = reply;
                p.line = u32::try_from(line.saturating_sub(start_in_rest)).unwrap_or(0);
                p.ctype = tmp.7.ctype;
                if out.keep > 0 {
                    if tail.len() > out.keep {
                        out.too_big += 1;
                        break;
                    }
                    p.body = Some(Box::new(Body {
                        data: tail.to_vec(),
                        ..Body::default()
                    }));
                }
                if mode.1.has_lines() {
                    p.head = head(&tmp.0);
                    out.note_head(&p, mode);
                    if off + start_in_rest > 0 {
                        // tshark up to 4.2 does not say that the segment is one of a message.
                        out.http.push(("(http.later)", String::new()));
                    }
                }
                if !matches!(need, Need::OneMore | Need::Chunks) {
                    p.chain = tmp.11;
                    p.fields = tmp.0;
                    if mode.1.has_lines() {
                        p.start_of_body = tmp.7.body_start(rest, start_in_rest);
                    }
                    p.events = std::mem::take(&mut tmp.5.http);
                    p.note_preface(tmp.7.open_preface(rest, mode.0), start_in_rest);
                }
                *slot = Some(Box::new(p));
                out.touched = true;
                break;
            }
        }
    }
}

/// Leaves a message waiting behind the one in the making.
pub(crate) fn stash_away(stash: &mut Vec<Pending>, old: Pending) {
    if stash.len() >= MAX_STASH {
        stash.remove(0);
    }
    stash.push(old);
}

/// Where a segment belongs.
pub(crate) enum Place {
    /// To the message in the making (the one in the slot).
    Joins,
    /// It is the first segment of that message again: it shows nothing.
    Again,
    /// A segment sent again that belongs to no message: it is not dissected. `cut`: it starts in the
    /// last message and goes on behind it.
    Dropped { cut: bool },
    /// It is read on its own. `cut`: without its first bytes, which belong to the last message.
    Alone { cut: bool },
}

/// A message that was put together from several segments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Built {
    /// Sequence number of its first byte, and of the one behind it.
    pub start: u32,
    pub end: u32,
    /// The frame that ended it, [`NO_FRAME`] if none did. (Not 0, so that an `Option` of this
    /// takes no more room: every direction of a conversation has one.)
    frame: NonZeroU32,
}

const NO_FRAME: NonZeroU32 = NonZeroU32::MAX;

/// What a segment that starts in a finished message shows of it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Late {
    /// The frame that ended the message, for `tcp.reassembled_in` (0: not shown).
    pub frame: u32,
    /// The segment goes past the end of the message, and no message that waits for more starts
    /// there.
    pub past: bool,
}

impl Built {
    /// `frame`: the one that ended the message, 0 if none did or its number is not known.
    pub(crate) fn new(start: u32, end: u32, frame: u32) -> Self {
        Self {
            start,
            end,
            frame: NonZeroU32::new(frame).unwrap_or(NO_FRAME),
        }
    }

    /// For a segment of `len` bytes at `seq`, which is in the message. One that starts with the
    /// message and brings nothing behind its end does not show it (observed on 4.2.2, 4.4.19 and
    /// 4.6.10). `waiting`: where the messages that wait for more start.
    pub(crate) fn late(
        &self,
        seq: u32,
        len: usize,
        mut waiting: impl Iterator<Item = u32>,
    ) -> Late {
        let past = len > self.end.wrapping_sub(seq) as usize;
        if seq == self.start && !past || self.frame == NO_FRAME {
            return Late::default();
        }
        Late {
            frame: self.frame.get(),
            past: past && !waiting.any(|start| start == self.end),
        }
    }
}

/// Where the messages that wait for more start.
fn starts<'a>(slot: Option<&'a Pending>, stash: &'a [Pending]) -> impl Iterator<Item = u32> + 'a {
    slot.into_iter().chain(stash).map(|p| p.start)
}

/// How much of a message is left at `seq`, `None` if `seq` is not in it.
pub(crate) fn inside(done: Built, seq: u32) -> Option<usize> {
    let into = seq.checked_sub(done.start)?;
    let len = done.end.wrapping_sub(done.start);
    (into < len).then(|| (len - into) as usize)
}

/// Finds the message a segment belongs to and puts it in the slot. A segment that starts inside
/// the last message put together from several segments is looked at from the end of that message on
/// (observed): `i` is cut there.
pub(crate) fn place(
    slot: &mut Option<Box<Pending>>,
    stash: &mut Vec<Pending>,
    done: Option<Built>,
    i: &mut Input<'_>,
    compat: Compat,
) -> Place {
    let rel_of = |p: &Pending, i: &Input<'_>| i64::from(i.seq) - i64::from(p.start);
    let mut joins = |i: &Input<'_>| {
        // The message that starts last in front of the segment has it or none does (observed).
        let behind = |p: &Pending| usize::try_from(rel_of(p, i)).ok();
        let mut near = slot.as_deref().and_then(behind);
        let mut from = None;
        for (k, p) in stash.iter().enumerate() {
            if let Some(rel) = behind(p).filter(|&rel| near.is_none_or(|n| rel < n)) {
                (near, from) = (Some(rel), Some(k));
            }
        }
        let last = done
            .and_then(|last| i.seq.checked_sub(last.start))
            .map(|rel| rel as usize);
        if near.zip(last).is_some_and(|(n, l)| l < n) {
            return false;
        }
        if let Some(back) = from.map(|k| stash.remove(k)) {
            if let Some(old) = slot.replace(Box::new(back)) {
                stash.push(*old);
            }
        }
        slot.as_deref()
            .is_some_and(|p| p.takes(rel_of(p, i), i.payload.len()))
    };
    if joins(i) {
        return Place::Joins;
    }
    let over = done.and_then(|done| inside(done, i.seq));
    if let Some(over) = over {
        *i = i.after(over);
        if !i.payload.is_empty() && joins(i) {
            return Place::Joins;
        }
    }
    if slot.as_deref().is_some_and(|p| rel_of(p, i) == 0) && !i.payload.is_empty() {
        if i.role == Role::Muted && compat.is_46() && i.payload.len() == 1 {
            // A keep-alive that repeats all there is of the message: 4.6 forgets it (4.6.4).
            *slot = None;
        }
        return Place::Again;
    }
    if !i.role.alone() {
        return Place::Dropped {
            cut: over.is_some() && !i.payload.is_empty(),
        };
    }
    if let Some(old) = slot.take() {
        stash_away(stash, *old);
    }
    Place::Alone {
        cut: over.is_some(),
    }
}

/// Feeds the next segment of a direction.
pub(crate) fn feed(
    slot: &mut Option<Box<Pending>>,
    stash: &mut Vec<Pending>,
    done: &mut Option<Built>,
    i: &Input<'_>,
    mode: Mode<'_>,
    heads: &mut Heads,
) -> Outcome {
    let mut out = take(slot, stash, done, i, mode, heads);
    if out.odd && mode.1.has_lines() {
        out.http.push(("(http.odd)", String::new()));
    }
    out
}

#[allow(clippy::too_many_lines)]
fn take(
    slot: &mut Option<Box<Pending>>,
    stash: &mut Vec<Pending>,
    done: &mut Option<Built>,
    i: &Input<'_>,
    mode: Mode<'_>,
    heads: &mut Heads,
) -> Outcome {
    let mut out = Outcome {
        keep: i.keep,
        ..Outcome::default()
    };
    let mut behind: &[u8] = &[];
    // A segment with no data is not reassembled, except a FIN that ends a body.
    let to_fin = |p: &Pending| matches!(p.need, Need::Fin(_)) || p.until == usize::MAX;
    let ends_body = i.fin && (slot.as_deref().is_some_and(to_fin) || stash.iter().any(to_fin));
    if i.payload.is_empty() && !ends_body {
        return out;
    }
    let mut i = *i;
    let whole = i.payload.len();
    let late = done.map_or(Late::default(), |done| {
        done.late(i.seq, whole, starts(slot.as_deref(), stash))
    });
    let found = place(slot, stash, *done, &mut i, mode.0);
    if i.payload.len() < whole {
        out.late = late;
    }
    match found {
        Place::Joins => out.joined = true,
        Place::Again => {
            out.touched = true;
            out.joined = true;
            return out;
        }
        Place::Dropped { cut } => {
            out.joined = cut;
            out.odd = i.payload.len() < whole;
            return out;
        }
        Place::Alone { cut } => out.touched |= cut,
    }
    out.odd = i.payload.len() < whole; // (its first bytes belong to the last message)
    let muted = i.role == Role::Muted;
    if let Some(p) = slot.as_deref_mut() {
        out.touched = true;
        let off = usize::try_from(i.seq.wrapping_sub(p.start)).unwrap_or(0);
        p.odd |= off < p.contig || !p.ahead.is_empty();
        out.odd |= p.odd;
        let top = p.top;
        out.by_fin = matches!(p.need, Need::Fin(_));
        let mut step = Step::Wait;
        match p.need {
            Need::OneMore | Need::Chunks => {
                let before = p.contig;
                let len = i.payload.len();
                let mut twice = false;
                if off <= before && before < p.until && p.until <= off + len {
                    // The message is put together where it was said to end, inside the segment.
                    let (head, tail) = i.payload.split_at(p.until - off);
                    p.until = 0;
                    p.add(off, head, i.frame);
                    step = p.read(muted, mode, heads, &mut out, i.fin);
                    out.note_again(&step, mode);
                    if matches!(step, Step::Wait) && !tail.is_empty() {
                        // The dissector asks for one more segment, and the rest of this one is it
                        // (observed: the segment is counted and listed twice).
                        twice = true;
                        p.add(p.contig, tail, i.frame);
                        p.later_data = matches!(p.need, Need::Fin(_));
                        step = p.ends(i.fin);
                    } else {
                        behind = tail;
                    }
                } else {
                    p.add(off, i.payload, i.frame);
                    let waits = p.until == usize::MAX;
                    p.later_data |= waits && p.top > top;
                    let ends = i.fin && waits && p.later_data && p.contig >= p.top;
                    if ends {
                        p.until = 0;
                    }
                    if len == 0 && !waits {
                        // The FIN another message of this direction waits for: this one, behind it,
                        // ends too if it has one segment, and is read as it is (observed).
                        if !p.grown {
                            step = p.read_as_is(mode, heads);
                        }
                    } else if (ends || p.contig > before) && p.until <= p.contig {
                        step = p.read(muted, mode, heads, &mut out, i.fin);
                        out.note_again(&step, mode);
                    } else if p.grown && p.until == 0 && off + len <= before {
                        // Bytes that are there already: from then on the message is said to end at
                        // the next byte (observed).
                        p.until = before + 1;
                    }
                }
                p.grown = !twice && (p.grown || p.contig > before);
            }
            Need::Bytes(_) | Need::Fin(_) => {
                p.add(off, i.payload, i.frame);
                if p.preface != Preface::No {
                    p.check_preface(off, i.payload, mode.0);
                }
                p.later_data |= p.top > top;
                if i.fin && p.late && !p.later_data && matches!(p.need, Need::Fin(_)) {
                    // The headers were completed by a later segment and no new data came after it:
                    // tshark does not end the message at the FIN.
                    step = Step::GiveUp;
                } else {
                    step = p.ends(i.fin);
                }
            }
            Need::Nothing => p.add(off, i.payload, i.frame),
        }
        if let Some(b) = &p.body {
            if b.data.len() + b.ahead > i.keep {
                out.too_big += 1;
                *slot = None;
                return out;
            }
        }
        let begins = off;
        let (length, again, walked) = match step {
            Step::GiveUp => {
                *slot = None;
                return out;
            }
            Step::Wait => {
                let total = match p.need {
                    Need::Bytes(total) => total,
                    Need::OneMore if p.until > p.contig => p.until,
                    _ => return out,
                };
                if off + i.payload.len() <= total {
                    return out;
                }
                // A piece of the message is missing, but its length is known: the bytes behind its
                // end are read (observed on 4.2.2, 4.4.7 and 4.6.4).
                if let Some(old) = slot.take() {
                    stash_away(stash, *old);
                }
                out.odd = true;
                let cut = total.saturating_sub(off);
                if cut == 0 {
                    return out; // behind the end, yet no other message has it
                }
                feed_rest(slot, stash, done, i.after(cut), mode, heads, &mut out);
                return out;
            }
            Step::Ends(length) => (length, false, 0),
            Step::Whole(walked) => (p.contig, true, walked),
        };
        let Some(mut p) = slot.take() else { return out };
        // (a flagged segment that completes the headers is not read)
        heads.seen |= p.response && !p.chain.is_empty();
        let end = p.start.wrapping_add(u32::try_from(length).unwrap_or(0));
        *done = Some(Built::new(p.start, end, i.frame));
        out.tcp = p.tcp_fields(length);
        out.by_fin &= !again;
        let hands_over = !muted && !out.broken && p.hands_over(length, mode.0);
        out.switched |= hands_over;
        out.odd |= hands_over;
        // A FIN shows the reassembly in front of the message it ends, on 4.6 only one with no data
        // (observed on 4.2.2, 4.4.7 and 4.6.4).
        let first = i.payload.is_empty() || matches!(p.need, Need::Fin(_)) && !mode.0.is_46();
        if first {
            out.chain.push("tcp.segments");
        }
        if !again {
            out.chain.extend(p.chain.iter().copied());
            // A body that came in other segments than the headers is dissected on its own.
            match p.ctype {
                1 => out.chain.push("data-text-lines"),
                2 => out.chain.push("data"),
                _ => {}
            }
        }
        // When the whole segment joined, the messages read from the bytes held come first.
        if !first && (!again || muted) {
            out.chain.push("tcp.segments");
        }
        if muted {
            // The segment is no subdissector's: the message ends here for the reassembly, nothing
            // is read from it and no message is left waiting for its body.
            let cut = length.saturating_sub(begins);
            feed_rest(slot, stash, done, i.after(cut), mode, heads, &mut out);
            return out;
        }
        out.show_flagged = !i.role.alone();
        if again {
            // The whole segment joined the message: what follows the first message in it is read
            // from the bytes held.
            if p.chunked {
                out.chunked = true;
                // The message was read before: its fields, then what follows it.
                if !p.shown {
                    if p.response {
                        heads.pop(false);
                    }
                    heads.push(p.asked);
                }
                out.taken.extend(p.taken(p.base + walked, out.lost));
                out.chain.extend(p.chain.iter().copied());
                p.settle_type(p.base + walked);
                out.add(p.fields.clone(), p.events.clone());
                if out.broken || p.last {
                    out.end_of_joined();
                    return out;
                }
                let rest = p.held.get(walked..).unwrap_or(&[]);
                let at = u32::try_from(p.base + walked).unwrap_or(0);
                scan(
                    slot,
                    rest,
                    p.start.wrapping_add(at),
                    i.frame,
                    mode,
                    heads,
                    &mut out,
                    i.fin,
                );
                if p.goes_on(slot.as_deref(), begins, (behind, i.frame)) {
                    p.held.drain(..walked.min(p.held.len()));
                    p.base += walked;
                    p.shown = true;
                    out.tcp = Vec::new();
                    *slot = Some(p);
                    return out;
                }
            } else {
                scan(
                    slot, &p.held, p.start, i.frame, mode, heads, &mut out, i.fin,
                );
                if p.goes_on(slot.as_deref(), begins, (behind, i.frame)) {
                    out.tcp = Vec::new();
                    *slot = Some(p);
                    return out;
                }
            }
            if let (Some(next), Some(last)) = (slot.as_deref(), done.as_mut()) {
                last.end = next.start;
            }
            out.end_of_joined();
            let read = i.payload.len() - behind.len();
            feed_rest(slot, stash, done, i.after(read), mode, heads, &mut out);
            return out;
        }
        heads.push(p.asked);
        out.taken.extend(p.taken(length, false));
        p.settle_type(length);
        out.http = p.fields;
        out.events = p.events;
        let off = usize::try_from(i.seq.wrapping_sub(p.start)).unwrap_or(0);
        let cut = length.saturating_sub(off).min(i.payload.len());
        feed_rest(slot, stash, done, i.after(cut), mode, heads, &mut out);
        return out;
    }
    if i.candidate {
        let fin = i.fin;
        scan(slot, i.payload, i.seq, i.frame, mode, heads, &mut out, fin);
    }
    out
}

/// Feeds what of a segment is behind the end of a message in the making. When the analysis marked
/// the segment as sent again, that is not read on its own (observed).
fn feed_rest(
    slot: &mut Option<Box<Pending>>,
    stash: &mut Vec<Pending>,
    done: &mut Option<Built>,
    rest: Input<'_>,
    mode: Mode<'_>,
    heads: &mut Heads,
    out: &mut Outcome,
) {
    if rest.payload.is_empty() || out.switched {
        return;
    }
    let rest = Input {
        candidate: true,
        role: rest.role.behind(),
        ..rest
    };
    let tail = feed(slot, stash, done, &rest, mode, heads);
    out.tcp.extend(tail.tcp);
    out.add(tail.http, tail.events);
    out.chain.extend(tail.chain);
    out.found |= tail.found;
    out.switched |= tail.switched;
    out.taken.extend(tail.taken);
    out.too_big += tail.too_big;
}

/// The messages of DNS over TCP that wait for bytes, in one direction. Each has its length in front
/// of it, so the reassembly knows where it ends once two bytes of it are there; what it does with
/// lost, late and repeated segments is the same as for HTTP (observed on 4.2.2, 4.4.7 and 4.6.4).
#[derive(Debug, Clone, Default)]
pub(crate) struct DnsHeld {
    slot: Option<Box<Pending>>,
    stash: Vec<Pending>,
    done: Option<Built>,
    /// What the segment just read shows of that one.
    pub late: Late,
    /// Messages that begin in a segment the capture cut short and go on behind it: nothing of what
    /// later segments have of them is read.
    cut: Vec<Built>,
}

impl DnsHeld {
    /// Notes a message that starts and ends at these offsets from the start of the segment at `seq`,
    /// which the capture cut short. It takes the place of another one that starts there.
    pub(crate) fn cut_short(&mut self, seq: u32, start: usize, end: usize) {
        let at = |offset| seq.wrapping_add(u32::try_from(offset).unwrap_or(0));
        let (start, end) = (at(start), at(end));
        self.forget(start);
        if self.slot.as_deref().is_some_and(|p| p.start == start) {
            self.slot = None;
        }
        self.stash.retain(|p| p.start != start);
        if self.cut.len() >= MAX_STASH {
            self.cut.remove(0);
        }
        self.cut.push(Built::new(start, end, 0));
    }

    /// Another message starts at `start`.
    fn forget(&mut self, start: u32) {
        self.cut.retain(|m| m.start != start);
    }

    /// The message with an end that begins last in front of `seq`.
    fn over(&self, seq: u32) -> Option<Built> {
        let all = self.cut.iter().chain(&self.done);
        all.filter(|m| m.start <= seq)
            .max_by_key(|m| m.start)
            .copied()
    }

    /// Memory the messages take, for the table's accounting.
    pub(crate) fn size(&self) -> usize {
        self.slot.as_deref().map_or(0, Pending::size)
            + self.stash.iter().map(Pending::size).sum::<usize>()
    }

    /// Whether the message at the end of the last segment waits for bytes.
    pub(crate) fn waiting(&self) -> bool {
        self.slot.is_some()
    }

    /// Reads the messages in `data`; one that is cut short waits.
    fn scan(&mut self, data: &[u8], seq: u32, frame: u32, mdns: bool, f: &mut Fields) {
        let at = crate::dns::dissect_pdus(data, mdns, f);
        let Some(tail) = data.get(at..).filter(|t| !t.is_empty()) else {
            return;
        };
        let need = match tail {
            [a, b, ..] => Need::Bytes(2 + usize::from(u16::from_be_bytes([*a, *b]))),
            _ => Need::OneMore,
        };
        let start = seq.wrapping_add(u32::try_from(at).unwrap_or(0));
        let next = Pending::begin(start, tail, frame, need, true);
        self.forget(start);
        if let Some(old) = self.slot.replace(Box::new(next)) {
            stash_away(&mut self.stash, *old);
        }
    }

    /// Feeds the next segment. The fields and protocols of the messages that end in it go to `f`;
    /// returns whether it is part of a message of several segments and whether that one was in the
    /// making, and its `tcp.*` fields if it ends.
    pub(crate) fn feed(&mut self, i: &Input<'_>, mdns: bool, f: &mut Fields) -> Outcome {
        let mut out = Outcome::default();
        let mut i = *i;
        let whole = i.payload.len();
        let behind = i.role.behind();
        let over = self.over(i.seq);
        let late = over.map_or(Late::default(), |last| {
            last.late(i.seq, whole, starts(self.slot.as_deref(), &self.stash))
        });
        let found = place(&mut self.slot, &mut self.stash, over, &mut i, f.compat());
        if i.payload.len() < whole {
            self.late = late;
        }
        match found {
            Place::Joins => out.joined = true,
            Place::Again => {
                out.touched = true;
                out.joined = true;
                return out;
            }
            Place::Dropped { cut } => {
                out.joined = cut;
                out.odd = i.payload.len() < whole;
                return out;
            }
            Place::Alone { cut } => {
                self.scan(i.payload, i.seq, i.frame, mdns, f);
                out.odd = i.payload.len() < whole;
                out.touched = cut || self.waiting();
                return out;
            }
        }
        let Some(mut p) = self.slot.take() else {
            return out;
        };
        out.touched = true;
        let off = usize::try_from(i.seq.wrapping_sub(p.start)).unwrap_or(0);
        p.odd |= i.payload.len() < whole || off < p.contig || !p.ahead.is_empty();
        out.odd = p.odd;
        p.add(off, i.payload, i.frame);
        let known = match p.need {
            Need::Bytes(total) => Some(total),
            _ => None,
        };
        // (a lone byte asks for one more segment, all of it if a message ends in it)
        let muted = i.role == Role::Muted;
        let length = known.unwrap_or_else(|| match (p.held.first(), p.held.get(1)) {
            _ if muted => p.contig,
            (Some(&hi), Some(&lo)) => p.contig.max(2 + usize::from(u16::from_be_bytes([hi, lo]))),
            _ => 2,
        });
        if p.contig >= 2 {
            p.need = Need::Bytes(length);
        }
        if p.contig < length {
            if off + i.payload.len() > length {
                out.odd = true;
                stash_away(&mut self.stash, *p);
                let rest = Input {
                    role: behind,
                    ..i.after(length.saturating_sub(off))
                };
                out.tcp = self.feed(&rest, mdns, f).tcp;
            } else {
                self.slot = Some(p);
            }
            return out;
        }
        out.tcp = p.tcp_fields(length);
        let end = p.start.wrapping_add(u32::try_from(length).unwrap_or(0));
        self.done = Some(Built::new(p.start, end, i.frame));
        let held = p.held.get(..length).unwrap_or(&[]);
        if muted {
            f.extend_chain(&["tcp.segments"]);
        } else if known.is_none() {
            self.scan(held, p.start, i.frame, mdns, f);
            f.extend_chain(&["tcp.segments"]); // (also behind a malformed one, observed)
            if let (Some(next), Some(last)) = (self.slot.as_deref(), self.done.as_mut()) {
                last.end = next.start;
            }
            return out;
        } else {
            crate::dns::dissect_pdus(held, mdns, f);
            f.extend_chain(&["tcp.segments"]);
        }
        let rest = Input {
            role: behind,
            ..i.after(length.saturating_sub(off))
        };
        if !rest.payload.is_empty() {
            out.tcp.extend(self.feed(&rest, mdns, f).tcp);
        }
        out
    }
}
