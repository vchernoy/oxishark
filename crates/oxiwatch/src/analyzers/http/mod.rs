//! `http.log`: one row per HTTP/1.x request and its reply, from the TCP payload put back in order.
//!
//! Requests and replies are parsed from each direction's reassembled byte stream: request and
//! status lines, headers (with continuation lines), bodies by `Content-Length`, chunked transfer
//! coding or the end of the connection, keep-alive and pipelining (replies are matched to
//! requests in order). Bodies are measured after transfer and content decoding (gzip, deflate),
//! as Zeek measures them. See `docs/oxiwatch.md` for what Zeek does that is not done here.
mod body;
mod inflate;
pub(super) mod magic;
mod multipart;
pub(super) mod stream;

use super::files::{Over, Transfer};
use crate::analyzer::{Analyzer, ByConn, Clock, Ctx};
use crate::conn::{Opening, Seen, Uid};
use crate::log::seconds;
use crate::writer::{Builder, EMPTY, LogSpec, Row, UNSET};
use body::{Body, length, trim};
use std::collections::VecDeque;
use std::fmt::Write as _;
use std::net::IpAddr;
use stream::{Delivery, Stream};

static SPEC: LogSpec = LogSpec {
    path: "http",
    fields: &[
        ("ts", "time"),
        ("uid", "string"),
        ("id.orig_h", "addr"),
        ("id.orig_p", "port"),
        ("id.resp_h", "addr"),
        ("id.resp_p", "port"),
        ("trans_depth", "count"),
        ("method", "string"),
        ("host", "string"),
        ("uri", "string"),
        ("referrer", "string"),
        ("version", "string"),
        ("user_agent", "string"),
        ("origin", "string"),
        ("request_body_len", "count"),
        ("response_body_len", "count"),
        ("status_code", "count"),
        ("status_msg", "string"),
        ("info_code", "count"),
        ("info_msg", "string"),
        ("tags", "set[enum]"),
        ("username", "string"),
        ("password", "string"),
        ("proxied", "set[string]"),
        ("orig_fuids", "vector[string]"),
        ("orig_filenames", "vector[string]"),
        ("orig_mime_types", "vector[string]"),
        ("resp_fuids", "vector[string]"),
        ("resp_filenames", "vector[string]"),
        ("resp_mime_types", "vector[string]"),
    ],
};

/// Ports on which Zeek starts its HTTP analyzer without looking at the payload (its
/// `HTTP::ports`); on other ports a connection is HTTP when the client's first line is a request.
const PORTS: [u16; 8] = [80, 81, 631, 1080, 3128, 8000, 8080, 8888];

/// Request headers that `proxied` reports (Zeek's default `HTTP::proxy_headers`).
const PROXY_HEADERS: [&[u8]; 7] = [
    b"FORWARDED",
    b"X-FORWARDED-FOR",
    b"X-FORWARDED-FROM",
    b"CLIENT-IP",
    b"VIA",
    b"XROXY-CONNECTION",
    b"PROXY-CONNECTION",
];

/// A header or start line longer than this stops the parsing of that direction.
const MAX_LINE: usize = 64 * 1024;
/// Zeek's `HTTP::max_pending_requests`: requests waiting for a reply.
const MAX_WAITING: usize = 100;
/// Bytes held after a hole in one direction, until the hole is filled or acknowledged (as long as
/// a large TCP window).
const MAX_HELD: usize = 4 * 1024 * 1024;

const TCP_SYN: u16 = 0x02;
const TCP_ACK: u16 = 0x10;
const TCP_RST: u16 = 0x04;

/// The `http.log` analyzer.
#[derive(Debug, Default)]
pub(super) struct Http {
    /// The open TCP connections that may carry HTTP.
    conns: ByConn<Slot>,
    /// The rows of `files.log`.
    files: Vec<(u64, Row)>,
    /// Finished rows in file order by time, connection number and `trans_depth`.
    rows: Vec<((u64, u64, u32), Row)>,
}

/// A connection that may carry HTTP.
#[derive(Debug)]
enum Slot {
    /// The originator's SYN was not seen yet: Zeek follows the payload only from there, or from
    /// the first packet after the responder's SYN-ACK. [`Conn::known_port`], and the sequence
    /// number of the SYN-ACK once seen.
    Waiting(bool, Option<u32>),
    Open(Box<Conn>),
}

/// Whether a connection carries HTTP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Unknown,
    Yes,
    No,
}

/// One request and its reply: a row of `http.log`.
#[derive(Debug, Default)]
struct Tx {
    ts: u64,
    depth: u32,
    /// The final (non-1xx) reply was seen.
    replied: bool,
    /// ... and is over: Zeek has written the row.
    done: bool,
    /// An HTTP/0.9 request (no version, no headers).
    v09: bool,
    method: Option<Vec<u8>>,
    uri: Option<Vec<u8>>,
    host: Option<Vec<u8>>,
    referrer: Option<Vec<u8>>,
    user_agent: Option<Vec<u8>>,
    origin: Option<Vec<u8>>,
    username: Option<Vec<u8>>,
    proxied: Vec<Vec<u8>>,
    version: Option<Vec<u8>>,
    status: Option<(u16, Vec<u8>)>,
    info: Option<(u16, Vec<u8>)>,
    /// What each side's body held.
    carried: [Carried; 2],
}

/// The files of one message, for its row of `http.log`.
#[derive(Debug, Default)]
struct Carried {
    /// The body's length.
    len: u64,
    ids: Vec<Uid>,
    mimes: Vec<&'static str>,
    names: Vec<Vec<u8>>,
}

impl Carried {
    /// What the row says of these files, each with the number of its part.
    fn new<'a>(
        files: impl Iterator<Item = (usize, &'a Transfer)>,
        id: impl Fn(usize) -> Uid,
    ) -> Self {
        let mut out = Self::default();
        for (part, file) in files {
            if out.ids.len() < MAX_FILES {
                out.ids.push(id(part));
                out.names.extend(file.name.clone());
            }
            if out.mimes.len() < MAX_FILES {
                out.mimes.extend(file.mime);
            }
        }
        out
    }
}

/// Zeek's `HTTP::max_files_orig` and `max_files_resp`: more files of one message are only listed
/// in `files.log`.
const MAX_FILES: usize = 15;

/// The body that a direction read last.
#[derive(Debug, Clone, Copy)]
struct Past {
    /// Its transaction and the number of its last file.
    depth: u32,
    part: usize,
    /// More bytes would belong to that file. Otherwise it was complete, and Zeek takes them for a
    /// file of the transaction that either side said something of last.
    open: bool,
}

/// Where a direction's parser is.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Waiting for a request or status line.
    #[default]
    Start,
    Headers,
    /// A body of known length: bytes still to come.
    Length(u64),
    ChunkSize,
    ChunkData(u64),
    /// The line break after a chunk's data.
    ChunkEnd,
    Trailers,
    /// A `multipart/*` body, which says itself where it ends.
    Parts,
    /// A body that ends with the connection.
    UntilClose,
    /// Nothing more is parsed in this direction.
    Stop,
}

/// One direction's parser.
#[derive(Debug, Default)]
struct Side {
    /// Bytes received and not parsed yet.
    buf: Vec<u8>,
    state: State,
    /// Headers of the current message: upper-case name and value.
    headers: Vec<(Vec<u8>, Vec<u8>)>,
    body: Option<Body>,
    /// The latest message, when its body was not empty and no other has begun since.
    past: Option<Past>,
    /// Bytes that went missing after that body: Zeek takes them for a file. Its id is that of
    /// `past`.
    lost: Option<Transfer>,
    /// The transaction (index into `Conn::txs`) of the current message.
    tx: Option<usize>,
    ended: bool,
    /// ... and what was still open then is done with.
    closed: bool,
    /// The last line ended with a CR at the end of the data: an LF that comes next belongs to it.
    skip_lf: bool,
    /// Zeek's "delivery size": set from `Content-Length` at the end of the headers (also when no
    /// body follows), lowered by the length of every later delivery (segment) while above zero,
    /// and cleared when a body of that length is complete. When it reaches exactly zero at the
    /// end of a delivery, a line still open there ends. So after `Content-Length: 0`, a line cut
    /// by the end of the segment ends at the cut.
    delivery: Option<i64>,
}

impl Side {
    /// Whether a line has begun and not ended.
    fn line_open(&mut self) -> bool {
        match self.body.as_mut().and_then(Body::parts) {
            Some(parts) => parts.in_line(),
            None => self.in_line() && !self.buf.is_empty(),
        }
    }

    /// Whether the parser is reading lines (not body bytes).
    fn in_line(&self) -> bool {
        matches!(
            self.state,
            State::Start | State::Headers | State::ChunkSize | State::ChunkEnd | State::Trailers
        )
    }

    /// Takes one line off the front of the buffer. A line ends with CR LF, a bare LF or a bare
    /// CR (as in Zeek, a CR ends the line at once).
    fn line(&mut self) -> Line {
        let Some(n) = self.buf.iter().position(|c| matches!(c, b'\r' | b'\n')) else {
            return if self.buf.len() > MAX_LINE {
                Line::TooLong
            } else {
                Line::Partial
            };
        };
        let cr = self.buf.get(n) == Some(&b'\r');
        let mut end = n + 1;
        if cr {
            match self.buf.get(n + 1) {
                Some(b'\n') => end += 1,
                None => self.skip_lf = true,
                Some(_) => {}
            }
        }
        let rest = self.buf.split_off(end);
        let mut line = std::mem::replace(&mut self.buf, rest);
        line.truncate(n);
        Line::Full(line)
    }
}

#[derive(Debug)]
#[allow(clippy::struct_excessive_bools)] // independent facts about one connection
struct Conn {
    index: u64,
    uid: Uid,
    orig: (IpAddr, u16),
    resp: (IpAddr, u16),
    /// The responder's port at the connection's first packet is one of [`PORTS`] (the roles may
    /// change after it, when the SYN-ACK was captured before the SYN).
    known_port: bool,
    verdict: Verdict,
    /// After `CONNECT` or `101 Switching Protocols`: the rest is not HTTP.
    tunnel: bool,
    streams: [Stream; 2],
    /// The responder's SYN was seen.
    synack: bool,
    /// The responder sent something without its SYN having been seen.
    half: bool,
    sides: [Side; 2],
    txs: Vec<Tx>,
    /// Length of the prefix already sent to the live log. Indices in `waiting` stay valid.
    emitted: usize,
    /// The requests (in `txs`) still without a final reply, oldest first.
    waiting: VecDeque<usize>,
    /// The row of a 1xx reply that no request was waiting for.
    interim: Option<usize>,
    /// A request was read, and one without a version (HTTP/0.9).
    requested: bool,
    v09: bool,
    /// Bytes are missing in either direction.
    holes: bool,
    depth: u32,
    /// The transaction (index into `txs`) that either side last said something of.
    touched: usize,
    /// Time of the latest packet.
    clock: Clock,
    /// The rows of `files.log` so far.
    files: Vec<(u64, Row)>,
    /// A TCP reset was seen.
    reset: bool,
    /// The analysis was given up after a protocol violation.
    failed: bool,
    /// The server announced `Connection: close` (or answered HTTP/0.9): a body that runs to the
    /// end of the connection is then taken as raw bytes, not line by line.
    close: bool,
}

impl Analyzer for Http {
    fn spec(&self) -> &'static LogSpec {
        &SPEC
    }

    fn packet(&mut self, ctx: &Ctx<'_>) {
        let Some((flags, seq)) = ctx.tcp() else {
            return;
        };
        let index = ctx.conn.index;
        let known_port = PORTS.contains(&ctx.conn.resp.1);
        match ctx.conn.opening {
            Opening::Syn => return,
            Opening::Now(Some(syn)) => {
                let mut conn = Conn::new(ctx.conn, known_port, None);
                conn.streams[0].segment(TCP_SYN, syn, &[]);
                self.conns.insert(index, Slot::Open(Box::new(conn)));
            }
            Opening::Now(None) => {
                self.conns.insert(index, Slot::Waiting(known_port, None));
            }
            Opening::Over => {}
        }
        let Some(slot) = self.conns.get_mut(&index) else {
            // Not HTTP.
            return;
        };
        let d = usize::from(!ctx.conn.from_orig);
        if let Slot::Waiting(known_port, synack) = slot {
            if flags & (TCP_SYN | TCP_ACK) == TCP_SYN | TCP_ACK {
                synack.get_or_insert(seq);
            } else if synack.is_some() || (d == 0 && flags & TCP_SYN != 0) {
                *slot = Slot::Open(Box::new(Conn::new(ctx.conn, *known_port, *synack)));
            }
        }
        let Slot::Open(conn) = slot else {
            return;
        };
        if conn.tunnel {
            return;
        }
        let ts = ctx.ts();
        conn.clock = ctx.clock;
        conn.reset |= flags & TCP_RST != 0;
        conn.synack |= d == 1 && flags & TCP_SYN != 0;
        // Observed: without the responder's SYN its data is not read, nor is what the originator
        // sends after its first packet.
        conn.half |= d == 1 && !conn.synack;
        if flags & TCP_RST != 0 {
            // As in Zeek, a reset ends the messages being read; what it acknowledges is no hole.
            for d in [0, 1] {
                if conn.side(d).tx.is_some() {
                    conn.interrupt(d);
                    conn.stop(d);
                }
            }
        } else if let Some(ack) = ctx.ack() {
            let mut delivery = conn
                .streams
                .get_mut(1 - d)
                .map(|s| s.acked(ack))
                .unwrap_or_default();
            if conn.half {
                delivery.data.clear();
            }
            conn.skipped(1 - d, delivery, ts);
        }
        let Some(s) = conn.streams.get_mut(d) else {
            return;
        };
        if conn.half {
            // Only holes among the requests are still noticed.
            if d == 0 {
                s.segment(flags, seq, ctx.payload());
            }
            return;
        }
        let pieces = s.segment(flags, seq, ctx.payload());
        let ended = s.ended;
        for piece in pieces {
            conn.feed(d, &piece, ts);
        }
        if ended {
            conn.end(d, ts);
        }
        if conn.verdict == Verdict::No {
            self.conns.remove(&index);
        } else if conn.tunnel {
            conn.streams = [Stream::default(), Stream::default()];
        } else if ctx.streaming && conn.verdict == Verdict::Yes {
            // Only now has end_message filled in the body lengths and file columns.
            while let Some(tx) = conn.ready() {
                self.rows.push(((tx.ts, index, tx.depth), conn.row(tx)));
                conn.emitted += 1;
            }
        }
    }

    fn ended(&mut self, conn: u64, clock: Clock) -> Option<&'static str> {
        let Slot::Open(mut c) = self.conns.remove(&conn)? else {
            return None;
        };
        c.clock = clock;
        c.close();
        self.files.append(&mut c.files);
        if c.verdict != Verdict::Yes {
            return None;
        }
        self.rows.extend(
            c.txs
                .iter()
                .skip(c.emitted)
                .map(|tx| ((tx.ts, c.index, tx.depth), c.row(tx))),
        );
        c.service()
    }

    fn decides_service(&self) -> Option<&'static str> {
        Some("http")
    }

    fn finish_files(&mut self) -> Vec<(u64, Row)> {
        std::mem::take(&mut self.files)
    }

    fn finish(&mut self) -> Vec<Row> {
        let mut rows = std::mem::take(&mut self.rows);
        rows.sort_by_key(|r| r.0);
        rows.into_iter().map(|(_, r)| r).collect()
    }

    fn service(&self, conn: u64) -> Option<&'static str> {
        match self.conns.get(&conn)? {
            Slot::Open(c) => c.service(),
            Slot::Waiting(..) => None,
        }
    }
}

impl Conn {
    fn new(seen: &Seen, known_port: bool, synack: Option<u32>) -> Conn {
        let mut replies = Stream::holding(MAX_HELD);
        if let Some(seq) = synack {
            replies.segment(stream::SYN, seq, &[]);
        }
        Conn {
            index: seen.index,
            uid: seen.uid,
            orig: seen.orig,
            resp: seen.resp,
            known_port,
            verdict: Verdict::Unknown,
            tunnel: false,
            streams: [Stream::holding(MAX_HELD), replies],
            synack: synack.is_some(),
            half: false,
            sides: [Side::default(), Side::default()],
            txs: Vec::new(),
            emitted: 0,
            waiting: VecDeque::new(),
            interim: None,
            requested: false,
            v09: false,
            holes: false,
            files: Vec::new(),
            depth: 0,
            touched: 0,
            clock: Clock::default(),
            reset: false,
            failed: false,
            close: false,
        }
    }

    /// Keep transaction order even when several requests share a timestamp. A reply can
    /// finish while the request headers or body are still being read. Wait for both sides.
    /// Leave interrupted messages and HTTP/0.9 to the existing connection-end path.
    fn ready(&self) -> Option<&Tx> {
        let i = self.emitted;
        let tx = self.txs.get(i)?;
        if !tx.done || self.sides[0].tx == Some(i) || self.interim == Some(i) {
            return None;
        }
        if self.holes || self.reset || self.v09 || self.sides[1].ended {
            return None;
        }
        (self.sides[1].state != State::Stop).then_some(tx)
    }

    fn service(&self) -> Option<&'static str> {
        (self.verdict == Verdict::Yes && !self.failed && self.requested).then_some("http")
    }

    fn side(&mut self, d: usize) -> &mut Side {
        if d == 0 {
            &mut self.sides[0]
        } else {
            &mut self.sides[1]
        }
    }

    fn tx(&mut self, i: Option<usize>) -> Option<&mut Tx> {
        i.and_then(|i| self.txs.get_mut(i))
    }

    /// New in-order bytes from direction `d` (0: originator).
    fn feed(&mut self, d: usize, data: &[u8], ts: u64) {
        let side = self.side(d);
        if let Some(n) = side.delivery.filter(|n| *n > 0) {
            side.delivery = Some(n - i64::try_from(data.len()).unwrap_or(i64::MAX));
        }
        let mut data = data;
        if side.skip_lf && !data.is_empty() {
            side.skip_lf = false;
            if let Some(rest) = data.strip_prefix(b"\n") {
                data = rest;
            }
        }
        side.buf.extend_from_slice(data);
        self.parse(d, ts);
        let side = self.side(d);
        if side.delivery == Some(0) {
            if side.line_open() {
                side.buf.extend_from_slice(b"\r\n");
                self.parse(d, ts);
            }
            self.side(d).delivery = None;
        }
        if self.verdict == Verdict::No {
            self.sides = [Side::default(), Side::default()];
            self.streams = [Stream::default(), Stream::default()];
            self.txs.clear();
        }
    }

    /// The FIN of direction `d` was reached: a body that runs to the end of the connection, or
    /// one cut short, ends here.
    fn end(&mut self, d: usize, ts: u64) {
        if self.side(d).ended {
            return;
        }
        self.side(d).ended = true;
        // As in Zeek, a line still open at the end of the stream is ended by a line break.
        let side = self.side(d);
        if side.line_open() {
            self.feed(d, b"\n", ts);
        }
        self.end_message(d);
        self.side(d).closed = true;
        // Observed with Zeek 9.0.2: when the client closes after an HTTP/0.9 request whose reply
        // has ended, Zeek logs one more row with nothing but its time.
        if d == 0
            && self.verdict == Verdict::Yes
            && self.sides[1].ended
            && self.txs.last().is_some_and(|t| t.v09)
        {
            self.new_tx(ts);
        }
    }

    /// The end of the connection: messages still open end. Observed with Zeek 9.0.2: bytes behind a
    /// hole that was never acknowledged are not read.
    fn close(&mut self) {
        if self.verdict == Verdict::No {
            return;
        }
        self.interrupt(0);
        self.interrupt(1);
        self.lost(0);
        self.lost(1);
    }

    /// The row for bytes that went missing after a body. Zeek ends such a file of the originator with
    /// the connection; one of the responder is left until it times out.
    fn lost(&mut self, d: usize) {
        let Some(past) = self.side(d).past else {
            return;
        };
        let latest = self.latest(past);
        if let Some(mut file) = self.side(d).lost.take() {
            let other = (latest.depth, latest.part) != (past.depth, past.part);
            file.timed_out = file.is_over(self.clock) || d == 1 || other;
            let over = self.over();
            let id = over.id(d == 0, past.depth, past.part);
            self.files.push(over.row(d == 0, id, &file));
        }
    }

    /// The body of the transaction that either side said something of last.
    fn latest(&self, past: Past) -> Past {
        let depth = self.txs.get(self.touched).map_or(0, |tx| tx.depth);
        Past {
            depth,
            part: if depth == past.depth { past.part } else { 0 },
            open: true,
        }
    }

    fn over(&self) -> Over {
        Over {
            uid: self.uid,
            orig: self.orig,
            resp: self.resp,
            source: "HTTP",
        }
    }

    /// What follows a hole that will not be filled.
    fn skipped(&mut self, d: usize, delivery: Delivery, ts: u64) {
        if self.tunnel || self.verdict == Verdict::No {
            return;
        }
        self.gap(d, delivery.gap);
        for piece in delivery.data {
            self.feed(d, &piece, ts);
        }
        if self.streams.get(d).is_some_and(|s| s.ended) {
            self.end(d, ts);
        }
    }

    /// `n` bytes of direction `d` were never captured.
    fn gap(&mut self, d: usize, n: u64) {
        if n == 0 {
            return;
        }
        self.holes = true;
        let clock = self.clock;
        // Content detection starts over after a hole.
        let detecting = self.verdict == Verdict::Unknown && !self.known_port;
        let side = self.side(d);
        side.buf.clear();
        if detecting && matches!(side.state, State::Start) {
            return;
        }
        // As in Zeek, a hole inside a body of known length counts toward the body's length, unless
        // nothing of the body has come yet. Any other hole ends the reading of the direction, and
        // one among the requests also ends the reply that is being read (Zeek: whether a reply has
        // a body may depend on the request).
        let begun = side.body.as_mut().is_some_and(Body::begun);
        let parts = side.body.as_mut().and_then(Body::parts);
        if parts.is_some_and(|p| p.gap(n, clock)) {
            return;
        }
        let (left, next): (u64, fn(u64) -> State) = match side.state {
            State::Length(left) if begun && left >= n => (left, State::Length),
            State::ChunkData(left) if begun && left >= n => (left, State::ChunkData),
            _ => {
                self.gap_file(d, n);
                self.interrupt(d);
                self.stop(d);
                if d == 0 && self.sides[1].tx.is_some() {
                    self.interrupt(1);
                    self.stop(1);
                }
                return;
            }
        };
        if let Some(b) = &mut side.body {
            b.gap(n, clock);
        }
        side.state = next(left - n);
        if left == n {
            self.body_end(d);
        }
    }

    /// A hole that ends the reading of direction `d` also counts for the file being read, or, after
    /// a body, as a file of its own.
    fn gap_file(&mut self, d: usize, n: u64) {
        let clock = self.clock;
        if let Some(b) = &mut self.side(d).body {
            b.lost(n, clock);
            return;
        }
        let Some(past) = self.side(d).past else {
            return;
        };
        if self.side(d).lost.as_mut().is_some_and(|f| f.is_over(clock)) {
            self.lost(d);
        }
        if self.side(d).lost.is_none() {
            let past = if past.open { past } else { self.latest(past) };
            self.side(d).past = Some(past);
            // The row being written then lists the file.
            let id = self.over().id(d == 0, past.depth, past.part);
            let slot = self.txs.get_mut(self.touched).filter(|tx| !tx.done);
            if let Some(slot) = slot.and_then(|tx| tx.carried.get_mut(d)) {
                if slot.ids.len() < MAX_FILES {
                    slot.ids.push(id);
                }
            }
        }
        let new = || Transfer::new(clock.now);
        let file = self.side(d).lost.get_or_insert_with(new);
        file.gap(n, clock.now);
    }

    /// The message being read in direction `d` ends before its time.
    fn interrupt(&mut self, d: usize) {
        if let Some(b) = &mut self.side(d).body {
            b.cut();
        }
        self.end_message(d);
    }

    fn new_tx(&mut self, ts: u64) -> usize {
        self.depth += 1;
        self.txs.push(Tx {
            ts,
            depth: self.depth,
            ..Tx::default()
        });
        self.txs.len() - 1
    }

    /// Parses as much of direction `d`'s buffer as possible.
    fn parse(&mut self, d: usize, ts: u64) {
        loop {
            if self.tunnel {
                self.sides = [Side::default(), Side::default()];
                return;
            }
            let state = self.side(d).state;
            let progressed = match state {
                State::Start => self.start(d, ts),
                State::Headers => self.header_line(d),
                State::Length(left) => self.body_bytes(d, left, State::Length),
                State::ChunkData(left) => self.body_bytes(d, left, State::ChunkData),
                State::ChunkSize => self.chunk_size(d),
                State::ChunkEnd => match self.side(d).line() {
                    Line::Full(_) => {
                        self.side(d).state = State::ChunkSize;
                        true
                    }
                    Line::Partial => false,
                    Line::TooLong => self.stop(d),
                },
                State::Trailers => match self.side(d).line() {
                    Line::Full(l) if l.is_empty() => {
                        self.end_message(d);
                        true
                    }
                    Line::Full(_) => true,
                    Line::Partial => false,
                    Line::TooLong => self.stop(d),
                },
                State::Parts => self.parts(d),
                State::UntilClose => {
                    let clock = self.clock;
                    let side = self.side(d);
                    let data = std::mem::take(&mut side.buf);
                    if let Some(b) = &mut side.body {
                        b.feed(&data, clock);
                    }
                    false
                }
                State::Stop => {
                    self.side(d).buf.clear();
                    false
                }
            };
            if !progressed || self.verdict == Verdict::No {
                return;
            }
        }
    }

    /// A line that is neither a request nor a status line where one was expected. That
    /// direction is not parsed any further; and as Zeek's DPD framework does
    /// (`DPD::ignore_violations_after`), within the first 10 KiB of the connection the whole
    /// analysis stops: rows already started are still logged, and `service` is not reported.
    fn violation(&mut self, d: usize) -> bool {
        if self.holes || self.side(d).closed {
            // As in Zeek, a connection with holes is not given up, nor one whose side has closed.
            return self.stop(d);
        }
        let size = self.streams[0].offset() + self.streams[1].offset();
        if size > 10 * 1024 {
            return self.stop(d);
        }
        self.failed = true;
        self.end_message(0);
        self.end_message(1);
        self.tunnel = true;
        false
    }

    fn stop(&mut self, d: usize) -> bool {
        let side = self.side(d);
        side.state = State::Stop;
        side.buf.clear();
        false
    }

    /// A request line (originator) or a status line (responder).
    fn start(&mut self, d: usize, ts: u64) -> bool {
        if d == 1 {
            return self.status_start(ts);
        }
        let line = match self.sides[0].line() {
            Line::Full(l) => l,
            Line::Partial => return false,
            Line::TooLong => {
                if self.verdict == Verdict::Unknown {
                    self.verdict = Verdict::No;
                }
                return self.stop(0);
            }
        };
        if line.is_empty() {
            return true;
        }
        // Content detection (a port that is not an HTTP port) only judges the first request.
        let strict = self.verdict == Verdict::Unknown && !self.known_port;
        let Some(r) = request_line(&line, strict) else {
            if self.verdict == Verdict::Unknown {
                self.verdict = Verdict::No;
                return self.stop(0);
            }
            return self.violation(0);
        };
        self.verdict = Verdict::Yes;
        let i = self.new_tx(ts);
        self.touched = i;
        self.requested = true;
        self.v09 |= r.v09;
        self.waiting.push_back(i);
        if self.waiting.len() >= MAX_WAITING {
            // As in Zeek, replies are not matched to requests any more.
            self.waiting.clear();
            if !self.v09 {
                self.stop(1);
            }
        }
        if let Some(tx) = self.txs.get_mut(i) {
            tx.method = Some(r.method);
            tx.uri = Some(unescape(&r.uri));
            tx.v09 = r.v09;
        }
        // Header lines may follow even a request without a version.
        let side = &mut self.sides[0];
        side.tx = Some(i);
        side.headers.clear();
        side.state = State::Headers;
        side.past = None;
        true
    }

    /// A status line, or the start of an HTTP/0.9 reply (no status line at all).
    fn status_start(&mut self, ts: u64) -> bool {
        let buf = &self.sides[1].buf;
        // Too short to tell yet whether a status line starts here.
        if buf.is_empty()
            || (buf.len() < 5
                && b"HTTP/"
                    .get(..buf.len())
                    .is_some_and(|p| p.eq_ignore_ascii_case(buf)))
        {
            return false;
        }
        let is_status = buf
            .get(..5)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"HTTP/"));
        let pending = self.waiting.front().copied();
        // Observed with Zeek 9.0.2: once a request without a version (HTTP/0.9) was seen, the
        // reply has no status line, even if it starts like one; the whole rest of the connection
        // is its body, with status 0, for the oldest request still waiting.
        let latest_v09 = self.v09;
        if latest_v09 || !is_status {
            let Some(i) = pending.filter(|_| latest_v09) else {
                // A line that is not a status line is a protocol violation (empty lines are
                // skipped).
                return match self.sides[1].line() {
                    Line::Full(l) if l.is_empty() => true,
                    Line::Full(_) | Line::TooLong => self.violation(1),
                    Line::Partial => false,
                };
            };
            self.waiting.pop_front();
            self.touched = i;
            if let Some(tx) = self.txs.get_mut(i) {
                tx.replied = true;
                tx.status = Some((0, b"<empty>".to_vec()));
                tx.version = Some(b"0.9".to_vec());
            }
            self.close = true;
            let side = &mut self.sides[1];
            side.tx = Some(i);
            side.body = Some(Body::new(None, None, None, None));
            side.state = State::UntilClose;
            return true;
        }
        // A status line is enough to tell HTTP on any port.
        if self.verdict == Verdict::Unknown {
            self.verdict = Verdict::Yes;
        }
        let line = match self.sides[1].line() {
            Line::Full(l) => l,
            Line::Partial => return false,
            Line::TooLong => return self.stop(1),
        };
        let Some((version, code, reason)) = status_line(&line) else {
            return self.violation(1);
        };
        let i = match pending.or(self.interim) {
            Some(i) => i,
            None => self.new_tx(ts),
        };
        self.touched = i;
        // A 1xx reply without a request shares its row with the final reply.
        self.interim = (pending.is_none() && (100..200).contains(&code)).then_some(i);
        if let Some(tx) = self.txs.get_mut(i) {
            tx.version = Some(version);
            if (100..200).contains(&code) {
                tx.info = Some((code, reason.clone()));
            }
            // The final reply takes the place of a 1xx one.
            tx.status = Some((code, reason));
            if !(100..200).contains(&code) || code == 101 {
                tx.replied = true;
                self.waiting.pop_front();
            }
        }
        let side = &mut self.sides[1];
        side.tx = Some(i);
        side.headers.clear();
        side.state = State::Headers;
        side.past = None;
        true
    }

    /// One header line, or the empty line that ends the headers.
    fn header_line(&mut self, d: usize) -> bool {
        let line = match self.side(d).line() {
            Line::Full(l) => l,
            Line::Partial => return false,
            Line::TooLong => return self.stop(d),
        };
        if line.is_empty() {
            self.end_headers(d);
            return true;
        }
        self.touched = self.side(d).tx.unwrap_or(self.touched);
        let side = self.side(d);
        if matches!(line.first(), Some(b' ' | b'\t')) {
            // A continuation line belongs to the previous header.
            if let Some((_, value)) = side.headers.last_mut() {
                value.extend_from_slice(&line);
            }
            return true;
        }
        if let Some(colon) = line.iter().position(|c| *c == b':') {
            let name = trim(line.get(..colon).unwrap_or_default()).to_ascii_uppercase();
            let value = line.get(colon + 1..).unwrap_or_default();
            let start = value
                .iter()
                .take_while(|c| matches!(c, b' ' | b'\t'))
                .count();
            side.headers
                .push((name, value.get(start..).unwrap_or_default().to_vec()));
        }
        true
    }

    fn end_headers(&mut self, d: usize) {
        let headers = std::mem::take(&mut self.side(d).headers);
        let get = |name: &[u8]| {
            headers
                .iter()
                .rev()
                .find(|(n, _)| n == name)
                .map(|(_, v)| v.as_slice())
        };
        let txi = self.side(d).tx;
        let length = get(b"CONTENT-LENGTH").map(length);
        let chunked = get(b"TRANSFER-ENCODING")
            .is_some_and(|v| v.to_ascii_lowercase().windows(7).any(|w| w == b"chunked"));
        if let Some(n) = length {
            self.side(d).delivery = Some(i64::try_from(n).unwrap_or(i64::MAX));
        }
        let mut body = Body::new(
            get(b"CONTENT-ENCODING"),
            get(b"CONTENT-TYPE"),
            headers
                .iter()
                .rev()
                .find_map(|(field, value)| body::filename(field, value)),
            length,
        );
        let by_parts = body.parts().is_some();
        let has_body = if d == 0 {
            if let Some(tx) = self.tx(txi) {
                for (name, value) in &headers {
                    request_header(tx, name, value);
                }
            }
            chunked || length.map_or(by_parts, |n| n > 0)
        } else {
            if let Some(v) = get(b"CONNECTION") {
                let v = trim(v);
                let token = v
                    .iter()
                    .take_while(|c| !matches!(c, b' ' | b'\t' | b',' | b';'))
                    .count();
                if v.get(..token)
                    .is_some_and(|t| t.eq_ignore_ascii_case(b"close"))
                {
                    self.close = true;
                }
            }
            let (code, method) = self
                .tx(txi)
                .map(|t| {
                    (
                        t.status.as_ref().map_or(100, |s| s.0),
                        t.method.clone().unwrap_or_default(),
                    )
                })
                .unwrap_or_default();
            let informational = self.tx(txi).is_some_and(|t| !t.replied && t.info.is_some());
            if code == 101 || (method.eq_ignore_ascii_case(b"CONNECT") && code == 200) {
                self.tunnel = true;
                return;
            }
            if informational {
                // A 1xx reply: the final one is still to come.
                let side = self.side(1);
                side.state = State::Start;
                side.tx = None;
                return;
            }
            !(method.eq_ignore_ascii_case(b"HEAD") || code == 204 || code == 304)
                && (chunked || length != Some(0))
        };
        if !has_body {
            self.end_message(d);
            return;
        }
        let state = if by_parts {
            State::Parts
        } else if chunked {
            State::ChunkSize
        } else if let Some(n) = length {
            State::Length(n)
        } else {
            if !self.close {
                body.by_lines();
            }
            State::UntilClose
        };
        let side = self.side(d);
        side.state = state;
        side.body = Some(body);
    }

    /// Bytes of a `multipart/*` body.
    fn parts(&mut self, d: usize) -> bool {
        let clock = self.clock;
        let side = self.side(d);
        let data = std::mem::take(&mut side.buf);
        let Some(parts) = side.body.as_mut().and_then(Body::parts) else {
            return false;
        };
        let rest = parts.push(&data, clock);
        if !parts.over() {
            return false;
        }
        side.skip_lf = rest.is_empty() && data.ends_with(b"\r");
        side.buf = rest
            .strip_prefix(b"\n")
            .filter(|_| parts.after_cr())
            .unwrap_or(rest)
            .to_vec();
        self.end_message(d);
        true
    }

    /// Body bytes of a known count (`left` still expected).
    fn body_bytes(&mut self, d: usize, left: u64, next: fn(u64) -> State) -> bool {
        let clock = self.clock;
        let side = self.side(d);
        if side.buf.is_empty() {
            return false;
        }
        let n = usize::try_from(left)
            .unwrap_or(usize::MAX)
            .min(side.buf.len());
        let rest = side.buf.split_off(n);
        let data = std::mem::replace(&mut side.buf, rest);
        if let Some(b) = &mut side.body {
            b.feed(&data, clock);
        }
        let left = left - n as u64;
        if left > 0 {
            side.state = next(left);
        } else {
            self.body_end(d);
        }
        true
    }

    /// The last byte of a body of known length, or of a chunk, has come.
    fn body_end(&mut self, d: usize) {
        let side = self.side(d);
        if matches!(side.state, State::Length(_)) {
            side.delivery = None;
            self.end_message(d);
        } else {
            side.state = State::ChunkEnd;
        }
    }

    fn chunk_size(&mut self, d: usize) -> bool {
        let line = match self.side(d).line() {
            Line::Full(l) => l,
            Line::Partial => return false,
            Line::TooLong => return self.stop(d),
        };
        let digits: Vec<u8> = trim(&line)
            .iter()
            .copied()
            .take_while(u8::is_ascii_hexdigit)
            .collect();
        let chunk = std::str::from_utf8(&digits)
            .ok()
            .and_then(|s| u64::from_str_radix(s, 16).ok())
            // As in Zeek, a size that is negative as a signed number is the last chunk's.
            .map(|n| if i64::try_from(n).is_ok() { n } else { 0 });
        let side = self.side(d);
        side.state = match chunk {
            Some(0) => State::Trailers,
            Some(n) => State::ChunkData(n),
            None => {
                // Not a chunk size: the body ends here and nothing more is parsed.
                self.end_message(d);
                return self.stop(d);
            }
        };
        true
    }

    /// The current message of direction `d` is complete (or cut short).
    fn end_message(&mut self, d: usize) {
        let side = self.side(d);
        if d == 0 && matches!(side.state, State::Headers) {
            // The headers read before the request was cut short count.
            let headers = std::mem::take(&mut side.headers);
            let txi = side.tx;
            if let Some(tx) = self.tx(txi) {
                for (name, value) in &headers {
                    request_header(tx, name, value);
                }
            }
        }
        let side = self.side(d);
        let mut body = side.body.take();
        let txi = side.tx.take();
        side.headers.clear();
        if let Some(i) = txi {
            self.touched = i;
            if let Some(tx) = self.txs.get_mut(i) {
                if d == 1 && tx.replied {
                    tx.done = true;
                    self.unfinished_request(i);
                }
            }
        }
        let side = self.side(d);
        if !matches!(side.state, State::Stop) {
            side.state = State::Start;
        }
        let (reset, clock) = (self.reset, self.clock);
        let since = body
            .as_mut()
            .and_then(Body::parts)
            .and_then(|p| p.first_watched());
        let files = body.map(|b| b.finish(reset, clock));
        let depth = txi.and_then(|i| self.txs.get(i)).map_or(0, |tx| tx.depth);
        let over = self.over();
        // The row of a request whose reply was over before it is written already: as in Zeek the
        // next part of its body, or its end, begins another row, with nothing but the body's length
        // and the files since then. That row takes the next reply.
        let late = d == 0 && self.tx(txi).is_some_and(|tx| tx.done);
        if late {
            let (ts, first) = since.unwrap_or((clock.now, usize::MAX));
            let i = self.new_tx(ts);
            self.touched = i;
            self.waiting.push_back(i);
            if let (Some(tx), Some(files)) = (self.txs.get_mut(i), &files) {
                let list = files.list.iter().filter(|(part, _)| *part >= first);
                tx.carried[0] = Carried::new(list.map(|(part, file)| (*part, file)), |part| {
                    over.id(true, depth, part)
                });
                tx.carried[0].len = files.len;
            }
        }
        let Some(files) = files else {
            return;
        };
        if files.len > 0 {
            let last = files.list.last();
            self.side(d).past = Some(Past {
                depth,
                part: last.map_or(0, |(part, _)| *part),
                open: last.is_some_and(|(part, file)| *part == 0 && !file.complete()),
            });
        }
        let list = || files.list.iter().map(|(part, file)| (*part, file));
        let mut carried = Carried::new(list(), |part| over.id(d == 0, depth, part));
        carried.len = files.len;
        for (part, file) in list() {
            let id = over.id(d == 0, depth, part);
            self.files.push(over.row(d == 0, id, file));
        }
        if let Some(slot) = self.tx(txi).filter(|_| !late) {
            if let Some(slot) = slot.carried.get_mut(d) {
                *slot = carried;
            }
        }
    }

    /// The row of transaction `i` is written. If its request is still being read, the row has the
    /// files seen so far, and no length.
    fn unfinished_request(&mut self, i: usize) {
        let over = self.over();
        let Some(body) = self.sides[0].body.as_mut() else {
            return;
        };
        if self.sides[0].tx != Some(i) {
            return;
        }
        if let Some(tx) = self.txs.get_mut(i) {
            let depth = tx.depth;
            tx.carried[0] = Carried::new(body.begun_files().into_iter(), |part| {
                over.id(true, depth, part)
            });
        }
        if let Some(parts) = body.parts() {
            parts.watch();
        }
    }

    fn row(&self, tx: &Tx) -> Row {
        let opt = |v: &Option<Vec<u8>>| v.as_deref().map(text);
        let code = |v: &Option<(u16, Vec<u8>)>| v.as_ref().map(|(c, _)| *c);
        let msg = |v: &Option<(u16, Vec<u8>)>| v.as_ref().map(|(_, m)| text(m));
        let mut proxied: Vec<String> = tx.proxied.iter().map(|p| element(p)).collect();
        proxied.sort();
        proxied.dedup();
        let [orig, resp] = &tx.carried;
        let mut row = Builder::with_capacity(320);
        row.cell(seconds(tx.ts))
            .cell(self.uid)
            .cell(self.orig.0)
            .cell(self.orig.1)
            .cell(self.resp.0)
            .cell(self.resp.1)
            .cell(tx.depth)
            .opt(opt(&tx.method))
            .opt(opt(&tx.host))
            .opt(opt(&tx.uri))
            .opt(opt(&tx.referrer))
            .opt(opt(&tx.version))
            .opt(opt(&tx.user_agent))
            .opt(opt(&tx.origin))
            .cell(orig.len)
            .cell(resp.len)
            .opt(code(&tx.status))
            .opt(msg(&tx.status))
            .opt(code(&tx.info))
            .opt(msg(&tx.info))
            .cell(EMPTY)
            .opt(opt(&tx.username))
            .cell(UNSET)
            .list(proxied);
        for side in [orig, resp] {
            row.list(&side.ids)
                .list(side.names.iter().map(|n| element(n)))
                .list(&side.mimes);
        }
        row.row()
    }
}

/// Records what `http.log` reports of one request header.
fn request_header(tx: &mut Tx, name: &[u8], value: &[u8]) {
    let v = Some(value.to_vec());
    match name {
        b"HOST" => tx.host = v,
        b"REFERER" => tx.referrer = v,
        b"USER-AGENT" => tx.user_agent = v,
        b"ORIGIN" => tx.origin = v,
        b"AUTHORIZATION" => {
            if value
                .get(..6)
                .is_some_and(|p| p.eq_ignore_ascii_case(b"basic "))
            {
                let decoded = base64(value.get(6..).unwrap_or_default());
                tx.username = Some(
                    if let Some(colon) = decoded.iter().position(|c| *c == b':') {
                        decoded.get(..colon).unwrap_or_default().to_vec()
                    } else {
                        let mut s = b"<problem-decoding> (".to_vec();
                        s.extend_from_slice(value);
                        s.push(b')');
                        s
                    },
                );
            }
        }
        _ if PROXY_HEADERS.contains(&name) => {
            let mut s = name.to_vec();
            s.extend_from_slice(b" -> ");
            s.extend_from_slice(value);
            tx.proxied.push(s);
        }
        _ => {}
    }
}

/// Base64 decoding that skips characters outside the alphabet and stops at `=`.
fn base64(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for &c in text {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            _ => continue,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    out
}

/// `%XX` escapes decoded; anything else (a `%` not followed by two hex digits) kept.
fn unescape(uri: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(uri.len());
    let mut i = 0;
    while let Some(&c) = uri.get(i) {
        if c == b'%' {
            let hex = |at: usize| uri.get(at).and_then(|h| char::from(*h).to_digit(16));
            if let (Some(hi), Some(lo)) = (hex(i + 1), hex(i + 2)) {
                out.push((hi * 16 + lo) as u8);
                i += 3;
                continue;
            }
        }
        out.push(c);
        i += 1;
    }
    out
}

/// What one request line holds.
struct RequestLine {
    method: Vec<u8>,
    uri: Vec<u8>,
    v09: bool,
}

/// A character of an HTTP token (a method): visible ASCII except the separators.
fn is_token(c: u8) -> bool {
    c.is_ascii_graphic() && !b"()<>@,;:\\\"/[]?={}".contains(&c)
}

/// A character that may appear in a URI (RFC 3986 reserved and unreserved characters, `%`), and
/// the zero byte, which Zeek also lets through.
fn is_uri(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b":/?#[]@!$&'()*+,;=-_.~%\0".contains(&c)
}

fn starts_http(b: &[u8]) -> bool {
    b.get(..5).is_some_and(|p| p.eq_ignore_ascii_case(b"HTTP/"))
}

/// Splits a request line into method, URI and version as Zeek does: the method is a token
/// followed by white space; the URI runs over URI characters, and then on to where `HTTP/` starts
/// after white space; without `HTTP/` the request is HTTP/0.9 (which needs a method of three or
/// more characters and a URI). `strict` (a port that is not an HTTP port) also asks for an
/// upper-case method and an `HTTP/` version, as content detection needs.
fn request_line(line: &[u8], strict: bool) -> Option<RequestLine> {
    let is_space = |c: &u8| matches!(c, b' ' | b'\t');
    let skip = |b: &[u8], at: usize| -> usize {
        at + b
            .get(at..)
            .unwrap_or_default()
            .iter()
            .take_while(|c| is_space(c))
            .count()
    };
    let mlen = line.iter().take_while(|c| is_token(**c)).count();
    let method = line.get(..mlen)?;
    let after = skip(line, mlen);
    if mlen == 0 || after == mlen {
        return None;
    }
    let rest = line.get(after..)?;
    let mut end = rest.iter().take_while(|c| is_uri(**c)).count();
    if end >= rest.len() && starts_http(rest) {
        end = 0;
    }
    let mut at = end;
    let mut v09 = true;
    while at < rest.len() {
        end = at;
        at = skip(rest, at);
        if starts_http(rest.get(at..).unwrap_or_default()) {
            v09 = false;
            break;
        }
        at += 1;
    }
    let uri = rest.get(..end)?;
    if v09 && (mlen < 3 || uri.is_empty()) {
        return None;
    }
    if strict
        && (v09
            || !method
                .iter()
                .all(|c| c.is_ascii_uppercase() || matches!(c, b'-' | b'_')))
    {
        return None;
    }
    Some(RequestLine {
        method: method.to_vec(),
        uri: uri.to_vec(),
        v09,
    })
}

/// Version, code and reason of a status line (`HTTP/1.1 200 OK`), parsed as Zeek parses it: the
/// version is `D.D` (anything else is `0.0`), the code is the next three characters (0 when they
/// are not digits) and the reason follows after white space; a line without a reason gives
/// `<empty>`, Zeek's text for it. `None` when the code is missing (not a status line).
fn status_line(line: &[u8]) -> Option<(Vec<u8>, u16, Vec<u8>)> {
    let lws = |c: &u8| matches!(c, b' ' | b'\t');
    let skip_lws = |b: &[u8]| -> usize { b.iter().take_while(|c| lws(c)).count() };
    let rest = line.get(5..)?;
    let vlen = rest.iter().take_while(|c| !lws(c)).count();
    let version = match rest.get(..3) {
        Some(&[major, b'.', minor])
            if major.is_ascii_digit() && minor.is_ascii_digit() && vlen >= 3 =>
        {
            vec![major, b'.', minor]
        }
        _ => b"0.0".to_vec(),
    };
    let rest = rest.get(vlen..)?;
    if rest.is_empty() {
        return None;
    }
    let rest = rest.get(skip_lws(rest)..)?;
    let digits = rest.get(..3)?;
    let code = if digits.iter().all(u8::is_ascii_digit) {
        digits
            .iter()
            .fold(0u16, |n, d| n * 10 + u16::from(d - b'0'))
    } else {
        0
    };
    let rest = rest.get(3..)?;
    let rest = rest.get(rest.iter().take_while(|c| !lws(c)).count()..)?;
    let reason = if rest.is_empty() {
        b"<empty>".to_vec()
    } else {
        rest.get(skip_lws(rest)..)?.to_vec()
    };
    Some((version, code, reason))
}

enum Line {
    Full(Vec<u8>),
    Partial,
    TooLong,
}

/// A string cell as Zeek's ASCII writer writes it: valid UTF-8 as is, other bytes and control
/// characters as `\xNN`, a backslash doubled, an empty string as `(empty)`, and a value that
/// would read as unset or empty with its first character escaped.
fn text(b: &[u8]) -> String {
    escape(b, false)
}

/// An element of a set or vector: also escapes the `,` separator.
fn element(b: &[u8]) -> String {
    escape(b, true)
}

fn escape(b: &[u8], in_list: bool) -> String {
    if b.is_empty() {
        return "(empty)".to_string();
    }
    if b == b"-" {
        return "\\x2d".to_string();
    }
    let mut out = String::with_capacity(b.len());
    let mut rest = b;
    if rest.starts_with(b"(empty)") && rest.len() == 7 {
        out.push_str("\\x28");
        rest = rest.get(1..).unwrap_or_default();
    }
    // Observed with Zeek 9.0.2: valid UTF-8 is written as is; in a string that is not valid
    // UTF-8, every byte above 0x7f is escaped.
    let utf8 = std::str::from_utf8(rest).is_ok();
    for chunk in rest.utf8_chunks() {
        for c in chunk.valid().chars() {
            match c {
                '\\' => out.push_str("\\\\"),
                ',' if in_list => out.push_str("\\x2c"),
                c if c.is_ascii_control() => {
                    let _ = write!(out, "\\x{:02x}", u32::from(c));
                }
                c if !utf8 && !c.is_ascii() => {
                    let mut bytes = [0; 4];
                    for byte in c.encode_utf8(&mut bytes).bytes() {
                        let _ = write!(out, "\\x{byte:02x}");
                    }
                }
                c => out.push(c),
            }
        }
        for byte in chunk.invalid() {
            let _ = write!(out, "\\x{byte:02x}");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escaping_like_zeek() {
        assert_eq!(text(b""), "(empty)");
        assert_eq!(text(b"-"), "\\x2d");
        assert_eq!(text(b"(empty)"), "\\x28empty)");
        assert_eq!(text(b"a\\b"), "a\\\\b");
        assert_eq!(text(b"h\tx"), "h\\x09x");
        assert_eq!(text("café".as_bytes()), "café");
        assert_eq!(text(b"caf\xe9"), "caf\\xe9");
        assert_eq!(text(b"OK\xe9 caf\xc3\xa9"), "OK\\xe9 caf\\xc3\\xa9");
        assert_eq!(element(b"1.1.1.1, 2.2.2.2"), "1.1.1.1\\x2c 2.2.2.2");
    }

    #[test]
    fn uri_unescaping() {
        assert_eq!(unescape(b"/a%20b/%41%2F%7e?x=%25"), b"/a b/A/~?x=%");
        assert_eq!(unescape(b"/bad%zz/%4"), b"/bad%zz/%4");
    }

    #[test]
    fn basic_credentials() {
        assert_eq!(base64(b"YWxpY2U6c2VjcmV0"), b"alice:secret");
        assert_eq!(base64(b"!!!"), b"");
    }

    #[test]
    fn lines() {
        let r = request_line(b"GET /a b HTTP/1.1", false).unwrap();
        assert_eq!(r.uri, b"/a b");
        assert!(!r.v09);
        assert!(request_line(b"GET /zeronine", false).unwrap().v09);
        assert!(request_line(b"GET /zeronine", true).is_none());
        assert!(request_line(b"get / HTTP/1.1", true).is_none());
        assert_eq!(
            request_line(b"GET /a\xe9 HT", false).unwrap().uri,
            b"/a\xe9 H"
        );
        assert!(request_line(b"Host: example.com", false).is_none());
        assert_eq!(request_line(b"GET HTTP/1.1", false).unwrap().uri, b"");
        assert_eq!(
            status_line(b"HTTP/1.1 404  Not  Found "),
            Some((b"1.1".to_vec(), 404, b"Not  Found ".to_vec()))
        );
        assert_eq!(status_line(b"HTTP/1.1 200").unwrap().2, b"<empty>");
        assert_eq!(status_line(b"HTTP/1.1 200 ").unwrap().2, b"");
        assert_eq!(
            status_line(b"HTTP/1.1 abc Bad"),
            Some((b"1.1".to_vec(), 0, b"Bad".to_vec()))
        );
        assert_eq!(
            status_line(b"HTTP/1 2000 OK"),
            Some((b"0.0".to_vec(), 200, b"OK".to_vec()))
        );
        assert_eq!(status_line(b"HTTP/1.1 2"), None);
    }
}
