//! `ftp.log`: the commands of FTP sessions that move or delete files, with their replies.
//!
//! Follows the default scripts of Zeek 9.0.2 (`base/protocols/ftp`), read for this file: which
//! commands are logged, how a reply finds its command, how a command's data connection is
//! recognised (`service` `ftp-data`). What the scripts receive (the events of Zeek's FTP analyzer)
//! was observed, see [`parse`] and `docs/oxiwatch.md`.
use super::files::{Over, Transfer};
use super::http::magic;
use super::http::stream::{Delivery, SYN, Stream};
use super::text::{flag, opt_string, string};
use crate::analyzer::{Analyzer, ByConn, Clock, Ctx};
use crate::conn::{Proto, Seen, Uid};
use crate::log::seconds;
use crate::writer::{Builder, LogSpec, Row, UNSET};
use std::cell::Cell;
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::net::IpAddr;
use std::rc::Rc;

mod parse;
use parse::{Lines, Reply};

/// The columns of `ftp.log` (Zeek 9.0.2 defaults).
pub(super) static SPEC: LogSpec = LogSpec {
    path: "ftp",
    fields: &[
        ("ts", "time"),
        ("uid", "string"),
        ("id.orig_h", "addr"),
        ("id.orig_p", "port"),
        ("id.resp_h", "addr"),
        ("id.resp_p", "port"),
        ("user", "string"),
        ("password", "string"),
        ("command", "string"),
        ("arg", "string"),
        ("mime_type", "string"),
        ("file_size", "count"),
        ("reply_code", "count"),
        ("reply_msg", "string"),
        ("data_channel.passive", "bool"),
        ("data_channel.orig_h", "addr"),
        ("data_channel.resp_h", "addr"),
        ("data_channel.resp_p", "port"),
        ("fuid", "string"),
    ],
};

/// Zeek's `FTP::ports`.
const PORTS: [u16; 2] = [21, 2811];
/// Zeek's `FTP::logged_commands`.
const LOGGED: [&str; 10] = [
    "APPE", "DELE", "RETR", "STOR", "STOU", "ACCT", "PORT", "PASV", "EPRT", "EPSV",
];
/// Commands whose argument is a path: it is logged as a URL.
const FILE_COMMANDS: [&str; 13] = [
    "APPE", "CWD", "DELE", "MKD", "RETR", "RMD", "RNFR", "RNTO", "STOR", "STOU", "REST", "SIZE",
    "MDTM",
];
/// Zeek's `FTP::guest_ids`: their passwords are not hidden.
const GUESTS: [&[u8]; 4] = [b"anonymous", b"ftp", b"ftpuser", b"guest"];
/// Zeek's `FTP::max_pending_commands`, `max_user_length`, `max_password_length`, `max_arg_length`,
/// `max_reply_msg_length` and `max_expected_data_channels`.
const MAX_PENDING: usize = 20;
const MAX_USER: usize = 128;
const MAX_PASSWORD: usize = 128;
const MAX_ARG: usize = 4096;
const MAX_REPLY: usize = 4096;
const MAX_EXPECTED: usize = 100_000;
/// The working directory is not followed into a longer path than this.
const MAX_CWD: usize = 1024;
/// Bytes held after a hole in a control connection.
const MAX_HELD: usize = 256 * 1024;
/// The same while nothing says yet that a connection is one: detection looks at the first bytes.
const MAX_UNKNOWN_HELD: usize = 16 * 1024;
/// Bytes held after a hole in a data connection, of which only the first few matter.
const MAX_FILE_HELD: usize = 64 * 1024;
/// How long a data connection is expected after its command, in nanoseconds.
const EXPECT: u64 = 300 * 1_000_000_000;
/// How long Zeek keeps a closed TCP connection (`tcp_close_delay`), in nanoseconds.
const TCP_CLOSED: u64 = 5 * 1_000_000_000;
/// Zeek's `DPD::ignore_violations_after`.
const IGNORE_VIOLATIONS_AFTER: u64 = 10 * 1024;
/// Zeek's `dpd_buffer_size` and `dpd_max_packets`.
const DPD_BUFFER_SIZE: usize = 1024;
const DPD_MAX_CHUNKS: usize = 100;

/// Zeek's `FTP::cmd_reply_code`: the replies each command may get.
fn may_answer(command: &str, code: u16) -> bool {
    const STORE: &[u16] = &[
        110, 125, 150, 226, 250, 421, 425, 426, 451, 551, 552, 532, 450, 452, 553, 500, 501, 530,
        550,
    ];
    const LIST: &[u16] = &[
        125, 150, 226, 250, 421, 425, 426, 451, 450, 500, 501, 502, 530, 550,
    ];
    let codes: &[u16] = match command {
        "<init>" => &[120, 220, 421, 0],
        "<missing>" => &[0],
        "USER" => &[230, 331, 332, 421, 530, 500, 501],
        "PASS" => &[230, 202, 332, 421, 530, 500, 501, 503],
        "ACCT" => &[230, 202, 421, 530, 500, 501, 503],
        "CWD" | "RMD" => &[250, 421, 500, 501, 502, 530, 550],
        "CDUP" => &[200, 250, 421, 500, 501, 502, 530, 550],
        "SMNT" => &[202, 250, 421, 500, 501, 502, 530, 550],
        "REIN" => &[120, 220, 421, 500, 502],
        "QUIT" => &[221, 500, 0],
        "PORT" => &[200, 421, 500, 501, 530],
        "PASV" => &[227, 421, 500, 501, 502, 530],
        "MODE" => &[200, 421, 500, 501, 502, 504, 530],
        "TYPE" | "STRU" => &[200, 421, 500, 501, 504, 530],
        "ALLO" => &[200, 202, 421, 500, 501, 504, 530],
        "REST" => &[200, 350, 421, 500, 501, 502, 530],
        "STOR" | "STOU" => STORE,
        "RETR" => &[
            110, 125, 150, 226, 250, 421, 425, 426, 451, 450, 500, 501, 530, 550,
        ],
        "LIST" | "NLST" => LIST,
        "APPE" => &[
            125, 150, 226, 250, 421, 425, 426, 451, 551, 552, 532, 450, 550, 452, 553, 500, 501,
            502, 530,
        ],
        "RNFR" => &[350, 421, 450, 550, 500, 501, 502, 530],
        "RNTO" => &[250, 421, 532, 553, 500, 501, 502, 503, 530],
        "DELE" => &[250, 421, 450, 550, 500, 501, 502, 530],
        "MKD" => &[257, 421, 500, 501, 502, 530, 550],
        "PWD" => &[257, 421, 500, 501, 502, 550],
        "ABOR" => &[225, 226, 421, 500, 501, 502],
        "SYST" => &[215, 421, 500, 501, 502, 530],
        "STAT" => &[211, 212, 213, 421, 450, 500, 501, 502, 530],
        "HELP" => &[200, 211, 214, 421, 500, 501, 502],
        "SITE" => &[200, 202, 214, 500, 501, 502, 530],
        "NOOP" => &[200, 421, 500],
        "LPRT" => &[500, 501, 521],
        "FEAT" => &[211, 500, 502],
        "OPTS" => &[200, 451, 501],
        "EPSV" => &[229, 500, 501],
        "EPRT" => &[200, 500, 501, 522],
        "SIZE" | "MDTM" => &[213, 500, 501, 550],
        "MLST" | "MLSD" => &[150, 226, 250, 500, 501, 550],
        "CLNT" => &[200, 500],
        "MACB" => &[200, 500, 550],
        _ => &[],
    };
    codes.contains(&code)
}

/// The `ftp.log` analyzer.
#[derive(Debug, Default)]
pub(super) struct Ftp {
    /// The open TCP connections that are FTP control connections or still may be.
    conns: ByConn<Slot>,
    /// The open data connections whose files are still to be recognised or whose end matters.
    data: ByConn<Box<Data>>,
    expected: Expected,
    /// The latest data connection to end, and the announcement that ended with it.
    closed: Option<Closed>,
    rows: Vec<(u64, Row)>,
    /// The rows of `files.log`.
    files: Vec<(u64, Row)>,
}

#[derive(Debug)]
struct Closed {
    from: (IpAddr, u16),
    to: (IpAddr, u16),
    last: u64,
    channel: (u64, u64),
}

/// The data connections that commands have announced.
#[derive(Debug, Default)]
struct Expected {
    /// The control connection behind the address and port a data connection goes to (Zeek's
    /// `ftp_data_expected`), and when that was last asked for.
    channels: HashMap<(IpAddr, u16), (u64, u64)>,
    /// Until when a connection from an address to an address and port is taken for FTP data
    /// (Zeek's scheduled analyzers).
    scheduled: HashMap<(IpAddr, IpAddr, u16), u64>,
    /// When the entries of the two tables are to be looked at again: one element per key.
    channel_ends: Ends<(IpAddr, u16)>,
    /// The keys in `channel_ends`: an entry can go before its element does.
    channel_keys: HashSet<(IpAddr, u16)>,
    scheduled_ends: Ends<(IpAddr, IpAddr, u16)>,
}

impl Expected {
    fn add(&mut self, control: u64, channel: &Channel, now: u64) -> bool {
        self.expire(now);
        let to = (channel.resp, channel.port);
        if self.channels.len() >= MAX_EXPECTED && !self.channels.contains_key(&to) {
            return false;
        }
        self.expect(to, (control, now));
        if self.scheduled.len() < 2 * MAX_EXPECTED {
            let key = (channel.orig, to.0, to.1);
            let until = now.saturating_add(EXPECT);
            if self.scheduled.insert(key, until).is_none() {
                self.scheduled_ends.push(Reverse((until, key)));
            }
        }
        true
    }

    fn expect(&mut self, to: (IpAddr, u16), channel: (u64, u64)) {
        self.channels.insert(to, channel);
        if self.channel_keys.insert(to) {
            self.channel_ends
                .push(Reverse((channel.1.saturating_add(EXPECT), to)));
        }
    }

    /// Forgets what is no longer expected at `now`. An entry renewed since is looked at again
    /// when its new time comes, so a packet costs no more than what it adds.
    fn expire(&mut self, now: u64) {
        while let Some(to) = due(&mut self.channel_ends, now) {
            let until = self
                .channels
                .get(&to)
                .map_or(0, |(_, at)| at.saturating_add(EXPECT));
            if until <= now {
                self.channels.remove(&to);
                self.channel_keys.remove(&to);
            } else {
                self.channel_ends.push(Reverse((until, to)));
            }
        }
        while let Some(key) = due(&mut self.scheduled_ends, now) {
            if let Some(&until) = self.scheduled.get(&key) {
                if until <= now {
                    self.scheduled.remove(&key);
                } else {
                    self.scheduled_ends.push(Reverse((until, key)));
                }
            }
        }
    }

    /// Whether a new connection was announced.
    fn applies(&self, seen: &Seen, now: u64) -> bool {
        self.scheduled
            .get(&(seen.orig.0, seen.resp.0, seen.resp.1))
            .is_some_and(|until| now < *until)
    }

    /// The control connection behind an address and port.
    fn control(&mut self, to: (IpAddr, u16), now: u64) -> Option<u64> {
        let (control, at) = self.channels.get_mut(&to)?;
        if now >= at.saturating_add(EXPECT) {
            self.channels.remove(&to);
            return None;
        }
        *at = now;
        Some(*control)
    }
}

/// Keys by the time when they are due, the earliest first.
type Ends<K> = BinaryHeap<Reverse<(u64, K)>>;

/// Takes the next key whose time has come.
fn due<K: Ord + Copy>(ends: &mut Ends<K>, now: u64) -> Option<K> {
    let Reverse((at, key)) = *ends.peek()?;
    if at > now {
        return None;
    }
    ends.pop();
    Some(key)
}

/// A data connection.
#[derive(Debug)]
struct Data {
    uid: Uid,
    from: (IpAddr, u16),
    to: (IpAddr, u16),
    /// When its latest packet was captured.
    last: u64,
    /// The first bytes of both sides together, until a first judgement of the type.
    start: Vec<u8>,
    started: bool,
    files: [File; 2],
}

/// Zeek first judges the type of what a data connection carries from this many bytes, and then
/// that of each side's file from [`magic::HEAD`].
const START: usize = 1024;

/// What one side of a data connection sends.
#[derive(Debug, Default)]
struct File {
    stream: Stream,
    /// The control connection it belongs to.
    control: Option<u64>,
    /// The file, from its first bytes on.
    transfer: Option<Transfer>,
}

impl File {
    fn new() -> Self {
        Self {
            stream: Stream::holding(MAX_FILE_HELD),
            ..Self::default()
        }
    }
}

impl Closed {
    /// The new connection has the same endpoints and comes before Zeek would have forgotten the
    /// old one: the announcement holds for it too (the script's `ftp_data_reuse`).
    fn reused(&self, seen: &Seen, now: u64) -> bool {
        self.from == seen.orig && self.to == seen.resp && now < self.last.saturating_add(TCP_CLOSED)
    }
}

/// A TCP connection that is a control connection or may be one.
#[derive(Debug)]
enum Slot {
    /// Only SYNs were seen: so little is kept that a flood of them costs next to nothing.
    Hello(Hello),
    Open(Box<Conn>),
}

#[derive(Debug, Clone, Copy)]
struct Hello {
    /// The responder's port.
    port: u16,
    /// The sequence number of each side's SYN.
    seqs: [Option<u32>; 2],
    /// The roles changed after the first packet.
    flipped: bool,
}

impl Slot {
    fn session(self) -> Option<Box<Session>> {
        match self {
            Slot::Open(conn) => conn.session,
            Slot::Hello(_) => None,
        }
    }
}

/// What is kept from the first packet after the SYNs on.
#[derive(Debug, Default)]
struct Conn {
    streams: [Stream; 2],
    /// The server's SYN was captured.
    opened: bool,
    /// Bytes were skipped because the capture misses them.
    gap: bool,
    /// Payload bytes of both sides (for [`IGNORE_VIOLATIONS_AFTER`]).
    bytes: u64,
    pia: Pia,
    /// The running analyzer (attached by port or by the signatures), if any.
    parser: Option<Box<Parser>>,
    /// The session (`c$ftp`): it outlives the analyzer.
    session: Option<Box<Session>>,
    /// `ftp` is in the connection's `service`.
    confirmed: bool,
}

/// The lines of both directions.
#[derive(Debug, Default)]
struct Parser {
    lines: [Lines; 2],
    /// The code of the multi-line reply being read.
    open: Option<u16>,
    /// The client asked for TLS (`AUTH TLS`).
    tls: bool,
    /// Zeek reported a protocol violation in the packet at hand.
    violated: bool,
    /// The connection switched to TLS: nothing more is read.
    over: bool,
}

/// Dynamic protocol detection: Zeek's `dpd_ftp_client` and `dpd_ftp_server` signatures on the
/// start of each direction, and what was sent so far, for an analyzer they attach.
#[derive(Debug, Default)]
struct Pia {
    skipping: bool,
    fired: bool,
    size: usize,
    buffer: Vec<(usize, Vec<u8>)>,
    heads: [Vec<u8>; 2],
    /// The server's first bytes cannot begin an FTP greeting.
    refuted: bool,
}

/// A command waiting for its reply (Zeek's `FTP::CmdArg`).
#[derive(Debug)]
struct Command {
    ts: u64,
    name: String,
    arg: Vec<u8>,
    seq: u64,
    /// Its reply has already moved the working directory.
    moved: Cell<bool>,
}

/// Zeek's `FTP::ExpectedDataChannel`.
#[derive(Debug, Clone)]
struct Channel {
    passive: bool,
    orig: IpAddr,
    resp: IpAddr,
    port: u16,
}

/// Zeek's `FTP::Info`: the row being filled, and the state of the session.
#[derive(Debug)]
struct Session {
    index: u64,
    uid: Uid,
    orig: (IpAddr, u16),
    resp: (IpAddr, u16),
    ts: u64,
    user: Vec<u8>,
    password: Option<Vec<u8>>,
    command: Option<String>,
    arg: Option<Vec<u8>>,
    mime: Option<&'static str>,
    /// The file it transferred, in `files.log`.
    fuid: Option<Uid>,
    size: Option<u64>,
    code: Option<u16>,
    msg: Option<Vec<u8>>,
    channel: Option<Channel>,
    cwd: Vec<u8>,
    /// The command the last reply was for.
    current: Option<Rc<Command>>,
    pending: Vec<Rc<Command>>,
    seq: u64,
    /// A command of [`LOGGED`] was written.
    logged: bool,
}

/// What the handlers of a connection's events may change beside its session.
struct Sink<'a> {
    now: u64,
    seen: &'a Seen,
    expected: &'a mut Expected,
    rows: &'a mut Vec<(u64, Row)>,
}

impl Analyzer for Ftp {
    fn spec(&self) -> &'static LogSpec {
        &SPEC
    }

    fn packet(&mut self, ctx: &Ctx<'_>) {
        let seen = ctx.conn;
        let Some((flags, seq)) = ctx.tcp() else {
            return;
        };
        let now = ctx.ts();
        let ack = ctx.ack();
        if seen.new && seen.proto == Proto::Tcp {
            self.announced(seen, now);
            let hello = Hello {
                port: seen.resp.1,
                seqs: [None, None],
                flipped: false,
            };
            self.conns.insert(seen.index, Slot::Hello(hello));
        } else if let Some(Slot::Hello(hello)) = self.conns.get_mut(&seen.index) {
            if hello.port != seen.resp.1 {
                // The first packet was the server's: only now the roles are known.
                hello.port = seen.resp.1;
                hello.seqs.swap(0, 1);
                hello.flipped = true;
                self.announced(seen, now);
            }
        }
        let side = usize::from(!seen.from_orig);
        if !self.data.is_empty() {
            if let Some(data) = self.data.get_mut(&seen.index) {
                data.last = now;
            }
            if let Some(ack) = ack {
                self.data_packet(seen.index, 1 - side, ctx.clock, |s| s.acked(ack));
            }
            self.data_packet(seen.index, side, ctx.clock, |s| Delivery {
                gap: 0,
                data: s.segment(flags, seq, ctx.payload()),
            });
        }
        let Some(slot) = self.conns.get_mut(&seen.index) else {
            return;
        };
        let payload = ctx.payload();
        if let Slot::Hello(hello) = slot {
            if flags & SYN != 0 && payload.is_empty() {
                if let Some(first) = hello.seqs.get_mut(side) {
                    first.get_or_insert(seq);
                }
                return;
            }
            *slot = Slot::Open(Box::new(Conn::new(hello)));
        }
        let Slot::Open(conn) = slot else {
            return;
        };
        conn.opened |= side == 1 && flags & SYN != 0;
        conn.bytes += payload.len() as u64;
        let known = conn.confirmed;
        let mut sink = Sink {
            now,
            seen,
            expected: &mut self.expected,
            rows: &mut self.rows,
        };
        if let Some(ack) = ack {
            let skipped = conn.streams.get_mut(1 - side).map(|s| s.acked(ack));
            if let Some(d) = skipped {
                conn.pieces(1 - side, d.gap > 0, d.data, &mut sink);
            }
        }
        let pieces = conn
            .streams
            .get_mut(side)
            .map(|s| s.segment(flags, seq, payload))
            .unwrap_or_default();
        conn.pieces(side, false, pieces, &mut sink);
        if conn.confirmed && !known {
            ctx.keep.set(true);
        }
        conn.violations();
        if conn.over() {
            if conn.session.is_none() {
                self.conns.remove(&seen.index);
            } else {
                conn.streams = [Stream::default(), Stream::default()];
                conn.pia = Pia {
                    skipping: true,
                    ..Pia::default()
                };
            }
        }
    }

    fn ended(&mut self, conn: u64, clock: Clock) -> Option<&'static str> {
        let service = self.service(conn);
        if let Some(mut data) = self.data.remove(&conn) {
            if !data.started && !data.start.is_empty() {
                let mime = magic::mime(&std::mem::take(&mut data.start), true);
                let control = self.expected.channels.get(&data.to).map(|(c, _)| *c);
                self.recognised(control, mime.or(Some("<unknown>")));
            }
            let over = Over {
                uid: data.uid,
                orig: data.from,
                resp: data.to,
                source: "FTP_DATA",
            };
            for (side, file) in data.files.into_iter().enumerate() {
                if let Some(mut transfer) = file.transfer {
                    transfer.timed_out = transfer.is_over(clock);
                    self.recognised(file.control, transfer.judge(true));
                    let id = over.id(side == 0, 0, 0);
                    self.files.push(over.row(side == 0, id, &transfer));
                }
            }
            self.closed = self
                .expected
                .channels
                .remove(&data.to)
                .map(|channel| Closed {
                    from: data.from,
                    to: data.to,
                    last: data.last,
                    channel,
                });
        }
        if let Some(mut session) = self.conns.remove(&conn).and_then(Slot::session) {
            session.finish(&mut self.rows);
        }
        service
    }

    fn finish_files(&mut self) -> Vec<(u64, Row)> {
        std::mem::take(&mut self.files)
    }

    fn finish(&mut self) -> Vec<Row> {
        let mut rows = std::mem::take(&mut self.rows);
        rows.sort_by_key(|r| r.0);
        rows.into_iter().map(|(_, row)| row).collect()
    }

    fn service(&self, conn: u64) -> Option<&'static str> {
        if self.data.contains_key(&conn) {
            return Some("ftp-data");
        }
        match self.conns.get(&conn)? {
            Slot::Open(c) => c.confirmed.then_some("ftp"),
            Slot::Hello(_) => None,
        }
    }
}

impl Ftp {
    /// A connection begins: it carries FTP data if a command announced it.
    fn announced(&mut self, seen: &Seen, now: u64) {
        if let Some(c) = self.closed.take().filter(|c| c.reused(seen, now)) {
            self.expected.expect(c.to, c.channel);
        }
        if self.expected.applies(seen, now) && self.expected.control(seen.resp, now).is_some() {
            let data = Data {
                uid: seen.uid,
                from: seen.orig,
                to: seen.resp,
                last: now,
                start: Vec::new(),
                started: false,
                files: [File::new(), File::new()],
            };
            self.data.insert(seen.index, Box::new(data));
        }
    }

    /// One packet of a data connection: only the first bytes of each side matter.
    fn data_packet(
        &mut self,
        index: u64,
        side: usize,
        clock: Clock,
        deliver: impl FnOnce(&mut Stream) -> Delivery,
    ) {
        let Some(data) = self.data.get_mut(&index) else {
            return;
        };
        let now = clock.now;
        let to = data.to;
        let Some(file) = data.files.get_mut(side) else {
            return;
        };
        let delivery = deliver(&mut file.stream);
        let over = Over {
            uid: data.uid,
            orig: data.from,
            resp: data.to,
            source: "FTP_DATA",
        };
        let id = over.id(side == 0, 0, 0);
        let mut found = Vec::new();
        let mut started = None;
        if delivery.gap == 0 && delivery.data.is_empty() {
            return;
        }
        if file.transfer.as_mut().is_some_and(|t| t.is_over(clock)) {
            if let Some(mut old) = file.transfer.take() {
                old.timed_out = true;
                found.extend(old.judge(true).map(|mime| (file.control, Some(mime))));
                self.files.push(over.row(side == 0, id, &old));
            }
        }
        // Zeek asks for each piece whether the connection is still one that was announced, which
        // also keeps it announced.
        let control = self.expected.control(to, now);
        let named = control.is_some();
        if named || file.transfer.is_none() {
            file.control = control;
        }
        if named && file.transfer.is_none() {
            started = Some((file.control, id));
        }
        if delivery.gap > 0 && named {
            // Observed: at a hole Zeek judges the file by what came before it, and a file whose
            // start is missing not at all.
            let file_now = file.transfer.get_or_insert_with(|| Transfer::new(now));
            let mime = file_now.gap(delivery.gap, now);
            found.extend(mime.map(|m| (file.control, Some(m))));
        }
        for piece in delivery.data {
            if !data.started {
                let room = START.saturating_sub(data.start.len());
                data.start
                    .extend_from_slice(piece.get(..room).unwrap_or(&piece));
                if data.start.len() >= START {
                    data.started = true;
                    let mime = magic::mime(&std::mem::take(&mut data.start), false);
                    found.push((self.expected.control(to, now), mime.or(Some("<unknown>"))));
                }
            }
            if named {
                let transfer = file.transfer.get_or_insert_with(|| Transfer::new(now));
                let mime = transfer.data(&piece, now);
                found.extend(mime.map(|m| (file.control, Some(m))));
            }
        }
        if let Some((control, id)) = started {
            let slot = control.and_then(|c| self.conns.get_mut(&c));
            if let Some(Slot::Open(conn)) = slot {
                if let Some(session) = &mut conn.session {
                    session.fuid = Some(id);
                }
            }
        }
        for (control, mime) in found {
            self.recognised(control, mime);
        }
    }

    /// The type of a file was found: the session's current row gets it.
    fn recognised(&mut self, control: Option<u64>, mime: Option<&'static str>) {
        let slot = control.and_then(|c| self.conns.get_mut(&c));
        if let (Some(Slot::Open(conn)), Some(mime)) = (slot, mime) {
            if let Some(session) = &mut conn.session {
                session.mime = Some(mime);
            }
        }
    }
}

impl Conn {
    fn new(hello: &Hello) -> Self {
        let known = PORTS.contains(&hello.port);
        let held = if known { MAX_HELD } else { MAX_UNKNOWN_HELD };
        let streams = hello.seqs.map(|syn| {
            let mut stream = Stream::holding(held);
            if let Some(seq) = syn {
                stream.segment(SYN, seq, &[]);
            }
            stream
        });
        Self {
            streams,
            opened: hello.seqs[1].is_some(),
            parser: known.then(Box::default),
            pia: Pia {
                // Zeek's signatures do not match on a connection whose roles changed (observed).
                skipping: hello.flipped,
                ..Pia::default()
            },
            ..Self::default()
        }
    }

    /// Nothing that follows on the connection can matter: no analyzer runs, and the signatures
    /// can no longer attach one.
    fn over(&self) -> bool {
        self.parser.as_ref().is_none_or(|p| p.over)
            && (self.pia.skipping || self.pia.fired || self.pia.refuted)
    }

    /// What a packet put in order in one direction, after a hole if `gap`.
    fn pieces(&mut self, side: usize, gap: bool, pieces: Vec<Vec<u8>>, sink: &mut Sink<'_>) {
        self.gap |= gap;
        for piece in pieces {
            self.deliver(side, &piece, sink);
        }
        if self.streams.get(side).is_some_and(|s| s.ended) {
            self.end(side, sink);
        }
    }

    /// One in-order piece of a direction's stream: to the analyzer, then to protocol detection.
    fn deliver(&mut self, side: usize, data: &[u8], sink: &mut Sink<'_>) {
        self.parse(side, data, sink);
        if self.pia.skipping || self.pia.fired {
            return;
        }
        if self.pia.piece(side, data) {
            self.pia.fired = true;
            let buffer = std::mem::take(&mut self.pia.buffer);
            if self.parser.is_none() {
                self.parser = Some(Box::default());
                for stream in &mut self.streams {
                    stream.hold(MAX_HELD);
                }
                for (side, data) in buffer {
                    self.parse(side, &data, sink);
                }
            }
        }
        if self.pia.size > DPD_BUFFER_SIZE || self.pia.buffer.len() > DPD_MAX_CHUNKS {
            self.pia.skipping = true;
        }
        if self.pia.skipping || self.pia.fired || self.pia.refuted {
            self.pia.buffer = Vec::new();
            self.pia.heads = [Vec::new(), Vec::new()];
        }
    }

    fn parse(&mut self, side: usize, data: &[u8], sink: &mut Sink<'_>) {
        let lines = self
            .parser
            .as_mut()
            .and_then(|p| p.lines.get_mut(side))
            .map(|l| l.feed(data))
            .unwrap_or_default();
        for line in lines {
            self.line(side, &line, sink);
        }
    }

    /// The end of a direction's stream also ends its last line.
    fn end(&mut self, side: usize, sink: &mut Sink<'_>) {
        let rest = self
            .parser
            .as_mut()
            .and_then(|p| p.lines.get_mut(side))
            .and_then(Lines::rest);
        if let Some(line) = rest {
            self.line(side, &line, sink);
        }
    }

    fn line(&mut self, side: usize, line: &[u8], sink: &mut Sink<'_>) {
        let Some(parser) = self.parser.as_mut().filter(|p| !p.over) else {
            return;
        };
        if side == 0 {
            let Some((command, arg)) = parse::request(line) else {
                return;
            };
            parser.tls = command == "AUTH" && arg == b"TLS";
            // Observed: only a command confirms the protocol, a reply does not.
            self.confirmed = true;
            session(&mut self.session, sink).request(command, arg, sink);
            return;
        }
        match parse::reply(line, &mut parser.open) {
            Reply::Line(code, msg, more) => {
                if parser.tls && code == 234 {
                    parser.over = true;
                }
                session(&mut self.session, sink).reply(code, &msg, more, sink);
            }
            // Zeek expects odd lines where the capture misses bytes.
            Reply::Bad => parser.violated |= self.opened && !self.gap,
            Reply::Nothing => {}
        }
    }

    /// After a packet with a protocol violation Zeek's DPD stops the analyzer and withdraws the
    /// service, within the first 10 KiB of the connection.
    fn violations(&mut self) {
        let Some(parser) = self.parser.as_mut() else {
            return;
        };
        let violated = std::mem::take(&mut parser.violated);
        if violated && self.bytes <= IGNORE_VIOLATIONS_AFTER {
            self.parser = None;
            self.confirmed = false;
        } else if parser.lines.iter().any(|l| l.failed) {
            self.parser = None;
        }
    }
}

impl Pia {
    /// Adds a piece; true when both signatures match.
    fn piece(&mut self, side: usize, data: &[u8]) -> bool {
        self.size += data.len();
        self.buffer.push((side, data.to_vec()));
        if let Some(head) = self.heads.get_mut(side) {
            head.extend_from_slice(data);
        }
        let [client, server] = &self.heads;
        if let Some(rest) = greeting(server) {
            logged_in(rest) && login(client)
        } else {
            self.refuted = !maybe_greeting(server);
            false
        }
    }
}

/// The lines of a text as the signatures see them: after each CR or LF, without the blanks.
fn starts(text: &[u8]) -> impl Iterator<Item = &[u8]> {
    text.split(|b| matches!(b, b'\r' | b'\n')).map(|line| {
        let n = line.iter().take_while(|b| **b == b' ').count();
        line.get(n..).unwrap_or_default()
    })
}

/// `/(|.*[\n\r]) *[uU][sS][eE][rR] /`
fn login(client: &[u8]) -> bool {
    starts(client).any(|l| {
        l.first_chunk::<5>()
            .is_some_and(|w| w.eq_ignore_ascii_case(b"USER "))
    })
}

fn after_blanks(server: &[u8]) -> &[u8] {
    let n = server
        .iter()
        .take_while(|b| matches!(b, b'\r' | b'\n' | b' '))
        .count();
    server.get(n..).unwrap_or_default()
}

/// `/[\n\r ]*(120|220)[^0-9]/`: what follows the code.
fn greeting(server: &[u8]) -> Option<&[u8]> {
    let text = after_blanks(server);
    let rest = text
        .strip_prefix(b"120")
        .or_else(|| text.strip_prefix(b"220"))?;
    rest.first().filter(|b| !b.is_ascii_digit())?;
    rest.get(1..)
}

/// The server's first bytes may still become a greeting.
fn maybe_greeting(server: &[u8]) -> bool {
    let text = after_blanks(server);
    b"120".starts_with(text) || b"220".starts_with(text)
}

/// `/.*[\n\r] *(230|331)[^0-9]/` after the greeting's code.
fn logged_in(rest: &[u8]) -> bool {
    // A line break right after the code belongs to the greeting's `[^0-9]`, so the first line
    // start found here is one after a later break.
    let code = |l: &[u8]| {
        l.strip_prefix(b"230")
            .or_else(|| l.strip_prefix(b"331"))
            .map(|after| after.first().copied())
    };
    let mut lines = starts(rest).skip(1).peekable();
    while let Some(line) = lines.next() {
        match code(line) {
            Some(Some(b)) if !b.is_ascii_digit() => return true,
            // The code ends the line: the line break is the character after it.
            Some(None) if lines.peek().is_some() => return true,
            _ => {}
        }
    }
    false
}

/// `set_ftp_session`: the session starts with the first request or reply.
fn session<'s>(slot: &'s mut Option<Box<Session>>, sink: &Sink<'_>) -> &'s mut Session {
    slot.get_or_insert_with(|| {
        let mut s = Session {
            index: sink.seen.index,
            uid: sink.seen.uid,
            orig: sink.seen.orig,
            resp: sink.seen.resp,
            ts: sink.now,
            user: b"<unknown>".to_vec(),
            password: None,
            command: None,
            arg: None,
            mime: None,
            fuid: None,
            size: None,
            code: None,
            msg: None,
            channel: None,
            cwd: b".".to_vec(),
            current: None,
            pending: Vec::new(),
            seq: 0,
            logged: false,
        };
        s.add_pending(sink.now, "<init>".to_string(), Vec::new());
        Box::new(s)
    })
}

impl Session {
    fn add_pending(&mut self, ts: u64, name: String, arg: Vec<u8>) {
        self.seq += 1;
        self.pending.push(Rc::new(Command {
            ts,
            name,
            arg,
            seq: self.seq,
            moved: Cell::new(false),
        }));
    }

    fn remove_pending(&mut self, seq: u64) -> bool {
        let before = self.pending.len();
        self.pending.retain(|c| c.seq != seq);
        self.pending.len() < before
    }

    /// The script's `ftp_request` handler.
    fn request(&mut self, name: String, arg: Vec<u8>, sink: &mut Sink<'_>) {
        if let Some(seq) = self
            .current
            .as_ref()
            .filter(|_| self.code.is_some())
            .map(|c| c.seq)
        {
            if self.remove_pending(seq) {
                self.message(sink.rows);
            }
        }
        match name.as_str() {
            "USER" => self.user = cut(&arg, MAX_USER),
            "PASS" => self.password = Some(cut(&arg, MAX_PASSWORD)),
            "PORT" | "EPRT" => {
                let to = if name == "PORT" {
                    parse::port(&arg)
                } else {
                    parse::eprt(&arg)
                };
                self.announce(false, self.resp.0, to, sink);
            }
            _ => {}
        }
        if self.pending.len() < MAX_PENDING {
            self.add_pending(sink.now, name, arg);
        }
    }

    /// The script's `ftp_reply` handler.
    fn reply(&mut self, code: u16, msg: &[u8], more: bool, sink: &mut Sink<'_>) {
        if more && code == 0 && self.code.is_some() && !looks_like_reply(msg) {
            return;
        }
        let Some(command) = self.answered(code, msg) else {
            return;
        };
        self.current = Some(Rc::clone(&command));
        self.code = Some(code);
        self.msg = Some(msg.to_vec());
        if more {
            return;
        }
        match (command.name.as_str(), code) {
            ("RETR", 150) | ("SIZE", 213) => self.size = Some(parse::last_count(msg)),
            ("PASV" | "EPSV", 227) => self.announce(true, self.orig.0, parse::pasv(msg), sink),
            ("PASV" | "EPSV", 229) => {
                let to = parse::epsv(msg).map(|(a, p)| {
                    // An address left out is the server's.
                    let a = if a.is_unspecified() && a.is_ipv6() {
                        self.resp.0
                    } else {
                        a
                    };
                    (a, p)
                });
                self.announce(true, self.orig.0, to, sink);
            }
            _ => {}
        }
        self.move_directory(&command, code, msg);
        if self.pending.len() > 1 {
            self.remove_pending(command.seq);
            self.message(sink.rows);
        }
    }

    /// The pending command that a reply fits best (`get_pending_cmd`), the oldest of equals.
    fn answered(&self, code: u16, msg: &[u8]) -> Option<Rc<Command>> {
        let mut best: Option<(u32, &Rc<Command>)> = None;
        for c in &self.pending {
            let mut score = 0;
            if code == 500 || may_answer(&c.name, code) {
                score += 100;
            }
            if parse::contains(msg, c.name.as_bytes()) {
                score += 20;
            }
            if parse::contains(msg, &c.arg) {
                score += 10;
            }
            if best.is_none_or(|(s, _)| score > s) {
                best = Some((score, c));
            }
        }
        best.map(|(_, c)| Rc::clone(c))
    }

    /// Follows the working directory through the replies of CWD, CDUP and PWD.
    fn move_directory(&mut self, command: &Command, code: u16, msg: &[u8]) {
        let cwd = match (command.name.as_str(), code) {
            ("CWD", 250) => parse::join(&self.cwd, &command.arg),
            ("CDUP", 200 | 250) => parse::join(&self.cwd, b"/.."),
            ("PWD" | "XPWD", 257) => parse::path_in(msg),
            _ => return,
        };
        if !command.moved.replace(true) && cwd.len() <= MAX_CWD {
            self.cwd = cwd;
        }
    }

    /// A data connection to `to` is expected from `orig` (`add_expected_data_channel`).
    fn announce(
        &mut self,
        passive: bool,
        orig: IpAddr,
        to: Option<(IpAddr, u16)>,
        sink: &mut Sink<'_>,
    ) {
        let Some((resp, port)) = to else {
            return;
        };
        let channel = Channel {
            passive,
            orig,
            resp,
            port,
        };
        if sink.expected.add(self.index, &channel, sink.now) {
            self.channel = Some(channel);
        }
    }

    /// `ftp_message`: the current command and its reply make a row, if the command is logged.
    fn message(&mut self, rows: &mut Vec<(u64, Row)>) {
        let Some(command) = self.current.clone() else {
            return;
        };
        self.ts = command.ts;
        self.command = Some(command.name.clone());
        if let Some(msg) = &mut self.msg {
            msg.truncate(MAX_REPLY);
        }
        if self.password.is_some() && self.hidden() {
            self.password = Some(b"<hidden>".to_vec());
        }
        if LOGGED.contains(&command.name.as_str()) {
            self.arg = self.shown(&command);
            rows.push((self.ts, self.row()));
            self.logged = true;
        }
        self.mime = None;
        self.size = None;
        self.channel = None;
        self.fuid = None;
    }

    /// The user's passwords are not to be shown.
    fn hidden(&self) -> bool {
        !GUESTS.contains(&self.user.to_ascii_lowercase().as_slice())
    }

    /// The argument of a command as its row shows it. Only made for a row: a path can be long.
    fn shown(&self, command: &Command) -> Option<Vec<u8>> {
        let name = command.name.as_str();
        let arg = if name == "PASS" && self.hidden() {
            b"<hidden>".to_vec()
        } else if FILE_COMMANDS.contains(&name) {
            cut(&self.url(&command.arg), MAX_ARG)
        } else {
            cut(&command.arg, MAX_ARG)
        };
        (!arg.is_empty()).then_some(arg)
    }

    /// `build_url_ftp`.
    fn url(&self, arg: &[u8]) -> Vec<u8> {
        let path = parse::join(&self.cwd, arg);
        let mut url = match self.resp.0 {
            IpAddr::V4(a) => format!("ftp://{a}"),
            IpAddr::V6(a) => format!("ftp://[{a}]"),
        }
        .into_bytes();
        if path.first() != Some(&b'/') {
            url.push(b'/');
        }
        url.extend_from_slice(&path);
        url
    }

    /// `finalize_ftp`: the connection ended.
    fn finish(&mut self, rows: &mut Vec<(u64, Row)>) {
        for command in std::mem::take(&mut self.pending) {
            self.current = Some(command);
            self.message(rows);
        }
        if !self.logged {
            self.arg = self.current.as_deref().and_then(|c| self.shown(c));
            rows.push((self.ts, self.row()));
        }
    }

    fn row(&self) -> Row {
        let mut row = Builder::default();
        row.cell(seconds(self.ts))
            .cell(self.uid)
            .cell(self.orig.0)
            .cell(self.orig.1)
            .cell(self.resp.0)
            .cell(self.resp.1)
            .cell(string(&self.user, false))
            .cell(opt_string(self.password.as_deref()))
            .cell(opt_string(self.command.as_ref().map(String::as_bytes)))
            .cell(opt_string(self.arg.as_deref()))
            .cell(self.mime.unwrap_or(UNSET));
        match self.size {
            Some(n) => row.cell(n),
            None => row.cell(UNSET),
        };
        match self.code {
            Some(n) => row.cell(n),
            None => row.cell(UNSET),
        };
        row.cell(opt_string(self.msg.as_deref()));
        match &self.channel {
            Some(c) => row
                .cell(flag(c.passive))
                .cell(c.orig)
                .cell(c.resp)
                .cell(c.port),
            None => row.cell(UNSET).cell(UNSET).cell(UNSET).cell(UNSET),
        };
        match &self.fuid {
            Some(id) => row.cell(id),
            None => row.cell(UNSET),
        };
        row.row()
    }
}

/// `/^[1-9][0-9]{2} [[:print:]]{10}.*/`: a line inside a multi-line reply that the script takes for
/// a reply of its own.
fn looks_like_reply(msg: &[u8]) -> bool {
    msg.first_chunk::<14>()
        .is_some_and(|[a, b, c, blank, text @ ..]| {
            matches!(a, b'1'..=b'9')
                && b.is_ascii_digit()
                && c.is_ascii_digit()
                && *blank == b' '
                && text.iter().all(|t| matches!(t, b' '..=b'~'))
        })
}

fn cut(text: &[u8], max: usize) -> Vec<u8> {
    text.get(..max).unwrap_or(text).to_vec()
}
