//! `ftp.log`: the commands of FTP sessions that move or delete files, with their replies.
//!
//! Follows the default scripts of Zeek 9.0.2 (`base/protocols/ftp`), read for this file: which
//! commands are logged, how a reply finds its command, how a command's data connection is
//! recognised (`service` `ftp-data`). What the scripts receive (the events of Zeek's FTP analyzer)
//! was observed, see [`parse`] and `docs/oxiwatch.md`.
use super::http::magic;
use super::http::stream::Stream;
use super::text::{flag, opt_string, string};
use crate::analyzer::{Analyzer, ByConn, Ctx};
use crate::conn::{Proto, Seen, Uid};
use crate::log::seconds;
use crate::writer::{Builder, LogSpec, Row, UNSET};
use std::cell::Cell;
use std::collections::HashMap;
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
const MAX_CWD: usize = 16 * 1024;
/// How long a data connection is expected after its command, in nanoseconds.
const EXPECT: u64 = 300 * 1_000_000_000;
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
    conns: ByConn<Box<Conn>>,
    /// The open data connections whose files are still to be recognised or whose end matters.
    data: ByConn<Box<Data>>,
    expected: Expected,
    rows: Vec<(u64, Row)>,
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
}

impl Expected {
    fn add(&mut self, control: u64, channel: &Channel, now: u64) -> bool {
        let to = (channel.resp, channel.port);
        if self.channels.len() >= MAX_EXPECTED && !self.channels.contains_key(&to) {
            self.channels.retain(|_, (_, at)| now < *at + EXPECT);
            if self.channels.len() >= MAX_EXPECTED {
                return false;
            }
        }
        if self.scheduled.len() >= 2 * MAX_EXPECTED {
            self.scheduled.retain(|_, until| now < *until);
        }
        self.channels.insert(to, (control, now));
        if self.scheduled.len() < 2 * MAX_EXPECTED {
            self.scheduled
                .insert((channel.orig, to.0, to.1), now + EXPECT);
        }
        true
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
        if now >= *at + EXPECT {
            self.channels.remove(&to);
            return None;
        }
        *at = now;
        Some(*control)
    }
}

/// A data connection.
#[derive(Debug)]
struct Data {
    to: (IpAddr, u16),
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
    /// Its first bytes, until the type is judged.
    head: Vec<u8>,
    done: bool,
}

/// A TCP connection that is a control connection or may be one.
#[derive(Debug, Default)]
struct Conn {
    streams: [Stream; 2],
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
        if seen.new && seen.proto == Proto::Tcp {
            if self.expected.applies(seen, now) && self.expected.control(seen.resp, now).is_some() {
                let data = Data {
                    to: seen.resp,
                    start: Vec::new(),
                    started: false,
                    files: [File::default(), File::default()],
                };
                self.data.insert(seen.index, Box::new(data));
            }
            let conn = Conn {
                parser: PORTS.contains(&seen.resp.1).then(Box::default),
                ..Conn::default()
            };
            self.conns.insert(seen.index, Box::new(conn));
        }
        let side = usize::from(!seen.from_orig);
        if !self.data.is_empty() {
            self.data_packet(seen.index, side, flags, seq, ctx.payload(), now);
        }
        let Some(conn) = self.conns.get_mut(&seen.index) else {
            return;
        };
        let payload = ctx.payload();
        conn.bytes += payload.len() as u64;
        let Some(stream) = conn.streams.get_mut(side) else {
            return;
        };
        let pieces = stream.segment(flags, seq, payload);
        let ended = stream.ended;
        let known = conn.confirmed;
        let mut sink = Sink {
            now,
            seen,
            expected: &mut self.expected,
            rows: &mut self.rows,
        };
        for piece in pieces {
            conn.deliver(side, &piece, &mut sink);
        }
        if ended {
            conn.end(side, &mut sink);
        }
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

    fn ended(&mut self, conn: u64) -> Option<&'static str> {
        let service = self.service(conn);
        if let Some(mut data) = self.data.remove(&conn) {
            if !data.started && !data.start.is_empty() {
                let mime = magic::mime(&std::mem::take(&mut data.start), true);
                let control = self.expected.channels.get(&data.to).map(|(c, _)| *c);
                self.recognised(control, mime.or(Some("<unknown>")));
            }
            for file in data.files {
                if !file.done && !file.head.is_empty() {
                    self.recognised(file.control, magic::mime(&file.head, true));
                }
            }
            self.expected.channels.remove(&data.to);
        }
        if let Some(mut session) = self.conns.remove(&conn).and_then(|c| c.session) {
            session.finish(&mut self.rows);
        }
        service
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
        self.conns.get(&conn)?.confirmed.then_some("ftp")
    }
}

impl Ftp {
    /// One packet of a data connection: only the first bytes of each side matter.
    fn data_packet(
        &mut self,
        index: u64,
        side: usize,
        flags: u16,
        seq: u32,
        payload: &[u8],
        now: u64,
    ) {
        let Some(data) = self.data.get_mut(&index) else {
            return;
        };
        let to = data.to;
        let Some(file) = data.files.get_mut(side).filter(|f| !f.done) else {
            return;
        };
        let mut first = None;
        for piece in file.stream.segment(flags, seq, payload) {
            if !data.started {
                let room = START.saturating_sub(data.start.len());
                data.start
                    .extend_from_slice(piece.get(..room).unwrap_or(&piece));
                if data.start.len() >= START {
                    data.started = true;
                    let mime = magic::mime(&std::mem::take(&mut data.start), false);
                    first = Some((self.expected.control(to, now), mime.or(Some("<unknown>"))));
                }
            }
            if file.control.is_none() {
                file.control = self.expected.control(to, now);
            }
            if file.control.is_none() {
                continue;
            }
            let room = magic::HEAD.saturating_sub(file.head.len());
            file.head
                .extend_from_slice(piece.get(..room).unwrap_or(&piece));
        }
        let mut whole = None;
        if file.head.len() >= magic::HEAD {
            file.done = true;
            file.stream = Stream::default();
            let mime = magic::mime(&std::mem::take(&mut file.head), false);
            whole = Some((file.control, mime));
        }
        for (control, mime) in first.into_iter().chain(whole) {
            self.recognised(control, mime);
        }
    }

    /// The type of a file was found: the session's current row gets it.
    fn recognised(&mut self, control: Option<u64>, mime: Option<&'static str>) {
        let session = control
            .and_then(|c| self.conns.get_mut(&c))
            .and_then(|c| c.session.as_mut());
        if let (Some(session), Some(mime)) = (session, mime) {
            session.mime = Some(mime);
        }
    }
}

impl Conn {
    /// Nothing that follows on the connection can matter: no analyzer runs, and the signatures
    /// can no longer attach one.
    fn over(&self) -> bool {
        self.parser.as_ref().is_none_or(|p| p.over)
            && (self.pia.skipping || self.pia.fired || self.pia.refuted)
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
            Reply::Bad => parser.violated = true,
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
        match greeting(server) {
            Some(rest) => logged_in(rest) && login(client),
            None => {
                self.refuted = !maybe_greeting(server);
                false
            }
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
        let hidden = !GUESTS.contains(&self.user.to_ascii_lowercase().as_slice());
        let name = command.name.as_str();
        let arg = if name == "PASS" && hidden {
            b"<hidden>".to_vec()
        } else if FILE_COMMANDS.contains(&name) {
            cut(&self.url(&command.arg), MAX_ARG)
        } else {
            cut(&command.arg, MAX_ARG)
        };
        self.arg = (!arg.is_empty()).then_some(arg);
        if let Some(msg) = &mut self.msg {
            msg.truncate(MAX_REPLY);
        }
        if self.password.is_some() && hidden {
            self.password = Some(b"<hidden>".to_vec());
        }
        if LOGGED.contains(&name) {
            rows.push((self.ts, self.row()));
            self.logged = true;
        }
        self.mime = None;
        self.size = None;
        self.channel = None;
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
        // File ids belong to files.log, which oxiwatch does not write yet.
        row.cell(UNSET).row()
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
