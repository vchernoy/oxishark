//! The connection table behind `conn.log`.
//!
//! The meaning of each column, `conn_state` value and `history` letter follows Zeek's public
//! `conn.log` documentation and the `conn_state` function of its `base/protocols/conn` script.
//! Where the documentation is silent, the behaviour was matched against the output of Zeek 9.0.2
//! (see `docs/oxiwatch.md`); the TCP details are in [`crate::tcp`].
use crate::analyzer::ByConn;
use crate::frag::Defrag;
use crate::packet::{Packet, TCP_ACK, TCP_FIN, TCP_RST, TCP_SYN, Transport};
use crate::tcp::{History, Scaled, Segment, Signals, State, Tcp};
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr};

/// Zeek's default inactivity timeouts, in nanoseconds.
const TCP_TIMEOUT: u64 = 300_000_000_000;
const OTHER_TIMEOUT: u64 = 60_000_000_000;
/// Zeek's `Conn::analyzer_inactivity_timeouts` (FTP and SSH) and `Conn::port_inactivity_timeouts`:
/// sessions that people leave idle may be quiet for an hour.
const SESSION_TIMEOUT: u64 = 3_600_000_000_000;
const SESSION_PORTS: [u16; 4] = [21, 22, 23, 513];
/// Zeek's TCP timers (`zeek -e 'print tcp_SYN_timeout, ...'`), in nanoseconds:
/// `tcp_SYN_timeout`, `tcp_attempt_delay`, `tcp_close_delay` and `tcp_connection_linger` are
/// 5 s, `tcp_session_timer` is 6 s.
const SECONDS_5: u64 = 5_000_000_000;
const SESSION_TIMER: u64 = 6_000_000_000;

/// A pending TCP timer: when Zeek's packet time reaches it, the connection may be removed, and a
/// later packet on the same endpoints then starts a new connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Timer {
    /// Periodic check: removes a connection that has been quiet for 5 s and is closed on one
    /// side (with the other closed, reset or silent), or silent on both.
    Expire,
    /// Removes an attempt (a SYN) that got no answer.
    Attempt,
    /// Removes a connection whose close is complete.
    Delete,
    /// The DNS analyzer's check (UDP): removes a connection quiet for 9 s or more.
    Dns,
}

/// Zeek's `dns_session_timeout` (10 s), in nanoseconds.
const DNS_SESSION: u64 = 10_000_000_000;

/// A timer in the table's queue, for the connection created as number `index`. `generation`
/// tells timers cancelled since (TCP cancels its timers when its close is complete).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Due {
    at: u64,
    order: u64,
    index: u64,
    generation: u32,
    timer: Timer,
}

/// The timers, earliest first. Each kind has one delay, so its timers are nearly always queued in
/// the order of their times: those wait in a line of their kind, which costs the same however many
/// connections are open; the few that come out of order go into a heap.
#[derive(Debug, Clone, Default)]
struct Queue {
    lines: [VecDeque<Due>; 4],
    rest: BinaryHeap<Reverse<Due>>,
}

impl Queue {
    fn push(&mut self, due: Due) {
        match self.lines.get_mut(due.timer as usize) {
            Some(line) if line.back().is_none_or(|last| *last <= due) => line.push_back(due),
            _ => self.rest.push(Reverse(due)),
        }
    }

    /// Takes the first timer if it is due by `now`.
    #[inline] // Called for every packet, and nearly always there is none.
    fn pop(&mut self, now: u64) -> Option<Due> {
        let mut first = self.rest.peek().map(|r| (r.0, None));
        for (i, line) in self.lines.iter().enumerate() {
            if let Some(&due) = line.front() {
                if first.is_none_or(|(f, _)| due < f) {
                    first = Some((due, Some(i)));
                }
            }
        }
        let (due, line) = first.filter(|(f, _)| f.at <= now)?;
        match line.and_then(|i| self.lines.get_mut(i)) {
            Some(line) => {
                line.pop_front();
            }
            None => {
                self.rest.pop();
            }
        }
        Some(due)
    }
}

/// Zeek 9.0.2's default `likely_server_ports` (`zeek -e 'event zeek_init() { print
/// likely_server_ports; }'`): a connection whose first packet comes from one of these ports, to
/// a port that is not one, is taken to be the reply of a server (its roles are flipped).
const LIKELY_TCP: [u16; 49] = [
    21, 22, 25, 53, 79, 80, 81, 88, 135, 139, 143, 389, 443, 445, 465, 502, 514, 563, 585, 587,
    614, 631, 636, 989, 990, 992, 993, 995, 1080, 1434, 1883, 2811, 3128, 3268, 3306, 3389, 5222,
    5223, 5269, 5432, 6379, 6666, 6667, 6668, 6669, 8000, 8080, 8888, 20000,
];
const LIKELY_UDP: [u16; 24] = [
    53, 67, 88, 123, 137, 161, 162, 389, 443, 514, 1812, 2123, 2152, 3389, 3544, 4011, 4754, 4789,
    5060, 5072, 5353, 5355, 6081, 20000,
];
/// UDP ports Zeek's DNS analyzer is attached to (137 is the `NetBIOS` name service).
const DNS_PORTS: [u16; 4] = [53, 137, 5353, 5355];
/// Zeek's `dns_max_queries`.
const DNS_MAX_QUERIES: u16 = 25;

/// Transport protocol of a connection, as the `proto` column names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Proto {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
    /// ICMP or `ICMPv6`.
    Icmp,
    /// Any other IP protocol.
    Unknown,
}

impl Proto {
    /// The name used in the `proto` column.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Proto::Tcp => "tcp",
            Proto::Udp => "udp",
            Proto::Icmp => "icmp",
            Proto::Unknown => "unknown_transport",
        }
    }
}

type Endpoint = (IpAddr, u16);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Key {
    proto: Proto,
    ip_proto: u8,
    low: Endpoint,
    high: Endpoint,
}

impl Key {
    fn new(proto: Proto, ip_proto: u8, a: Endpoint, b: Endpoint) -> Self {
        let (low, high) = if a <= b { (a, b) } else { (b, a) };
        Key {
            proto,
            ip_proto,
            low,
            high,
        }
    }
}

/// One finished connection: a row of `conn.log`.
#[derive(Debug, Clone)]
pub struct Conn {
    /// First packet, nanoseconds since the Unix epoch.
    pub first: u64,
    /// Last packet, nanoseconds since the Unix epoch.
    pub last: u64,
    /// The endpoint that opened the connection.
    pub orig: (IpAddr, u16),
    /// The other endpoint.
    pub resp: (IpAddr, u16),
    /// Transport protocol.
    pub proto: Proto,
    /// IP protocol number (`ip_proto` column).
    pub ip_proto: u8,
    /// Application protocol recognised in the connection.
    pub service: Option<&'static str>,
    /// Packets sent by the originator and by the responder.
    pub pkts: [u64; 2],
    /// IP-level bytes sent by each side.
    pub ip_bytes: [u64; 2],
    /// Payload bytes sent by each side (`orig_bytes`, `resp_bytes`).
    pub bytes: [u64; 2],
    /// The `conn_state` column.
    pub state: &'static str,
    /// The `history` column (empty for none).
    pub history: String,
    /// Bytes missed in content gaps (`missed_bytes`).
    pub missed: u64,
    /// Order of creation, to break ties in the output.
    pub index: u64,
    /// The frames of the first and of the latest packet ([`Conn::frames`]).
    first_frame: FrameNumber,
    last_frame: FrameNumber,
    /// The connection id (`uid` column), fixed when the connection is created so that the rows
    /// of other logs can name it.
    pub uid: Uid,
}

impl Conn {
    /// The numbers in the file (`frame.number`) of the connection's first frame and of its last one,
    /// whatever that frame added to the other columns: a packet after both sides have closed, or
    /// one with a bad checksum, counts here too. A fragmented datagram counts from its first
    /// fragment. The connections of one pair of endpoints follow each other, so their frames do not
    /// overlap, except that a datagram's fragments may start before the previous connection ends.
    #[must_use]
    pub fn frames(&self) -> (u64, u64) {
        (self.first_frame.get(), self.last_frame.get())
    }
}

/// A frame number in six bytes, which keeps [`Conn`] small: captures have fewer than 2^48 frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FrameNumber([u8; 6]);

impl FrameNumber {
    fn new(n: u64) -> Self {
        let [_, _, n @ ..] = n.min((1 << 48) - 1).to_be_bytes();
        FrameNumber(n)
    }

    fn get(self) -> u64 {
        self.0.iter().fold(0, |n, b| n << 8 | u64::from(*b))
    }
}

/// A connection id: `C` and 17 base-62 characters (see [`crate::log::uid`]).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Uid(pub(crate) [u8; 18]);

impl Uid {
    /// The id's text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.0).unwrap_or_default()
    }
}

impl std::fmt::Display for Uid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::fmt::Debug for Uid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What the connection table tells about one packet it has just counted.
#[derive(Debug, Clone)]
pub struct Seen {
    /// The connection's id.
    pub uid: Uid,
    /// The connection's number, in the order of creation ([`Conn::index`]): the key an analyzer
    /// keeps its state under.
    pub index: u64,
    /// This is the connection's first packet that is not [`Seen::ignored`].
    pub new: bool,
    /// The packet only shows in the connection's `history`: its checksum is bad, and the table
    /// checks checksums ([`Table::checking_checksums`]). Protocol analyzers do not get it.
    pub ignored: bool,
    /// The connection's originator and responder.
    pub orig: (IpAddr, u16),
    /// The responder.
    pub resp: (IpAddr, u16),
    /// Transport protocol.
    pub proto: Proto,
    /// Whether the originator sent this packet.
    pub from_orig: bool,
    /// Packets of the connection so far, this one included.
    pub pkts: u64,
    /// See [`Opening`].
    pub(crate) opening: Opening,
}

/// How far a connection is for the analyzers. Most connections of a scan or a flood are one SYN, so
/// an analyzer that waits for payload keeps nothing before the packet after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Opening {
    /// This is the connection's first packet: the originator's SYN and nothing else. The roles stay as
    /// they are, because only a connection that begins otherwise is turned around.
    Syn,
    /// The first packet with anything more; after the originator's SYN, its sequence number.
    Now(Option<u32>),
    /// A later packet, or one that is [`Seen::ignored`].
    Over,
}

/// The history string and what Zeek keeps with it.
#[derive(Debug, Clone, Default)]
struct Book {
    history: String,
    /// Letters already recorded, per role (bit `letter - 'A'`).
    seen: [u32; 2],
    missed: u64,
    limit: bool,
    touched: bool,
}

impl History for Book {
    fn once(&mut self, side: usize, letter: u8) -> bool {
        let bit = 1u32 << (letter.saturating_sub(b'A') & 31);
        let Some(seen) = self.seen.get_mut(side) else {
            return false;
        };
        if *seen & bit != 0 {
            return false;
        }
        *seen |= bit;
        self.add(side, letter);
        true
    }

    fn add(&mut self, side: usize, letter: u8) {
        self.history.push(char::from(if side == 0 {
            letter
        } else {
            letter.to_ascii_lowercase()
        }));
    }

    fn text(&self) -> &str {
        &self.history
    }

    fn flip_after_synack(&mut self) {
        "^h".clone_into(&mut self.history);
    }

    fn touch(&mut self) {
        self.touched = true;
    }

    fn missed(&mut self, len: u64) {
        self.missed = self.missed.saturating_add(len);
    }

    fn limit(&mut self) {
        if !self.limit {
            self.limit = true;
            self.history.push('X');
        }
    }
}

/// What is kept about an open connection beside its row; dropped when the connection ends.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone)]
struct Live {
    /// Both endpoints' TCP state (only for TCP).
    tcp: Option<Box<Tcp>>,
    book: Book,
    /// UDP payload length announced by each side (Zeek's request and reply lengths); `None`
    /// before the side's first valid packet. A side is active when its length is not negative.
    udp_len: [Option<i64>; 2],
    /// Bad checksums per side, for `C`/`c` on UDP (TCP keeps its own per endpoint).
    udp_chk: [Scaled; 2],
    /// A packet that is not ignored was seen.
    started: bool,
    /// The sequence number of the first packet, while that is all and it was only a SYN ([`Opening`]).
    syn: Option<u32>,
    /// The DNS analyzer has parsed its first message.
    dns_seen: bool,
    /// The DNS analyzer gave up on the connection.
    dns_done: bool,
    /// Bumped when the connection's TCP timers are cancelled.
    generation: u32,
    /// The TCP connection has not finished or been reset (its periodic check goes on).
    active: bool,
    /// How long the connection may be quiet (Zeek's inactivity timeout).
    timeout: u64,
}

impl Live {
    /// Notes that packet `p`, sent by the originator or not, has come, and gives what it is for the
    /// analyzers.
    fn opening(&mut self, p: &Packet, from_orig: bool, ignored: bool) -> Opening {
        if ignored {
            return Opening::Over;
        }
        if std::mem::replace(&mut self.started, true) {
            return match self.syn.take() {
                Some(seq) => Opening::Now(Some(seq)),
                None => Opening::Over,
            };
        }
        match p.transport {
            Transport::Tcp {
                flags,
                seq,
                len: 0,
                captured: true,
                bad_header: false,
                ..
            } if from_orig && flags & (TCP_SYN | TCP_ACK | TCP_FIN | TCP_RST) == TCP_SYN => {
                self.syn = Some(seq);
                Opening::Syn
            }
            _ => Opening::Now(None),
        }
    }
}

/// Timers started by a packet, for the table's queue.
type Timers = Vec<(u64, Timer)>;

/// Map of ICMP request types to their reply types (`ICMPv4`, then `ICMPv6`).
const ICMP4_PAIRS: [(u8, u8); 4] = [(8, 0), (13, 14), (15, 16), (17, 18)];
const ICMP6_PAIRS: [(u8, u8); 3] = [(128, 129), (133, 134), (135, 136)];

/// The two endpoints of an ICMP packet as `conn.log` keys them: a request and its reply share a
/// connection whose ports are the request type and the reply type; any other message uses its
/// type and code. Returns (sender, receiver, whether this packet is a reply).
fn icmp_endpoints(p: &Packet, v6: bool, kind: u8, code: u8) -> (Endpoint, Endpoint, bool) {
    let pairs: &[(u8, u8)] = if v6 { &ICMP6_PAIRS } else { &ICMP4_PAIRS };
    for &(request, reply) in pairs {
        if kind == request {
            return (
                (p.src, u16::from(request)),
                (p.dst, u16::from(reply)),
                false,
            );
        }
        if kind == reply {
            return ((p.src, u16::from(reply)), (p.dst, u16::from(request)), true);
        }
    }
    ((p.src, u16::from(kind)), (p.dst, u16::from(code)), false)
}

/// Whether a connection whose first packet goes from `sport` to `dport` is flipped when it is
/// created, before any history is recorded.
fn flipped_at_start(p: &Packet, sport: u16, dport: u16) -> bool {
    match p.transport {
        Transport::Tcp { flags, .. } => {
            let syn = flags & TCP_SYN != 0;
            let ack = flags & TCP_ACK != 0;
            // Only a connection that does not start with a plain SYN is a candidate.
            if syn && !ack {
                return false;
            }
            if !LIKELY_TCP.contains(&sport) {
                return false;
            }
            if LIKELY_TCP.contains(&dport) {
                // Both plausible: flip only a non-SYN towards the lower port.
                !syn && sport < dport
            } else {
                true
            }
        }
        Transport::Udp { .. } => LIKELY_UDP.contains(&sport) && !LIKELY_UDP.contains(&dport),
        _ => false,
    }
}

/// Open connections are looked through for quiet ones when there are this many, and again when
/// their number has doubled since.
const SWEEP_OPEN: usize = 1024;
/// How often a table that gives its rows away looks for them, however few are open: a row should not
/// wait for the end of a capture that has none.
const SWEEP_TIME: u64 = 10_000_000_000;

/// Every connection of the capture: a row each, and the state of the open ones.
#[derive(Debug)]
pub struct Table {
    /// The rows, in the order of creation: connection number `n` is at `n - 1` (without `places`).
    conns: Vec<Conn>,
    /// The state of each connection, `None` once it has ended.
    live: Vec<Option<Box<Live>>>,
    /// The number of the open connection of each pair of endpoints.
    open: HashMap<Key, u64>,
    /// The connections ended by the latest packet.
    ended: Vec<(u64, u64)>,
    defrag: Defrag,
    /// Check TCP and UDP checksums (as Zeek does without `-C`).
    checksums: bool,
    /// Timers of the open connections, earliest first.
    queue: Queue,
    /// Timers queued so far (ties keep their order).
    order: u64,
    /// The timers of the packet at hand (kept to reuse its memory).
    timers: Timers,
    /// Look for quiet connections when this many are open.
    sweep_open: usize,
    /// The connections so far.
    created: u64,
    /// For a table whose rows are taken when they are finished ([`Table::take`]).
    places: Option<Places>,
}

/// Where the connections of a table are that gives its finished rows away: a place in
/// [`Table::conns`] is used again, so the memory follows the open connections.
#[derive(Debug, Default)]
struct Places {
    /// The places by connection number.
    of: ByConn<usize>,
    free: Vec<usize>,
    sweep: Sweep,
}

/// When a table that gives its rows away looks for [`quiet`] connections. Times may be wrong or go
/// back, and a connection that ended too early would be two rows where a file run has one. So a time
/// counts only once those before it are near, or all packets of [`SWEEP_TIME`] have had it.
#[derive(Debug, Default)]
pub(crate) struct Sweep {
    /// When to think of it again.
    next: u64,
    /// The earliest time since `next` was set.
    low: u64,
    /// `low` when the connections were looked through last.
    seen: u64,
    /// The packets to wait for: times that jump back and forth must not cost a look each.
    wait: usize,
}

impl Sweep {
    /// The time by which to find the quiet connections of `open` ones, if now is the moment for it.
    pub(crate) fn at(&mut self, now: u64, open: usize) -> Option<u64> {
        self.low = self.low.min(now);
        self.wait = self.wait.saturating_sub(1);
        // `next` may be far ahead, set by a wrong time.
        if now < self.next && self.next - now <= SWEEP_TIME {
            return None;
        }
        self.next = now.saturating_add(SWEEP_TIME);
        let low = std::mem::replace(&mut self.low, now);
        if low < self.seen {
            self.seen = low;
            self.wait = open / 16;
        }
        if self.wait > 0 || low - self.seen < SWEEP_TIME / 2 {
            return None;
        }
        self.seen = low;
        // Half of the minute that `quiet` has to spare.
        Some(now.min(low.saturating_add(OTHER_TIMEOUT / 2)))
    }

    /// As [`Sweep::at`] for a time that is known to have come.
    fn at_once(&mut self, now: u64) -> Option<u64> {
        if now < self.next && self.next - now <= SWEEP_TIME {
            return None;
        }
        *self = Self {
            next: now.saturating_add(SWEEP_TIME),
            low: now,
            seen: now,
            wait: 0,
        };
        Some(now)
    }
}

impl Default for Table {
    fn default() -> Self {
        Table {
            conns: Vec::new(),
            live: Vec::new(),
            open: HashMap::new(),
            ended: Vec::new(),
            defrag: Defrag::default(),
            checksums: false,
            queue: Queue::default(),
            order: 0,
            timers: Vec::new(),
            sweep_open: SWEEP_OPEN,
            created: 0,
            places: None,
        }
    }
}

impl Table {
    /// A table that checks TCP and UDP checksums, as Zeek does when it runs without `-C`:
    /// a packet with a bad checksum is recorded as `C`/`c` in `history` and otherwise ignored.
    /// The default table ignores checksums, like `zeek -C`.
    #[must_use]
    pub fn checking_checksums() -> Self {
        Table {
            checksums: true,
            ..Table::default()
        }
    }

    /// The table does not keep the rows of connections that have ended: each has to be taken with
    /// [`Table::take`].
    pub(crate) fn give_rows_away(&mut self) {
        self.places = Some(Places::default());
    }

    /// Where connection number `index` is; nowhere if its row was taken.
    fn place(&self, index: u64) -> usize {
        match &self.places {
            None => usize::try_from(index.wrapping_sub(1)).unwrap_or(usize::MAX),
            Some(places) => places.of.get(&index).copied().unwrap_or(usize::MAX),
        }
    }

    /// Keeps a new connection.
    fn insert(&mut self, index: u64, conn: Conn, live: Live) {
        let live = Some(Box::new(live));
        if let Some(places) = &mut self.places {
            if let Some(at) = places.free.pop() {
                places.of.insert(index, at);
                if let (Some(c), Some(l)) = (self.conns.get_mut(at), self.live.get_mut(at)) {
                    *c = conn;
                    *l = live;
                }
                return;
            }
            places.of.insert(index, self.conns.len());
        }
        self.conns.push(conn);
        self.live.push(live);
    }

    /// Takes the row of a connection that has ended. `None` for a table that keeps its rows.
    pub(crate) fn take(&mut self, index: u64) -> Option<Conn> {
        let places = self.places.as_mut()?;
        let at = places.of.remove(&index)?;
        places.free.push(at);
        let conn = self.conns.get_mut(at)?;
        let history = std::mem::take(&mut conn.history);
        Some(Conn {
            history,
            ..conn.clone()
        })
    }

    /// The connections that there was room for at the same time.
    #[cfg(test)]
    pub(crate) fn places_used(&self) -> usize {
        self.conns.len()
    }

    /// The open connections.
    pub(crate) fn open(&self) -> usize {
        self.open.len()
    }

    /// Reassembles IP fragments: returns the packet unchanged when it is not a fragment, the
    /// whole datagram when this fragment completes one, and `None` otherwise.
    pub(crate) fn defrag(&mut self, p: Packet) -> Option<Packet> {
        // Zeek drops a packet whose IPv4 header checksum is wrong before anything else.
        if self.checksums && p.bad_ip_checksum {
            return None;
        }
        self.defrag.add(p)
    }

    /// Adds one packet; returns its connection.
    pub(crate) fn add(&mut self, p: &Packet) -> Seen {
        let (proto, sender, receiver, reply) = match p.transport {
            Transport::Tcp { sport, dport, .. } => {
                (Proto::Tcp, (p.src, sport), (p.dst, dport), false)
            }
            Transport::Udp { sport, dport, .. } => {
                (Proto::Udp, (p.src, sport), (p.dst, dport), false)
            }
            Transport::Icmp { v6, kind, code, .. } => {
                let (s, r, reply) = icmp_endpoints(p, v6, kind, code);
                (Proto::Icmp, s, r, reply)
            }
            Transport::Other => (Proto::Unknown, (p.src, 0), (p.dst, 0), false),
        };
        self.ended.clear();
        self.advance::<true>(p.ts);
        if let Some(now) = self.sweep_time(p.ts) {
            self.sweep(now);
        }
        let key = Key::new(proto, p.ip_proto, sender, receiver);
        let mut found = self.open.get(&key).copied();
        if let Some(index) = found {
            let over = self
                .at(index)
                .filter(|(c, l)| starts_anew(c, l, p))
                .map(|(c, l)| p.ts.min(c.last.saturating_add(l.timeout)));
            if let Some(at) = over {
                self.end(index, at);
                found = None;
            }
        }
        let new = found.is_none();
        let index = found.unwrap_or_else(|| {
            self.created += 1;
            let index = self.created;
            // Zeek does not turn a connection to 255.255.255.255 around: nobody there can have
            // opened it (observed for UDP, #643; for every protocol in `IPBasedAnalyzer::NewConn`
            // of its `src/packet_analysis/protocol/ip/IPBasedAnalyzer.cc`).
            let broadcast = receiver.0 == IpAddr::V4(Ipv4Addr::BROADCAST);
            let flipped = reply || (!broadcast && flipped_at_start(p, sender.1, receiver.1));
            let (orig, resp) = if flipped {
                (receiver, sender)
            } else {
                (sender, receiver)
            };
            let (conn, live) = begin(p, proto, orig, resp, flipped, index);
            match proto {
                Proto::Tcp => self
                    .timers
                    .push((p.ts.saturating_add(SECONDS_5), Timer::Expire)),
                Proto::Udp if DNS_PORTS.contains(&resp.1) => self
                    .timers
                    .push((p.ts.saturating_add(DNS_SESSION), Timer::Dns)),
                _ => {}
            }
            self.insert(index, conn, live);
            self.open.insert(key, index);
            index
        });
        let at = self.place(index);
        let (Some(conn), Some(Some(live))) = (self.conns.get_mut(at), self.live.get_mut(at)) else {
            // Not reached: an open connection has both.
            return Seen {
                uid: Uid([b'0'; 18]),
                index,
                new,
                ignored: false,
                orig: sender,
                resp: receiver,
                proto,
                from_orig: true,
                pkts: 0,
                opening: Opening::Over,
            };
        };
        conn.last_frame = FrameNumber::new(p.frame);
        let side = usize::from(sender != conn.orig);
        let side = update(conn, live, &mut self.timers, side, p, self.checksums);
        for (at, timer) in self.timers.drain(..) {
            self.order += 1;
            self.queue.push(Due {
                at,
                order: self.order,
                index,
                generation: live.generation,
                timer,
            });
        }
        let ignored = self.checksums && p.bad_checksum;
        let new = !ignored && !live.started;
        let opening = live.opening(p, side == 0, ignored);
        Seen {
            uid: conn.uid,
            index,
            new,
            ignored,
            orig: conn.orig,
            resp: conn.resp,
            proto: conn.proto,
            from_orig: side == 0,
            pkts: conn.pkts[0] + conn.pkts[1],
            opening,
        }
    }

    /// An open connection's row and state.
    fn at(&self, index: u64) -> Option<(&Conn, &Live)> {
        let at = self.place(index);
        Some((self.conns.get(at)?, self.live.get(at)?.as_deref()?))
    }

    /// Ends a connection: its row is completed and its state dropped.
    fn end(&mut self, index: u64, when: u64) {
        let at = self.place(index);
        let (Some(conn), Some(live)) = (
            self.conns.get_mut(at),
            self.live.get_mut(at).and_then(Option::take),
        ) else {
            return;
        };
        // The key does not depend on the roles, which may have changed since.
        self.open
            .remove(&Key::new(conn.proto, conn.ip_proto, conn.orig, conn.resp));
        settle(conn, *live);
        self.ended.push((index, when));
    }

    /// The time for [`Table::sweep`] if it is due with a packet of the time `now`.
    fn sweep_time(&mut self, now: u64) -> Option<u64> {
        let open = self.open.len();
        match &mut self.places {
            // Captures can contain records whose timestamp was not set. A zero time
            // cannot establish elapsed capture time, and must not reset the streaming
            // sweep's low-water mark. The packet itself still retains its timestamp.
            Some(_) if now == 0 => None,
            Some(places) => places.sweep.at(now, open),
            None => (open >= self.sweep_open).then_some(now),
        }
    }

    /// Ends the [`quiet`] connections, so that the memory follows the open connections.
    fn sweep(&mut self, now: u64) {
        let mut quiet: Vec<u64> = self
            .open
            .values()
            .copied()
            .filter(|&i| self.at(i).is_some_and(|(c, l)| quiet(c, l, now)))
            .collect();
        quiet.sort_unstable();
        for index in quiet {
            let at = self
                .at(index)
                .map(|(c, l)| c.last.saturating_add(l.timeout));
            self.end(index, at.unwrap_or(now).min(now));
        }
        self.sweep_open = SWEEP_OPEN.max(self.open.len().saturating_mul(2));
    }

    /// No packet has come for a while and none will come from before `now`: ends the connections that
    /// the next packet would end first, whatever it is and whenever it comes. What depends on its
    /// time waits for it, so silence never changes a row.
    pub(crate) fn idle(&mut self, now: u64) {
        self.ended.clear();
        self.advance::<false>(now);
        let places = self.places.as_mut();
        if let Some(now) = places.and_then(|places| places.sweep.at_once(now)) {
            self.sweep(now);
        }
    }

    /// The connections that ended with the latest packet (their rows are final), and when.
    pub(crate) fn ended(&self) -> &[(u64, u64)] {
        &self.ended
    }

    /// Ends every connection still open.
    pub(crate) fn end_all(&mut self, now: u64) {
        self.ended.clear();
        let mut open: Vec<u64> = self.open.values().copied().collect();
        open.sort_unstable();
        for index in open {
            self.end(index, now);
        }
    }

    /// The connection carries a protocol whose sessions may be quiet for an hour.
    pub(crate) fn keep(&mut self, index: u64) {
        let at = self.place(index);
        if let Some(Some(live)) = self.live.get_mut(at) {
            live.timeout = SESSION_TIMEOUT;
        }
    }

    /// The row of a connection.
    pub(crate) fn row_mut(&mut self, index: u64) -> Option<&mut Conn> {
        let at = self.place(index);
        self.conns.get_mut(at)
    }

    /// Ends every connection still open and returns all rows, ordered by start time.
    #[must_use]
    pub fn finish(mut self) -> Vec<Conn> {
        self.end_all(0);
        let mut rows = self.conns;
        rows.sort_by_key(|c| (c.first, c.index));
        rows
    }

    /// The rows [`Table::finish`] would give now, leaving the table as it is.
    #[must_use]
    pub fn snapshot(&self) -> Vec<Conn> {
        self.snapshot_with(|_| {})
    }

    /// [`Table::snapshot`], calling `each` on the row of every open connection.
    pub(crate) fn snapshot_with(&self, mut each: impl FnMut(&mut Conn)) -> Vec<Conn> {
        let mut rows = self.conns.clone();
        for (c, live) in rows.iter_mut().zip(&self.live) {
            if let Some(live) = live {
                settle(c, Live::clone(live));
                each(c);
            }
        }
        rows.sort_by_key(|c| (c.first, c.index));
        rows
    }

    /// Connections seen so far (open and finished).
    #[must_use]
    pub fn len(&self) -> usize {
        usize::try_from(self.created).unwrap_or(usize::MAX)
    }

    /// Whether no connection was seen.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// The row and the state of a new connection, before its first packet is counted.
fn begin(
    p: &Packet,
    proto: Proto,
    orig: Endpoint,
    resp: Endpoint,
    flipped: bool,
    index: u64,
) -> (Conn, Live) {
    let mut conn = Conn {
        first: p.ts,
        last: p.ts,
        orig,
        resp,
        proto,
        ip_proto: p.ip_proto,
        service: None,
        pkts: [0; 2],
        ip_bytes: [0; 2],
        bytes: [0; 2],
        state: "OTH",
        history: String::new(),
        missed: 0,
        index,
        first_frame: FrameNumber::new(p.first_frame),
        last_frame: FrameNumber::new(p.frame),
        uid: Uid([b'0'; 18]),
    };
    conn.uid = crate::log::uid(&conn);
    let mut book = Book::default();
    if flipped && proto != Proto::Icmp {
        book.history.push('^');
    }
    let live = Live {
        started: false,
        syn: None,
        tcp: (proto == Proto::Tcp).then(Box::default),
        book,
        udp_len: [None; 2],
        udp_chk: [Scaled::default(); 2],
        dns_seen: false,
        dns_done: false,
        generation: 0,
        active: true,
        timeout: if proto == Proto::Tcp {
            TCP_TIMEOUT
        } else {
            OTHER_TIMEOUT
        },
    };
    (conn, live)
}

/// Adds the TCP timers the latest segment started.
fn schedule(live: &mut Live, sig: Signals, last: u64, now: u64, timers: &mut Timers) {
    if sig.attempt {
        timers.push((now.saturating_add(SECONDS_5), Timer::Attempt));
    }
    if sig.half {
        timers.push((last.saturating_add(SESSION_TIMER), Timer::Expire));
    }
    if sig.complete {
        // The TCP timers are cancelled; only the removal is left.
        live.generation = live.generation.wrapping_add(1);
        timers.clear();
        timers.push((last.saturating_add(SECONDS_5), Timer::Delete));
    }
    if sig.done {
        live.active = false;
    }
}

/// What a timer does when Zeek's packet time reaches `now` (timers run with the time of the
/// packet that moved the clock, not the time they were set for): `None` removes the
/// connection, `Some` gives the next time of a timer that repeats.
fn fire(conn: &Conn, live: &Live, timer: Timer, now: u64) -> Result<Option<u64>, ()> {
    let ends = live.tcp.as_deref().map(|t| &t.ends);
    match (timer, ends) {
        (Timer::Delete, _) => Err(()),
        (Timer::Attempt, Some([o, r])) => {
            if live.active
                && matches!(o.state, State::SynSent | State::SynAckSent)
                && r.state == State::Inactive
            {
                Err(())
            } else {
                Ok(None)
            }
        }
        (Timer::Expire, Some([o, r])) => {
            if !live.active {
                return Ok(None);
            }
            if quiet(conn, live, now) {
                return Err(());
            }
            if conn.last.saturating_add(SECONDS_5) < now {
                let closed = o.did_close || r.did_close;
                let over = (o.did_close && r.did_close)
                    || o.state == State::Reset
                    || r.state == State::Reset
                    || o.state == State::Inactive
                    || r.state == State::Inactive;
                if (closed && over) || (o.state == State::Inactive && r.state == State::Inactive) {
                    return Err(());
                }
            }
            Ok(Some(now.saturating_add(SESSION_TIMER)))
        }
        // The TCP timers run on TCP connections only.
        (Timer::Attempt | Timer::Expire, None) => Ok(None),
        (Timer::Dns, _) => {
            if live.dns_done {
                Ok(None)
            } else if now.saturating_sub(conn.last) >= DNS_SESSION - 1_000_000_000 {
                Err(())
            } else {
                Ok(Some(now.saturating_add(DNS_SESSION)))
            }
        }
    }
}

impl Table {
    /// Runs every timer due by `now`, which is the time of a `PACKET`. Without one, the timers that
    /// end nothing yet go on waiting for it: they start again from its time, and all that ends a
    /// connection now still would then, as it has only been quiet for longer.
    fn advance<const PACKET: bool>(&mut self, now: u64) {
        let mut waiting = Vec::new();
        while let Some(due) = self.queue.pop(now) {
            let Some((conn, live)) = self.at(due.index) else {
                continue;
            };
            let tcp_timer = matches!(due.timer, Timer::Expire | Timer::Attempt);
            if tcp_timer && due.generation != live.generation {
                continue;
            }
            match fire(conn, live, due.timer, now) {
                Err(()) => {
                    // Zeek has a timer of its own for quiet connections.
                    let at = if matches!(due.timer, Timer::Expire) && quiet(conn, live, now) {
                        now.min(conn.last.saturating_add(live.timeout))
                    } else {
                        due.at
                    };
                    self.end(due.index, at);
                }
                Ok(Some(_)) if !PACKET => waiting.push(due),
                // At the end of the time range the timer cannot move on: it is dropped.
                Ok(Some(at)) if at > now => {
                    self.order += 1;
                    self.queue.push(Due {
                        at,
                        order: self.order,
                        ..due
                    });
                }
                Ok(_) => {}
            }
        }
        for due in waiting {
            self.queue.push(due);
        }
    }
}

/// Whether a connection has been quiet for longer than Zeek's inactivity timeout. A packet on its
/// endpoints would start a new connection anyway; the extra minute leaves room for packets
/// captured out of order.
fn quiet(conn: &Conn, live: &Live, now: u64) -> bool {
    now.saturating_sub(conn.last) >= live.timeout.saturating_add(OTHER_TIMEOUT)
}

/// Whether `p` begins a new connection on the same endpoints instead of continuing the open one.
fn starts_anew(conn: &Conn, live: &Live, p: &Packet) -> bool {
    if p.ts.saturating_sub(conn.last) >= live.timeout {
        return true;
    }
    if let Transport::Tcp {
        flags,
        seq,
        bad_header: false,
        ..
    } = p.transport
    {
        return live.tcp.as_ref().is_some_and(|t| t.is_reuse(flags, seq));
    }
    false
}

/// Swaps originator and responder of a connection, with its packet counters.
fn swap_roles(c: &mut Conn) {
    std::mem::swap(&mut c.orig, &mut c.resp);
    c.pkts.swap(0, 1);
    c.ip_bytes.swap(0, 1);
}

fn count(c: &mut Conn, side: usize, p: &Packet) {
    if let (Some(n), Some(b)) = (c.pkts.get_mut(side), c.ip_bytes.get_mut(side)) {
        *n += 1;
        *b += p.ip_bytes;
    }
}

/// Records a bad checksum (`C`/`c`, logarithmically).
fn bad_checksum(live: &mut Live, side: usize) {
    let hit = match &mut live.tcp {
        Some(tcp) => tcp.ends.get_mut(side).is_some_and(|e| e.chk.hit()),
        None => live.udp_chk.get_mut(side).is_some_and(Scaled::hit),
    };
    if hit {
        live.book.add(side, b'C');
    }
}

/// Counts one packet; returns the side that sent it (after any flip).
fn update(
    conn: &mut Conn,
    live: &mut Live,
    timers: &mut Timers,
    mut side: usize,
    p: &Packet,
    checksums: bool,
) -> usize {
    if conn.service.is_none() {
        conn.service = p.service;
    }
    match p.transport {
        Transport::Tcp {
            flags,
            seq,
            ack,
            window,
            len,
            captured,
            bad_header,
            ..
        } => {
            // A header Zeek cannot read: the connection exists, the packet is not counted.
            if bad_header {
                return side;
            }
            if checksums && p.bad_checksum {
                bad_checksum(live, side);
                return side;
            }
            let s = Segment {
                flags,
                seq,
                ack,
                window,
                len,
                captured,
            };
            live.book.touched = false;
            let Some(tcp) = &mut live.tcp else {
                return side;
            };
            let now = tcp.segment(side, s, &mut live.book);
            let signals = tcp.signals;
            let established = tcp.ends.iter().all(|e| e.state == State::Established);
            if now != side {
                swap_roles(conn);
                side = now;
            }
            if established && SESSION_PORTS.contains(&conn.resp.1) {
                live.timeout = SESSION_TIMEOUT;
            }
            if live.book.touched {
                conn.last = p.ts;
            }
            schedule(live, signals, conn.last, p.ts, timers);
            count(conn, side, p);
        }
        Transport::Udp { payload, ulen, .. } => {
            if checksums && p.bad_checksum {
                bad_checksum(live, side);
                return side;
            }
            conn.last = p.ts;
            count(conn, side, p);
            let announced = ulen.map_or_else(
                || i64::try_from(payload).unwrap_or(i64::MAX),
                |l| i64::from(l) - 8,
            );
            if let Some(n) = live.udp_len.get_mut(side) {
                *n = Some(n.map_or(announced, |v| v.saturating_add(announced)));
            }
            live.book.once(side, b'D');
            dns_flip(conn, live, side, p);
        }
        Transport::Icmp {
            payload, captured, ..
        } => {
            if checksums && p.bad_checksum {
                return side;
            }
            conn.last = p.ts;
            // Zeek counts an ICMP packet only when the whole message was captured.
            if captured {
                count(conn, side, p);
            }
            if let Some(b) = conn.bytes.get_mut(side) {
                *b += payload;
            }
        }
        Transport::Other => {
            conn.last = p.ts;
            count(conn, side, p);
        }
    }
    side
}

/// Zeek's DNS analyzer (on the DNS ports) flips a connection whose first message, sent by the
/// originator, is a response (unless the responder is a multicast address). Only the addresses
/// move: the counters and the letters already recorded stay with the roles. A message with more
/// than 25 questions (`dns_max_queries`) is a reassembly-style limit (`X`) and ends the analysis.
fn dns_flip(conn: &mut Conn, live: &mut Live, side: usize, p: &Packet) {
    if live.dns_done || !DNS_PORTS.contains(&conn.resp.1) {
        return;
    }
    let Some((flags, questions)) = p.dns_head else {
        return;
    };
    let opcode = (flags >> 11) & 0xf;
    if conn.resp.1 != 137 && !matches!(opcode, 0 | 4 | 5) {
        return;
    }
    if !live.dns_seen {
        live.dns_seen = true;
        if side == 0 && flags & 0x8000 != 0 && !conn.resp.0.is_multicast() {
            std::mem::swap(&mut conn.orig, &mut conn.resp);
            live.book.history.push('^');
        }
    }
    if questions > DNS_MAX_QUERIES {
        live.book.limit();
        live.dns_done = true;
    }
}

/// Completes the row of a connection from its last state.
fn settle(c: &mut Conn, live: Live) {
    c.state = match (c.proto, &live.tcp) {
        (Proto::Tcp, Some(tcp)) => {
            let [o, r] = &tcp.ends;
            // Observed with Zeek 9.0.2: an application protocol is only reported for a TCP
            // connection whose handshake was seen.
            let [o_seen, r_seen] = live.book.seen;
            if o_seen & 1 << (b'S' - b'A') == 0 || r_seen & 1 << (b'H' - b'A') == 0 {
                c.service = None;
            }
            c.bytes = [o.size(r), r.size(o)];
            tcp_state(o.state, r.state, c.bytes, &live.book.history)
        }
        (Proto::Udp, _) => {
            let active = |n: Option<i64>| n.is_some_and(|v| v >= 0);
            for (b, n) in c.bytes.iter_mut().zip(live.udp_len) {
                *b = n.map_or(0, |v| u64::try_from(v).unwrap_or(0));
            }
            match (active(live.udp_len[0]), active(live.udp_len[1])) {
                (true, true) => "SF",
                (true, false) => "S0",
                (false, true) => "SHR",
                (false, false) => "OTH",
            }
        }
        _ => "OTH",
    };
    c.history = live.book.history;
    c.missed = live.book.missed;
}

/// The `conn_state` value, as Zeek's `conn_state` script function derives it from the two
/// endpoint states (and, for `RSTOS0`, the history).
fn tcp_state(os: State, rs: State, size: [u64; 2], history: &str) -> &'static str {
    let inactive = |s: State| matches!(s, State::Inactive | State::Partial);
    if rs == State::Reset {
        if matches!(os, State::SynSent | State::SynAckSent)
            || (os == State::Reset && size == [0, 0])
        {
            "REJ"
        } else if inactive(os) {
            "RSTRH"
        } else {
            "RSTR"
        }
    } else if os == State::Reset {
        if inactive(rs) {
            if rstos0(history) { "RSTOS0" } else { "OTH" }
        } else {
            "RSTO"
        }
    } else if rs == State::Closed && os == State::Closed {
        "SF"
    } else if os == State::Closed {
        if inactive(rs) { "SH" } else { "S2" }
    } else if rs == State::Closed {
        if inactive(os) { "SHR" } else { "S3" }
    } else if os == State::SynSent && rs == State::Inactive {
        "S0"
    } else if os == State::Established && rs == State::Established {
        "S1"
    } else {
        "OTH"
    }
}

/// `^?S[^HAFGIQ]*R.*`: the originator sent a SYN and then a RST, with no SYN-ACK, ACK, FIN,
/// gap, or odd flags of its own in between.
fn rstos0(history: &str) -> bool {
    let h = history.strip_prefix('^').unwrap_or(history);
    let Some(rest) = h.strip_prefix('S') else {
        return false;
    };
    for c in rest.chars() {
        match c {
            'R' => return true,
            'H' | 'A' | 'F' | 'G' | 'I' | 'Q' => return false,
            _ => {}
        }
    }
    false
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn states_from_the_conn_state_function() {
        use State::{Closed, Established, Inactive, Partial, Reset, SynAckSent, SynSent};
        assert_eq!(tcp_state(SynSent, Inactive, [0, 0], "S"), "S0");
        assert_eq!(tcp_state(SynSent, Reset, [0, 0], "Sr"), "REJ");
        assert_eq!(tcp_state(Reset, Inactive, [0, 0], "SR"), "RSTOS0");
        assert_eq!(tcp_state(Reset, Inactive, [0, 0], "SAR"), "OTH");
        assert_eq!(tcp_state(Closed, Inactive, [0, 0], "SF"), "SH");
        assert_eq!(tcp_state(Partial, Reset, [0, 0], "Hr"), "RSTRH");
        assert_eq!(tcp_state(Inactive, Closed, [0, 0], "hf"), "SHR");
        assert_eq!(tcp_state(Partial, Partial, [0, 0], "Dd"), "OTH");
        assert_eq!(tcp_state(Established, Established, [1, 1], "ShAD"), "S1");
        assert_eq!(tcp_state(Closed, Closed, [1, 1], "ShADFf"), "SF");
        assert_eq!(tcp_state(Closed, Established, [1, 1], "ShADF"), "S2");
        assert_eq!(tcp_state(Established, Closed, [1, 1], "ShADf"), "S3");
        assert_eq!(tcp_state(Reset, Established, [1, 1], "ShADR"), "RSTO");
        assert_eq!(tcp_state(Established, Reset, [1, 1], "ShADr"), "RSTR");
        assert_eq!(tcp_state(SynAckSent, Reset, [0, 0], "Hr"), "REJ");
    }

    fn datagram(at: u64, client: u32) -> Packet {
        Packet {
            frame: at,
            first_frame: at,
            ts: at * 1_000_000_000,
            src: IpAddr::from((0x0a00_0000 + client).to_be_bytes()),
            dst: IpAddr::from([192, 168, 0, 1]),
            ip_bytes: 32,
            ip_proto: 17,
            transport: Transport::Udp {
                sport: 40_000,
                dport: 9999,
                payload: 4,
                ulen: Some(12),
                bad: false,
            },
            service: None,
            payload: 0..0,
            bad_checksum: false,
            bad_ip_checksum: false,
            dns_head: None,
            frag: None,
            data: None,
        }
    }

    /// A TCP segment as frame number `n`, a second after the one before it.
    pub(crate) fn segment(
        n: u64,
        from: ([u8; 4], u16),
        to: ([u8; 4], u16),
        flags: u16,
        seq: u32,
    ) -> Packet {
        Packet {
            src: IpAddr::from(from.0),
            dst: IpAddr::from(to.0),
            ip_proto: 6,
            transport: Transport::Tcp {
                sport: from.1,
                dport: to.1,
                flags,
                seq,
                ack: 0,
                window: 1000,
                len: 0,
                captured: true,
                bad_header: false,
            },
            ..datagram(n, 0)
        }
    }

    #[test]
    fn frames_of_connections_on_the_same_ports() {
        use crate::packet::TCP_FIN;
        let (a, b) = (([10, 0, 0, 1], 4000), ([10, 0, 0, 2], 7777));
        let mut t = Table::default();
        for p in [
            segment(3, a, b, TCP_SYN, 100),
            segment(4, b, a, TCP_SYN | TCP_ACK, 500),
            segment(5, a, b, TCP_ACK, 101),
            segment(6, a, b, TCP_FIN | TCP_ACK, 101),
            segment(7, b, a, TCP_FIN | TCP_ACK, 501),
            // Both sides have closed: no longer duration, but the packet is the connection's.
            segment(9, a, b, TCP_ACK, 102),
            // The ports are used again. A late packet of the old connection counts for the new one,
            // as in Zeek, so the new one's frames hold it.
            segment(10, a, b, TCP_SYN, 90_000),
            segment(11, b, a, TCP_ACK, 502),
            segment(12, b, a, TCP_SYN | TCP_ACK, 70_000),
        ] {
            t.add(&p);
        }
        let rows = t.finish();
        let got: Vec<_> = rows
            .iter()
            .map(|c| (c.frames(), c.pkts, c.last / 1_000_000_000))
            .collect();
        assert_eq!(got, [((3, 9), [4, 2], 7), ((10, 12), [1, 2], 12)]);
        let filters: Vec<_> = rows.iter().map(crate::log::selector).collect();
        let ends =
            "ip.addr == 10.0.0.1 && ip.addr == 10.0.0.2 && tcp.port == 4000 && tcp.port == 7777";
        assert_eq!(filters[0], format!("{ends} && frame.number in {{3..9}}"));
        assert_eq!(filters[1], format!("{ends} && frame.number in {{10..12}}"));
        // Both together, one of them twice.
        assert_eq!(
            crate::log::selector_of(&[&rows[1], &rows[0], &rows[1]]),
            format!("{ends} && frame.number in {{10..12, 3..9}}")
        );
        assert_eq!(crate::log::selector_of(&[]), "");
    }

    #[test]
    fn many_connections_make_a_filter_without_frames() {
        let mut t = Table::default();
        for client in 0..1001 {
            t.add(&datagram(10, client));
        }
        let rows = t.finish();
        let rows: Vec<&Conn> = rows.iter().collect();
        let some = crate::log::selector_of(&rows[1..]);
        assert_eq!(some.matches(" && frame.number == 10)").count(), 1000);
        let all = crate::log::selector_of(&rows);
        assert_eq!(all.matches("udp.port == 9999)").count(), 1001);
    }

    #[test]
    fn frame_numbers() {
        for n in [0, 1, 255, 1 << 32, (1 << 48) - 1] {
            assert_eq!(FrameNumber::new(n).get(), n);
        }
        assert_eq!(FrameNumber::new(u64::MAX).get(), (1 << 48) - 1);
    }

    #[test]
    fn broadcasts_are_not_turned_around() {
        let sent = |dst: [u8; 4], tcp: bool| {
            let mut p = datagram(1, 1);
            if tcp {
                p = segment(1, ([10, 0, 0, 1], 80), (dst, 68), TCP_ACK, 1);
            } else {
                p.dst = IpAddr::from(dst);
                p.transport = Transport::Udp {
                    sport: 67,
                    dport: 68,
                    payload: 4,
                    ulen: Some(12),
                    bad: false,
                };
            }
            let mut t = Table::default();
            t.add(&p);
            let rows = t.finish();
            (
                rows[0].orig == (p.src, if tcp { 80 } else { 67 }),
                rows[0].history.clone(),
            )
        };
        for tcp in [false, true] {
            let letter = if tcp { "A" } else { "D" };
            assert_eq!(sent([255; 4], tcp), (true, letter.to_owned()));
            let turned = (false, format!("^{}", letter.to_lowercase()));
            assert_eq!(sent([224, 0, 0, 9], tcp), turned);
            assert_eq!(sent([10, 0, 0, 255], tcp), turned);
        }
    }

    #[test]
    fn quiet_connections_are_ended() {
        let mut t = Table::default();
        for client in 0..3000 {
            assert!(t.add(&datagram(10, client)).new);
        }
        // The first 100 stay busy.
        for client in 0..100 {
            assert!(!t.add(&datagram(60, client)).new);
        }
        assert_eq!(t.open.len(), 3000);
        t.sweep_open = SWEEP_OPEN;
        assert!(
            !t.add(&datagram(119, 0)).new,
            "quiet for less than two minutes"
        );
        assert_eq!((t.open.len(), t.ended().len()), (3000, 0));
        t.sweep_open = SWEEP_OPEN;
        assert!(!t.add(&datagram(130, 0)).new);
        assert_eq!((t.open.len(), t.ended().len()), (100, 2900));
        // Endpoints seen again start a connection, as they would have without the sweep.
        assert!(t.add(&datagram(131, 2999)).new);
        assert_eq!(t.len(), 3001);
        let snapshot = t.snapshot();
        let rows = t.finish();
        assert_eq!(rows.len(), 3001);
        assert!(rows.iter().all(|c| c.state == "S0" && c.history == "D"));
        assert_eq!(rows.first().map(|c| c.pkts), Some([4, 0]));
        assert_eq!(rows.last().map(|c| c.index), Some(3001));
        assert_eq!(format!("{snapshot:?}"), format!("{rows:?}"));
    }

    #[test]
    fn timers_stop_at_the_end_of_time() {
        // A DNS port, whose connections have a timer that is set again and again.
        let mut p = datagram(0, 1);
        p.transport = Transport::Udp {
            sport: 1,
            dport: 53,
            payload: 4,
            ulen: Some(12),
            bad: false,
        };
        let mut t = Table::default();
        p.ts = u64::MAX - 1;
        t.add(&p);
        p.ts = u64::MAX;
        t.add(&p);
        t.add(&p);
        assert_eq!(t.len(), 1);
    }

    #[test]
    fn a_syn_alone_waits_for_the_next_packet() {
        let (a, b) = (([10, 0, 0, 1], 4000), ([10, 0, 0, 2], 80));
        let of = |packets: &[Packet]| -> Vec<Opening> {
            let mut t = Table::checking_checksums();
            packets.iter().map(|p| t.add(p).opening).collect()
        };
        let syn = segment(1, a, b, TCP_SYN, 7);
        let answer = segment(3, b, a, TCP_SYN | TCP_ACK, 500);
        let ack = segment(4, a, b, TCP_ACK, 8);
        let mut bad = segment(2, b, a, TCP_ACK, 1);
        bad.bad_checksum = true;
        let first = [Opening::Syn, Opening::Now(Some(7)), Opening::Over];
        assert_eq!(of(&[syn.clone(), answer.clone(), ack.clone()]), first);
        // What the analyzers do not get takes nothing away.
        assert_eq!(
            of(&[bad.clone(), syn.clone(), bad, answer.clone(), ack]),
            [
                Opening::Over,
                Opening::Syn,
                Opening::Over,
                Opening::Now(Some(7)),
                Opening::Over
            ]
        );
        // A connection that begins otherwise may be turned around, or has something to read.
        let changed = |change: fn(&mut Transport)| {
            let mut p = syn.clone();
            change(&mut p.transport);
            p
        };
        for p in [
            answer,
            segment(1, a, b, TCP_ACK, 8),
            segment(1, a, b, TCP_SYN | TCP_FIN, 8),
            segment(1, a, b, TCP_SYN | TCP_RST, 8),
            changed(|t| {
                if let Transport::Tcp { len, .. } = t {
                    *len = 5;
                }
            }),
            changed(|t| {
                if let Transport::Tcp { captured, .. } = t {
                    *captured = false;
                }
            }),
            changed(|t| {
                if let Transport::Tcp { bad_header, .. } = t {
                    *bad_header = true;
                }
            }),
        ] {
            assert_eq!(of(&[p]), [Opening::Now(None)]);
        }
    }

    #[test]
    fn bad_checksums_do_not_start_a_connection_for_the_analyzers() {
        let mut t = Table::checking_checksums();
        let mut p = datagram(1, 1);
        p.bad_checksum = true;
        let seen = t.add(&p);
        assert!(seen.ignored && !seen.new);
        p.bad_checksum = false;
        let seen = t.add(&p);
        assert!(!seen.ignored && seen.new);
        assert!(!t.add(&p).new);
        assert_eq!(t.len(), 1);
    }

    #[test]
    fn scaled_letters() {
        let mut s = Scaled::default();
        let hits: Vec<usize> = (1..=1000).filter(|_| s.hit()).collect();
        assert_eq!(hits.len(), 4);
    }
}
