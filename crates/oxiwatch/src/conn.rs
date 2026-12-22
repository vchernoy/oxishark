//! The connection table behind `conn.log`.
//!
//! The meaning of each column, `conn_state` value and `history` letter follows Zeek's public
//! `conn.log` documentation and the `conn_state` function of its `base/protocols/conn` script.
//! Where the documentation is silent, the behaviour was matched against the output of Zeek 9.0.2
//! (see `docs/oxiwatch.md`); the TCP details are in [`crate::tcp`].
use crate::frag::Defrag;
use crate::packet::{Packet, TCP_ACK, TCP_SYN, Transport};
use crate::tcp::{History, Scaled, Segment, State, Tcp};
use std::collections::HashMap;
use std::net::IpAddr;

/// Zeek's default inactivity timeouts, in nanoseconds.
const TCP_TIMEOUT: u64 = 300_000_000_000;
const OTHER_TIMEOUT: u64 = 60_000_000_000;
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
    /// The connection id (`uid` column), fixed when the connection is created so that the rows
    /// of other logs can name it.
    pub uid: String,
}

/// What the connection table tells about one packet it has just counted.
#[derive(Debug, Clone)]
pub struct Seen {
    /// The connection's id.
    pub uid: String,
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

#[derive(Debug, Clone)]
struct Live {
    conn: Conn,
    tcp: Tcp,
    book: Book,
    /// UDP payload length announced by each side (Zeek's request and reply lengths); `None`
    /// before the side's first valid packet. A side is active when its length is not negative.
    udp_len: [Option<i64>; 2],
    /// Bad checksums per side, for `C`/`c` on UDP (TCP keeps its own per endpoint).
    udp_chk: [Scaled; 2],
    /// The DNS analyzer has parsed its first message.
    dns_seen: bool,
    /// The DNS analyzer gave up on the connection.
    dns_done: bool,
    /// Timers started by the latest packet, for the table's queue.
    pending: Vec<(u64, Timer)>,
    /// Bumped when the connection's TCP timers are cancelled.
    generation: u32,
    /// The TCP connection has not finished or been reset (its periodic check goes on).
    active: bool,
}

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

/// Connections being tracked, and the ones already finished.
#[derive(Debug, Default)]
pub struct Table {
    live: HashMap<Key, Live>,
    done: Vec<Conn>,
    created: u64,
    defrag: Defrag,
    /// Check TCP and UDP checksums (as Zeek does without `-C`).
    checksums: bool,
    /// Timers of the live connections, earliest first.
    queue: std::collections::BinaryHeap<std::cmp::Reverse<Due>>,
    /// Timers queued so far (ties keep their order).
    order: u64,
    /// The key of each live connection, by creation number.
    keys: HashMap<u64, Key>,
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
        let key = Key::new(proto, p.ip_proto, sender, receiver);
        self.advance(p.ts);
        if let Some(live) = self.live.get(&key) {
            if starts_anew(live, p) {
                if let Some(old) = self.live.remove(&key) {
                    self.keys.remove(&old.conn.index);
                    self.done.push(finish(old));
                }
            }
        }
        let created = &mut self.created;
        let live = self.live.entry(key.clone()).or_insert_with(|| {
            *created += 1;
            let flipped = reply || flipped_at_start(p, sender.1, receiver.1);
            let (orig, resp) = if flipped {
                (receiver, sender)
            } else {
                (sender, receiver)
            };
            let mut book = Book::default();
            if flipped && proto != Proto::Icmp {
                book.history.push('^');
            }
            Live {
                conn: Conn {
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
                    index: *created,
                    uid: String::new(),
                },
                tcp: Tcp::default(),
                book,
                udp_len: [None; 2],
                udp_chk: [Scaled::default(); 2],
                dns_seen: false,
                dns_done: false,
                pending: match proto {
                    Proto::Tcp => vec![(p.ts.saturating_add(SECONDS_5), Timer::Expire)],
                    Proto::Udp if DNS_PORTS.contains(&resp.1) => {
                        vec![(p.ts.saturating_add(DNS_SESSION), Timer::Dns)]
                    }
                    _ => Vec::new(),
                },
                generation: 0,
                active: true,
            }
        });
        if live.conn.uid.is_empty() {
            live.conn.uid = crate::log::uid(&live.conn);
        }
        let side = usize::from(sender != live.conn.orig);
        let side = update(live, side, p, self.checksums);
        for (at, timer) in live.pending.drain(..) {
            self.order += 1;
            self.queue.push(std::cmp::Reverse(Due {
                at,
                order: self.order,
                index: live.conn.index,
                generation: live.generation,
                timer,
            }));
        }
        let c = &live.conn;
        self.keys.insert(c.index, key);
        Seen {
            uid: c.uid.clone(),
            orig: c.orig,
            resp: c.resp,
            proto: c.proto,
            from_orig: side == 0,
            pkts: c.pkts[0] + c.pkts[1],
        }
    }

    /// Ends every connection still open and returns all rows, ordered by start time.
    #[must_use]
    pub fn finish(mut self) -> Vec<Conn> {
        self.done.extend(self.live.into_values().map(finish));
        self.done.sort_by_key(|c| (c.first, c.index));
        self.done
    }

    /// The rows [`Table::finish`] would give now, leaving the table as it is.
    #[must_use]
    pub fn snapshot(&self) -> Vec<Conn> {
        let mut rows = self.done.clone();
        rows.extend(self.live.values().cloned().map(finish));
        rows.sort_by_key(|c| (c.first, c.index));
        rows
    }

    /// Connections seen so far (open and finished).
    #[must_use]
    pub fn len(&self) -> usize {
        self.live.len() + self.done.len()
    }

    /// Whether no connection was seen.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Adds the TCP timers the latest segment started.
fn schedule(live: &mut Live, now: u64) {
    let sig = live.tcp.signals;
    let last = live.conn.last;
    if sig.attempt {
        live.pending
            .push((now.saturating_add(SECONDS_5), Timer::Attempt));
    }
    if sig.half {
        live.pending
            .push((last.saturating_add(SESSION_TIMER), Timer::Expire));
    }
    if sig.complete {
        // The TCP timers are cancelled; only the removal is left.
        live.generation = live.generation.wrapping_add(1);
        live.pending.retain(|(_, t)| *t == Timer::Dns);
        live.pending
            .push((last.saturating_add(SECONDS_5), Timer::Delete));
    }
    if sig.done {
        live.active = false;
    }
}

/// What a timer does when Zeek's packet time reaches `now` (timers run with the time of the
/// packet that moved the clock, not the time they were set for): `None` removes the
/// connection, `Some` gives the next time of a timer that repeats.
fn fire(live: &Live, timer: Timer, now: u64) -> Result<Option<u64>, ()> {
    let [o, r] = &live.tcp.ends;
    match timer {
        Timer::Delete => Err(()),
        Timer::Attempt => {
            if live.active
                && matches!(o.state, State::SynSent | State::SynAckSent)
                && r.state == State::Inactive
            {
                Err(())
            } else {
                Ok(None)
            }
        }
        Timer::Expire => {
            if !live.active {
                return Ok(None);
            }
            if live.conn.last.saturating_add(SECONDS_5) < now {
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
        Timer::Dns => {
            if live.dns_done {
                Ok(None)
            } else if now.saturating_sub(live.conn.last) >= DNS_SESSION - 1_000_000_000 {
                Err(())
            } else {
                Ok(Some(now.saturating_add(DNS_SESSION)))
            }
        }
    }
}

impl Table {
    /// Runs every timer due by `now`.
    fn advance(&mut self, now: u64) {
        while let Some(std::cmp::Reverse(due)) = self.queue.peek().copied() {
            if due.at > now {
                return;
            }
            self.queue.pop();
            let Some(key) = self.keys.get(&due.index).cloned() else {
                continue;
            };
            let Some(live) = self.live.get(&key).filter(|l| l.conn.index == due.index) else {
                continue;
            };
            let tcp_timer = matches!(due.timer, Timer::Expire | Timer::Attempt);
            if tcp_timer && due.generation != live.generation {
                continue;
            }
            match fire(live, due.timer, now) {
                Err(()) => {
                    self.keys.remove(&due.index);
                    if let Some(old) = self.live.remove(&key) {
                        self.done.push(finish(old));
                    }
                }
                Ok(Some(at)) => {
                    self.order += 1;
                    self.queue.push(std::cmp::Reverse(Due {
                        at,
                        order: self.order,
                        ..due
                    }));
                }
                Ok(None) => {}
            }
        }
    }
}

/// Whether `p` begins a new connection on the same endpoints instead of continuing `live`.
fn starts_anew(live: &Live, p: &Packet) -> bool {
    let timeout = if live.conn.proto == Proto::Tcp {
        TCP_TIMEOUT
    } else {
        OTHER_TIMEOUT
    };
    if p.ts.saturating_sub(live.conn.last) >= timeout {
        return true;
    }
    if let Transport::Tcp {
        flags,
        seq,
        bad_header: false,
        ..
    } = p.transport
    {
        return live.tcp.is_reuse(flags, seq);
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
    let hit = match live.conn.proto {
        Proto::Tcp => live.tcp.ends.get_mut(side).is_some_and(|e| e.chk.hit()),
        _ => live.udp_chk.get_mut(side).is_some_and(Scaled::hit),
    };
    if hit {
        live.book.add(side, b'C');
    }
}

/// Counts one packet; returns the side that sent it (after any flip).
fn update(live: &mut Live, mut side: usize, p: &Packet, checksums: bool) -> usize {
    if live.conn.service.is_none() {
        live.conn.service = p.service;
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
            let now = live.tcp.segment(side, s, &mut live.book);
            if now != side {
                swap_roles(&mut live.conn);
                side = now;
            }
            if live.book.touched {
                live.conn.last = p.ts;
            }
            schedule(live, p.ts);
            count(&mut live.conn, side, p);
        }
        Transport::Udp { payload, ulen, .. } => {
            if checksums && p.bad_checksum {
                bad_checksum(live, side);
                return side;
            }
            live.conn.last = p.ts;
            count(&mut live.conn, side, p);
            let announced = ulen.map_or_else(
                || i64::try_from(payload).unwrap_or(i64::MAX),
                |l| i64::from(l) - 8,
            );
            if let Some(n) = live.udp_len.get_mut(side) {
                *n = Some(n.map_or(announced, |v| v.saturating_add(announced)));
            }
            live.book.once(side, b'D');
            dns_flip(live, side, p);
        }
        Transport::Icmp {
            payload, captured, ..
        } => {
            if checksums && p.bad_checksum {
                return side;
            }
            live.conn.last = p.ts;
            // Zeek counts an ICMP packet only when the whole message was captured.
            if captured {
                count(&mut live.conn, side, p);
            }
            if let Some(b) = live.conn.bytes.get_mut(side) {
                *b += payload;
            }
        }
        Transport::Other => {
            live.conn.last = p.ts;
            count(&mut live.conn, side, p);
        }
    }
    side
}

/// Zeek's DNS analyzer (on the DNS ports) flips a connection whose first message, sent by the
/// originator, is a response (unless the responder is a multicast address). Only the addresses
/// move: the counters and the letters already recorded stay with the roles. A message with more
/// than 25 questions (`dns_max_queries`) is a reassembly-style limit (`X`) and ends the analysis.
fn dns_flip(live: &mut Live, side: usize, p: &Packet) {
    if live.dns_done || !DNS_PORTS.contains(&live.conn.resp.1) {
        return;
    }
    let Some((flags, questions)) = p.dns_head else {
        return;
    };
    let opcode = (flags >> 11) & 0xf;
    if live.conn.resp.1 != 137 && !matches!(opcode, 0 | 4 | 5) {
        return;
    }
    if !live.dns_seen {
        live.dns_seen = true;
        if side == 0 && flags & 0x8000 != 0 && !live.conn.resp.0.is_multicast() {
            std::mem::swap(&mut live.conn.orig, &mut live.conn.resp);
            live.book.history.push('^');
        }
    }
    if questions > DNS_MAX_QUERIES {
        live.book.limit();
        live.dns_done = true;
    }
}

fn finish(mut live: Live) -> Conn {
    let c = &mut live.conn;
    c.state = match c.proto {
        Proto::Tcp => {
            let [o, r] = &live.tcp.ends;
            // Observed with Zeek 9.0.2: an application protocol is only reported for a TCP
            // connection whose handshake was seen.
            let [o_seen, r_seen] = live.book.seen;
            if o_seen & 1 << (b'S' - b'A') == 0 || r_seen & 1 << (b'H' - b'A') == 0 {
                c.service = None;
            }
            c.bytes = [o.size(r), r.size(o)];
            tcp_state(o.state, r.state, c.bytes, &live.book.history)
        }
        Proto::Udp => {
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
        Proto::Icmp | Proto::Unknown => "OTH",
    };
    c.history = live.book.history;
    c.missed = live.book.missed;
    live.conn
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
mod tests {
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

    #[test]
    fn scaled_letters() {
        let mut s = Scaled::default();
        let hits: Vec<usize> = (1..=1000).filter(|_| s.hit()).collect();
        assert_eq!(hits.len(), 4);
    }
}
