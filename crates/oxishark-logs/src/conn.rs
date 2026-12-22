//! The connection table behind `conn.log`.
//!
//! The meaning of each column, `conn_state` value and `history` letter follows Zeek's public
//! `conn.log` documentation; where the documentation is silent, the behaviour was matched against
//! the output of Zeek 9.0.2 on the captures in this repository (see `docs/oxilog.md`).
use crate::packet::{Packet, TCP_ACK, TCP_FIN, TCP_RST, TCP_SYN, Transport};
use std::collections::HashMap;
use std::net::IpAddr;

/// Zeek's default inactivity timeouts, in nanoseconds.
const TCP_TIMEOUT: u64 = 300_000_000_000;
const OTHER_TIMEOUT: u64 = 60_000_000_000;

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

/// TCP facts for one direction (one flag per control bit seen).
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Default, Clone, Copy)]
struct Side {
    syn: bool,
    synack: bool,
    fin: bool,
    rst: bool,
    /// Sequence number of the first payload byte (`None` before the first segment).
    base: Option<u32>,
    /// Payload bytes covered so far, measured from `base` by sequence numbers.
    covered: u64,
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

#[derive(Debug, Clone)]
struct Live {
    conn: Conn,
    tcp: [Side; 2],
    /// Which side sent the first RST, if any.
    first_rst: Option<usize>,
    /// History letters already recorded, per side.
    seen: [u32; 2],
    /// The first packet had a UDP length too small for the UDP header.
    bad_udp: bool,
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

/// Connections being tracked, and the ones already finished.
#[derive(Debug, Default)]
pub struct Table {
    live: HashMap<Key, Live>,
    done: Vec<Conn>,
    created: u64,
}

impl Table {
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
        if let Some(live) = self.live.get(&key) {
            if self.starts_anew(live, p) {
                if let Some(old) = self.live.remove(&key) {
                    self.done.push(finish(old));
                }
            }
        }
        let created = &mut self.created;
        let live = self.live.entry(key).or_insert_with(|| {
            *created += 1;
            // A SYN-ACK or an ICMP reply seen first: the receiver opened the connection.
            let flipped = reply
                || matches!(p.transport, Transport::Tcp { flags, .. }
                    if flags & (TCP_SYN | TCP_ACK) == TCP_SYN | TCP_ACK);
            let (orig, resp) = if flipped {
                (receiver, sender)
            } else {
                (sender, receiver)
            };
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
                    history: if flipped && proto == Proto::Tcp {
                        "^".to_string()
                    } else {
                        String::new()
                    },
                    index: *created,
                    uid: String::new(),
                },
                tcp: [Side::default(); 2],
                first_rst: None,
                seen: [0; 2],
                bad_udp: false,
            }
        });
        if live.conn.uid.is_empty() {
            live.conn.uid = crate::log::uid(&live.conn);
        }
        let side = usize::from(sender != live.conn.orig);
        update(live, side, p);
        let c = &live.conn;
        Seen {
            uid: c.uid.clone(),
            orig: c.orig,
            resp: c.resp,
            proto: c.proto,
            from_orig: side == 0,
            pkts: c.pkts[0] + c.pkts[1],
        }
    }

    /// Whether `p` begins a new connection on the same endpoints instead of continuing `live`.
    fn starts_anew(&self, live: &Live, p: &Packet) -> bool {
        let _ = self;
        let timeout = if live.conn.proto == Proto::Tcp {
            TCP_TIMEOUT
        } else {
            OTHER_TIMEOUT
        };
        if p.ts.saturating_sub(live.conn.last) > timeout {
            return true;
        }
        // A fresh SYN after the connection was closed or reset.
        if let Transport::Tcp { flags, .. } = p.transport {
            let closed = live.tcp.iter().any(|s| s.rst) || live.tcp.iter().all(|s| s.fin);
            return closed && flags & (TCP_SYN | TCP_ACK) == TCP_SYN;
        }
        false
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

/// Records history letter `letter` for `side` once (upper case for the originator).
fn mark(live: &mut Live, side: usize, letter: u8) {
    let bit = 1u32 << (letter - b'A');
    let Some(seen) = live.seen.get_mut(side) else {
        return;
    };
    if *seen & bit != 0 {
        return;
    }
    *seen |= bit;
    live.conn.history.push(char::from(if side == 0 {
        letter
    } else {
        letter.to_ascii_lowercase()
    }));
}

fn update(live: &mut Live, side: usize, p: &Packet) {
    // Zeek takes the time of the latest packet (even one that steps back in time), but packets
    // after a TCP connection has been closed or reset no longer extend it.
    let closed = live.tcp.iter().any(|s| s.rst) || live.tcp.iter().all(|s| s.fin);
    let c = &mut live.conn;
    if !closed {
        c.last = p.ts;
    }
    if c.service.is_none() {
        c.service = p.service;
    }
    if let (Some(n), Some(b)) = (c.pkts.get_mut(side), c.ip_bytes.get_mut(side)) {
        *n += 1;
        *b += p.ip_bytes;
    }
    match p.transport {
        Transport::Tcp {
            flags, seq, len, ..
        } => tcp(live, side, flags, seq, len),
        Transport::Udp { payload, bad, .. } => {
            live.bad_udp |= bad && live.conn.pkts == [1, 0];
            if let Some(b) = live.conn.bytes.get_mut(side) {
                *b += payload;
            }
            mark(live, side, b'D');
        }
        Transport::Icmp { payload, .. } => {
            if let Some(b) = live.conn.bytes.get_mut(side) {
                *b += payload;
            }
        }
        Transport::Other => {}
    }
}

fn tcp(live: &mut Live, side: usize, flags: u16, seq: u32, len: u32) {
    let syn = flags & TCP_SYN != 0;
    let ack = flags & TCP_ACK != 0;
    let fin = flags & TCP_FIN != 0;
    let rst = flags & TCP_RST != 0;
    if syn {
        mark(live, side, if ack { b'H' } else { b'S' });
    }
    if len > 0 {
        mark(live, side, b'D');
    }
    if fin {
        mark(live, side, b'F');
    }
    if rst {
        mark(live, side, b'R');
        live.first_rst.get_or_insert(side);
    }
    if ack && !syn && !fin && !rst && len == 0 {
        mark(live, side, b'A');
    }
    let Some(s) = live.tcp.get_mut(side) else {
        return;
    };
    if syn {
        if ack {
            s.synack = true;
        } else {
            s.syn = true;
        }
    }
    s.fin |= fin;
    s.rst |= rst;
    // Payload bytes from sequence numbers: the span from the first payload byte to the furthest
    // payload byte seen (a SYN takes one sequence number before the first byte).
    let base = *s
        .base
        .get_or_insert(if syn { seq.wrapping_add(1) } else { seq });
    if len > 0 {
        let end = u64::from(seq.wrapping_add(len).wrapping_sub(base));
        // An end more than half the sequence space behind the base is an old segment.
        if end < 1 << 31 {
            s.covered = s.covered.max(end);
        }
    }
    if let Some(b) = live.conn.bytes.get_mut(side) {
        *b = s.covered;
    }
}

fn finish(mut live: Live) -> Conn {
    let [o, r] = live.tcp;
    live.conn.state = match live.conn.proto {
        Proto::Tcp => {
            // Observed with Zeek 9.0.2: an application protocol is only reported for a TCP
            // connection whose handshake was seen.
            if !(o.syn && r.synack) {
                live.conn.service = None;
            }
            tcp_state(o, r, live.first_rst)
        }
        Proto::Udp => {
            if live.bad_udp {
                "OTH"
            } else if live.conn.pkts[1] > 0 {
                "SF"
            } else {
                "S0"
            }
        }
        Proto::Icmp | Proto::Unknown => "OTH",
    };
    live.conn
}

/// The `conn_state` value, from the definitions in Zeek's `conn.log` documentation.
fn tcp_state(o: Side, r: Side, first_rst: Option<usize>) -> &'static str {
    match (o.syn, r.synack) {
        (true, false) => {
            if r.rst {
                "REJ"
            } else if o.rst {
                "RSTOS0"
            } else if o.fin {
                "SH"
            } else {
                "S0"
            }
        }
        (false, true) => {
            if r.rst {
                "RSTRH"
            } else if r.fin {
                "SHR"
            } else {
                "OTH"
            }
        }
        (false, false) => "OTH",
        (true, true) => match first_rst {
            Some(0) => "RSTO",
            Some(_) => "RSTR",
            None => match (o.fin, r.fin) {
                (true, true) => "SF",
                (true, false) => "S2",
                (false, true) => "S3",
                (false, false) => "S1",
            },
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A side from letters: `s` SYN, `h` SYN-ACK, `f` FIN, `r` RST.
    fn side(seen: &str) -> Side {
        Side {
            syn: seen.contains('s'),
            synack: seen.contains('h'),
            fin: seen.contains('f'),
            rst: seen.contains('r'),
            ..Side::default()
        }
    }

    #[test]
    fn states_from_the_documented_definitions() {
        let none = Side::default();
        let syn = side("s");
        let synack = side("h");
        assert_eq!(tcp_state(syn, none, None), "S0");
        assert_eq!(tcp_state(syn, side("r"), Some(1)), "REJ");
        assert_eq!(tcp_state(side("sr"), none, Some(0)), "RSTOS0");
        assert_eq!(tcp_state(side("sf"), none, None), "SH");
        assert_eq!(tcp_state(none, side("hr"), Some(1)), "RSTRH");
        assert_eq!(tcp_state(none, side("hf"), None), "SHR");
        assert_eq!(tcp_state(none, none, None), "OTH");
        assert_eq!(tcp_state(syn, synack, None), "S1");
        assert_eq!(tcp_state(side("sf"), side("hf"), None), "SF");
        assert_eq!(tcp_state(side("sf"), synack, None), "S2");
        assert_eq!(tcp_state(syn, side("hf"), None), "S3");
        assert_eq!(tcp_state(syn, synack, Some(0)), "RSTO");
        assert_eq!(tcp_state(syn, synack, Some(1)), "RSTR");
    }
}
