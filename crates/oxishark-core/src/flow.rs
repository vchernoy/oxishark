//! TCP conversations: stream numbering, relative sequence numbers and sequence analysis.
//!
//! The dissector in [`mod@crate::dissect`] is stateless; a [`Flows`] value is the state that goes with
//! it. Feed it every frame in file order: [`Flows::annotate`] looks at what the dissector learned
//! about a TCP segment (a [`TcpSeg`]), updates the conversation it belongs to and returns a [`Note`],
//! here an [`Annotation`], with the fields that only make sense with that history (`tcp.stream`, the
//! relative `tcp.seq`/`tcp.ack`/`tcp.nxtseq`, `tcp.analysis.*`).
//!
//! The behaviour follows tshark 4.2/4.6 and is checked against it by `make oracle`. Notes on the
//! rules, and on what differs, are in `docs/tshark-behaviour.md`.
//!
//! # Memory
//!
//! A conversation costs a few hundred bytes plus the list of segments not yet acknowledged (24
//! bytes each). The table is bounded by [`Limits`]: when it holds too many conversations or
//! unacknowledged segments, the conversations seen longest ago are dropped. That is the one place
//! where the result can differ from tshark, which keeps everything.

// Sequence numbers wrap and are compared as signed differences, time differences are taken in
// signed nanoseconds, and the analysis state is a set of per-direction facts.
#![allow(
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::struct_excessive_bools
)]

use crate::capture::Frame;
use crate::dissect::{Compat, FieldPlan, Fields, dissect_as};
use crate::note::Note;
use crate::protoports::Waits;
use crate::reasm::Role;
use crate::text::Text as _;
use std::collections::{HashMap, VecDeque};
use std::hash::{BuildHasherDefault, Hasher};

/// Analysis flag bits, one per `tcp.analysis.*` finding.
pub mod flag {
    /// Retransmission: data already sent, nothing newer in between.
    pub const RETRANSMISSION: u16 = 0x0001;
    /// A segment before this one was not captured.
    pub const LOST_PACKET: u16 = 0x0002;
    /// An ACK for a segment that was not captured.
    pub const ACK_LOST_PACKET: u16 = 0x0004;
    /// Keep-alive probe.
    pub const KEEP_ALIVE: u16 = 0x0008;
    /// Duplicate ACK.
    pub const DUPLICATE_ACK: u16 = 0x0010;
    /// The receive window is zero.
    pub const ZERO_WINDOW: u16 = 0x0020;
    /// One byte sent into a zero window.
    pub const ZERO_WINDOW_PROBE: u16 = 0x0040;
    /// The ACK of a zero-window probe.
    pub const ZERO_WINDOW_PROBE_ACK: u16 = 0x0080;
    /// The ACK of a keep-alive.
    pub const KEEP_ALIVE_ACK: u16 = 0x0100;
    /// A segment that arrived after one with a higher sequence number.
    pub const OUT_OF_ORDER: u16 = 0x0200;
    /// Retransmission right after two duplicate ACKs.
    pub const FAST_RETRANSMISSION: u16 = 0x0400;
    /// The receive window changed with nothing else new.
    pub const WINDOW_UPDATE: u16 = 0x0800;
    /// Data up to the edge of the advertised window.
    pub const WINDOW_FULL: u16 = 0x1000;
    /// A new connection on the ports of a closed one.
    pub const REUSED_PORTS: u16 = 0x2000;
    /// Retransmission of data that was already acknowledged.
    pub const SPURIOUS_RETRANSMISSION: u16 = 0x4000;
}

const SYN: u16 = 0x002;
const ACK: u16 = 0x010;
const FIN: u16 = 0x001;
const RST: u16 = 0x004;
const PSH: u16 = 0x008;

/// The most unacknowledged segments remembered per direction (the bound tshark shows).
const MAX_UNACKED: usize = 10_000;

/// Sequence numbers wrap: comparisons are modulo 2^32.
fn lt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}
fn gt(a: u32, b: u32) -> bool {
    lt(b, a)
}
fn le(a: u32, b: u32) -> bool {
    !gt(a, b)
}
fn ge(a: u32, b: u32) -> bool {
    !lt(a, b)
}

/// Preferences that change what the sequence analysis does (tshark's `tcp.*` preferences).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Prefs {
    /// `tcp.analyze_sequence_numbers`: run the sequence analysis and emit `tcp.analysis.*`.
    pub analyze: bool,
    /// `tcp.relative_sequence_numbers`: show sequence numbers relative to the first seen
    /// (only in effect together with `analyze`).
    pub relative: bool,
    /// `tcp.desegment_tcp_streams`: reassemble HTTP messages that span TCP segments.
    pub desegment: bool,
}

impl Default for Prefs {
    /// tshark's defaults.
    fn default() -> Self {
        Self {
            analyze: true,
            relative: true,
            desegment: true,
        }
    }
}

/// Bounds on the memory the conversation table may use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// The most conversations kept at once.
    pub max_flows: usize,
    /// The most unacknowledged segments kept over all conversations.
    pub max_segments: usize,
    /// The most bytes the reassembly holds over all conversations (what a message in the making
    /// keeps: header bytes, segment list, fields).
    pub max_reasm_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_flows: 100_000,
            max_segments: 2_000_000,
            max_reasm_bytes: 64 << 20,
        }
    }
}

/// Analysis state that a bounded memory dropped, by kind. Each number counts dropped items, not the
/// output rows that changed; a conversation that sends nothing more after it was dropped changes
/// nothing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LostState {
    /// TCP conversations (`flow_evictions`).
    pub tcp_conversations: u64,
    /// Echo requests waiting for a reply (`icmp.resp_to`, `icmp.resptime`).
    pub pending_pings: u64,
    /// DNS queries waiting for an answer (`dns.response_to`, `dns.time`).
    pub pending_dns: u64,
    /// UDP conversations (`udp.stream` numbers).
    pub udp_conversations: u64,
    /// Unfinished IPv4 and IPv6 datagrams (fragment reassembly).
    pub ip_datagrams: u64,
}

impl LostState {
    /// Whether nothing was dropped.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// Adds the counts of another table (for a table that is started again).
    pub fn add(&mut self, other: &Self) {
        self.tcp_conversations += other.tcp_conversations;
        self.pending_pings += other.pending_pings;
        self.pending_dns += other.pending_dns;
        self.udp_conversations += other.udp_conversations;
        self.ip_datagrams += other.ip_datagrams;
    }
}

/// An IPv4 or IPv6 address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Addr {
    len: u8,
    b: [u8; 16],
}

impl Addr {
    /// An IPv4 multicast or limited broadcast address, or an IPv6 multicast one.
    fn is_group(&self) -> bool {
        match self.len {
            4 => self.b[0] >> 4 == 0xe || self.b[..4] == [0xff; 4],
            16 => self.b[0] == 0xff,
            _ => false,
        }
    }

    /// An address from its 4 or 16 bytes (a 6-byte one is an Ethernet address); anything else gives
    /// `None`.
    #[must_use]
    pub fn new(bytes: &[u8]) -> Option<Self> {
        if !matches!(bytes.len(), 4 | 6 | 16) {
            return None;
        }
        let mut b = [0u8; 16];
        b.get_mut(..bytes.len())?.copy_from_slice(bytes);
        Some(Self {
            len: bytes.len() as u8,
            b,
        })
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        self.b.get(..usize::from(self.len)).unwrap_or_default()
    }

    /// The address in the text form tshark prints (dotted quad, or RFC 5952 for IPv6).
    #[must_use]
    pub fn text(&self) -> String {
        let b = self.bytes();
        if self.len == 4 {
            b.iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(".")
        } else if self.len == 6 {
            b.iter()
                .map(|x| format!("{x:02x}"))
                .collect::<Vec<_>>()
                .join(":")
        } else {
            crate::dissect::ipv6_addr(b)
        }
    }

    /// Whether this is an IPv4 address.
    #[must_use]
    pub fn is_v4(&self) -> bool {
        self.len == 4
    }

    /// Whether this is an Ethernet (MAC) address.
    #[must_use]
    pub fn is_mac(&self) -> bool {
        self.len == 6
    }
}

impl crate::Fields {
    /// Network-order bytes of the innermost complete IP address pair.
    /// An ICMP quote can contain another IP header, so callers summarizing
    /// a whole frame still need to check for repeated fields.
    #[must_use]
    pub fn ip_addresses(&self) -> Option<(&[u8], &[u8])> {
        let (src, dst) = self.3.as_ref()?;
        Some((
            src.b.get(..usize::from(src.len))?,
            dst.b.get(..usize::from(dst.len))?,
        ))
    }
}

impl crate::Fields {
    /// The two ends of the conversation a DNS message of the frame travels in.
    fn dns_ends(&self) -> Option<crate::dns_match::Conv> {
        if let Some(h) = self.5.udp_hdr {
            return Some(((h.src, h.dst), false));
        }
        let seg = self.segment()?;
        Some((((seg.src, seg.sport), (seg.dst, seg.dport)), true))
    }
}

/// What the dissector learned about one TCP segment: the input of [`Flows::annotate`].
#[derive(Debug, Clone, Default)]
pub struct TcpSeg {
    pub(crate) src: Addr,
    pub(crate) dst: Addr,
    pub(crate) sport: u16,
    pub(crate) dport: u16,
    pub(crate) seq: u32,
    pub(crate) ack: u32,
    /// The 12 flag bits.
    pub(crate) flags: u16,
    /// The advertised window, as sent.
    pub(crate) window: u16,
    /// Payload length, when tshark can work it out (whole IP datagram, not an error quote).
    pub(crate) seglen: Option<u32>,
    /// The header length field is below 20: the dissection stops after `tcp.seq`.
    pub(crate) bogus_header: bool,
    /// The options were read without an exception (the analysis is shown only then).
    pub(crate) options_ok: bool,
    /// The window scale shift of an option seen in this segment (already capped at 14).
    pub(crate) wscale: Option<u8>,
    /// SACK blocks of this segment (left, right edge); at most four.
    pub(crate) sack: Vec<(u32, u32)>,
    /// Where in the frame's field list the flow fields go (right after the TCP ones).
    pub(crate) at: usize,
    /// The same position in the chain of protocols.
    pub(crate) chain_at: usize,
    /// An option threw after the point where the analysis is shown: no payload dissection.
    pub(crate) late_throw: bool,
    /// The sequence number was already shown (a header quoted in an IPv4 error).
    pub(crate) seq_shown: bool,
    /// The release of tshark being imitated.
    pub(crate) compat: Compat,
    /// The window field was captured (it is what the sequence analysis needs).
    pub(crate) has_window: bool,
    /// The 20 bytes in front of the options were read (the times are shown only then).
    pub(crate) timed: bool,
    /// The segment is the copy quoted inside an ICMP error.
    pub(crate) in_error: bool,
    /// A SACK option was reached while reading the options.
    pub(crate) sack_option: bool,
    /// The payload was handed to the application protocols (no RST, options sane).
    pub(crate) app: bool,
    /// The payload looks like HTTP to tshark (a port it owns, or its heuristic).
    pub(crate) http_candidate: bool,
    /// The payload went to TLS (`Some(true)` on a port TLS owns, `Some(false)` by its heuristic).
    pub(crate) tls: Option<bool>,
    /// The protocol TLS names for its application data by the port (see `tls::port_app`).
    pub(crate) tls_app: u16,
    /// The payload was shown as plain `data`: TLS takes it if the conversation is TLS's.
    pub(crate) tls_data: bool,
    /// Port 9955 and a payload that `AllJoyn` takes (see `http::alljoyn_takes`).
    pub(crate) alljoyn: bool,
    /// The port is one DNS owns over TCP (53, 5353), so the payload is read as length-prefixed
    /// messages; `mdns` for 5353.
    pub(crate) dns: bool,
    pub(crate) mdns: bool,
    /// Port 5094 is reached before any port that decides the segment (see `http::hart_reached`),
    /// so the HART-IP dissector looks at the payload first.
    pub(crate) hart: crate::http::Hart,
    /// Whether the port's protocol leaves segments to the reassembly.
    pub(crate) waits: crate::protoports::Waits,
    /// The HTTP in the payload handed the conversation to another protocol (HTTP/2 or an
    /// upgrade the HTTP dissector does not follow).
    pub(crate) http_switch: bool,
    /// The requests and responses the plain dissection read in the payload.
    pub(crate) http_read: crate::http::Read,
    /// The capture ends before the end of the payload (snaplen).
    pub(crate) cut: bool,
    /// Where the payload lies: while dissecting its address, afterwards its offset in the frame.
    pub(crate) payload_at: usize,
    pub(crate) payload_len: usize,
    /// The captured bytes after the header, RST or not (what `-z follow,tcp` reads), located like
    /// `payload_at`; `follow` is set once the options were read without an exception.
    pub(crate) data_at: usize,
    pub(crate) data_len: usize,
    pub(crate) follow: bool,
    /// The segment starts an IPv4 datagram with more fragments to come, and the whole fragment was
    /// captured (what tshark's reassembly needs).
    pub(crate) first_fragment: bool,
}

impl TcpSeg {
    /// A segment whose header was read as far as the window; the rest is filled in as the
    /// dissector goes on.
    pub(crate) fn new(
        src: Addr,
        dst: Addr,
        (sport, dport): (u16, u16),
        (seq, ack): (u32, u32),
        flags: u16,
        window: Option<u16>,
        seq_shown: bool,
    ) -> Self {
        Self {
            src,
            dst,
            sport,
            dport,
            seq,
            ack,
            flags,
            window: window.unwrap_or(0),
            seq_shown,
            ..Self::default()
        }
    }
}

/// A time as nanoseconds since the epoch.
type Ns = i64;

/// A segment sent but not yet acknowledged.
#[derive(Debug, Clone, Copy)]
struct Unacked {
    frame: u32,
    seq: u32,
    next_seq: u32,
    ts: Ns,
    /// The segment was sent again (an ACK for it is ambiguous).
    resent: bool,
}

/// What a direction of a DNS over TCP conversation carries over from one segment to the next.
#[derive(Debug, Default, Clone)]
struct DnsTcp {
    /// Without reassembly: how far the last message that did not end in its segment reaches from
    /// `start_seq`, the start of that segment (see `Dir::relative`).
    need: u32,
    start_seq: u32,
    /// With reassembly: the messages that wait for bytes.
    held: crate::reasm::DnsHeld,
}

impl DnsTcp {
    /// How many of the `len` bytes from `seq` on belong to the message that ran past an earlier
    /// segment: none when its end is past the highest number, all when the end of the segment is
    /// (observed: a capture that starts in the middle, and data from before the first byte seen).
    fn inside(&self, seq: u32, len: usize) -> usize {
        let end = self.start_seq.wrapping_add(self.need);
        let inside = self.start_seq < seq && seq < end;
        let ends = u32::try_from(len).is_ok_and(|len| seq.checked_add(len).is_some());
        match (inside, ends) {
            (true, true) => (end - seq) as usize,
            (true, false) => len,
            (false, _) => 0,
        }
    }

    /// Reads a segment without reassembly and returns how much of it is the rest of the message
    /// that ran past an earlier one.
    fn read_alone(&mut self, seq: u32, mdns: bool, payload: &[u8], f: &mut Fields) -> usize {
        let size = payload.len();
        let skip = self.inside(seq, size);
        if let Some((_, end)) = crate::dns::dissect_tcp(payload, skip, size, mdns, f) {
            self.start_seq = seq;
            self.need = u32::try_from(end).unwrap_or(0);
        }
        skip
    }
}

/// One direction of a conversation.
#[derive(Debug, Clone)]
struct Dir {
    base_seq: u32,
    /// Window scale shift; -1 unknown, -2 not in use.
    scale: i16,
    /// Last window seen (as sent), `u32::MAX` before the first.
    window: u32,
    flight_ok: bool,
    awaiting_first_ack: bool,
    prev_flags: u16,
    /// FIN seen from this side (for the completeness bits only the conversation matters).
    // Sequence analysis state.
    next_seq: u32,
    next_seq_frame: u32,
    next_seq_ts: Ns,
    ackable_edge: u32,
    last_ack: u32,
    last_ts: Ns,
    dup_run_frame: u32,
    dup_count: u32,
    last_len: u8,
    /// Newest first, as the analysis walks it.
    unacked: VecDeque<Unacked>,
    sack: Vec<(u32, u32)>,
    since_push: u32,
    /// The HTTP message being reassembled in this direction.
    reasm: Option<Box<crate::reasm::Pending>>,
    /// The last message the reassembly put together from several segments (see `Dir::relative`).
    reasm_done: Option<crate::reasm::Built>,
    marks: Marks,
    /// The end of the data handed to a dissector so far (see `Dir::sent`).
    top: u32,
    ssh: crate::protoports::Ssh,
    /// DNS over TCP in this direction (see [`DnsTcp`]).
    dns: Option<Box<DnsTcp>>,
    /// The TLS records that continue in later segments (with reassembly).
    tls: Option<Box<crate::tls_reasm::Held>>,
    /// What HART-IP is reading in this direction (see `hart::feed`).
    hart: Option<Box<crate::hart::State>>,
}

/// Facts about one direction, a bit each (`Dir` is kept small).
#[derive(Debug, Clone, Copy, Default)]
struct Marks(u8);

impl Marks {
    /// Reassembly on: `AllJoyn` took a segment of this direction (port 9955), and keeps it.
    const ALLJOYN: u8 = 1;
    /// Reassembly on: the last segment with data is part of a message of several segments.
    const JOINED: u8 = 1 << 1;
    /// `Dir::top` is set.
    const SENT: u8 = 1 << 2;
    /// `Dir::base_seq` is set.
    const BASE: u8 = 1 << 3;
    /// The last segment with data had the PSH flag.
    const PUSHED: u8 = 1 << 4;
    /// The message in the making has segments that were lost, repeated or out of order.
    const MESSY: u8 = 1 << 5;
    /// There was such a message.
    const WAS_MESSY: u8 = 1 << 7;
    /// Its conversation may have been in the table before (see [`Limits`]).
    const RESUMED: u8 = 1 << 6;

    fn has(self, mark: u8) -> bool {
        self.0 & mark != 0
    }

    fn set(&mut self, mark: u8, on: bool) {
        if on {
            self.0 |= mark;
        } else {
            self.0 &= !mark;
        }
    }
}

impl Dir {
    fn new(compat: Compat) -> Self {
        Self {
            base_seq: 0,
            scale: -1,
            window: u32::MAX,
            // 4.2 starts out trusting the bytes-in-flight figure, 4.6 waits for an ACK.
            flight_ok: compat.is_40_or_42() || compat == Compat::V44,
            awaiting_first_ack: false,
            prev_flags: 0,
            next_seq: 0,
            next_seq_frame: 0,
            next_seq_ts: 0,
            ackable_edge: 0,
            last_ack: 0,
            last_ts: 0,
            dup_run_frame: 0,
            dup_count: 0,
            last_len: 0,
            unacked: VecDeque::new(),
            sack: Vec::new(),
            since_push: 0,
            reasm: None,
            reasm_done: None,
            marks: Marks::default(),
            top: 0,
            ssh: crate::protoports::Ssh::default(),
            dns: None,
            tls: None,
            hart: None,
        }
    }

    /// The sequence number tshark shows. The reassembly orders the segments by it, so what was sent
    /// before the first byte seen (a capture that starts in the middle) counts as far behind
    /// (observed). Without relative numbers that is the number in the packet.
    fn relative(&self, seq: u32, prefs: Prefs) -> u32 {
        if prefs.analyze && prefs.relative {
            seq.wrapping_sub(self.base_seq)
        } else {
            seq
        }
    }

    /// Whether data right in front of `seq` or past it was handed to a dissector before (observed:
    /// a segment sent again that starts exactly where the data ended counts as seen).
    fn known(&self, seq: u32) -> bool {
        self.marks.has(Marks::SENT) && le(seq, self.top)
    }

    /// Notes that data up to `end` was handed to a dissector.
    fn sent(&mut self, end: u32) {
        if !self.marks.has(Marks::SENT) || gt(end, self.top) {
            self.marks.set(Marks::SENT, true);
            self.top = end;
        }
    }
}

const COMPLETE_SYN: u8 = 0x01;
const COMPLETE_SYNACK: u8 = 0x02;
const COMPLETE_ACK: u8 = 0x04;
const COMPLETE_DATA: u8 = 0x08;
const COMPLETE_FIN: u8 = 0x10;
const COMPLETE_RST: u8 = 0x20;

/// One TCP conversation: both directions, in the order of the first segment seen.
#[derive(Debug, Clone)]
struct Conv {
    stream: u32,
    dirs: [Dir; 2],
    completeness: u8,
    /// What HTTP remembers, once a segment gave it something.
    web: Option<Box<Web>>,
    /// The request the next response shows the URI of (#64): the last one that no final response
    /// has answered yet, once there was one.
    asked: Option<Box<Asked>>,
    /// What TLS has learned from the records so far, once it has seen one.
    tls: Option<Box<crate::tls::State>>,
    /// tshark's heuristic took the conversation for HTTP: every segment of it goes to HTTP.
    http_bound: bool,
    /// The HTTP dissector handed the conversation to HTTP/2 or an upgraded protocol: no more
    /// HTTP fields in it.
    http_upgraded: bool,
    /// The last SYN offered accurate ECN: it had the flags AE, CWR and ECE.
    offers_ce: bool,
    /// The last SYN-ACK took the offer, so these flags are a counter from there on.
    counts_ce: bool,
    /// The capture cut a segment with data.
    cut: bool,
    handshake_rtt: Ns,
    last_syn_ts: Ns,
    /// The times of the first segment and of the last one, whichever direction.
    first_ts: Ns,
    last_ts: Ns,
    /// [`Conv::reasm_size`] after the last segment.
    held: usize,
    /// The frame that last touched the conversation (for eviction).
    last_frame: u32,
}

/// The HTTP fields of a segment of a conversation that the heuristic bound to HTTP, and the
/// messages behind them (#64).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Bound {
    http: Vec<(&'static str, String)>,
    events: Vec<crate::http::Msg>,
}

/// See [`Annotation::uris`]: few frames have any, so the others only pay for one pointer.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Uris(Vec<(usize, Target)>);

/// The URI of the request a response is going to show, and the one with the host in front of it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Target {
    uri: String,
    full: Option<String>,
}
type Asked = Option<Target>;

impl Target {
    /// The fields of the response.
    fn fields(self) -> impl Iterator<Item = (&'static str, String)> {
        let full = self.full.map(|text| ("http.request.full_uri", text));
        std::iter::once(("http.request.uri", self.uri)).chain(full)
    }

    fn size(&self) -> usize {
        self.uri.capacity() + self.full.as_ref().map_or(0, String::capacity)
    }
}

/// What HTTP remembers of a conversation.
#[derive(Debug, Clone, Default)]
struct Web {
    /// The requests and how the next responses are read.
    heads: crate::reasm::Heads,
    /// Messages left waiting behind the one in the making, by direction.
    stash: [Vec<crate::reasm::Pending>; 2],
    /// A CONNECT request was granted: what the segments carry since.
    tunnel: Option<Tunnel>,
    /// The finished message the segment just read starts in.
    late: crate::reasm::Late,
}

/// The most CONNECT tunnels inside one another that are followed (see
/// [`Conv::tunnelled`]). tshark 4.6.4 goes on up to its limit of 500 layers.
const MAX_NESTED: usize = 16;

/// The inside of a CONNECT tunnel (#304). Observed: tshark dissects its segments as those
/// of a conversation of its own, between the port the first of them comes from and the host and
/// port the URI of the request names.
#[derive(Debug, Clone)]
struct Tunnel {
    /// The host and the port in the URI, `None` when nobody dissects the segments.
    to: Option<crate::http::Authority>,
    /// The port and the direction of the first segment with data.
    first: Option<(u16, usize)>,
    conv: Box<Conv>,
}

/// The two ends of a conversation, smaller end first: both directions share one key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Key {
    a: (Addr, u16),
    b: (Addr, u16),
    udp: bool,
}

impl Key {
    /// The key and which side (0 or 1) the source is.
    fn of(s: &TcpSeg) -> (Self, usize) {
        Self::endpoints((s.src, s.sport), (s.dst, s.dport), false)
    }

    fn endpoints(from: (Addr, u16), to: (Addr, u16), udp: bool) -> (Self, usize) {
        if from <= to {
            (
                Self {
                    a: from,
                    b: to,
                    udp,
                },
                0,
            )
        } else {
            (
                Self {
                    a: to,
                    b: from,
                    udp,
                },
                1,
            )
        }
    }
}

/// A fast, non-cryptographic hasher (FxHash): the keys are packet fields, and the table is bounded.
#[derive(Default, Clone, Copy)]
struct Fx(u64);

impl Hasher for Fx {
    fn finish(&self) -> u64 {
        // The multiply leaves the low bits weak: fold the high ones down.
        let h = self.0;
        (h ^ (h >> 32)).wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ (h >> 29)
    }
    fn write(&mut self, bytes: &[u8]) {
        let mut chunks = bytes.chunks_exact(8);
        for c in &mut chunks {
            let mut w = [0u8; 8];
            w.copy_from_slice(c);
            self.0 =
                (self.0.rotate_left(5) ^ u64::from_le_bytes(w)).wrapping_mul(0x517c_c1b7_2722_0a95);
        }
        for &b in chunks.remainder() {
            self.0 = (self.0.rotate_left(5) ^ u64::from(b)).wrapping_mul(0x517c_c1b7_2722_0a95);
        }
    }
}

/// What the sequence analysis found for one segment.
#[derive(Debug, Clone, Copy, Default)]
struct Ta {
    flags: u16,
    dupack_num: u32,
    dupack_frame: u32,
    frame_acked: u32,
    rtt: Ns,
    rto: Ns,
    rto_frame: u32,
    bytes_in_flight: u32,
    push_bytes_sent: u32,
    /// 4.6: the ACK covers only part of a segment.
    partial: bool,
    /// 4.6: the ACK is for a retransmitted segment.
    ambiguous: bool,
}

/// Marks of a segment, which only the packet list reads, together with the shift that turns the
/// window field into the window (0 when it is sent as it is or not known, at most 14).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct SegmentMarks(u16);

impl SegmentMarks {
    /// Bytes of its direction wait for later segments.
    const WAITS: u16 = 1 << 4;
    /// See [`Marks::MESSY`].
    const MESSY: u16 = 1 << 5;
    /// Reassembly is off: what a message lacks is in the segments that follow.
    const OPEN: u16 = 1 << 6;
    /// What is known of the conversation may not be all, or the preferences are unusual ones.
    const UNSURE: u16 = 1 << 7;
    /// See [`Conv::counts_ce`].
    const COUNTS_CE: u16 = 1 << 8;
    /// The conversation is one of TLS.
    const TLS: u16 = 1 << 9;
    /// The payload shown as `data` is TLS's.
    const TLS_DATA: u16 = 1 << 10;
    /// See [`Marks::WAS_MESSY`], here of either direction.
    const WAS_MESSY: u16 = 1 << 11;

    fn scaled(&mut self, shift: i16) {
        self.0 |= u16::try_from(shift).unwrap_or(0).min(15);
    }

    fn shift(self) -> u8 {
        (self.0 & 15) as u8
    }

    fn mark(&mut self, mark: u16, on: bool) {
        self.0 |= if on { mark } else { 0 };
    }

    fn has(self, mark: u16) -> bool {
        self.0 & mark != 0
    }
}

/// The fields a conversation adds to a TCP frame. Small and `Copy`, so a viewer can keep one per
/// frame and apply it whenever the frame is dissected again.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Annotation {
    analyze: bool,
    marks: SegmentMarks,
    show_seq: bool,
    stream: u32,
    seq: u32,
    ack: u32,
    /// Also says that `tcp.nxtseq` is shown.
    show_ack: bool,
    show_analysis: bool,
    /// The analysis marked the segment as one whose payload is not dissected (a retransmission,
    /// out-of-order or keep-alive): the application protocol fields are dropped.
    drop_payload: bool,
    /// The protocols above TCP are not in the chain: `drop_payload`, or a window probe that waits
    /// for the rest of a message.
    drop_chain: bool,
    /// What the reassembly may do with the segment.
    role: Role,
    /// Its data counts as handed to a dissector whatever the role: it belongs to a message that
    /// was in the making, or starts behind all data handed over before (not said of a keep-alive).
    joined: bool,
    /// What earlier segments change in the chain.
    loose: Loose,
    ta: TaOut,
    initial_rtt: Ns,
    /// The time since the first segment of the conversation and since the one before.
    since_first: Ns,
    since_last: Ns,
    /// The segment took part in an HTTP message that spans segments: the HTTP fields of its own
    /// bytes are replaced by the ones of the messages that end in it.
    strip_http: bool,
    reasm: Option<Box<ReasmNote>>,
    /// The conversation was taken for HTTP by an earlier segment (no reassembly): the HTTP fields
    /// of a segment that does not look like HTTP by itself.
    bound: Option<Box<Bound>>,
    /// The URIs of requests that responses of the plain dissection show (#64), keyed by HTTP
    /// message ordinal. A different field plan can replay the same messages with fewer fields.
    uris: Option<Box<Uris>>,
    /// The TLS fields of the segment, read with the conversation's state.
    tls: Option<Box<crate::tls::Packed>>,
}

/// What the reassembly adds to the frame that ends a message.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct ReasmNote {
    /// `tcp.reassembled.length`, `tcp.segment.count`, `tcp.segment`, `tcp.segments`.
    tcp: Vec<(&'static str, String)>,
    /// The HTTP fields of the finished messages.
    http: Vec<(&'static str, String)>,
    /// The messages behind `http`, for the request matching (#64).
    events: Vec<crate::http::Msg>,
    /// A DNS over TCP segment that takes part in a message of other segments: the DNS fields of
    /// the plain dissection are replaced by these.
    dns: Option<Vec<(&'static str, String)>>,
    /// The messages behind `dns`, for the request and response matching.
    txs: Vec<crate::dns_match::Tx>,
    /// The DNS request and response matching of a TCP frame.
    pairs: Vec<crate::dns_match::Match>,
    /// The segment is flagged by the analysis, yet its fields stay (DNS on tshark 4.6.10, TLS on
    /// tshark 4.6, an HTTP body completed by a spurious retransmission).
    show_flagged: bool,
    /// The segment is inside a CONNECT tunnel: nothing of the plain dissection above TCP stays.
    tunnel: bool,
    /// The protocols of the messages, as the chain shows them. They replace those of the plain
    /// dissection, also when empty: a segment that only waits for the rest shows none above TCP.
    chain: Vec<&'static str>,
    /// The note was made for `pairs` alone: the frame took no part in a reassembly, and the
    /// protocols and fields of the plain dissection stay.
    only_pairs: bool,
    /// `tcp.reassembled_in`: the frame that ends the message of this segment (0: none), from the
    /// first pass of `-2`.
    ends_in: u32,
    /// The finished message the segment starts in, for the same field.
    late: crate::reasm::Late,
}

impl ReasmNote {
    /// The note of a frame that took no part in a reassembly (see `only_pairs`).
    fn aside() -> Box<Self> {
        Box::new(Self {
            only_pairs: true,
            ..Self::default()
        })
    }
}

/// A segment whose layers above TCP depend on earlier ones, although it is in no message that the
/// reassembly put together.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Loose {
    #[default]
    None,
    /// The heuristic took the conversation for HTTP, but no message was read yet: nothing.
    Unread,
    /// Without reassembly: the payload ends in data that starts no message, in a conversation
    /// that had one: one more `http`. `blank`: see `http::Read`.
    Tail { blank: bool },
    /// The byte of a keep-alive probe: `data` whatever the port (#658), unless it belongs to a
    /// message of several segments.
    Probe,
}

/// The part of [`Ta`] that is shown.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct TaOut {
    exists: bool,
    flags: u16,
    dupack_num: u32,
    dupack_frame: u32,
    frame_acked: u32,
    rtt: Ns,
    rto: Ns,
    rto_frame: u32,
    bytes_in_flight: u32,
    push_bytes_sent: u32,
    partial: bool,
    karn: bool,
}

/// `secs.nanos` as tshark prints a time difference.
fn rel_time(ns: Ns) -> String {
    let sign = if ns < 0 { "-" } else { "" };
    let a = ns.unsigned_abs();
    format!("{sign}{}.{:09}", a / 1_000_000_000, a % 1_000_000_000)
}

/// Adds the layer of the data behind the messages of a segment; that the capture ends in it is
/// inside of it.
fn add_tail(chain: &mut Vec<&'static str>) {
    let short = chain.last() == Some(&"_ws.short");
    chain.insert(chain.len() - usize::from(short), "http");
}

/// Appends the pairs the plan of `f` keeps.
fn add_wanted(f: &mut Fields, pairs: &[(&'static str, String)]) {
    for (name, value) in pairs {
        if f.wants(name) || *name == crate::http::MALFORMED {
            f.0.push((name, value.clone()));
        }
    }
}

/// The fields of a conversation's annotation that the frame's plan keeps. A value is only
/// rendered when its field is kept: most runs ask for a few of them (#767).
struct Wanted<'a> {
    plan: &'a Fields,
    out: Vec<(&'static str, String)>,
}

thread_local! {
    /// The list of the frame before, empty, so that each frame needs no new one.
    static SPARE: std::cell::RefCell<Vec<(&'static str, String)>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

impl<'a> Wanted<'a> {
    fn new(plan: &'a Fields) -> Self {
        Self {
            plan,
            out: SPARE.with(|s| std::mem::take(&mut *s.borrow_mut())),
        }
    }

    /// Gives the emptied list back for the next frame.
    fn keep(mut out: Vec<(&'static str, String)>) {
        out.clear();
        let _ = SPARE.try_with(|s| *s.borrow_mut() = out);
    }

    fn add(&mut self, name: &'static str, render: impl FnOnce() -> String) {
        if self.plan.wants(name) {
            self.out.push((name, render()));
        }
    }

    fn into_fields(self) -> Vec<(&'static str, String)> {
        self.out
    }
}

impl Annotation {
    /// Whether the frame shows what it holds of HTTP as it is dissected on its own.
    pub(crate) fn shows_plain(&self) -> bool {
        !self.drop_payload && !self.strip_http
    }

    /// The analysis flags of the segment (`flag::*`), 0 when the analysis is off.
    fn findings(&self) -> u16 {
        if self.analyze { self.ta.flags } else { 0 }
    }

    /// `tcp.stream`.
    #[must_use]
    pub fn stream_number(&self) -> u32 {
        self.stream
    }

    /// `tcp.seq` (relative while that preference is on).
    #[must_use]
    pub fn seq_number(&self) -> u32 {
        self.seq
    }

    /// `tcp.ack`: relative when the ACK flag is set, the raw field otherwise.
    #[must_use]
    pub fn ack_number(&self) -> u32 {
        self.ack
    }

    /// (The segment inside a CONNECT tunnel shows neither: they are those of the one around it.)
    fn window_and_times(&self, seg: &TcpSeg, out: &mut Wanted<'_>) {
        if seg.has_window && !seg.bogus_header {
            let window = u32::from(seg.window) << self.marks.shift();
            out.add("tcp.window_size", || window.text());
        }
        if seg.timed {
            out.add("tcp.time_relative", || rel_time(self.since_first));
            out.add("tcp.time_delta", || rel_time(self.since_last));
        }
    }

    fn replay_uris(&self, f: &mut Fields) {
        if f.wants("http.request.uri") || f.wants("http.request.full_uri") {
            for (ordinal, target) in self.uris.iter().flat_map(|u| &u.0).rev() {
                // Only this dissection knows the field offset. Never guess a position
                // for an unrelated or incomplete message on replay.
                match f.5.http.get(*ordinal) {
                    Some(crate::http::Msg::Response {
                        shown: true, at, ..
                    }) if *at <= f.0.len() => {
                        for field in target.clone().fields() {
                            if f.wants(field.0) {
                                f.0.insert(*at, field);
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    /// Adds the fields to a frame's list, right after its TCP fields.
    pub fn apply(&self, f: &mut Fields) {
        self.replay_uris(f);
        let pairs: &[crate::dns_match::Match] = self.reasm.as_ref().map_or(&[], |r| &r.pairs);
        // A note that only carries the matching fields is not a reassembly.
        let reasm = self.reasm.as_deref().filter(|r| !r.only_pairs);
        let mut out = Wanted::new(f);
        out.add("tcp.stream", || self.stream.text());
        if self.show_seq {
            out.add("tcp.seq", || self.seq.text());
        }
        let seg = f.segment();
        if self.show_ack {
            if let Some((len, flags)) = seg.and_then(|s| s.seglen.zip(Some(s.flags))) {
                let adv = u32::from(flags & (SYN | FIN) != 0);
                let next = self.seq.wrapping_add(len).wrapping_add(adv);
                out.add("tcp.nxtseq", || next.text());
            }
            out.add("tcp.ack", || self.ack.text());
        }
        if let Some(s) = seg.filter(|_| f.wants_on_request()) {
            self.window_and_times(s, &mut out);
        }
        if self.analyze && self.show_analysis && self.ta.exists {
            self.analysis_fields(&mut out);
        }
        // The message the segment starts in, and the one it is a part of (from the first pass).
        if let Some(r) = self.reasm.as_deref() {
            if r.late.frame != 0 && r.late.frame != r.ends_in {
                out.add("tcp.reassembled_in", || r.late.frame.text());
            }
            if r.ends_in != 0 {
                out.add("tcp.reassembled_in", || r.ends_in.text());
            }
        }
        if let Some(r) = reasm {
            for (name, value) in &r.tcp {
                out.add(name, || value.clone());
            }
        }
        let mut out = out.into_fields();
        // Right after the TCP fields: where the dissector said they end.
        let at = f.segment().map_or(f.0.len(), |s| s.at).min(f.0.len());
        let chain_at = f
            .segment()
            .map_or(f.11.len(), |s| s.chain_at)
            .min(f.11.len());
        let tunnel = reasm.is_some_and(|r| r.tunnel);
        if f.has_lines() {
            f.6.scale = self.marks.shift();
            f.6.was_messy = self.marks.has(SegmentMarks::WAS_MESSY);
            f.6.counts_ce = self.marks.has(SegmentMarks::COUNTS_CE);
            f.6.tls = self.marks.has(SegmentMarks::TLS | SegmentMarks::TLS_DATA);
            f.6.waits = self.marks.has(SegmentMarks::WAITS);
            f.6.joined = self.joined || f.2.is_some() && reasm.is_some_and(|r| !r.tcp.is_empty());
            f.6.tunnel = tunnel;
            f.6.unsure = self.marks.has(SegmentMarks::UNSURE);
            f.6.messy = self.marks.has(SegmentMarks::MESSY);
        }
        self.apply_chain(f, chain_at, reasm);
        let show_flagged = reasm.is_some_and(|r| r.show_flagged);
        if self.drop_payload || tunnel {
            f.0.truncate(at);
        } else if reasm.is_some_and(|r| r.dns.is_some()) {
            let mut i = 0;
            f.0.retain(|(name, _)| {
                i += 1;
                i <= at || !name.starts_with("dns.")
            });
        } else if self.strip_http {
            let mut i = 0;
            f.0.retain(|(name, _)| {
                i += 1;
                i <= at || !name.starts_with("http.") && !name.starts_with("(http.")
            });
        }
        f.0.splice(at..at, out.drain(..));
        Wanted::keep(out);
        self.apply_tls(f, at, tunnel, show_flagged);
        if let Some(r) = reasm.filter(|r| !self.drop_payload || r.show_flagged) {
            add_wanted(f, &r.http);
        }
        if !self.drop_payload {
            add_wanted(f, self.bound.as_ref().map_or(&[], |b| &b.http));
        }
        if !self.drop_payload || show_flagged {
            for m in pairs {
                m.apply(f);
            }
            if let Some(dns) = reasm.and_then(|r| r.dns.as_ref()) {
                add_wanted(f, dns);
            }
        }
    }

    /// Puts the TLS fields of the conversation in place of the ones that the segment alone has, which
    /// begin at `at`.
    fn apply_tls(&self, f: &mut Fields, at: usize, tunnel: bool, show_flagged: bool) {
        if self.drop_payload || tunnel || self.tls.is_some() {
            f.forget_tls_malformed();
        }
        if let Some(t) = self
            .tls
            .as_ref()
            .filter(|_| !self.drop_payload || show_flagged)
        {
            let mut i = 0;
            f.0.retain(|(name, _)| {
                i += 1;
                i <= at || !crate::tls::is_field(name)
            });
            crate::tls::add_fields(f, t);
        }
    }

    /// The protocols above TCP, which start at `chain_at`, as the conversation has them.
    fn apply_chain(&self, f: &mut Fields, chain_at: usize, reasm: Option<&ReasmNote>) {
        // The exception of an ICMP error comes behind the segment it quotes, and stays (#1242).
        let error = (f.5.past_end && f.11.len() > chain_at && f.thrown())
            .then(|| f.11.pop())
            .flatten();
        if self.loose == Loose::Unread && !self.drop_chain {
            f.11.truncate(chain_at);
        } else if self.drop_chain || self.strip_http || reasm.is_some() {
            f.11.truncate(chain_at);
            match reasm {
                Some(r) if !self.drop_chain || r.show_flagged => {
                    f.11.extend(r.chain.iter().copied());
                }
                // A flagged segment that completes a message is dissected by no protocol above.
                Some(r) if !r.tcp.is_empty() => f.proto("tcp.segments"),
                _ => {}
            }
            if self.loose == Loose::Probe {
                f.proto("data");
            }
        } else if self.tls.is_some() && f.11.ends_with(&["tls", "_ws.malformed"]) {
            // The exception of the segment alone, where the conversation has none.
            f.11.pop();
        }
        if self.marks.has(SegmentMarks::TLS_DATA) && !self.drop_payload {
            if let Some(last) = f.11.iter_mut().skip(chain_at).rfind(|p| **p == "data") {
                *last = "tls";
            }
        }
        match self.loose {
            Loose::Tail { blank } if !self.drop_chain => {
                f.note_line("(http.rest)", String::new);
                if blank {
                    f.malformed_item();
                }
                add_tail(&mut f.11);
            }
            _ => {}
        }
        if self.marks.has(SegmentMarks::OPEN) && f.segment().is_some_and(|s| s.app) {
            f.unreassembled_from(chain_at);
        }
        f.11.extend(error);
    }

    fn analysis_fields(&self, out: &mut Wanted<'_>) {
        use flag::{
            ACK_LOST_PACKET, DUPLICATE_ACK, FAST_RETRANSMISSION, KEEP_ALIVE, KEEP_ALIVE_ACK,
            LOST_PACKET, OUT_OF_ORDER, RETRANSMISSION, REUSED_PORTS, SPURIOUS_RETRANSMISSION,
            WINDOW_FULL, WINDOW_UPDATE, ZERO_WINDOW, ZERO_WINDOW_PROBE, ZERO_WINDOW_PROBE_ACK,
        };
        let ta = &self.ta;
        let one = || "1".to_string();
        if ta.frame_acked != 0 {
            out.add("tcp.analysis.acks_frame", || ta.frame_acked.text());
            if ta.partial {
                out.add("tcp.analysis.partial_ack", one);
            }
            if ta.karn {
                out.add("tcp.analysis.ambiguous_ack", one);
            }
            if ta.rtt != 0 {
                out.add("tcp.analysis.ack_rtt", || rel_time(ta.rtt));
            }
        }
        if self.initial_rtt != 0 {
            out.add("tcp.analysis.initial_rtt", || rel_time(self.initial_rtt));
        }
        if ta.bytes_in_flight != 0 {
            out.add("tcp.analysis.bytes_in_flight", || ta.bytes_in_flight.text());
            out.add("tcp.analysis.push_bytes_sent", || ta.push_bytes_sent.text());
        }
        if ta.flags == 0 {
            return;
        }
        out.add("tcp.analysis.flags", one);
        if ta.flags & REUSED_PORTS != 0 {
            out.add("tcp.analysis.reused_ports", one);
        }
        if ta.flags & RETRANSMISSION != 0 {
            out.add("tcp.analysis.retransmission", one);
            if ta.rto != 0 {
                out.add("tcp.analysis.rto", || rel_time(ta.rto));
                out.add("tcp.analysis.rto_frame", || ta.rto_frame.text());
            }
        }
        if ta.flags & FAST_RETRANSMISSION != 0 {
            out.add("tcp.analysis.fast_retransmission", one);
            out.add("tcp.analysis.retransmission", one);
        }
        if ta.flags & SPURIOUS_RETRANSMISSION != 0 {
            out.add("tcp.analysis.spurious_retransmission", one);
            out.add("tcp.analysis.retransmission", one);
        }
        if ta.flags & OUT_OF_ORDER != 0 {
            out.add("tcp.analysis.out_of_order", one);
        }
        if ta.flags & LOST_PACKET != 0 {
            out.add("tcp.analysis.lost_segment", one);
        }
        if ta.flags & ACK_LOST_PACKET != 0 {
            out.add("tcp.analysis.ack_lost_segment", one);
        }
        if ta.flags & WINDOW_UPDATE != 0 {
            out.add("tcp.analysis.window_update", one);
        }
        if ta.flags & WINDOW_FULL != 0 {
            out.add("tcp.analysis.window_full", one);
        }
        if ta.flags & KEEP_ALIVE != 0 {
            out.add("tcp.analysis.keep_alive", one);
        }
        if ta.flags & KEEP_ALIVE_ACK != 0 {
            out.add("tcp.analysis.keep_alive_ack", one);
        }
        if ta.dupack_num != 0 {
            if ta.flags & DUPLICATE_ACK != 0 {
                out.add("tcp.analysis.duplicate_ack", one);
            }
            out.add("tcp.analysis.duplicate_ack_num", || ta.dupack_num.text());
            out.add("tcp.analysis.duplicate_ack_frame", || {
                ta.dupack_frame.text()
            });
            out.add("tcp.analysis.duplicate_ack", one);
        }
        if ta.flags & ZERO_WINDOW_PROBE != 0 {
            out.add("tcp.analysis.zero_window_probe", one);
        }
        if ta.flags & ZERO_WINDOW != 0 {
            out.add("tcp.analysis.zero_window", one);
        }
        if ta.flags & ZERO_WINDOW_PROBE_ACK != 0 {
            out.add("tcp.analysis.zero_window_probe_ack", one);
        }
    }
}

/// Whether the value of field `name` can depend on the conversation a segment belongs to: the
/// fields the table adds, and the application protocol fields it can take away (a retransmitted
/// segment is not handed to HTTP or DNS). A run that asks for no such field (and has no display
/// filter, which may use any) can leave the table out.
#[must_use]
pub fn depends_on_flows(name: &str) -> bool {
    matches!(
        name,
        "tcp.stream"
            | "tcp.seq"
            | "tcp.ack"
            | "tcp.nxtseq"
            | "tcp.window_size"
            | "tcp.time_relative"
            | "tcp.time_delta"
            | "udp.stream"
            | "udp.time_relative"
            | "udp.time_delta"
    ) || name.starts_with("tcp.analysis.")
        || name.starts_with("tcp.reassembled")
        || name.starts_with("tcp.segment")
        || name.starts_with("http.")
        || name.starts_with("dns.")
        || matches!(
            name,
            "icmp.resp_to"
                | "icmp.resptime"
                | "icmp.resp_in"
                | "icmp.no_resp"
                | "icmpv6.resp_to"
                | "icmpv6.resptime"
                | "icmpv6.resp_in"
                | "icmpv6.no_resp"
        )
        || crate::tls::is_field(name)
}

/// The conversation table.
#[derive(Debug)]
pub struct Flows {
    prefs: Prefs,
    /// The fields the annotations are asked for.
    plan: FieldPlan,
    limits: Limits,
    // Boxed: a `Conv` is large (two `Dir`s), and growing the table moves every entry, so the
    // peak of a rehash is old table plus new table of whole entries.
    map: HashMap<Key, Box<Conv>, BuildHasherDefault<Fx>>,
    /// Echo requests waiting for their replies.
    echoes: crate::stats::icmp::Pairs,
    /// Second pass of `-2`: the frame of the reply to each echo request, as the first pass found
    /// out (`icmp.resp_in`); `None` outside a two-pass run.
    echo_answers: Option<std::sync::Arc<HashMap<u32, u32>>>,
    /// DNS requests waiting for their responses.
    dns: crate::dns_match::Pairs,
    /// Streams numbered so far (also those since dropped).
    streams: u32,
    /// TLS conversations numbered so far.
    tls_streams: u32,
    /// Unacknowledged segments held over all conversations.
    segments: usize,
    /// Bytes held by the reassembly over all conversations.
    reasm_bytes: usize,
    /// Conversations dropped to stay within [`Limits`].
    evicted: u64,
    /// IPv4 and IPv6 defragmentation, when switched on.
    defrag: Option<Box<crate::ipdefrag::IpDefrag>>,
    /// For IPv4 and for IPv6.
    defrag_on: [bool; 2],
    reassembled_in: std::sync::Arc<HashMap<u32, u32>>,
    /// It was set: this is the second pass of `-2`.
    second_pass: bool,
    /// UDP conversations, for `udp.stream` and the times.
    udp: crate::udpconv::UdpConvs,
    /// Keep a copy of what the HTTP reassembly is fed (for the object export).
    http_tap: bool,
    /// That copy, for the frame annotated last.
    http_last: Option<HttpInput>,
}

/// One segment as the HTTP reassembly sees it (see `reasm::Input`), copied for the HTTP object
/// export when the table is asked to (`Flows::tap_http`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct HttpInput {
    /// How many CONNECT tunnels the segment is inside of: each is a conversation of its own.
    pub(crate) tunnel: u8,
    pub(crate) seq: u32,
    pub(crate) fin: bool,
    pub(crate) payload: Vec<u8>,
    pub(crate) candidate: bool,
    pub(crate) role: Role,
    /// It is left out of the reassembly and read by itself: the capture does not have all of it.
    pub(crate) alone: bool,
}

impl Flows {
    /// An empty table.
    #[must_use]
    pub fn new(prefs: Prefs, limits: Limits) -> Self {
        Self {
            prefs,
            plan: FieldPlan::default(),
            limits,
            echoes: crate::stats::icmp::Pairs::new(limits.max_flows),
            echo_answers: None,
            dns: crate::dns_match::Pairs::new(limits.max_flows),
            map: HashMap::default(),
            streams: 0,
            tls_streams: 0,
            segments: 0,
            reasm_bytes: 0,
            evicted: 0,
            http_tap: false,
            http_last: None,
            defrag: None,
            defrag_on: [false; 2],
            reassembled_in: std::sync::Arc::default(),
            second_pass: false,
            udp: crate::udpconv::UdpConvs::default(),
        }
    }

    /// Makes the table keep a copy of what the HTTP reassembly is fed (for the HTTP object
    /// export, `crate::objects`): see [`Flows::take_http_input`].
    pub(crate) fn tap_http(&mut self) {
        self.http_tap = true;
    }

    /// What the HTTP reassembly was fed by the frame annotated last, if anything.
    pub(crate) fn take_http_input(&mut self) -> Option<HttpInput> {
        self.http_last.take()
    }

    /// The fields the annotations will be asked for: the others need not be rendered. Everything by
    /// default. It must keep all that any plan an annotation is applied under keeps.
    pub fn set_plan(&mut self, plan: FieldPlan) {
        self.plan = plan;
    }

    /// Switches IP defragmentation (`ip.defragment` and `ipv6.defragment`) on or off; off by default.
    pub fn set_ip_defrag(&mut self, on: bool) {
        self.defrag_on[0] = on;
        self.set_ipv6_defrag(on);
    }

    /// Switches IPv6 defragmentation (`ipv6.defragment`) on or off, whatever IPv4's is.
    pub fn set_ipv6_defrag(&mut self, on: bool) {
        self.defrag_on[1] = on;
        if self.defrag_on == [false; 2] {
            self.defrag = None;
        } else if self.defrag.is_none() {
            self.defrag = Some(Box::default());
        }
    }

    /// What the IP defragmentation adds to a frame, without the TCP conversation table.
    pub fn defrag(&mut self, fr: &Frame<'_>, f: &Fields) -> Option<Note> {
        // A fragment of the frame itself comes first: it replaces everything above IP, the quote too.
        let quoted = || {
            (f.5.quoted_fragment.is_some() && self.defrag_on[0])
                .then(|| Note::fragment(crate::ipdefrag::Note::quoted(), None, None))
        };
        if matches!(f.5.defrag, [None, None]) {
            return quoted();
        }
        let Some(h) = crate::ipdefrag::outermost(f, self.defrag_on) else {
            return quoted();
        };
        let table = self.defrag.as_mut()?;
        let number = u32::try_from(fr.number).unwrap_or(u32::MAX);
        let mut note = table.observe(number, fr.data, &h, f, f.compat(), self.defrag_on);
        if let Some(done) = self.reassembled_in.get(&number) {
            note.set_reassembled_in(*done);
        }
        let udp = note
            .udp
            .filter(|_| note.is_done())
            .map(|h| self.udp.observe(&h, Self::nanos(fr)));
        let echo = note.echo.filter(|_| note.is_done()).and_then(|e| {
            let reply = self.echoes.observe(fr, &e, f.compat().is_46());
            reply.or_else(|| self.answer_of(&e, number, f))
        });
        Some(Note::fragment(note, udp, echo))
    }

    /// Second pass of `-2`: for the frame numbers of echo requests, the frame of the reply
    /// (`icmp.resp_in`), as the first pass found out.
    pub fn set_echo_answers(&mut self, frames: std::sync::Arc<HashMap<u32, u32>>) {
        self.echo_answers = Some(frames);
    }

    /// What the first pass knew about the echo request `echo` in frame `number`.
    fn answer_of(
        &self,
        echo: &crate::stats::icmp::Echo,
        number: u32,
        f: &Fields,
    ) -> Option<crate::stats::icmp::Reply> {
        let answers = self.echo_answers.as_ref()?;
        let v6 = echo.request_of()?;
        let reply = answers.get(&number).copied();
        // A request to a multicast address (IPv4 224.0.0.0/4, IPv6 ff00::/8) or to the limited
        // broadcast address never shows no_resp (observed on 4.0.17 to 4.6.10); a reply still shows.
        if reply.is_none() && f.3.is_some_and(|(_, dst)| dst.is_group()) {
            return None;
        }
        Some(crate::stats::icmp::Reply::request_side(v6, reply))
    }

    /// Second pass: for the frame numbers of fragments, the frame that completes their datagram
    /// (`ip.reassembled_in`), as the first pass found out.
    pub fn set_reassembled_in(&mut self, frames: std::sync::Arc<HashMap<u32, u32>>) {
        self.reassembled_in = frames;
        self.second_pass = true;
    }

    /// First pass of a two-pass run: the read filter's verdict on the capture record `record`, for
    /// the IP defragmentation. To be called for every record, after [`Flows::defrag`].
    pub fn defrag_verdict(&mut self, record: u64, accepted: bool) {
        if let Some(table) = &mut self.defrag {
            table.verdict(record, accepted);
        }
    }

    /// After the first pass: the rejected records that complete a datagram which an accepted frame
    /// shows in the second pass.
    pub fn datagrams_shown_later(&self) -> impl Iterator<Item = u64> {
        self.defrag.iter().flat_map(|table| table.shown_later())
    }

    /// Second pass: feeds the IP defragmentation a frame that the read filter rejects. `fr` has the
    /// number of the next accepted frame; `shown`: that one shows the datagram completed here.
    pub fn defrag_rejected(&mut self, fr: &Frame<'_>, f: &Fields, shown: bool) {
        if let (Some(table), Some(h)) = (
            self.defrag.as_mut(),
            crate::ipdefrag::outermost(f, self.defrag_on),
        ) {
            let number = u32::try_from(fr.number).unwrap_or(u32::MAX);
            table.reject(number, fr.data, &h, shown);
        }
    }

    fn nanos(fr: &Frame<'_>) -> i64 {
        i64::try_from(fr.ts_sec)
            .unwrap_or(i64::MAX / 2_000_000_000)
            .saturating_mul(1_000_000_000)
            .saturating_add(i64::from(fr.ts_nsec))
    }

    /// The preferences the table runs with.
    #[must_use]
    pub fn prefs(&self) -> Prefs {
        self.prefs
    }

    /// Conversations held now.
    #[must_use]
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// True when no conversation is held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Unacknowledged segments held now, over all conversations.
    #[must_use]
    pub fn segments(&self) -> usize {
        self.segments
    }

    /// Bytes held now for messages that are not complete yet, over all conversations.
    #[must_use]
    pub fn reasm_bytes(&self) -> usize {
        self.reasm_bytes
    }

    /// Conversations dropped so far to stay within the limits.
    #[must_use]
    pub fn evicted(&self) -> u64 {
        self.evicted
    }

    /// Everything dropped so far to stay within the limits, by kind.
    #[must_use]
    pub fn lost(&self) -> LostState {
        LostState {
            tcp_conversations: self.evicted,
            pending_pings: self.echoes.dropped(),
            pending_dns: self.dns.dropped(),
            udp_conversations: self.udp.dropped(),
            ip_datagrams: self.defrag.as_ref().map_or(0, |d| d.dropped()),
        }
    }

    /// Drops the conversations seen longest ago, a tenth of them at a time, until the table fits.
    fn enforce_limits(&mut self) {
        while self.map.len() > self.limits.max_flows.max(1)
            || self.segments > self.limits.max_segments
            || self.reasm_bytes > self.limits.max_reasm_bytes
        {
            let mut seen: Vec<u32> = self.map.values().map(|c| c.last_frame).collect();
            let drop = (seen.len() / 10).max(1);
            let cut = {
                let (_, nth, _) = seen.select_nth_unstable(drop - 1);
                *nth
            };
            let mut gone = 0usize;
            let mut released = 0usize;
            let mut released_reasm = 0usize;
            self.map.retain(|_, c| {
                let keep = c.last_frame > cut || gone >= drop;
                if !keep {
                    gone += 1;
                    released += c.dirs.iter().map(|d| d.unacked.len()).sum::<usize>();
                    released_reasm += c.held;
                }
                keep
            });
            self.segments = self.segments.saturating_sub(released);
            self.reasm_bytes = self.reasm_bytes.saturating_sub(released_reasm);
            self.evicted += gone as u64;
            if gone == 0 {
                break;
            }
        }
    }

    /// Takes the next frame (in file order), already dissected into `f`, and returns what its
    /// conversation adds to it; `None` when that is nothing.
    pub fn annotate(&mut self, fr: &Frame<'_>, f: &Fields) -> Option<Note> {
        self.http_last = None;
        if let Some(note) = self.defrag(fr, f) {
            return Some(note);
        }
        if let Some(echo) = &f.5.echo {
            let number = u32::try_from(fr.number).unwrap_or(u32::MAX);
            let reply = self.echoes.observe(fr, echo, f.compat().is_46());
            return reply
                .or_else(|| self.answer_of(echo, number, f))
                .map(Note::echo);
        }
        let dns_ends = f.dns_ends();
        let dns_now = |this: &mut Self, txs: &[crate::dns_match::Tx]| match dns_ends {
            Some(ends) if !txs.is_empty() => this.dns.observe(fr, (txs, f), ends),
            _ => Vec::new(),
        };
        // HTTP/2 on SSDP allocates TCP conversation data once per UDP conversation,
        // without displaying tcp.stream. Share the table's eviction and numbering.
        if let (Some((sport, dport)), Some((src, dst))) = (f.4, f.3) {
            let (key, _) = Key::endpoints((src, sport), (dst, dport), true);
            let conv = self.map.entry(key).or_insert_with(|| {
                let stream = self.streams;
                self.streams = stream.wrapping_add(1);
                Box::new(Conv::new(stream, f.compat()))
            });
            conv.last_frame = u32::try_from(fr.number).unwrap_or(u32::MAX);
            self.enforce_limits();
        }
        if let Some(h) = f.5.udp_hdr {
            let udp = self.udp.observe(&h, Self::nanos(fr));
            return Some(Note::datagram(Some(udp), dns_now(self, &f.5.dns)));
        }
        let seg = f.segment().filter(|_| f.4.is_none());
        let Some(seg) = seg else {
            let pairs = dns_now(self, &f.5.dns);
            return (!pairs.is_empty()).then(|| Note::datagram(None, pairs));
        };
        let payload = seg
            .payload_at
            .checked_add(seg.payload_len)
            .filter(|_| seg.app && !seg.cut && !seg.in_error)
            .and_then(|end| fr.data.get(seg.payload_at..end));
        // The captured payload even when the frame was cut short (only DNS reads that one).
        let whole = seg
            .payload_at
            .checked_add(seg.payload_len)
            .filter(|_| seg.app && seg.cut && !seg.in_error)
            .and_then(|end| fr.data.get(seg.payload_at..end));
        let mut ann = self.process(fr.number, fr.ts_sec, fr.ts_nsec, seg, (payload, whole));
        // Observed with `-2`: a retransmission that goes past the end of a finished message says
        // which one that was only when a message that waits for more starts there.
        let again = flag::RETRANSMISSION | flag::SPURIOUS_RETRANSMISSION;
        if self.second_pass && ann.findings() & again != 0 {
            if let Some(note) = ann.reasm.as_deref_mut().filter(|r| r.late.past) {
                note.late = crate::reasm::Late::default();
            }
        }
        // The message of an earlier segment ends in a later frame (second pass, #89).
        let ends = u32::try_from(fr.number)
            .ok()
            .and_then(|n| self.reassembled_in.get(&n).copied());
        if let Some(ends) = ends {
            ann.reasm.get_or_insert_with(ReasmNote::aside).ends_in = ends;
        }
        // The messages the frame shows: the ones of the reassembly when it replaced the plain
        // dissection, none when the segment shows no DNS.
        let txs = match ann.reasm.as_deref() {
            Some(r) if r.dns.is_some() => r.txs.clone(),
            _ if ann.drop_payload => Vec::new(),
            _ => f.5.dns.clone(),
        };
        let pairs = dns_now(self, &txs);
        if !pairs.is_empty() {
            ann.reasm.get_or_insert_with(ReasmNote::aside).pairs = pairs;
        }
        // (no message to place in this segment: no table lookup)
        let any = !f.5.http.is_empty() || ann.reasm.is_some() || ann.bound.is_some();
        if any && !seg.compat.is_40_or_42() {
            if let Some(conv) = self.map.get_mut(&Key::of(seg).0) {
                conv.show_uris(f, &mut ann);
                // what the slot holds now counts against the limit like the rest of the reasm
                let now = conv.reasm_size();
                let before = std::mem::replace(&mut conv.held, now);
                self.reasm_bytes = (self.reasm_bytes + now).saturating_sub(before);
                if self.reasm_bytes > self.limits.max_reasm_bytes {
                    self.enforce_limits();
                }
            }
        }
        Some(Note::Segment(ann))
    }

    /// Dissects `fr` like [`dissect_as`] and adds the conversation fields.
    pub fn dissect(&mut self, fr: &Frame<'_>, compat: Compat) -> Fields {
        let mut f = dissect_as(fr, compat);
        if let Some(a) = self.annotate(fr, &f) {
            a.apply(&mut f);
        }
        f
    }

    #[allow(clippy::too_many_lines)]
    fn process(
        &mut self,
        frame_no: u64,
        secs: u64,
        nanos: u32,
        seg: &TcpSeg,
        (payload, whole): (Option<&[u8]>, Option<&[u8]>),
    ) -> Annotation {
        let frame = u32::try_from(frame_no).unwrap_or(u32::MAX);
        let ts = i64::try_from(secs)
            .unwrap_or(i64::MAX / 2_000_000_000)
            .saturating_mul(1_000_000_000)
            .saturating_add(i64::from(nanos));
        let (key, dir) = Key::of(seg);
        let prefs = self.prefs;
        let flags = seg.flags;
        let mut fresh = false;
        let mut ta: Option<Ta> = None;
        let streams = &mut self.streams;
        let mut next_stream = || {
            let n = *streams;
            *streams = n.wrapping_add(1);
            n
        };
        let conv = self.map.entry(key).or_insert_with(|| {
            fresh = true;
            Box::new(Conv::new(next_stream(), seg.compat))
        });
        // (one that starts here is known from its start, but not whether it had another before)
        let resumed = fresh && self.evicted > 0;
        let mut starts = fresh;
        if resumed && flags & SYN == 0 {
            conv.dirs[0].marks.set(Marks::RESUMED, true);
        }
        // A SYN that cannot belong to the conversation seen so far starts a new one.
        let mut start_new = false;
        let fwd_set = conv.dirs.get(dir).is_some_and(|d| d.marks.has(Marks::BASE));
        if flags & (SYN | ACK) == SYN && fwd_set {
            let base = conv.dirs.get(dir).map_or(0, |d| d.base_seq);
            if seg.seq != base || conv.completeness & (COMPLETE_RST | COMPLETE_FIN) != 0 {
                start_new = true;
            } else if let Some(d) = conv.dirs.get_mut(dir) {
                // A repeated SYN: carry on from the highest sequence number acknowledged.
                d.next_seq = d.ackable_edge;
                ta.get_or_insert_with(Ta::default);
            }
        } else if flags & (SYN | ACK) == SYN {
            fresh = true;
        } else if flags & (SYN | ACK) == SYN | ACK && fwd_set {
            // A SYN-ACK with a sequence number other than the one seen before. 4.2 keeps the
            // conversation and takes the new number as the base; 4.6 (like for a SYN) also
            // starts a new conversation after a RST or FIN.
            let base = conv.dirs.get(dir).map_or(0, |d| d.base_seq);
            if seg.compat.is_40_or_42() {
                if seg.seq != base {
                    if let Some(d) = conv.dirs.get_mut(dir) {
                        d.base_seq = seg.seq;
                    }
                    ta = Some(Ta {
                        flags: flag::REUSED_PORTS,
                        ..Ta::default()
                    });
                }
            } else if seg.seq != base || conv.completeness & (COMPLETE_RST | COMPLETE_FIN) != 0 {
                start_new = true;
            }
        }
        let mut before = conv.dirs.iter().map(|d| d.unacked.len()).sum::<usize>();
        let mut before_reasm = conv.held;
        if start_new {
            starts = true;
            // The old conversation (and its unacknowledged segments) is replaced.
            **conv = Conv::new(next_stream(), seg.compat);
            self.segments = self.segments.saturating_sub(before);
            self.reasm_bytes = self.reasm_bytes.saturating_sub(before_reasm);
            before = 0;
            before_reasm = 0;
            ta = Some(Ta {
                flags: flag::REUSED_PORTS,
                ..Ta::default()
            });
            fresh = true;
        }
        conv.last_frame = frame;
        let (since_first, since_last) = conv.tick(ts, starts);
        let lines = self.plan.has_lines();
        if lines {
            conv.note_ce(flags);
            if flags & (SYN | ACK) == SYN | ACK && ta.as_ref().is_some_and(|ta| ta.flags != 0) {
                // (messages of the conversation before may go on in this one)
                conv.dirs[0].marks.set(Marks::RESUMED, true);
            }
        }
        let mut ann = conv.segment(seg, dir, frame, ts, prefs, ta, fresh);
        (ann.since_first, ann.since_last) = (since_first, since_last);
        if lines {
            conv.mark_lines_start(resumed, flags, seg.payload_len, prefs, &mut ann);
        }
        let tap = if self.http_tap {
            Some(&mut self.http_last)
        } else {
            None
        };
        let plan = &self.plan;
        if conv.has_tunnel() {
            conv.tunnelled(
                seg,
                dir,
                (frame, payload, whole),
                (prefs, tap),
                (plan, &mut self.tls_streams),
                &mut ann,
            );
        } else {
            conv.payload(
                seg,
                dir,
                (frame, payload, whole),
                (prefs, tap),
                (plan, &mut self.tls_streams),
                &mut ann,
            );
            conv.open_tunnel(seg.compat, 0);
        }
        if lines && seg.payload_len > 0 {
            conv.mark_lines_cut(seg.cut, &mut ann);
        }
        // (observed: what the capture cut short does not count as read, nor does what is behind a
        // header that is cut or wrong, #728)
        let left_out = (seg.cut || !seg.app) && prefs.desegment;
        if let Some(len) = seg.seglen.filter(|&n| n > 0 && !left_out) {
            if ann.role == Role::Plain || ann.joined || ann.loose == Loose::Probe {
                conv.pair(dir).0.sent(seg.seq.wrapping_add(len));
            }
        }
        if let Some(payload) = payload.filter(|p| prefs.desegment && !p.is_empty()) {
            conv.note_joined(seg, dir, payload, prefs, lines, &mut ann);
        }
        if lines {
            let messy = conv.dirs.iter().any(|d| d.marks.has(Marks::WAS_MESSY));
            ann.marks.mark(SegmentMarks::WAS_MESSY, messy);
        }
        let after = conv.dirs.iter().map(|d| d.unacked.len()).sum::<usize>();
        let after_reasm = conv.reasm_size();
        conv.held = after_reasm;
        self.segments = (self.segments + after).saturating_sub(before);
        self.reasm_bytes = (self.reasm_bytes + after_reasm).saturating_sub(before_reasm);
        if self.map.len() > self.limits.max_flows
            || self.segments > self.limits.max_segments
            || self.reasm_bytes > self.limits.max_reasm_bytes
        {
            self.enforce_limits();
        }
        ann
    }
}

impl Conv {
    /// Follows the offer of accurate ECN (RFC 9768). Observed: the flags of the SYN-ACK take it when they
    /// are CWR, CWR and ECE, AE, or AE and CWR.
    fn note_ce(&mut self, flags: u16) {
        if flags & SYN == 0 {
            return;
        }
        let bits = flags >> 6 & 7;
        if flags & ACK == 0 {
            (self.offers_ce, self.counts_ce) = (bits == 7, false);
        } else {
            self.counts_ce = self.offers_ce && matches!(bits, 2 | 3 | 4 | 6);
        }
    }

    fn mark_lines_start(
        &self,
        resumed: bool,
        flags: u16,
        payload_len: usize,
        prefs: Prefs,
        ann: &mut Annotation,
    ) {
        let unsure = resumed
            || self.dirs[0].marks.has(Marks::RESUMED)
            || prefs != Prefs::default() && payload_len > 0;
        ann.marks.mark(SegmentMarks::UNSURE, unsure);
        let counts = self.counts_ce && flags & SYN == 0;
        ann.marks.mark(SegmentMarks::COUNTS_CE, counts);
    }

    fn mark_lines_cut(&mut self, cut: bool, ann: &mut Annotation) {
        // (of HTTP and its messages nothing else is lost)
        self.cut |= cut;
        let unread = self.cut && (self.web.is_none() || self.tls.is_some());
        let strange = self.tls.as_deref().is_some_and(|tls| tls.strange);
        ann.marks.mark(SegmentMarks::UNSURE, strange || unread);
    }

    /// The request matching of tshark 4.4 and later (#64): a response shows the `http.request.uri`
    /// of the request it answers, which is the last one of the conversation that no final response
    /// has taken (a 1xx response leaves it). The messages are taken in the order of the frame, the
    /// ones the frame shows only: what a retransmission or the middle of a reassembly hides did
    /// not happen.
    fn show_uris(&mut self, f: &Fields, ann: &mut Annotation) {
        use crate::http::Msg;
        if ann.reasm.as_ref().is_some_and(|r| r.tunnel) {
            return;
        }
        let show_flagged = ann.reasm.as_ref().is_some_and(|r| r.show_flagged);
        let plain = !ann.drop_payload && !ann.strip_http;
        let reasm = ann
            .reasm
            .as_ref()
            .is_some_and(|r| !r.only_pairs && (!ann.drop_payload || show_flagged));
        let bound = !ann.drop_payload;
        let empty: &[Msg] = &[];
        let sources = [
            if plain { &f.5.http[..] } else { empty },
            match ann.reasm.as_ref() {
                Some(r) if reasm => &r.events[..],
                _ => empty,
            },
            match ann.bound.as_ref() {
                Some(b) if bound => &b.events[..],
                _ => empty,
            },
        ];
        if sources.iter().all(|msgs| msgs.is_empty()) {
            return;
        }
        let asked: &mut Asked = self.asked.get_or_insert_with(Box::default);
        let mut shown: [Vec<(usize, Target)>; 3] = Default::default();
        // What the last message of the frame had taken, and whether it was a response and a 1xx
        // one: a NOTIFY and its kin, which no response takes, take the place of that request when
        // they come behind it in the frame (the `objects` module has the same rule).
        let (mut info, mut open): (Asked, Option<bool>) = (None, None);
        for (source, (msgs, shown)) in sources.into_iter().zip(&mut shown).enumerate() {
            for (ordinal, m) in msgs.iter().enumerate() {
                match m {
                    Msg::Request { uri, full, tracked } => {
                        let this = Target {
                            uri: uri.clone(),
                            full: full.clone(),
                        };
                        if *tracked {
                            info = Some(this.clone());
                            *asked = Some(this);
                        } else if let Some(info) = &mut info {
                            // (one without a host leaves the full URI of the other)
                            let full = this.full.or_else(|| info.full.take());
                            *info = Target { full, ..this };
                            if asked.is_some() {
                                asked.clone_from(&Some(info.clone()));
                            }
                        } else if let Some(interim) = open {
                            info = Some(this);
                            if interim && asked.is_none() {
                                asked.clone_from(&info);
                            }
                        }
                    }
                    Msg::Response {
                        interim,
                        shown: whole,
                        at,
                    } => {
                        // (a response whose headers are cut inside a line takes the request
                        // without showing it)
                        let taken = if *interim {
                            asked.clone()
                        } else {
                            asked.take()
                        };
                        info.clone_from(&taken);
                        open = Some(*interim);
                        if let Some(uri) = taken.filter(|_| *whole) {
                            // Only plain messages cross field plans. Reassembled and
                            // bound messages keep their own fields and offsets below.
                            shown.push((if source == 0 { ordinal } else { *at }, uri));
                        }
                    }
                }
            }
        }
        let [on_plain, on_reasm, on_bound] = shown;
        ann.uris = (!on_plain.is_empty()).then(|| Box::new(Uris(on_plain)));
        if let Some(r) = ann.reasm.as_deref_mut() {
            for (at, target) in on_reasm.into_iter().rev() {
                let at = at.min(r.http.len());
                r.http.splice(at..at, target.fields());
            }
        }
        if let Some(b) = ann.bound.as_deref_mut() {
            for (at, target) in on_bound.into_iter().rev() {
                let at = at.min(b.http.len());
                b.http.splice(at..at, target.fields());
            }
        }
    }

    /// A keep-alive repeats the last byte of its direction: when that byte is part of a message
    /// of several segments, tshark leaves the probe to the reassembly and shows no `data`.
    fn note_joined(
        &mut self,
        seg: &TcpSeg,
        dir: usize,
        payload: &[u8],
        prefs: Prefs,
        lines: bool,
        ann: &mut Annotation,
    ) {
        let tls = self.tls_bound();
        let settled = self.tls.as_deref().is_some_and(crate::tls::State::chosen);
        let http = self.web.as_ref().is_some_and(|w| w.tunnel.is_none()) && !tls;
        let (d, _) = self.pair(dir);
        if lines {
            let waits = d.reasm.is_some()
                || d.hart.is_some()
                || d.dns.as_ref().is_some_and(|dns| dns.held.waiting())
                || d.tls.as_ref().is_some_and(|tls| tls.waiting());
            ann.marks.mark(SegmentMarks::WAITS, waits);
            // (the server has said what it speaks, or the first part of a hello is here)
            let held = d.tls.as_ref().is_some_and(|tls| tls.waiting());
            let hello = payload.starts_with(&[22, 3]);
            ann.marks.mark(SegmentMarks::TLS, settled || held && hello);
            ann.marks
                .mark(SegmentMarks::UNSURE, held && !settled && !hello);
            let odd = flag::RETRANSMISSION
                | flag::FAST_RETRANSMISSION
                | flag::SPURIOUS_RETRANSMISSION
                | flag::OUT_OF_ORDER
                | flag::LOST_PACKET
                | flag::KEEP_ALIVE
                | flag::ZERO_WINDOW_PROBE;
            let messy = d.marks.has(Marks::MESSY) || ann.findings() & odd != 0;
            let ends = ann.reasm.as_ref().is_some_and(|r| !r.tcp.is_empty());
            ann.marks.mark(
                SegmentMarks::MESSY,
                messy && (waits || ends || d.marks.has(Marks::JOINED)),
            );
            // (what comes right behind the end of such a message may be read with it)
            d.marks.set(Marks::MESSY, messy && (waits || ends));
            if messy && (waits || ends) {
                d.marks.set(Marks::WAS_MESSY, true);
            }
            // (after such a message 4.4 and later may lose the start of the TLS records for good)
            let lost = (tls || settled) && !seg.compat.is_40_or_42();
            let after = (seg.flags & FIN != 0 || lost) && d.marks.has(Marks::WAS_MESSY);
            ann.marks.mark(SegmentMarks::MESSY, after);
            // (a segment sent again may be called one of a message again)
            let again = ann.findings() & odd != 0;
            ann.marks
                .mark(SegmentMarks::MESSY, again && (tls || settled));
        }
        if ann.loose == Loose::Probe {
            // HTTP and DNS know which message has the byte; of the others only the last segment
            // with data is looked at.
            let seq = d.relative(seg.seq, prefs);
            let inside = d
                .reasm_done
                .is_some_and(|done| crate::reasm::inside(done, seq).is_some());
            if ann.joined || inside || !http && d.marks.has(Marks::JOINED) {
                ann.loose = Loose::None;
            }
        } else if !ann.drop_payload {
            let joined = seg.waits == Waits::Ssh && d.ssh.feed(payload)
                || d.reasm.is_some()
                || d.dns.as_ref().is_some_and(|dns| dns.held.waiting())
                || d.tls.as_ref().is_some_and(|tls| tls.waiting())
                || ann.reasm.as_ref().is_some_and(|r| !r.tcp.is_empty());
            d.marks.set(Marks::JOINED, joined);
        }
    }

    /// What the application protocols make of the payload of a segment, and the finished message
    /// it starts in.
    fn payload(
        &mut self,
        seg: &TcpSeg,
        dir: usize,
        (frame, payload, whole): (u32, Option<&[u8]>, Option<&[u8]>),
        (prefs, mut tap): (Prefs, Option<&mut Option<HttpInput>>),
        (plan, streams): (&FieldPlan, &mut u32),
        ann: &mut Annotation,
    ) {
        // A protocol that may wait for whole messages: whether the byte of the probe belongs to
        // one that several segments make up is not known, so nothing is shown for it.
        let waits = match seg.waits {
            Waits::Maybe | Waits::Length(_) => true,
            Waits::Ssh => self.pair(dir).0.ssh.waits(),
            Waits::No => self.http_upgraded || seg.hart != crate::http::Hart::No,
        };
        if prefs.desegment && waits {
            if ann.loose == Loose::Probe {
                ann.loose = Loose::None;
            }
            ann.drop_chain |= ann.findings() & flag::ZERO_WINDOW_PROBE != 0;
            if ann.loose == Loose::None && payload.is_some_and(|p| seg.waits.cuts(p)) {
                ann.loose = Loose::Unread;
            }
        }
        let pending = prefs.desegment && self.pair(dir).0.reasm.is_some();
        // The middle of a TLS record is not looked at by HTTP, whatever its bytes spell.
        if !(prefs.desegment && self.tls_waits(seg, dir, payload)) {
            let tap = tap.as_deref_mut();
            self.http(seg, dir, (frame, payload, whole), (prefs, tap), plan, ann);
        }
        self.dns(seg, dir, (frame, payload, whole), prefs, plan, ann);
        if pending && ann.strip_http {
            // Nor is the middle of an HTTP message by TLS.
            if seg.tls.is_some() {
                ann.tls = Some(Box::default());
            }
        } else {
            self.tls(
                seg,
                dir,
                (frame, payload, whole),
                (prefs, tap),
                (plan, streams),
                ann,
            );
        }
        // A later dissector may replace the note. Attach late links only once
        // all three have finished, in the same HTTP, DNS, TLS order.
        let mut attach = |late: &mut crate::reasm::Late| {
            if late.frame != 0 {
                let value = std::mem::take(late);
                if seg.compat != Compat::V40 {
                    ann.reasm.get_or_insert_with(ReasmNote::aside).late = value;
                }
            }
        };
        if let Some(web) = self.web.as_deref_mut() {
            attach(&mut web.late);
        }
        let d = self.pair(dir).0;
        if let Some(dns) = d.dns.as_deref_mut() {
            attach(&mut dns.held.late);
        }
        if let Some(tls) = d.tls.as_deref_mut() {
            attach(&mut tls.late);
        }
    }

    /// Opens the tunnel if the segment just read granted a CONNECT request. `depth`: how many
    /// tunnels the segment came through.
    fn open_tunnel(&mut self, compat: Compat, depth: usize) {
        let stream = self.stream;
        let Some(web) = self.web.as_deref_mut() else {
            return;
        };
        let Some(grant) = web.heads.tunnel() else {
            return;
        };
        web.stash = <[Vec<_>; 2]>::default();
        web.tunnel = Some(Tunnel {
            to: grant.to.filter(|_| depth < MAX_NESTED),
            first: None,
            conv: Box::new(Self::new(stream, compat)),
        });
        for d in &mut self.dirs {
            d.reasm = None;
        }
    }

    /// Whether a CONNECT request was granted.
    fn has_tunnel(&self) -> bool {
        self.web.as_ref().is_some_and(|w| w.tunnel.is_some())
    }

    /// A segment inside a CONNECT tunnel: its payload is read as if it had gone to the port of
    /// the request, by a conversation of its own. Up to 4.4 tshark does not read HTTP inside HTTP,
    /// 4.6 does, tunnels inside tunnels included (observed on 4.2.2, 4.4.7 and 4.6.4).
    #[allow(clippy::too_many_lines)]
    fn tunnelled(
        &mut self,
        seg: &TcpSeg,
        dir: usize,
        (frame, payload, whole): (u32, Option<&[u8]>, Option<&[u8]>),
        (prefs, mut tap): (Prefs, Option<&mut Option<HttpInput>>),
        (plan, streams): (&FieldPlan, &mut u32),
        ann: &mut Annotation,
    ) {
        let nests = seg.compat.is_46();
        let bytes = payload.or(whole).unwrap_or(&[]);
        let base_seq = self.pair(dir).0.base_seq;
        let mut conv = self;
        let (mut sport, mut dport) = (seg.sport, seg.dport);
        let mut passed: Vec<(u16, u64)> = Vec::new();
        let (tunnel, port) = loop {
            let http_bound = conv.http_bound;
            let Some(tunnel) = conv.web.as_deref_mut().and_then(|w| w.tunnel.as_mut()) else {
                return;
            };
            // (the reply sent again is not the first segment in the tunnel)
            let begins = tunnel.first.is_none() && !bytes.is_empty() && !ann.drop_payload;
            if begins && tunnel.to.is_some_and(|to| passed.contains(&(sport, to.id))) {
                // tshark 4.6.4 runs in circles inside a tunnel from the same port to the same host
                // and port as one it came through already, and gives the segment up ("Dissector
                // bug", no fields).
                tunnel.to = None;
            }
            let Some(to) = tunnel.to else {
                // No port to look at: nobody dissects the payload.
                if !bytes.is_empty() {
                    ann.reasm = Some(Box::new(ReasmNote {
                        tunnel: true,
                        ..ReasmNote::default()
                    }));
                }
                return;
            };
            if tunnel.first.is_none() {
                if !begins {
                    return;
                }
                // To the port the proxy itself has: the conversation is the outer one, which the
                // heuristic bound to HTTP.
                tunnel.conv.http_bound = !nests && http_bound && dport == to.port;
            }
            let port = to.port;
            let (other, first_dir) = *tunnel.first.get_or_insert((sport, dir));
            (sport, dport) = if dir == first_dir {
                (other, port)
            } else {
                (port, other)
            };
            passed.push((other, to.id));
            if tunnel.conv.has_tunnel() {
                conv = &mut tunnel.conv;
            } else {
                break (tunnel, port);
            }
        };
        let mut show =
            |chain: Vec<&'static str>, tcp, fields: Vec<(&'static str, String)>, show_flagged| {
                ann.tls = Some(Box::new(crate::tls::Packed::new(&fields)));
                ann.reasm = Some(Box::new(ReasmNote {
                    tcp,
                    chain,
                    show_flagged,
                    tunnel: true,
                    ..ReasmNote::default()
                }));
            };
        let bound = !nests && tunnel.conv.http_bound;
        let waiting = prefs.desegment && tunnel.conv.pair(dir).0.reasm.is_some();
        // tshark does not read HTTP inside HTTP: not on a port of its own, and not once the
        // heuristic took the inner conversation (the segment it took it by is shown).
        if !nests && crate::http::owns(port) || bound && !waiting {
            if !bytes.is_empty() {
                let mut chain = vec!["http"; passed.len()];
                chain.push("data");
                show(chain, Vec::new(), Vec::new(), false);
            }
            return;
        }
        let inner = TcpSeg {
            src: seg.src,
            dst: seg.dst,
            sport,
            dport,
            seq: seg.seq,
            ack: seg.ack,
            flags: seg.flags,
            seglen: seg.seglen,
            compat: seg.compat,
            ..TcpSeg::default()
        };
        let mut f = crate::dissect::tunnelled(bytes, inner, seg.compat, plan);
        let Some(inner) = f.segment().cloned() else {
            return;
        };
        let mut note = Annotation {
            drop_payload: ann.drop_payload,
            drop_chain: ann.drop_chain,
            analyze: ann.analyze,
            ta: TaOut {
                flags: ann.ta.flags,
                ..TaOut::default()
            },
            role: ann.role,
            ..Annotation::default()
        };
        tunnel.conv.pair(dir).0.base_seq = base_seq;
        tunnel.conv.payload(
            &inner,
            dir,
            (frame, payload, whole),
            (prefs, tap.as_deref_mut().filter(|_| !bound)),
            (plan, streams),
            &mut note,
        );
        if let Some(Some(input)) = tap {
            input.tunnel = u8::try_from(passed.len()).unwrap_or(u8::MAX);
        }
        if nests && tunnel.conv.http_bound {
            // HTTP found by the heuristic takes the conversation from TLS that was found by it.
            if let Some(tls) = tunnel.conv.tls.as_deref_mut() {
                tls.bound = false;
            }
        }
        tunnel.conv.open_tunnel(seg.compat, passed.len());
        if bytes.is_empty() && note.reasm.is_none() {
            return;
        }
        let show_flagged = note.reasm.as_ref().is_some_and(|r| r.show_flagged);
        if !seg.compat.is_40_or_42() {
            tunnel.conv.show_uris(&f, &mut note);
        }
        // (whatever fields are kept: the chain and the reassembly do not depend on them)
        let completes = note.reasm.as_ref().is_some_and(|r| !r.tcp.is_empty());
        note.apply(&mut f);
        let (mut tcp, mut fields) = (Vec::new(), Vec::new());
        for pair in std::mem::take(&mut f.0) {
            if !pair.0.starts_with("tcp.") {
                fields.push(pair);
            } else if pair.0 != "tcp.stream" {
                tcp.push(pair);
            }
        }
        if f.is_tls_malformed() {
            fields.push((crate::tls::MALFORMED, String::new()));
        }
        let mut chain = vec!["http"; passed.len()];
        if bound {
            fields.clear();
            if completes {
                chain.extend(["data", "tcp.segments"]);
                tunnel.conv.pair(dir).0.reasm = None;
            }
        } else {
            // What is behind the end of a reassembly comes through the tunnels anew.
            for part in std::mem::take(&mut f.11) {
                if chain.last() == Some(&"tcp.segments") {
                    chain.extend(std::iter::repeat_n("http", passed.len()));
                }
                chain.push(part);
            }
        }
        show(chain, tcp, fields, show_flagged);
    }

    /// The messages of a segment read without reassembly. Returns whether the conversation has
    /// had any by now.
    fn note_messages(&mut self, read: crate::http::Read) -> bool {
        if self.web.is_none() && !read.any_message() {
            return false;
        }
        let heads = &mut self.web.get_or_insert_with(Default::default).heads;
        heads.note(read);
        heads.seen
    }

    /// What the conversation's HTTP state adds to a segment: the reassembly (`desegment`), the
    /// HTTP fields of a segment the heuristic would not take once it has bound the conversation,
    /// and the end of HTTP after an upgrade.
    #[allow(clippy::too_many_lines)]
    fn http(
        &mut self,
        seg: &TcpSeg,
        dir: usize,
        (frame, payload, whole): (u32, Option<&[u8]>, Option<&[u8]>),
        (prefs, mut tap): (Prefs, Option<&mut Option<HttpInput>>),
        plan: &FieldPlan,
        ann: &mut Annotation,
    ) {
        let desegment = prefs.desegment;
        let mut rest_at = None;
        // A message HTTP is waiting for the rest of takes the next segments of the direction
        // whole: HART-IP does not get to see them.
        let http_pending = desegment && self.pair(dir).0.reasm.is_some();
        let mut hart_tcp: Vec<(&'static str, String)> = Vec::new();
        if let Some(payload) = payload.filter(|_| match seg.hart {
            _ if http_pending => false,
            crate::http::Hart::No => false,
            crate::http::Hart::Always => true,
            crate::http::Hart::UntilBound => !self.http_bound,
        }) {
            // A segment HART-IP takes never reaches HTTP: no fields, no binding, no reassembly.
            // The bytes after the end of its message that start no other one are HTTP's, as a
            // segment of their own.
            let (fwd, _) = self.pair(dir);
            let (took, done) = crate::hart::feed(&mut fwd.hart, payload, frame, desegment);
            if let Some(d) = done {
                // The segment ends a HART-IP message that took several segments.
                let mut tcp = vec![
                    ("tcp.reassembled.length", d.length.to_string()),
                    ("tcp.segment.count", d.frames.len().to_string()),
                ];
                tcp.extend(d.frames.iter().map(|n| ("tcp.segment", n.to_string())));
                tcp.push(("tcp.segments", "1".to_string()));
                hart_tcp = tcp;
            }
            match took {
                crate::hart::Took::No => {}
                crate::hart::Took::All => {
                    ann.strip_http |= seg.http_candidate;
                    if !hart_tcp.is_empty() {
                        ann.reasm = Some(Box::new(ReasmNote {
                            tcp: hart_tcp,
                            ..ReasmNote::default()
                        }));
                    }
                    return;
                }
                crate::hart::Took::Rest(n) => {
                    ann.strip_http |= seg.http_candidate;
                    rest_at = Some(n);
                }
            }
        }
        // What HTTP sees: the segment, or the rest of it after a HART-IP message.
        let (payload, seq, candidate) = match payload.zip(rest_at) {
            Some((p, n)) => {
                let rest = p.get(n..).unwrap_or_default();
                let owner = crate::http::tcp_owner(seg.sport, seg.dport, rest, seg.compat);
                (
                    Some(rest),
                    seg.seq.wrapping_add(u32::try_from(n).unwrap_or(0)),
                    owner == crate::http::Owner::Http,
                )
            }
            None => (payload, seg.seq, seg.http_candidate),
        };
        // The first fragment of an IP datagram: its data has no known length, and like a segment the
        // capture cut short it is left out of the reassembly (observed).
        let (payload, whole) = if desegment && seg.seglen.is_none() && rest_at.is_none() {
            (None, payload.or(whole))
        } else {
            (payload, whole)
        };
        if desegment {
            // With reassembly AllJoyn keeps what it took: from then on this direction is its
            // own, a segment HTTP would take by itself included, whatever the other direction
            // or the conversation went on to do.
            let bound = self.http_bound;
            let (fwd, _) = self.pair(dir);
            if seg.alljoyn && !bound && rest_at.is_none() {
                fwd.marks.set(Marks::ALLJOYN, true);
            }
            if fwd.marks.has(Marks::ALLJOYN) {
                ann.strip_http |= seg.http_candidate;
                return;
            }
        }
        // A segment the analysis marked is not dissected, whatever its bytes spell. tshark 4.6 hands
        // a spurious retransmission to no application protocol even without reassembly (4.2 and 4.4
        // do, observed).
        let dropped = ann.drop_chain;
        if !desegment && dropped {
            ann.strip_http = true;
        }
        // The heuristic binds the conversation, but does not see a segment that is not dissected
        // (observed: a 200 to CONNECT sent again after the first TLS record in the tunnel).
        let binds = !dropped && crate::http::by_heuristic(seg.sport, seg.dport);
        let upgraded = self.http_upgraded;
        if upgraded {
            ann.strip_http = true;
        }
        // With reassembly the messages say so, not the segment: its bytes may be the middle of a body
        // or of the headers (#890).
        let by_message = desegment && payload.is_some() && (candidate || self.http_bound);
        self.http_upgraded |= seg.http_switch && !dropped && !by_message;
        if let Some(payload) = payload.filter(|_| desegment && !upgraded) {
            let input = crate::reasm::Input {
                frame,
                seq: self.pair(dir).0.relative(seq, prefs),
                fin: seg.flags & FIN != 0,
                payload,
                candidate: candidate || self.http_bound,
                role: if ann.drop_chain && matches!(ann.role, Role::Plain | Role::New) {
                    Role::Muted // a window probe
                } else {
                    ann.role
                },
                keep: 0,
            };
            if let Some(tap) = tap.as_deref_mut() {
                *tap = Some(HttpInput {
                    tunnel: 0,
                    seq: input.seq,
                    fin: input.fin,
                    payload: input.payload.to_vec(),
                    candidate: input.candidate,
                    role: input.role,
                    alone: false,
                });
            }
            let o = if input.candidate || self.web.is_some() {
                self.reassemble(dir, &input, (seg.compat, plan))
            } else {
                // No message was ever begun: the segment belongs to none.
                crate::reasm::Outcome::default()
            };
            ann.joined |= o.joined;
            ann.marks.mark(SegmentMarks::MESSY, o.odd);
            self.http_upgraded |= o.switched;
            if ann.drop_chain && !o.touched {
                ann.strip_http = true;
            }
            // A segment that does not look like HTTP by itself, in a conversation the heuristic
            // bound to HTTP: the plain dissection saw no message in it, the reassembly did.
            let found_in_bound = (!candidate || rest_at.is_some()) && o.found;
            self.http_bound |= binds && candidate;
            let unread = self.http_bound && !candidate && !payload.is_empty();
            if unread && !o.touched && !found_in_bound && ann.loose == Loose::None {
                ann.loose = Loose::Unread;
            }
            if o.touched || found_in_bound {
                ann.strip_http = true;
                if !o.tcp.is_empty() || !o.http.is_empty() || !o.chain.is_empty() || o.found {
                    ann.reasm = Some(Box::new(ReasmNote {
                        tcp: o.tcp,
                        http: o.http,
                        events: o.events,
                        dns: None,
                        txs: Vec::new(),
                        pairs: Vec::new(),
                        show_flagged: o.show_flagged,
                        tunnel: false,
                        chain: o.chain,
                        only_pairs: false,
                        ends_in: 0,
                        late: crate::reasm::Late::default(),
                    }));
                }
            }
        }
        if !hart_tcp.is_empty() {
            // The end of a HART-IP message that took several segments (what HTTP made of the
            // rest comes after it).
            if let Some(r) = ann.reasm.as_deref_mut() {
                r.tcp = hart_tcp
                    .into_iter()
                    .chain(std::mem::take(&mut r.tcp))
                    .collect();
            } else {
                ann.reasm = Some(Box::new(ReasmNote {
                    tcp: hart_tcp,
                    ..ReasmNote::default()
                }));
            }
        }
        // A segment the capture cut short is no part of a reassembly: it is read as without one.
        if (!desegment || whole.is_some()) && !upgraded && !dropped {
            if let Some((tap, data)) = tap
                .zip(whole)
                // (a fragment is left to the IP reassembly, which is on by default)
                .filter(|_| seg.seglen.is_some() && (candidate || self.http_bound))
            {
                *tap = Some(HttpInput {
                    tunnel: 0,
                    seq,
                    fin: false,
                    payload: data.to_vec(),
                    candidate,
                    role: ann.role,
                    alone: true,
                });
            }
            // tshark's heuristic bound the conversation to HTTP: from then on every segment goes
            // to HTTP, whether or not its own first line looks like a message.
            if let Some(payload) = payload
                .or(whole)
                .filter(|_| (self.http_bound && !candidate) || (rest_at.is_some() && candidate))
            {
                let mut scratch = crate::dissect::Fields::scratch_for(seg.compat, plan);
                crate::http::dissect(payload, false, seg.cut, &mut scratch);
                let reported = seg.seglen.map_or(0, |n| n as usize);
                if seg.cut && crate::dissect::reads_on(payload, reported) {
                    scratch.exception(true);
                }
                self.http_upgraded |= scratch.7.switched;
                let seen = self.note_messages(scratch.7.read);
                if scratch.7.read.rest && scratch.7.read.blank && seen {
                    scratch.malformed_item();
                }
                let events = std::mem::take(&mut scratch.5.http);
                ann.bound = (!scratch.0.is_empty() || !events.is_empty()).then(|| {
                    Box::new(Bound {
                        http: std::mem::take(&mut scratch.0),
                        events,
                    })
                });
                let mut chain = scratch.11;
                if scratch.7.read.rest && seen {
                    if let Some(bound) = ann.bound.as_mut().filter(|_| plan.has_lines()) {
                        bound.http.push(("(http.rest)", String::new()));
                    }
                    add_tail(&mut chain);
                }
                if chain.is_empty() {
                    if !payload.is_empty() && ann.loose == Loose::None {
                        ann.loose = Loose::Unread;
                    }
                } else if ann.reasm.is_none() {
                    ann.reasm = Some(Box::new(ReasmNote {
                        chain,
                        ..ReasmNote::default()
                    }));
                }
            } else if candidate {
                let seen = self.note_messages(seg.http_read);
                if ann.loose == Loose::None && seg.http_read.rest && seen {
                    ann.loose = Loose::Tail {
                        blank: seg.http_read.blank,
                    };
                }
            }
            self.http_bound |= binds && candidate;
        }
    }

    /// Text that TLS waited with, as long as it had less than a record header (1 to 4 bytes): if it
    /// is HTTP it is read as such from its first byte on (#870). Returns whether it is.
    fn text(
        &mut self,
        seg: &TcpSeg,
        dir: usize,
        (from, frame, segments): (&HttpInput, u32, crate::reasm::Segments),
        plan: &FieldPlan,
        note: &mut ReasmNote,
    ) -> bool {
        let owner = crate::http::tcp_owner(seg.sport, seg.dport, &from.payload, seg.compat);
        if owner != crate::http::Owner::Http || self.http_upgraded {
            return false;
        }
        let input = crate::reasm::Input {
            frame,
            seq: from.seq,
            fin: from.fin,
            payload: &from.payload,
            candidate: true,
            role: Role::Plain,
            keep: 0,
        };
        let o = self.reassemble(dir, &input, (seg.compat, plan));
        self.http_upgraded |= o.switched;
        self.http_bound |= crate::http::by_heuristic(seg.sport, seg.dport);
        note.chain = o.chain;
        note.http = o.http;
        note.events = o.events;
        // A message that goes on takes the segments over.
        let slot = self.pair(dir).0.reasm.as_deref_mut();
        if slot.is_some_and(|p| p.came_in(input.seq, segments)) {
            note.tcp = Vec::new();
        } else {
            note.chain.push("tcp.segments");
        }
        true
    }

    /// Feeds a segment to the HTTP reassembly.
    #[inline(always)]
    #[allow(clippy::inline_always)] // called per segment; it hands over a big result
    fn reassemble(
        &mut self,
        dir: usize,
        input: &crate::reasm::Input<'_>,
        mode: (Compat, &FieldPlan),
    ) -> crate::reasm::Outcome {
        let web = self.web.get_or_insert_with(Box::default);
        let Web { heads, stash, .. } = &mut **web;
        let [a, b] = stash;
        let [first, second] = &mut self.dirs;
        let (fwd, stash) = if dir == 0 { (first, a) } else { (second, b) };
        let (slot, done) = (&mut fwd.reasm, &mut fwd.reasm_done);
        let o = crate::reasm::feed(slot, stash, done, input, mode, heads);
        web.late = o.late;
        o
    }

    /// Whether TLS has the conversation (see `State::bound`).
    fn tls_bound(&self) -> bool {
        self.tls.as_deref().is_some_and(|t| t.bound)
    }

    fn tls_state(&mut self, compat: Compat) -> &mut crate::tls::State {
        self.tls
            .get_or_insert_with(|| Box::new(crate::tls::State::on_port(0, compat)))
    }

    /// Whether a TLS record of this direction waits for the segment.
    fn tls_waits(&self, seg: &TcpSeg, dir: usize, payload: Option<&[u8]>) -> bool {
        (self.tls_bound() || !self.http_bound)
            && self
                .dirs
                .get(dir)
                .and_then(|d| d.tls.as_deref())
                .zip(payload)
                .is_some_and(|(held, p)| held.waits(seg.seq, p.len()))
    }

    /// TLS: the records of the segment, read with the conversation's state. With reassembly a
    /// record that runs past the end of a segment is held until its last byte, and the frame that
    /// completes it shows it. A segment the capture cut short takes no part in that: it is read by
    /// itself, up to the first byte that is missing.
    #[allow(clippy::too_many_lines)]
    fn tls(
        &mut self,
        seg: &TcpSeg,
        dir: usize,
        (frame, payload, whole): (u32, Option<&[u8]>, Option<&[u8]>),
        (prefs, tap): (Prefs, Option<&mut Option<HttpInput>>),
        (plan, streams): (&FieldPlan, &mut u32),
        ann: &mut Annotation,
    ) {
        use crate::tls_reasm::{Mark, Step};
        let cut = payload.is_none();
        let desegment = prefs.desegment && !cut;
        let flagged = ann.drop_payload;
        let Some(payload) = payload.or(whole).filter(|p| !p.is_empty()) else {
            return;
        };
        if self.http_bound && !self.tls_bound() {
            // The heuristic bound the conversation to HTTP, also on a port TLS owns: TLS is not
            // tried again.
            ann.tls = Some(Box::default());
            return;
        }
        let mark = Mark::new(flagged, ann.findings(), seg.compat);
        let settled = self.tls.as_deref().is_some_and(crate::tls::State::settled);
        let wire = seg.seglen.filter(|_| cut).map_or(0, |n| n as usize);
        let wire = wire.max(payload.len());
        let step = match self.pair(dir).0.tls.as_deref_mut().filter(|_| desegment) {
            Some(held) => held.feed((seg.seq, payload, frame), mark, settled),
            None if mark == Mark::Plain && (desegment || !flagged) => Step::Alone { skip: 0 },
            None => Step::Dropped,
        };
        let mut note = ReasmNote {
            show_flagged: ann.drop_chain && mark != Mark::Flagged { read: false },
            ..ReasmNote::default()
        };
        // The bytes TLS reads and their sequence number.
        let joined: Vec<u8>;
        // TLS is asked twice: for a reassembled record and for what follows it in the segment.
        let mut twice = false;
        let (data, start) = match step {
            Step::Dropped => {
                if !flagged {
                    ann.tls = Some(Box::default());
                    ann.reasm = Some(Box::new(note));
                }
                return;
            }
            Step::Alone { skip } => {
                let data = payload.get(skip..).unwrap_or(&[]);
                let text = crate::tls::is_text(data);
                // (without reassembly what HART-IP leaves on its port stays without a protocol)
                let hart = !desegment && !matches!(seg.hart, crate::http::Hart::No);
                let bound = seg.tls_data && self.tls_bound() && !text && !hart;
                ann.marks.mark(SegmentMarks::TLS_DATA, bound);
                let short = crate::tls::cut_text(data, wire);
                let asked = short && seg.tls_data && self.tls_bound() && !hart;
                if seg.tls.is_none() && !bound && !asked {
                    return;
                }
                if ann.drop_chain || skip > 0 || cut && (!text || short) {
                    note.chain.push(match text {
                        true if short => "_ws.short",
                        true => "data",
                        false => "tls",
                    });
                }
                if text {
                    ann.tls = Some(Box::default());
                    if !note.chain.is_empty() {
                        ann.reasm = Some(Box::new(note));
                    }
                    return;
                }
                #[allow(clippy::cast_possible_truncation)]
                let start = seg.seq.wrapping_add(skip as u32);
                (data, start)
            }
            Step::Waits {
                header,
                tail: None,
                shown,
            } => {
                let mut list = Vec::new();
                if header {
                    note.chain.push("tls");
                    let state = self.tls_state(seg.compat);
                    state.number(streams);
                    let mut sink = crate::tls::Sink::List(&mut list, plan);
                    crate::tls::stream(state, &mut sink);
                    if let Some(d) = shown {
                        sink.put("tls.segment.data", || crate::tls::hex(&d));
                    }
                }
                ann.tls = Some(Box::new(crate::tls::Packed::new(&list)));
                ann.reasm = Some(Box::new(note));
                return;
            }
            Step::Waits {
                tail: Some(tail), ..
            } => {
                let rest = payload.get(tail..).unwrap_or(&[]);
                if crate::tls::is_text(rest) {
                    ann.tls = Some(Box::default());
                    ann.reasm = Some(Box::new(note));
                    return;
                }
                note.chain.push("tls");
                #[allow(clippy::cast_possible_truncation)]
                let start = seg.seq.wrapping_add(tail as u32);
                (rest, start)
            }
            Step::Ends {
                data,
                start,
                length,
                tcp,
                segments,
            } => {
                joined = data;
                note.tcp = tcp;
                if mark == (Mark::Flagged { read: false }) || crate::tls::is_text(&joined) {
                    if mark != (Mark::Flagged { read: false }) {
                        let input = HttpInput {
                            seq: self.pair(dir).0.relative(start, prefs),
                            fin: seg.flags & FIN != 0,
                            payload: joined,
                            candidate: true,
                            ..HttpInput::default()
                        };
                        let held = (&input, frame, segments);
                        ann.strip_http |= self.text(seg, dir, held, plan, &mut note);
                        if note.chain.is_empty() && !note.tcp.is_empty() {
                            note.chain.extend(["data", "tcp.segments"]);
                        }
                        if let Some(tap) = tap.filter(|_| ann.strip_http) {
                            *tap = Some(input);
                        }
                    }
                    ann.tls = Some(Box::default());
                    ann.reasm = Some(Box::new(note));
                    return;
                }
                note.chain.extend(["tls", "tcp.segments"]);
                if joined.len() > length {
                    note.chain.push("tls");
                    twice = true;
                }
                (&joined[..], start)
            }
        };
        let registered = seg.tls.unwrap_or(seg.tls_app != 0);
        let state = self.tls_state(seg.compat);
        if registered && state.app_port == 0 {
            state.app_port = seg.tls_app;
        }
        state.number(streams);
        let mut list = Vec::new();
        let mut sink = crate::tls::Sink::List(&mut list, plan);
        if twice {
            crate::tls::stream(state, &mut sink);
        }
        // The direction in which the port that TLS owns sends.
        let server = match seg.tls_app {
            0 => 1,
            app if app == seg.sport => dir,
            _ => 1 - dir,
        };
        let from = crate::tls::Origin {
            dir,
            server: registered.then_some(server),
            frame,
        };
        let wire = if cut { wire } else { data.len() };
        match crate::tls::dissect(data, wire, state, from, &mut sink) {
            Some(true) => note.chain.push("_ws.short"),
            Some(false) => {
                if note.chain.is_empty() {
                    note.chain.push("tls");
                }
                note.chain.push("_ws.malformed");
            }
            None => {}
        }
        let settled = state.settled();
        if desegment && !matches!(mark, Mark::Flagged { .. }) {
            let (end, cut) = crate::tls::complete_end(data, settled);
            if let Some(rest) = data.get(end..).filter(|_| cut) {
                #[allow(clippy::cast_possible_truncation)]
                let start = start.wrapping_add(end as u32);
                let held = self.pair(dir).0.tls.get_or_insert_with(Box::default);
                held.hold(start, rest.to_vec(), frame, settled);
            }
        }
        if !note.chain.is_empty() {
            ann.reasm = Some(Box::new(note));
        }
        ann.tls = Some(Box::new(crate::tls::Packed::new(&list)));
    }

    /// DNS over TCP. Without reassembly a message whose length runs past the end of a segment
    /// takes the start of the next segments of the same direction as its rest (only with
    /// `tcp.analyze_sequence_numbers`). With reassembly the
    /// segments are held until the message is complete, and the frame that completes it shows it.
    fn dns(
        &mut self,
        seg: &TcpSeg,
        dir: usize,
        (frame, payload, whole): (u32, Option<&[u8]>, Option<&[u8]>),
        prefs: Prefs,
        plan: &FieldPlan,
        ann: &mut Annotation,
    ) {
        // An IP fragment has no known segment length: it is read on its own.
        let Some(data) = payload
            .or(whole)
            .filter(|p| seg.dns && !p.is_empty() && seg.seglen.is_some())
        else {
            return;
        };
        let (fwd, _) = self.pair(dir);
        let rel = fwd.relative(seg.seq, prefs);
        let st = fwd.dns.get_or_insert_with(Box::default);
        let mut scratch = crate::dissect::Fields::scratch_for(seg.compat, plan);
        let mut note = ReasmNote::default();
        if payload.is_none() || !prefs.desegment {
            if ann.drop_payload || !prefs.analyze {
                return; // tshark carries the message over only with the sequence analysis on
            }
            if prefs.desegment {
                // A segment cut short by the capture is not reassembled: it is read from its first
                // byte, whatever came before, and the plain dissection did that.
                let size = seg.seglen.map_or(0, |n| n as usize);
                let last = crate::dns::dissect_tcp(data, 0, data.len(), seg.mdns, &mut scratch);
                if let Some((start, end)) = last.filter(|&(_, end)| end > size) {
                    st.held.cut_short(rel, start, end);
                }
                return;
            }
            if st.read_alone(rel, seg.mdns, data, &mut scratch) == 0 {
                return;
            }
        } else {
            let input = crate::reasm::Input {
                frame,
                seq: rel,
                fin: false,
                payload: data,
                candidate: true,
                role: ann.role,
                keep: 0,
            };
            let o = st.held.feed(&input, seg.mdns, &mut scratch);
            ann.joined |= o.joined;
            ann.marks.mark(SegmentMarks::MESSY, o.odd);
            if !o.touched {
                return; // the plain dissection of the segment holds
            }
            note.tcp = o.tcp;
            note.show_flagged = ann.role == Role::Repeat;
            if o.odd {
                scratch.note_line("(odd)", String::new);
            }
        }
        note.txs = std::mem::take(&mut scratch.5.dns);
        note.dns = Some(scratch.0);
        note.chain = scratch.11;
        ann.reasm = Some(Box::new(note));
    }

    fn new(stream: u32, compat: Compat) -> Self {
        Self {
            stream,
            dirs: [Dir::new(compat), Dir::new(compat)],
            completeness: 0,
            web: None,
            asked: None,
            tls: None,
            http_bound: false,
            http_upgraded: false,
            offers_ce: false,
            counts_ce: false,
            cut: false,
            handshake_rtt: 0,
            last_syn_ts: 0,
            first_ts: 0,
            last_ts: 0,
            held: 0,
            last_frame: 0,
        }
    }

    /// Bytes the reassembly holds for this conversation.
    fn reasm_size(&self) -> usize {
        let nothing = |d: &Dir| d.reasm.is_none() && d.tls.is_none() && d.dns.is_none();
        // the URI of the request a response will show is held as well (#64)
        // (the capacities of the strings the slot keeps; the slot itself is part of the
        // conversation, like its other state)
        let asked = self
            .asked
            .as_deref()
            .and_then(Option::as_ref)
            .map_or(0, Target::size);
        if self.web.is_none() && self.dirs.iter().all(nothing) {
            return asked;
        }
        asked
            + self
                .dirs
                .iter()
                .map(|d| {
                    d.reasm.as_deref().map_or(0, crate::reasm::Pending::size)
                        + d.tls.as_deref().map_or(0, crate::tls_reasm::Held::size)
                        + d.dns.as_deref().map_or(0, |dns| dns.held.size())
                })
                .sum::<usize>()
            + self.web.as_deref().map_or(0, |w| {
                w.stash
                    .iter()
                    .flatten()
                    .map(crate::reasm::Pending::size)
                    .sum::<usize>()
                    + w.tunnel
                        .as_ref()
                        .map_or(0, |t| size_of::<Self>() + t.conv.reasm_size())
            })
            + self.tls.as_deref().map_or(0, crate::tls::State::size)
    }

    /// Splits the two directions into (this segment's, the other one's).
    fn pair(&mut self, dir: usize) -> (&mut Dir, &mut Dir) {
        let [a, b] = &mut self.dirs;
        if dir == 0 { (a, b) } else { (b, a) }
    }

    #[inline]
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn segment(
        &mut self,
        s: &TcpSeg,
        dir: usize,
        frame: u32,
        ts: Ns,
        prefs: Prefs,
        mut ta: Option<Ta>,
        fresh: bool,
    ) -> Annotation {
        let flags = s.flags;
        let mut seq = s.seq;
        let mut ack = s.ack;
        let seglen = s.seglen;
        {
            let (fwd, _) = self.pair(dir);
            fwd.sack.clear();
        }
        let v42 = s.compat.is_40_or_42();
        // The first segment of a direction fixes its base: the SYN's own number, or one below the
        // first data seen when the handshake is missing. 4.2 does this only for a segment whose
        // length is known; 4.6 for any segment that is not an ICMP-quoted copy.
        if if v42 { seglen.is_some() } else { !s.in_error } {
            let (fwd, rev) = self.pair(dir);
            if !fwd.marks.has(Marks::BASE) {
                fwd.base_seq = if flags & SYN != 0 {
                    s.seq
                } else {
                    s.seq.wrapping_sub(1)
                };
                fwd.marks.set(Marks::BASE, true);
            }
            if !rev.marks.has(Marks::BASE) && flags & ACK != 0 {
                rev.base_seq = s.ack.wrapping_sub(1);
                rev.marks.set(Marks::BASE, true);
            }
        }
        if let Some(len) = seglen {
            // The analysis needs the window field, which 4.6 may not have captured.
            if prefs.analyze && (v42 || s.has_window) {
                self.analyze(s, dir, frame, ts, len, &mut ta);
            }
        }
        if !v42 && s.sack_option && prefs.analyze {
            // 4.6: the SACK option dissector takes back a window update found by the analysis (a
            // segment that carries SACK blocks is a duplicate ACK whatever its window).
            if let Some(t) = ta.as_mut().filter(|t| t.flags & flag::WINDOW_UPDATE != 0) {
                t.flags = (t.flags & !flag::WINDOW_UPDATE) | flag::DUPLICATE_ACK;
                let (fwd, _) = self.pair(dir);
                fwd.dup_count += 1;
                t.dupack_num = fwd.dup_count;
                t.dupack_frame = fwd.dup_run_frame;
            }
        }
        if prefs.analyze && prefs.relative && if v42 { seglen.is_some() } else { !s.in_error } {
            let (fwd, rev) = self.pair(dir);
            seq = s.seq.wrapping_sub(fwd.base_seq);
            if flags & ACK != 0 {
                ack = s.ack.wrapping_sub(rev.base_seq);
            }
        }
        let mut out = Annotation {
            marks: SegmentMarks(if prefs.desegment {
                0
            } else {
                SegmentMarks::OPEN
            }),
            analyze: prefs.analyze,
            show_seq: !s.seq_shown,
            stream: self.stream,
            seq,
            ack,
            show_ack: false,
            show_analysis: false,
            drop_payload: false,
            drop_chain: false,
            role: Role::Plain,
            joined: false,
            loose: Loose::None,
            ta: TaOut::default(),
            initial_rtt: 0,
            since_first: 0,
            since_last: 0,
            strip_http: false,
            reasm: None,
            bound: None,
            uris: None,
            tls: None,
        };
        if s.bogus_header {
            return out;
        }
        out.show_ack = true;
        // The window of a SYN is not scaled, and an option counts from the next segment of its
        // direction on. Up to 4.4 a segment of unknown length shows the window as it was sent.
        if flags & SYN == 0 && (seglen.is_some() || !s.compat.dissects_like_42()) {
            out.marks.scaled(self.pair(dir).0.scale);
        }
        self.track(s, dir, ts, prefs, fresh, seglen);
        {
            let (fwd, _) = self.pair(dir);
            if let Some(sh) = s.wscale {
                fwd.scale = i16::from(sh);
            }
            fwd.sack.clone_from(&s.sack);
        }
        if !s.options_ok {
            return out;
        }
        if flags & SYN != 0 {
            self.verify_window_scaling(flags & ACK != 0, dir);
        }
        out.show_analysis = true;
        let found = if prefs.analyze {
            ta.map_or(0, |t| t.flags)
        } else {
            0
        };
        let known = self.pair(dir).0.known(s.seq);
        if prefs.desegment {
            // (on 4.2 and 4.4 one out of order counts as read, a repeated one does not)
            out.joined =
                (!known || found & flag::OUT_OF_ORDER != 0) && found & flag::KEEP_ALIVE == 0;
            out.role = Role::of(found, known, s.compat);
            if s.cut && out.role == Role::Repeat {
                // A segment cut short by the capture is left out of the reassembly: it is read
                // whatever was seen before (observed on 4.2.2, 4.4.7 and 4.6.4).
                out.role = Role::New;
            }
            out.drop_payload = matches!(out.role, Role::Repeat | Role::Muted);
        } else {
            // A spurious retransmission loses its application fields on 4.6 only, and so does a
            // fast one.
            let mut dropped = flag::RETRANSMISSION | flag::OUT_OF_ORDER | flag::KEEP_ALIVE;
            if s.compat.is_46() {
                dropped |= flag::FAST_RETRANSMISSION | flag::SPURIOUS_RETRANSMISSION;
            }
            out.drop_payload = found & dropped != 0;
        }
        out.drop_chain = out.drop_payload;
        if prefs.analyze
            && seglen.is_some_and(|n| n > 0)
            && ta.is_some_and(|t| t.flags & flag::KEEP_ALIVE != 0)
        {
            out.loose = Loose::Probe;
        }
        out.initial_rtt = self.handshake_rtt;
        if let Some(t) = ta {
            out.ta = TaOut {
                exists: true,
                flags: t.flags,
                dupack_num: t.dupack_num,
                dupack_frame: t.dupack_frame,
                frame_acked: t.frame_acked,
                rtt: t.rtt,
                rto: t.rto,
                rto_frame: t.rto_frame,
                bytes_in_flight: t.bytes_in_flight,
                push_bytes_sent: t.push_bytes_sent,
                partial: t.partial,
                // 4.4.19 has no `tcp.analysis.ambiguous_ack` field (#584).
                karn: t.ambiguous && s.compat != Compat::V44,
            };
        }
        out
    }

    /// Moves the clock to a segment at `ts`, which may be the first one (`starts`), and returns the
    /// time since the first segment and since the one before. Every segment counts, also one that
    /// shows no times and one quoted in an ICMP error. Both are negative when the capture goes
    /// back in time.
    fn tick(&mut self, ts: Ns, starts: bool) -> (Ns, Ns) {
        if starts {
            (self.first_ts, self.last_ts) = (ts, ts);
        }
        let before = std::mem::replace(&mut self.last_ts, ts);
        (ts.saturating_sub(self.first_ts), ts.saturating_sub(before))
    }

    /// The per-conversation bookkeeping after the TCP header was found sane: completeness, the
    /// handshake round trip.
    fn track(
        &mut self,
        s: &TcpSeg,
        dir: usize,
        ts: Ns,
        prefs: Prefs,
        fresh: bool,
        seglen: Option<u32>,
    ) {
        let flags = s.flags;
        let has_data = seglen.is_some_and(|n| n > 0);
        let syn = flags & SYN != 0;
        let ack = flags & ACK != 0;
        if fresh {
            self.completeness = 0;
        }
        if syn && !ack {
            if fresh {
                self.completeness |= COMPLETE_SYN;
                if has_data {
                    self.completeness |= COMPLETE_DATA;
                }
            }
            self.last_syn_ts = ts;
        }
        if syn && ack {
            self.completeness |= COMPLETE_SYNACK;
        }
        if ack && !syn {
            self.completeness |= if has_data {
                COMPLETE_DATA
            } else {
                COMPLETE_ACK
            };
        }
        if flags & (FIN | ACK) == FIN | ACK {
            self.completeness |= COMPLETE_FIN;
        }
        if flags & RST != 0 {
            self.completeness |= COMPLETE_RST;
        }
        let rtt_open = self.last_syn_ts != 0 && self.handshake_rtt == 0;
        let handshake_start = self.last_syn_ts;
        let (fwd, _) = self.pair(dir);
        if syn {
            fwd.awaiting_first_ack = true;
        }
        if prefs.analyze && ack && !syn {
            fwd.awaiting_first_ack = false;
            if rtt_open {
                self.handshake_rtt = ts - handshake_start;
            }
        }
    }

    /// Window scaling is used only if both ends offered it.
    fn verify_window_scaling(&mut self, is_synack: bool, dir: usize) {
        let (fwd, rev) = self.pair(dir);
        if fwd.scale == -1 {
            fwd.scale = -2;
            rev.scale = -2;
        } else if is_synack && rev.scale == -2 {
            fwd.scale = -2;
        }
    }

    /// The sequence analysis of one segment; the findings go into `ta`.
    #[allow(clippy::too_many_lines)]
    fn analyze(
        &mut self,
        s: &TcpSeg,
        dir: usize,
        frame: u32,
        ts: Ns,
        seglen: u32,
        ta: &mut Option<Ta>,
    ) {
        use flag::{
            ACK_LOST_PACKET, DUPLICATE_ACK, FAST_RETRANSMISSION, KEEP_ALIVE, KEEP_ALIVE_ACK,
            LOST_PACKET, OUT_OF_ORDER, RETRANSMISSION, SPURIOUS_RETRANSMISSION, WINDOW_FULL,
            WINDOW_UPDATE, ZERO_WINDOW, ZERO_WINDOW_PROBE, ZERO_WINDOW_PROBE_ACK,
        };
        const FAST_WINDOW: Ns = 20_000_000;
        fn mark(ta: &mut Option<Ta>, bits: u16) {
            ta.get_or_insert_with(Ta::default).flags |= bits;
        }
        fn has(ta: Option<&Ta>, bits: u16) -> bool {
            ta.is_some_and(|t| t.flags & bits != 0)
        }

        let v42 = s.compat.is_40_or_42();
        // 4.4 classifies retransmissions and out-of-order segments like 4.2 (observed on 4.4.19, #662).
        let class42 = v42 || s.compat == Compat::V44;
        let flags = s.flags;
        let (seq, ack) = (s.seq, s.ack);
        let window = u32::from(s.window);
        let synfin = u32::from(flags & (SYN | FIN) != 0);
        let plain = flags & (SYN | FIN | RST) == 0;
        let acking = flags & ACK != 0;
        let threshold = if self.handshake_rtt != 0 {
            self.handshake_rtt
        } else {
            3_000_000
        };
        let (me, peer) = self.pair(dir);

        if acking {
            peer.flight_ok = true;
        }

        // Classification: the first matches end it early.
        'classify: {
            let at_next = seq == me.next_seq;
            let same_ack = ack == me.last_ack;
            if seglen == 1 && at_next && peer.window == 0 {
                mark(ta, ZERO_WINDOW_PROBE);
                break 'classify;
            }
            if window == 0 && plain {
                mark(ta, ZERO_WINDOW);
            }
            if me.next_seq != 0 && gt(seq, me.next_seq) && flags & RST == 0 {
                mark(ta, LOST_PACKET);
                me.flight_ok = false;
            }
            if seglen <= 1 && seq == me.next_seq.wrapping_sub(1) && plain {
                mark(ta, KEEP_ALIVE);
            }
            if seglen == 0 && window != 0 && window != me.window && at_next && same_ack && plain {
                mark(ta, WINDOW_UPDATE);
            }
            if seglen > 0 && peer.scale != -1 && plain {
                let shift = if peer.scale == -2 || peer.awaiting_first_ack {
                    0
                } else {
                    u32::try_from(peer.scale).unwrap_or(0)
                };
                let edge = peer.last_ack.wrapping_add(peer.window.wrapping_shl(shift));
                if seq.wrapping_add(seglen) == edge {
                    mark(ta, WINDOW_FULL);
                }
            }
            let quiet = seglen == 0 && window == me.window && at_next && plain;
            if quiet && window != 0 && same_ack && peer.prev_flags & KEEP_ALIVE != 0 {
                mark(ta, KEEP_ALIVE_ACK);
                break 'classify;
            }
            let ack_plus_one = ack == me.last_ack.wrapping_add(1);
            if quiet
                && window == 0
                && (same_ack || ack_plus_one)
                && peer.prev_flags & ZERO_WINDOW_PROBE != 0
            {
                mark(ta, ZERO_WINDOW_PROBE_ACK);
                if ack_plus_one {
                    peer.next_seq = ack;
                    peer.ackable_edge = ack;
                }
                break 'classify;
            }
            if quiet && window != 0 && same_ack {
                me.dup_count += 1;
                let t = ta.get_or_insert_with(Ta::default);
                t.flags |= DUPLICATE_ACK;
                t.dupack_num = me.dup_count;
                t.dupack_frame = me.dup_run_frame;
            }
        }

        if ack != me.last_ack {
            me.dup_run_frame = frame;
            me.dup_count = 0;
        }

        // An ACK beyond anything seen from the other side.
        if acking && peer.ackable_edge != 0 && gt(ack, peer.ackable_edge) {
            ta.get_or_insert_with(Ta::default);
            if ack == me.last_ack.wrapping_add(1)
                && seq == me.next_seq
                && peer.prev_flags & ZERO_WINDOW_PROBE != 0
            {
                peer.next_seq = ack;
                peer.ackable_edge = ack;
                mark(ta, WINDOW_UPDATE);
            } else if v42 {
                let inside = peer
                    .unacked
                    .iter()
                    .any(|u| gt(ack, u.seq) && le(ack, u.next_seq));
                if inside {
                    peer.ackable_edge = ack;
                } else {
                    mark(ta, ACK_LOST_PACKET);
                    let mut edge = ack;
                    for u in &peer.unacked {
                        if u.seq == edge {
                            edge = u.next_seq;
                        }
                    }
                    peer.ackable_edge = edge;
                }
            } else {
                mark(ta, ACK_LOST_PACKET);
                let mut run: Option<(u32, u32)> = None;
                for u in &peer.unacked {
                    if !ge(u.seq, ack) {
                        continue;
                    }
                    run = match run {
                        Some((lo, hi)) if u.next_seq == lo => Some((u.seq, hi)),
                        _ => Some((u.seq, u.next_seq)),
                    };
                }
                peer.ackable_edge = match run {
                    Some((lo, hi)) if lo == ack && gt(hi, ack) => hi,
                    _ => ack,
                };
            }
        }

        // Retransmissions, fast and spurious ones, and segments out of order.
        if (seglen > 0 || synfin != 0) && !has(ta.as_ref(), KEEP_ALIVE) {
            let end = seq.wrapping_add(seglen);
            let behind = me.next_seq != 0
                && lt(seq, me.next_seq)
                && !(seglen > 1 && seq == me.next_seq.wrapping_sub(1));
            let full_end = end.wrapping_add(synfin);
            let ooo_shape = full_end != me.next_seq || me.last_len == 0;
            let rto_of = |me: &Dir| {
                let mut rto = (ts - me.next_seq_ts, me.next_seq_frame);
                for u in &me.unacked {
                    if ge(u.seq, seq) {
                        rto = (ts - u.ts, u.frame);
                    }
                }
                rto
            };
            if seglen > 0 && peer.last_ack != 0 && le(end, peer.last_ack) {
                mark(ta, SPURIOUS_RETRANSMISSION);
            } else if class42 {
                let since_peer = ts - peer.last_ts;
                let covered = me
                    .unacked
                    .iter()
                    .any(|u| ge(seq, u.seq) && le(end, u.next_seq));
                // A time base that is negative (the capture's timestamps go backwards) never
                // satisfies the "within the window" tests.
                let since_next = ts - me.next_seq_ts;
                if behind
                    && peer.dup_count >= 2
                    && peer.last_ack == seq
                    && (0..FAST_WINDOW).contains(&since_peer)
                {
                    mark(ta, FAST_RETRANSMISSION);
                } else if behind && (0..threshold).contains(&since_next) && !covered && ooo_shape {
                    mark(ta, OUT_OF_ORDER);
                } else if behind {
                    let (rto, rto_frame) = rto_of(me);
                    let t = ta.get_or_insert_with(Ta::default);
                    t.flags |= RETRANSMISSION;
                    t.rto = rto;
                    t.rto_frame = rto_frame;
                }
            } else if behind {
                // 4.4 still refuses a negative time since the peer's last segment; 4.6 treats it as 0.
                let raw_since_peer = ts - peer.last_ts;
                let since_peer = if s.compat == Compat::V44 {
                    raw_since_peer
                } else {
                    raw_since_peer.max(0)
                };
                let sack_misses = !peer.sack.is_empty()
                    && !peer.sack.iter().any(|&(l, r)| le(l, seq) && ge(r, end));
                if (0..FAST_WINDOW).contains(&since_peer)
                    && peer.dup_count >= 2
                    && (peer.last_ack == seq || sack_misses)
                {
                    mark(ta, FAST_RETRANSMISSION);
                } else {
                    let holder = me
                        .unacked
                        .iter_mut()
                        .find(|u| ge(seq, u.seq) && le(full_end, u.next_seq));
                    let found = holder.is_some();
                    if let Some(u) = holder {
                        u.resent = true;
                        ta.get_or_insert_with(Ta::default);
                    }
                    if since_peer < threshold && !found && ooo_shape {
                        mark(ta, OUT_OF_ORDER);
                    } else {
                        let (rto, rto_frame) = rto_of(me);
                        let t = ta.get_or_insert_with(Ta::default);
                        t.flags |= RETRANSMISSION;
                        t.rto = rto;
                        t.rto_frame = rto_frame;
                    }
                }
            }
        }

        // Bookkeeping.
        let probe = has(ta.as_ref(), ZERO_WINDOW_PROBE);
        let resent = has(
            ta.as_ref(),
            RETRANSMISSION | FAST_RETRANSMISSION | SPURIOUS_RETRANSMISSION,
        );
        let mut recorded = false;
        if (seglen > 0 || synfin != 0) && me.unacked.len() < MAX_UNACKED {
            me.unacked.push_front(Unacked {
                frame,
                seq,
                next_seq: seq.wrapping_add(seglen).wrapping_add(synfin),
                ts,
                resent,
            });
            recorded = true;
        }
        let end = seq
            .wrapping_add(seglen)
            .wrapping_add(if recorded { synfin } else { 0 });
        if me.next_seq == 0 || gt(end, me.next_seq.wrapping_add(synfin)) {
            me.last_len = seglen.to_le_bytes()[0];
        }
        if !probe {
            if me.next_seq == 0 || gt(end, me.next_seq) {
                me.next_seq = end;
                me.next_seq_frame = frame;
                me.next_seq_ts = ts;
            }
            if me.ackable_edge == 0 || seq == me.ackable_edge {
                me.ackable_edge = me.next_seq;
            }
        }
        me.window = window;
        me.last_ack = ack;
        me.last_ts = ts;
        me.prev_flags = ta.map_or(0, |t| t.flags);

        // What this ACK acknowledges of the other side's segments.
        let mut i = 0;
        while let Some(u) = peer.unacked.get_mut(i) {
            if ack == u.next_seq {
                let t = ta.get_or_insert_with(Ta::default);
                t.frame_acked = u.frame;
                t.rtt = ts - u.ts;
                if !v42 {
                    t.partial = false;
                    t.ambiguous = u.resent;
                }
                peer.unacked.remove(i);
            } else if gt(ack, u.seq) && le(ack, u.next_seq) {
                u.seq = ack;
                if !v42 {
                    let t = ta.get_or_insert_with(Ta::default);
                    t.frame_acked = u.frame;
                    t.rtt = ts - u.ts;
                    t.partial = true;
                    t.ambiguous = u.resent;
                }
                i += 1;
            } else if gt(u.next_seq, ack) {
                i += 1;
            } else {
                peer.unacked.remove(i);
            }
        }

        // Bytes in flight and bytes since the last PSH.
        if seglen > 0 && !me.unacked.is_empty() && me.flight_ok {
            let base = me.base_seq;
            let mut lo = u32::MAX;
            let mut hi = 0u32;
            for u in &me.unacked {
                lo = lo.min(u.seq.wrapping_sub(base));
                hi = hi.max(u.next_seq.wrapping_sub(base));
            }
            let mut flight = hi.wrapping_sub(lo);
            for &(l, r) in &peer.sack {
                flight = flight.wrapping_sub(r.wrapping_sub(l));
            }
            let push = flags & PSH != 0;
            // After a PSH the count starts again from this segment.
            me.since_push = if me.marks.has(Marks::PUSHED) {
                seglen
            } else {
                me.since_push.wrapping_add(seglen)
            };
            me.marks.set(Marks::PUSHED, push);
            let t = ta.get_or_insert_with(Ta::default);
            if flight > 0 && flight < 2_000_000_000 {
                t.bytes_in_flight = flight - synfin;
            }
            t.push_bytes_sent = me.since_push;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The per-conversation cost quoted in `docs/benchmarks.md`: keep it from growing unnoticed.
    #[test]
    fn state_sizes() {
        eprintln!(
            "Conv {} Dir {} Key {} Unacked {} Annotation {}",
            std::mem::size_of::<Conv>(),
            std::mem::size_of::<Dir>(),
            std::mem::size_of::<Key>(),
            std::mem::size_of::<Unacked>(),
            std::mem::size_of::<Annotation>()
        );
        assert!(std::mem::size_of::<Conv>() <= 416);
        assert!(std::mem::size_of::<Unacked>() <= 32);
        assert!(std::mem::size_of::<Annotation>() <= 128);
    }
}
