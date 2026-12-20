//! TCP conversations: stream numbering, relative sequence numbers and sequence analysis.
//!
//! The dissector in [`mod@crate::dissect`] is stateless; a [`Flows`] value is the state that goes with
//! it. Feed it every frame in file order: [`Flows::annotate`] looks at what the dissector learned
//! about a TCP segment (a [`TcpSeg`]), updates the conversation it belongs to and returns an
//! [`Annotation`] with the fields that only make sense with that history (`tcp.stream`, the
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
// signed nanoseconds, and the analysis state mirrors tshark's flag-per-fact structures.
#![allow(
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::struct_excessive_bools
)]

use crate::capture::Frame;
use crate::dissect::{Compat, Fields, dissect_as};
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

/// The most unacknowledged segments remembered per direction (tshark's own bound).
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

/// An IPv4 or IPv6 address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Addr {
    len: u8,
    b: [u8; 16],
}

impl Addr {
    /// An address from its 4 or 16 bytes; anything else gives `None`.
    #[must_use]
    pub fn new(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 4 && bytes.len() != 16 {
            return None;
        }
        let mut b = [0u8; 16];
        b.get_mut(..bytes.len())?.copy_from_slice(bytes);
        Some(Self {
            len: bytes.len() as u8,
            b,
        })
    }

    /// The address in the text form tshark prints (dotted quad, or RFC 5952 for IPv6).
    #[must_use]
    pub fn text(&self) -> String {
        let b = self.b.get(..usize::from(self.len)).unwrap_or_default();
        if self.len == 4 {
            b.iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(".")
        } else {
            crate::dissect::ipv6_addr(b)
        }
    }

    /// Whether this is an IPv4 address.
    #[must_use]
    pub fn is_v4(&self) -> bool {
        self.len == 4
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
    /// An option threw after the point where the analysis is shown: no payload dissection.
    pub(crate) late_throw: bool,
    /// The sequence number was already shown (a header quoted in an IPv4 error).
    pub(crate) seq_shown: bool,
    /// The release of tshark being imitated.
    pub(crate) compat: Compat,
    /// The window field was captured (it is what the sequence analysis needs).
    pub(crate) has_window: bool,
    /// The segment is the copy quoted inside an ICMP error.
    pub(crate) in_error: bool,
    /// A SACK option was reached while reading the options.
    pub(crate) sack_option: bool,
    /// The payload was handed to the application protocols (no RST, options sane).
    pub(crate) app: bool,
    /// The payload looks like HTTP to tshark (a port it owns, or its heuristic).
    pub(crate) http_candidate: bool,
    /// The HTTP in the payload handed the conversation to another protocol (HTTP/2 or an
    /// upgrade the HTTP dissector does not follow).
    pub(crate) http_switch: bool,
    /// The capture ends before the end of the payload (snaplen).
    pub(crate) cut: bool,
    /// Where the payload lies: while dissecting its address, afterwards its offset in the frame.
    pub(crate) payload_at: usize,
    pub(crate) payload_len: usize,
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
    nextseq: u32,
    ts: Ns,
    /// The segment was retransmitted (an ACK for it is ambiguous, in Karn's sense).
    karn: bool,
}

/// One direction of a conversation.
#[derive(Debug, Clone)]
struct Dir {
    base_seq: u32,
    base_set: bool,
    /// Window scale shift; -1 unknown, -2 not in use.
    win_scale: i16,
    /// Last window seen (as sent), `u32::MAX` before the first.
    window: u32,
    valid_bif: bool,
    is_first_ack: bool,
    last_flags: u16,
    /// FIN seen from this side (for the completeness bits only the conversation matters).
    // Sequence analysis state.
    nextseq: u32,
    nextseq_frame: u32,
    nextseq_time: Ns,
    maxseq_to_be_acked: u32,
    lastack: u32,
    lastack_time: Ns,
    lastnondupack: u32,
    dupacknum: u32,
    lastacklen: u8,
    /// Newest first, as the analysis walks it.
    segs: VecDeque<Unacked>,
    sack: Vec<(u32, u32)>,
    push_bytes_sent: u32,
    push_set_last: bool,
    /// The HTTP message being reassembled in this direction.
    reasm: Option<Box<crate::reasm::Pending>>,
}

impl Dir {
    fn new(compat: Compat) -> Self {
        Self {
            base_seq: 0,
            base_set: false,
            win_scale: -1,
            window: u32::MAX,
            // 4.2 starts out trusting the bytes-in-flight figure, 4.6 waits for an ACK.
            valid_bif: compat == Compat::V42,
            is_first_ack: false,
            last_flags: 0,
            nextseq: 0,
            nextseq_frame: 0,
            nextseq_time: 0,
            maxseq_to_be_acked: 0,
            lastack: 0,
            lastack_time: 0,
            lastnondupack: 0,
            dupacknum: 0,
            lastacklen: 0,
            segs: VecDeque::new(),
            sack: Vec::new(),
            push_bytes_sent: 0,
            push_set_last: false,
            reasm: None,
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
    /// The HTTP requests not answered yet (which were HEAD ones).
    heads: crate::reasm::Heads,
    /// tshark's heuristic took the conversation for HTTP: every segment of it goes to HTTP.
    http_bound: bool,
    /// The HTTP dissector handed the conversation to HTTP/2 or an upgraded protocol: no more
    /// HTTP fields in it.
    http_upgraded: bool,
    ts_first_rtt: Ns,
    ts_mru_syn: Ns,
    /// The frame that last touched the conversation (for eviction).
    last_frame: u32,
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

/// What the sequence analysis found for one segment (tshark's "acked" structure).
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
    karn: bool,
}

/// The fields a conversation adds to a TCP frame. Small and `Copy`, so a viewer can keep one per
/// frame and apply it whenever the frame is dissected again.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Annotation {
    analyze: bool,
    show_seq: bool,
    stream: u32,
    seq: u32,
    ack: u32,
    nxtseq: Option<u32>,
    show_ack: bool,
    show_analysis: bool,
    /// The analysis marked the segment as one whose payload is not dissected (a retransmission,
    /// out-of-order or keep-alive): the application protocol fields are dropped.
    drop_payload: bool,
    ta: TaOut,
    initial_rtt: Ns,
    /// The segment took part in an HTTP message that spans segments: the HTTP fields of its own
    /// bytes are replaced by the ones of the messages that end in it.
    strip_http: bool,
    reasm: Option<Box<ReasmNote>>,
    /// The conversation was taken for HTTP by an earlier segment (no reassembly): the HTTP fields
    /// of a segment that does not look like HTTP by itself.
    bound_http: Vec<(&'static str, String)>,
}

/// What the reassembly adds to the frame that ends a message.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct ReasmNote {
    /// `tcp.reassembled.length`, `tcp.segment.count`, `tcp.segment`, `tcp.segments`.
    tcp: Vec<(&'static str, String)>,
    /// The HTTP fields of the finished messages.
    http: Vec<(&'static str, String)>,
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

impl Annotation {
    /// Adds the fields to a frame's list, right after its TCP fields.
    pub fn apply(&self, f: &mut Fields) {
        let mut out: Vec<(&'static str, String)> = Vec::with_capacity(6);
        out.push(("tcp.stream", self.stream.to_string()));
        if self.show_seq {
            out.push(("tcp.seq", self.seq.to_string()));
        }
        if let Some(n) = self.nxtseq {
            out.push(("tcp.nxtseq", n.to_string()));
        }
        if self.show_ack {
            out.push(("tcp.ack", self.ack.to_string()));
        }
        if self.analyze && self.show_analysis && self.ta.exists {
            self.analysis_fields(&mut out);
        }
        if let Some(r) = &self.reasm {
            out.extend(r.tcp.iter().cloned());
        }
        // Right after the TCP fields: where the dissector said they end.
        let at = f.segment().map_or(f.0.len(), |s| s.at).min(f.0.len());
        if self.drop_payload {
            f.0.truncate(at);
        } else if self.strip_http {
            let mut i = 0;
            f.0.retain(|(name, _)| {
                i += 1;
                i <= at || !name.starts_with("http.")
            });
        }
        f.0.splice(at..at, out);
        if let Some(r) = self.reasm.as_ref().filter(|_| !self.drop_payload) {
            f.0.extend(r.http.iter().cloned());
        }
        if !self.drop_payload {
            f.0.extend(self.bound_http.iter().cloned());
        }
    }

    fn analysis_fields(&self, out: &mut Vec<(&'static str, String)>) {
        use flag::{
            ACK_LOST_PACKET, DUPLICATE_ACK, FAST_RETRANSMISSION, KEEP_ALIVE, KEEP_ALIVE_ACK,
            LOST_PACKET, OUT_OF_ORDER, RETRANSMISSION, REUSED_PORTS, SPURIOUS_RETRANSMISSION,
            WINDOW_FULL, WINDOW_UPDATE, ZERO_WINDOW, ZERO_WINDOW_PROBE, ZERO_WINDOW_PROBE_ACK,
        };
        let ta = &self.ta;
        let one = || "1".to_string();
        if ta.frame_acked != 0 {
            out.push(("tcp.analysis.acks_frame", ta.frame_acked.to_string()));
            if ta.partial {
                out.push(("tcp.analysis.partial_ack", one()));
            }
            if ta.karn {
                out.push(("tcp.analysis.ambiguous_ack", one()));
            }
            if ta.rtt != 0 {
                out.push(("tcp.analysis.ack_rtt", rel_time(ta.rtt)));
            }
        }
        if self.initial_rtt != 0 {
            out.push(("tcp.analysis.initial_rtt", rel_time(self.initial_rtt)));
        }
        if ta.bytes_in_flight != 0 {
            out.push((
                "tcp.analysis.bytes_in_flight",
                ta.bytes_in_flight.to_string(),
            ));
            out.push((
                "tcp.analysis.push_bytes_sent",
                ta.push_bytes_sent.to_string(),
            ));
        }
        if ta.flags == 0 {
            return;
        }
        out.push(("tcp.analysis.flags", one()));
        if ta.flags & REUSED_PORTS != 0 {
            out.push(("tcp.analysis.reused_ports", one()));
        }
        if ta.flags & RETRANSMISSION != 0 {
            out.push(("tcp.analysis.retransmission", one()));
            if ta.rto != 0 {
                out.push(("tcp.analysis.rto", rel_time(ta.rto)));
                out.push(("tcp.analysis.rto_frame", ta.rto_frame.to_string()));
            }
        }
        if ta.flags & FAST_RETRANSMISSION != 0 {
            out.push(("tcp.analysis.fast_retransmission", one()));
            out.push(("tcp.analysis.retransmission", one()));
        }
        if ta.flags & SPURIOUS_RETRANSMISSION != 0 {
            out.push(("tcp.analysis.spurious_retransmission", one()));
            out.push(("tcp.analysis.retransmission", one()));
        }
        if ta.flags & OUT_OF_ORDER != 0 {
            out.push(("tcp.analysis.out_of_order", one()));
        }
        if ta.flags & LOST_PACKET != 0 {
            out.push(("tcp.analysis.lost_segment", one()));
        }
        if ta.flags & ACK_LOST_PACKET != 0 {
            out.push(("tcp.analysis.ack_lost_segment", one()));
        }
        if ta.flags & WINDOW_UPDATE != 0 {
            out.push(("tcp.analysis.window_update", one()));
        }
        if ta.flags & WINDOW_FULL != 0 {
            out.push(("tcp.analysis.window_full", one()));
        }
        if ta.flags & KEEP_ALIVE != 0 {
            out.push(("tcp.analysis.keep_alive", one()));
        }
        if ta.flags & KEEP_ALIVE_ACK != 0 {
            out.push(("tcp.analysis.keep_alive_ack", one()));
        }
        if ta.dupack_num != 0 {
            if ta.flags & DUPLICATE_ACK != 0 {
                out.push(("tcp.analysis.duplicate_ack", one()));
            }
            out.push(("tcp.analysis.duplicate_ack_num", ta.dupack_num.to_string()));
            out.push((
                "tcp.analysis.duplicate_ack_frame",
                ta.dupack_frame.to_string(),
            ));
            out.push(("tcp.analysis.duplicate_ack", one()));
        }
        if ta.flags & ZERO_WINDOW_PROBE != 0 {
            out.push(("tcp.analysis.zero_window_probe", one()));
        }
        if ta.flags & ZERO_WINDOW != 0 {
            out.push(("tcp.analysis.zero_window", one()));
        }
        if ta.flags & ZERO_WINDOW_PROBE_ACK != 0 {
            out.push(("tcp.analysis.zero_window_probe_ack", one()));
        }
    }
}

/// Whether the value of field `name` can depend on the conversation a segment belongs to: the
/// fields the table adds, and the application protocol fields it can take away (a retransmitted
/// segment is not handed to HTTP or DNS). A run that asks for no such field (and has no display
/// filter, which may use any) can leave the table out.
#[must_use]
pub fn depends_on_flows(name: &str) -> bool {
    matches!(name, "tcp.stream" | "tcp.seq" | "tcp.ack" | "tcp.nxtseq")
        || name.starts_with("tcp.analysis.")
        || name.starts_with("tcp.reassembled.")
        || name.starts_with("tcp.segment")
        || name.starts_with("http.")
        || name.starts_with("dns.")
}

/// The conversation table.
#[derive(Debug)]
pub struct Flows {
    prefs: Prefs,
    limits: Limits,
    map: HashMap<Key, Conv, BuildHasherDefault<Fx>>,
    /// Streams numbered so far (also those since dropped).
    streams: u32,
    /// Unacknowledged segments held over all conversations.
    segments: usize,
    /// Bytes held by the reassembly over all conversations.
    reasm_bytes: usize,
    /// Conversations dropped to stay within [`Limits`].
    evicted: u64,
}

impl Flows {
    /// An empty table.
    #[must_use]
    pub fn new(prefs: Prefs, limits: Limits) -> Self {
        Self {
            prefs,
            limits,
            map: HashMap::default(),
            streams: 0,
            segments: 0,
            reasm_bytes: 0,
            evicted: 0,
        }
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
                    released += c.dirs.iter().map(|d| d.segs.len()).sum::<usize>();
                    released_reasm += c.reasm_size();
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
    /// conversation adds to it; `None` when the frame has no TCP segment with a conversation.
    pub fn annotate(&mut self, fr: &Frame<'_>, f: &Fields) -> Option<Annotation> {
        // HTTP/2 on SSDP allocates TCP conversation data once per UDP conversation,
        // without displaying tcp.stream. Share the table's eviction and numbering.
        if let (Some((sport, dport)), Some((src, dst))) = (f.4, f.3) {
            let (key, _) = Key::endpoints((src, sport), (dst, dport), true);
            let conv = self.map.entry(key).or_insert_with(|| {
                let stream = self.streams;
                self.streams = stream.wrapping_add(1);
                Conv::new(stream, f.compat())
            });
            conv.last_frame = u32::try_from(fr.number).unwrap_or(u32::MAX);
            self.enforce_limits();
            return None;
        }
        let seg = f.segment()?;
        let payload = seg
            .payload_at
            .checked_add(seg.payload_len)
            .filter(|_| seg.app && !seg.cut && !seg.in_error)
            .and_then(|end| fr.data.get(seg.payload_at..end));
        Some(self.process(fr.number, fr.ts_sec, fr.ts_nsec, seg, payload))
    }

    /// Dissects `fr` like [`dissect_as`] and adds the conversation fields.
    pub fn dissect(&mut self, fr: &Frame<'_>, compat: Compat) -> Fields {
        let mut f = dissect_as(fr, compat);
        if let Some(a) = self.annotate(fr, &f) {
            a.apply(&mut f);
        }
        f
    }

    fn process(
        &mut self,
        frame_no: u64,
        secs: u64,
        nanos: u32,
        seg: &TcpSeg,
        payload: Option<&[u8]>,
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
            Conv::new(next_stream(), seg.compat)
        });
        // A SYN that cannot belong to the conversation seen so far starts a new one.
        let mut start_new = false;
        let fwd_set = conv.dirs.get(dir).is_some_and(|d| d.base_set);
        if flags & (SYN | ACK) == SYN && fwd_set {
            let base = conv.dirs.get(dir).map_or(0, |d| d.base_seq);
            if seg.seq != base || conv.completeness & (COMPLETE_RST | COMPLETE_FIN) != 0 {
                start_new = true;
            } else if let Some(d) = conv.dirs.get_mut(dir) {
                // A repeated SYN: carry on from the highest sequence number acknowledged.
                d.nextseq = d.maxseq_to_be_acked;
                ta.get_or_insert_with(Ta::default);
            }
        } else if flags & (SYN | ACK) == SYN {
            fresh = true;
        } else if flags & (SYN | ACK) == SYN | ACK && fwd_set {
            // A SYN-ACK with a sequence number other than the one seen before. 4.2 keeps the
            // conversation and takes the new number as the base; 4.6 (like for a SYN) also
            // starts a new conversation after a RST or FIN.
            let base = conv.dirs.get(dir).map_or(0, |d| d.base_seq);
            if seg.compat == Compat::V42 {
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
        let mut before = conv.dirs.iter().map(|d| d.segs.len()).sum::<usize>();
        let mut before_reasm = conv.reasm_size();
        if start_new {
            // The old conversation (and its unacknowledged segments) is replaced.
            *conv = Conv::new(next_stream(), seg.compat);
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
        let mut ann = conv.segment(seg, dir, frame, ts, prefs, ta, fresh);
        conv.http(seg, dir, (frame, payload), prefs.desegment, &mut ann);
        let after = conv.dirs.iter().map(|d| d.segs.len()).sum::<usize>();
        let after_reasm = conv.reasm_size();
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
    /// What the conversation's HTTP state adds to a segment: the reassembly (`desegment`), the
    /// HTTP fields of a segment the heuristic would not take once it has bound the conversation,
    /// and the end of HTTP after an upgrade.
    fn http(
        &mut self,
        seg: &TcpSeg,
        dir: usize,
        (frame, payload): (u32, Option<&[u8]>),
        desegment: bool,
        ann: &mut Annotation,
    ) {
        let upgraded = self.http_upgraded;
        if upgraded {
            ann.strip_http = true;
        }
        self.http_upgraded |= seg.http_switch;
        if let Some(payload) = payload.filter(|_| desegment && !upgraded) {
            let input = crate::reasm::Input {
                frame,
                seq: seg.seq,
                fin: seg.flags & FIN != 0,
                payload,
                candidate: seg.http_candidate || self.http_bound,
                flagged: ann.drop_payload,
            };
            let mut heads = self.heads;
            let (fwd, _) = self.pair(dir);
            let o = crate::reasm::feed(&mut fwd.reasm, &input, seg.compat, &mut heads);
            self.heads = heads;
            // A segment that does not look like HTTP by itself, in a conversation the heuristic
            // bound to HTTP: the plain dissection saw no message in it, the reassembly did.
            let found_in_bound = !seg.http_candidate && !o.http.is_empty();
            self.http_bound |= seg.http_candidate;
            if o.touched || found_in_bound {
                ann.strip_http = true;
                if !o.tcp.is_empty() || !o.http.is_empty() {
                    ann.reasm = Some(Box::new(ReasmNote {
                        tcp: o.tcp,
                        http: o.http,
                    }));
                }
            }
        }
        if !desegment && !upgraded {
            // tshark's heuristic bound the conversation to HTTP: from then on every segment goes
            // to HTTP, whether or not its own first line looks like a message.
            if let Some(payload) = payload.filter(|_| self.http_bound && !seg.http_candidate) {
                let mut scratch = crate::dissect::Fields::scratch(seg.compat);
                crate::http::dissect(payload, false, false, &mut scratch);
                self.http_upgraded |= scratch.6.switched;
                ann.bound_http = scratch.0;
            }
            self.http_bound |= seg.http_candidate;
        }
    }

    fn new(stream: u32, compat: Compat) -> Self {
        Self {
            stream,
            dirs: [Dir::new(compat), Dir::new(compat)],
            completeness: 0,
            heads: crate::reasm::Heads::default(),
            http_bound: false,
            http_upgraded: false,
            ts_first_rtt: 0,
            ts_mru_syn: 0,
            last_frame: 0,
        }
    }

    /// Bytes the reassembly holds for this conversation.
    fn reasm_size(&self) -> usize {
        self.dirs
            .iter()
            .filter_map(|d| d.reasm.as_deref())
            .map(crate::reasm::Pending::size)
            .sum()
    }

    /// Splits the two directions into (this segment's, the other one's).
    fn pair(&mut self, dir: usize) -> (&mut Dir, &mut Dir) {
        let [a, b] = &mut self.dirs;
        if dir == 0 { (a, b) } else { (b, a) }
    }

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
        let mut nxtseq = None;
        let seglen = s.seglen;
        {
            let (fwd, _) = self.pair(dir);
            fwd.sack.clear();
        }
        let v42 = s.compat == Compat::V42;
        // The first segment of a direction fixes its base: the SYN's own number, or one below the
        // first data seen when the handshake is missing. 4.2 does this only for a segment whose
        // length is known; 4.6 for any segment that is not an ICMP-quoted copy.
        if if v42 { seglen.is_some() } else { !s.in_error } {
            let (fwd, rev) = self.pair(dir);
            if !fwd.base_set {
                fwd.base_seq = if flags & SYN != 0 {
                    s.seq
                } else {
                    s.seq.wrapping_sub(1)
                };
                fwd.base_set = true;
            }
            if !rev.base_set && flags & ACK != 0 {
                rev.base_seq = s.ack.wrapping_sub(1);
                rev.base_set = true;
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
                fwd.dupacknum += 1;
                t.dupack_num = fwd.dupacknum;
                t.dupack_frame = fwd.lastnondupack;
            }
        }
        if prefs.analyze && prefs.relative && if v42 { seglen.is_some() } else { !s.in_error } {
            let (fwd, rev) = self.pair(dir);
            seq = s.seq.wrapping_sub(fwd.base_seq);
            if flags & ACK != 0 {
                ack = s.ack.wrapping_sub(rev.base_seq);
            }
        }
        if let Some(len) = seglen {
            let adv = u32::from(flags & (SYN | FIN) != 0);
            nxtseq = Some(seq.wrapping_add(len).wrapping_add(adv));
        }
        let mut out = Annotation {
            analyze: prefs.analyze,
            show_seq: !s.seq_shown,
            stream: self.stream,
            seq,
            ack,
            nxtseq: None,
            show_ack: false,
            show_analysis: false,
            drop_payload: false,
            ta: TaOut::default(),
            initial_rtt: 0,
            strip_http: false,
            reasm: None,
            bound_http: Vec::new(),
        };
        if s.bogus_header {
            return out;
        }
        out.nxtseq = nxtseq;
        out.show_ack = true;
        self.track(s, dir, ts, prefs, fresh, seglen);
        {
            let (fwd, _) = self.pair(dir);
            if let Some(sh) = s.wscale {
                fwd.win_scale = i16::from(sh);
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
        out.drop_payload = prefs.analyze
            && ta.is_some_and(|t| {
                t.flags & (flag::RETRANSMISSION | flag::OUT_OF_ORDER | flag::KEEP_ALIVE) != 0
            });
        out.initial_rtt = self.ts_first_rtt;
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
                karn: t.karn,
            };
        }
        out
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
        let mut comp = if fresh { 0 } else { self.completeness };
        let data = seglen.unwrap_or(0) > 0;
        if fresh && flags & (SYN | ACK) == SYN {
            comp |= COMPLETE_SYN;
            if data {
                comp |= COMPLETE_DATA;
            }
        }
        if flags & (SYN | ACK) == SYN | ACK {
            comp |= COMPLETE_SYNACK;
        }
        if flags & (SYN | ACK) == ACK {
            comp |= if data { COMPLETE_DATA } else { COMPLETE_ACK };
        }
        if flags & (FIN | ACK) == FIN | ACK {
            comp |= COMPLETE_FIN;
        }
        if flags & RST != 0 {
            comp |= COMPLETE_RST;
        }
        self.completeness = comp;
        if flags & SYN != 0 {
            if flags & ACK == 0 {
                self.ts_mru_syn = ts;
            }
            let (fwd, _) = self.pair(dir);
            fwd.is_first_ack = true;
        }
        if prefs.analyze && flags & (SYN | ACK) == ACK {
            if self.ts_mru_syn != 0 && self.ts_first_rtt == 0 {
                self.ts_first_rtt = ts - self.ts_mru_syn;
            }
            let (fwd, _) = self.pair(dir);
            fwd.is_first_ack = false;
        }
    }

    /// Window scaling is used only if both ends offered it.
    fn verify_window_scaling(&mut self, is_synack: bool, dir: usize) {
        let (fwd, rev) = self.pair(dir);
        if fwd.win_scale == -1 {
            fwd.win_scale = -2;
            rev.win_scale = -2;
        } else if is_synack && rev.win_scale == -2 {
            fwd.win_scale = -2;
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
        let first_rtt = self.ts_first_rtt;
        let v42 = s.compat == Compat::V42;
        let (fwd, rev) = self.pair(dir);
        let (seq, ack, flags, window) = (s.seq, s.ack, s.flags, u32::from(s.window));
        let synfinrst = flags & (SYN | FIN | RST);
        if flags & ACK != 0 {
            rev.valid_bif = true;
        }
        macro_rules! ta {
            () => {
                ta.get_or_insert_with(Ta::default)
            };
        }
        let mut skip_to_finished = false;
        // Zero window probe: one byte at the next expected number, into a zero window.
        if seglen == 1 && seq == fwd.nextseq && rev.window == 0 {
            ta!().flags |= flag::ZERO_WINDOW_PROBE;
            skip_to_finished = true;
        }
        if !skip_to_finished {
            if window == 0 && flags & (RST | FIN | SYN) == 0 {
                ta!().flags |= flag::ZERO_WINDOW;
            }
            // A hole before this segment.
            if fwd.nextseq != 0 && gt(seq, fwd.nextseq) && flags & RST == 0 {
                ta!().flags |= flag::LOST_PACKET;
                fwd.valid_bif = false;
            }
            // Keep-alive: no data (or one byte) starting one below the next expected number.
            if seglen <= 1 && seq == fwd.nextseq.wrapping_sub(1) && synfinrst == 0 {
                ta!().flags |= flag::KEEP_ALIVE;
            }
            // Window update: a bare segment, same numbers as before, new window.
            if seglen == 0
                && window != 0
                && window != fwd.window
                && seq == fwd.nextseq
                && ack == fwd.lastack
                && synfinrst == 0
            {
                ta!().flags |= flag::WINDOW_UPDATE;
            }
            // Window full: the data ends exactly at the edge of the window the peer advertised.
            if seglen > 0 && rev.win_scale != -1 && synfinrst == 0 {
                let shift = if rev.is_first_ack || rev.win_scale == -2 {
                    0
                } else {
                    rev.win_scale
                };
                let edge = rev
                    .lastack
                    .wrapping_add(rev.window.wrapping_shl(u32::from(shift.unsigned_abs())));
                if seq.wrapping_add(seglen) == edge {
                    ta!().flags |= flag::WINDOW_FULL;
                }
            }
            // The ACK of a keep-alive.
            if seglen == 0
                && window != 0
                && window == fwd.window
                && seq == fwd.nextseq
                && ack == fwd.lastack
                && rev.last_flags & flag::KEEP_ALIVE != 0
                && synfinrst == 0
            {
                ta!().flags |= flag::KEEP_ALIVE_ACK;
                skip_to_finished = true;
            }
            // The ACK of a zero window probe (the probe's byte may or may not be taken).
            if !skip_to_finished
                && seglen == 0
                && window == 0
                && window == fwd.window
                && seq == fwd.nextseq
                && (ack == fwd.lastack || ack == fwd.lastack.wrapping_add(1))
                && rev.last_flags & flag::ZERO_WINDOW_PROBE != 0
                && synfinrst == 0
            {
                ta!().flags |= flag::ZERO_WINDOW_PROBE_ACK;
                if ack == fwd.lastack.wrapping_add(1) {
                    rev.nextseq = ack;
                    rev.maxseq_to_be_acked = ack;
                }
                skip_to_finished = true;
            }
            // Duplicate ACK: a bare segment repeating the previous numbers and window.
            if !skip_to_finished
                && seglen == 0
                && window != 0
                && window == fwd.window
                && seq == fwd.nextseq
                && ack == fwd.lastack
                && synfinrst == 0
            {
                fwd.dupacknum += 1;
                let t = ta!();
                t.flags |= flag::DUPLICATE_ACK;
                t.dupack_num = fwd.dupacknum;
                t.dupack_frame = fwd.lastnondupack;
            }
        }
        // A changed ACK number ends a run of duplicates.
        if ack != fwd.lastack {
            fwd.lastnondupack = frame;
            fwd.dupacknum = 0;
        }
        // An ACK beyond everything the other side was seen to send.
        if rev.maxseq_to_be_acked != 0 && gt(ack, rev.maxseq_to_be_acked) && flags & ACK != 0 {
            let reopening = ack == fwd.lastack.wrapping_add(1)
                && seq == fwd.nextseq
                && rev.last_flags & flag::ZERO_WINDOW_PROBE != 0;
            if reopening {
                // The probe's byte was taken: the window opens again.
                rev.nextseq = ack;
                rev.maxseq_to_be_acked = ack;
                ta!().flags |= flag::WINDOW_UPDATE;
            } else if v42 {
                let mut inside_unacked = false;
                let mut tail = ack;
                for u in &rev.segs {
                    if gt(ack, u.seq) && le(ack, u.nextseq) {
                        inside_unacked = true;
                    }
                    if tail == u.seq {
                        tail = u.nextseq;
                    }
                }
                if inside_unacked {
                    rev.maxseq_to_be_acked = if gt(tail, ack) { ack } else { tail };
                } else {
                    rev.maxseq_to_be_acked = tail;
                    ta!().flags |= flag::ACK_LOST_PACKET;
                }
                ta!();
            } else {
                // 4.6 walks the unacknowledged segments (newest first) looking for the run of
                // contiguous segments above the ACK, and moves the limit to its right edge.
                let (mut left, mut right) = (0u32, 0u32);
                for u in &rev.segs {
                    if left == right {
                        left = u.seq;
                        right = u.nextseq;
                    }
                    if ge(u.seq, ack) {
                        if u.nextseq != left {
                            right = u.nextseq;
                        }
                        left = u.seq;
                    }
                }
                rev.maxseq_to_be_acked = if ack == left && gt(right, ack) {
                    right
                } else {
                    ack
                };
                ta!().flags |= flag::ACK_LOST_PACKET;
            }
        }
        // Retransmission, fast retransmission, spurious retransmission or out-of-order.
        if seglen > 0 || flags & (SYN | FIN) != 0 {
            let mut seq_not_advanced = fwd.nextseq != 0 && lt(seq, fwd.nextseq);
            let keepalive = ta.is_some_and(|t| t.flags & flag::KEEP_ALIVE != 0);
            if !keepalive {
                if seglen > 1 && fwd.nextseq.wrapping_sub(1) == seq {
                    seq_not_advanced = false;
                }
                if seglen > 0 && rev.lastack != 0 && le(seq.wrapping_add(seglen), rev.lastack) {
                    ta!().flags |= flag::SPURIOUS_RETRANSMISSION;
                } else if !v42 {
                    if seq_not_advanced {
                        // 4.6 measures both tests from the last segment seen from the other side.
                        let t = if ts > rev.lastack_time {
                            (ts - rev.lastack_time) as u64
                        } else {
                            0
                        };
                        let next_end = seq.wrapping_add(seglen);
                        let fast = t < 20_000_000
                            && rev.dupacknum >= 2
                            && (rev.lastack == seq
                                || (!rev.sack.is_empty()
                                    && !rev.sack.iter().any(|&(l, r)| seq >= l && next_end <= r)));
                        if fast {
                            ta!().flags |= flag::FAST_RETRANSMISSION;
                        } else {
                            let thres = if first_rtt == 0 {
                                3_000_000
                            } else {
                                first_rtt as u64
                            };
                            let mut already_seen = false;
                            for u in &mut fwd.segs {
                                if ge(seq, u.seq) && le(next_end, u.nextseq) {
                                    already_seen = true;
                                    u.karn = true;
                                    ta!();
                                    break;
                                }
                            }
                            let adv = u32::from(flags & (SYN | FIN) != 0);
                            let ooo = t < thres
                                && !already_seen
                                && (fwd.nextseq != next_end.wrapping_add(adv)
                                    || fwd.lastacklen == 0);
                            if ooo {
                                ta!().flags |= flag::OUT_OF_ORDER;
                            } else {
                                let rto = ts.wrapping_sub(fwd.nextseq_time);
                                let rto_frame = fwd.nextseq_frame;
                                let t = ta!();
                                t.flags |= flag::RETRANSMISSION;
                                t.rto = rto;
                                t.rto_frame = rto_frame;
                                for u in &fwd.segs {
                                    if ge(u.seq, seq) {
                                        t.rto = ts.wrapping_sub(u.ts);
                                        t.rto_frame = u.frame;
                                    }
                                }
                            }
                        }
                    }
                } else {
                    let since_ack = ts.wrapping_sub(rev.lastack_time) as u64;
                    if seq_not_advanced
                        && rev.dupacknum >= 2
                        && rev.lastack == seq
                        && since_ack < 20_000_000
                    {
                        ta!().flags |= flag::FAST_RETRANSMISSION;
                    } else {
                        let since_next = ts.wrapping_sub(fwd.nextseq_time) as u64;
                        let thres = if first_rtt == 0 {
                            3_000_000
                        } else {
                            first_rtt as u64
                        };
                        let already_seen = fwd
                            .segs
                            .iter()
                            .any(|u| ge(seq, u.seq) && le(seq.wrapping_add(seglen), u.nextseq));
                        let adv = u32::from(flags & (SYN | FIN) != 0);
                        let ooo = seq_not_advanced
                            && since_next < thres
                            && !already_seen
                            && (fwd.nextseq != seq.wrapping_add(seglen).wrapping_add(adv)
                                || fwd.lastacklen == 0);
                        if ooo {
                            ta!().flags |= flag::OUT_OF_ORDER;
                        } else if seq_not_advanced {
                            let t = ta!();
                            t.flags |= flag::RETRANSMISSION;
                            t.rto = ts.wrapping_sub(fwd.nextseq_time);
                            t.rto_frame = fwd.nextseq_frame;
                            for u in &fwd.segs {
                                if ge(u.seq, seq) {
                                    t.rto = ts.wrapping_sub(u.ts);
                                    t.rto_frame = u.frame;
                                }
                            }
                        }
                    }
                }
            }
        }
        // Remember this segment until it is acknowledged.
        let mut nextseq = seq.wrapping_add(seglen);
        if (seglen > 0 || flags & (SYN | FIN) != 0) && fwd.segs.len() < MAX_UNACKED {
            if flags & (SYN | FIN) != 0 {
                nextseq = nextseq.wrapping_add(1);
            }
            let karn = ta.is_some_and(|t| {
                t.flags
                    & (flag::RETRANSMISSION
                        | flag::FAST_RETRANSMISSION
                        | flag::SPURIOUS_RETRANSMISSION)
                    != 0
            });
            fwd.segs.push_front(Unacked {
                frame,
                seq,
                nextseq,
                ts,
                karn,
            });
        }
        let adv = u32::from(flags & (SYN | FIN) != 0);
        if fwd.nextseq == 0 || gt(nextseq, fwd.nextseq.wrapping_add(adv)) {
            fwd.lastacklen = seglen as u8;
        }
        let probe = ta.is_some_and(|t| t.flags & flag::ZERO_WINDOW_PROBE != 0);
        if (gt(nextseq, fwd.nextseq) || fwd.nextseq == 0) && !probe {
            fwd.nextseq = nextseq;
            fwd.nextseq_frame = frame;
            fwd.nextseq_time = ts;
        }
        if (seq == fwd.maxseq_to_be_acked || fwd.maxseq_to_be_acked == 0) && !probe {
            fwd.maxseq_to_be_acked = fwd.nextseq;
        }
        fwd.window = window;
        fwd.lastack = ack;
        fwd.lastack_time = ts;
        fwd.last_flags = ta.map_or(0, |t| t.flags);
        // Forget what this ACK acknowledges.
        let mut i = 0usize;
        while let Some(u) = rev.segs.get_mut(i) {
            if ack == u.nextseq {
                let t = ta!();
                t.frame_acked = u.frame;
                t.rtt = ts.wrapping_sub(u.ts);
                if !v42 {
                    t.partial = false;
                    t.karn = u.karn;
                }
            } else if gt(ack, u.seq) && le(ack, u.nextseq) {
                u.seq = ack;
                if !v42 {
                    // 4.6 notes a partial ACK in the analysis as well.
                    let t = ta!();
                    t.frame_acked = u.frame;
                    t.rtt = ts.wrapping_sub(u.ts);
                    t.partial = true;
                    t.karn = u.karn;
                }
                continue;
            } else if gt(u.nextseq, ack) {
                i += 1;
                continue;
            }
            rev.segs.remove(i);
        }
        // Bytes in flight after this segment, less what the peer's SACK blocks say arrived.
        if seglen != 0 && !fwd.segs.is_empty() && fwd.valid_bif {
            let base = fwd.base_seq;
            let mut it = fwd.segs.iter();
            let (mut first, mut last) = it.next().map_or((0, 0), |u| {
                (u.seq.wrapping_sub(base), u.nextseq.wrapping_sub(base))
            });
            for u in it {
                last = last.max(u.nextseq.wrapping_sub(base));
                first = first.min(u.seq.wrapping_sub(base));
            }
            let mut in_flight = last.wrapping_sub(first);
            for &(l, r) in &rev.sack {
                in_flight = in_flight.wrapping_sub(r.wrapping_sub(l));
            }
            let t = ta!();
            if in_flight > 0 && in_flight < 2_000_000_000 {
                t.bytes_in_flight = if flags & (SYN | FIN) != 0 {
                    in_flight - 1
                } else {
                    in_flight
                };
            }
            let push = flags & PSH != 0;
            if push && !fwd.push_set_last {
                fwd.push_bytes_sent = fwd.push_bytes_sent.wrapping_add(seglen);
                fwd.push_set_last = true;
            } else if push {
                fwd.push_bytes_sent = seglen;
            } else if fwd.push_set_last {
                fwd.push_bytes_sent = seglen;
                fwd.push_set_last = false;
            } else {
                fwd.push_bytes_sent = fwd.push_bytes_sent.wrapping_add(seglen);
            }
            t.push_bytes_sent = fwd.push_bytes_sent;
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
        assert!(std::mem::size_of::<Conv>() <= 400);
        assert!(std::mem::size_of::<Unacked>() <= 32);
        assert!(std::mem::size_of::<Annotation>() <= 128);
    }
}
