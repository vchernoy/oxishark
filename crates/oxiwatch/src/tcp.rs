//! TCP endpoint tracking for `conn.log`: endpoint states, payload sizes, history letters,
//! retransmissions, zero windows and content gaps.
//!
//! The letters and their counting follow Zeek's `conn.log` documentation (`history`). Where the
//! documentation is silent (what counts as a retransmission, when a gap is reported, how the
//! endpoint states move, how the payload size is measured), the rules were taken from reading
//! Zeek 9.0.2's TCP analyzer (`src/packet_analysis/protocol/tcp/TCPSessionAdapter.cc`,
//! `src/analyzer/protocol/tcp/TCP_Endpoint.cc`, `TCP_Reassembler.cc`, `src/Reassem.cc`) and
//! checked against Zeek's output on generated captures (`tools/corpus/gen_conn_gaps.py`). This is
//! a reimplementation of those rules, not a translation of the code.
use crate::packet::{TCP_ACK, TCP_FIN, TCP_RST, TCP_SYN};
use std::collections::BTreeMap;
use std::ops::Bound::{self, Unbounded};

/// A sequence jump this large on a SYN or RST is not trusted.
const TOO_LARGE_SEQ_DELTA: i32 = 1_048_576;
/// Zeek's `tcp_max_above_hole_without_any_acks`.
const MAX_ABOVE_HOLE_WITHOUT_ACKS: u64 = 16_384;
/// Zeek's `tcp_max_initial_window`.
const MAX_INITIAL_WINDOW: u64 = 16_384;
/// Zeek's `tcp_excessive_data_without_further_acks`.
const EXCESSIVE_DATA_WITHOUT_ACKS: u64 = 10_485_760;
/// Zeek's `tcp_max_reassembler_blocks`.
const MAX_REASSEMBLER_BLOCKS: usize = 50_000;

/// The state of one endpoint, as Zeek's `conn_state` reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum State {
    #[default]
    Inactive,
    SynSent,
    SynAckSent,
    Partial,
    Established,
    Closed,
    Reset,
}

/// Signed distance from `b` to `a` in the 32-bit sequence space.
#[allow(clippy::cast_possible_wrap)]
fn seq_delta(a: u32, b: u32) -> i32 {
    a.wrapping_sub(b) as i32
}

/// A history letter recorded logarithmically: at the 1st, 10th, 100th... event.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Scaled {
    count: u32,
    threshold: u32,
}

impl Scaled {
    /// Counts one event; true when the letter is to be added.
    pub(crate) fn hit(&mut self) -> bool {
        let threshold = self.threshold.max(1);
        self.count = self.count.wrapping_add(1);
        if self.count != threshold {
            self.threshold = threshold;
            return false;
        }
        if let Some(next) = threshold.checked_mul(10) {
            self.threshold = next;
        } else {
            self.threshold = threshold;
            self.count = 0;
        }
        true
    }
}

/// The byte ranges one endpoint sent, by relative sequence number, as far as content gaps need
/// them (the data itself is not kept).
#[derive(Debug, Clone)]
struct Reasm {
    /// Next byte to deliver in order.
    next: u64,
    /// Bytes below this are forgotten (acknowledged).
    trim: u64,
    /// Ranges received and not yet acknowledged: start -> end. Ranges never overlap.
    blocks: BTreeMap<u64, u64>,
    /// Bytes in `blocks`.
    held: u64,
    /// Stopped following the stream (a reassembly limit was reached).
    skip: bool,
}

impl Default for Reasm {
    fn default() -> Self {
        Reasm {
            next: 1,
            trim: 1,
            blocks: BTreeMap::new(),
            held: 0,
            skip: false,
        }
    }
}

impl Reasm {
    /// The ranges above a hole.
    fn above_hole(&self) -> impl Iterator<Item = (&u64, &u64)> {
        self.blocks.range((Bound::Excluded(self.next), Unbounded))
    }

    /// More than `limit` bytes are held above a hole.
    fn above_hole_exceeds(&self, limit: u64) -> bool {
        // The sum is only taken when it can matter: a capture may have a range per byte.
        self.held > limit && self.above_hole().map(|(s, e)| e - s).sum::<u64>() > limit
    }

    fn add(&mut self, start: u64, end: u64) {
        self.held += end - start;
        if let Some(old) = self.blocks.insert(start, end) {
            self.held -= old - start;
        }
    }

    /// Forgets the ranges below `seq`.
    fn forget(&mut self, seq: u64) {
        while let Some(first) = self.blocks.first_entry() {
            if *first.key() >= seq {
                return;
            }
            let (start, end) = first.remove_entry();
            self.held -= end - start;
            if end > seq {
                self.add(seq, end);
            }
        }
    }

    /// Adds the range `[seq, end)`, keeping only the parts not already held; then delivers what is
    /// now in order.
    fn insert(&mut self, mut seq: u64, end: u64) {
        if end <= self.trim {
            return;
        }
        seq = seq.max(self.trim);
        let mut pieces = Vec::new();
        let mut at = seq;
        // The ranges do not overlap: their ends are in the order of their starts.
        let overlapping: Vec<(u64, u64)> = self
            .blocks
            .range(..end)
            .rev()
            .take_while(|&(_, &e)| e > seq)
            .map(|(&s, &e)| (s, e))
            .collect();
        for (s, e) in overlapping.into_iter().rev() {
            if s > at {
                pieces.push((at, s));
            }
            at = at.max(e);
        }
        if at < end {
            pieces.push((at, end));
        }
        for (s, e) in pieces {
            self.add(s, e);
        }
        self.deliver();
    }

    /// Moves `next` over the blocks that are now in order.
    fn deliver(&mut self) {
        // Of the ranges that start at or before `next` only the last can reach beyond it.
        while let Some((_, &end)) = self.blocks.range(..=self.next).next_back() {
            if end <= self.next {
                return;
            }
            self.next = end;
        }
    }
}

/// One TCP endpoint.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Default)]
pub(crate) struct End {
    pub(crate) state: State,
    prev: State,
    start: u32,
    last: u32,
    ack: u32,
    seq_wraps: u32,
    ack_wraps: u32,
    pub(crate) did_close: bool,
    close_deferred: bool,
    did_eof: bool,
    pub(crate) fin_cnt: u32,
    fin_seq: u64,
    hist_syn: u64,
    hist_fin: u64,
    hist_rst: u64,
    rxmt: Scaled,
    win0: Scaled,
    gap: Scaled,
    pub(crate) chk: Scaled,
    reasm: Reasm,
}

impl End {
    fn set_state(&mut self, s: State) {
        if s != self.state {
            self.prev = self.state;
            self.state = s;
        }
    }

    fn full(seq: u32, wraps: u32) -> u64 {
        (u64::from(wraps) << 32) + u64::from(seq)
    }

    fn update_last(&mut self, seq: u32) {
        if seq < self.last {
            self.seq_wraps = self.seq_wraps.wrapping_add(1);
        }
        self.last = seq;
    }

    fn update_ack(&mut self, seq: u32) {
        if seq < self.ack {
            self.ack_wraps = self.ack_wraps.wrapping_add(1);
        }
        self.ack = seq;
    }

    fn init(&mut self, start: u32, last: u32) {
        self.start = start;
        self.ack = start;
        self.last = last;
    }

    /// `cur` relative to the endpoint's first sequence number, given the last value `last` seen
    /// in that series and its wrap count; the flag tells that `cur` lies before the start.
    #[allow(clippy::cast_sign_loss)]
    fn relative(&self, cur: u32, last: u32, mut wraps: u32) -> (u64, bool) {
        let delta = seq_delta(cur, last);
        if delta < 0 {
            if wraps > 0 && cur > last {
                wraps -= 1;
            }
        } else if delta > 0 && cur < last {
            wraps = wraps.wrapping_add(1);
        }
        if wraps == 0 {
            let d = seq_delta(cur, self.start);
            return (i64::from(d) as u64, d < 0);
        }
        (
            Self::full(cur, wraps).wrapping_sub(u64::from(self.start)),
            false,
        )
    }

    fn no_data_acked(&self) -> bool {
        let ack = Self::full(self.ack, self.ack_wraps);
        let start = u64::from(self.start);
        ack == start || ack == start + 1
    }

    /// Payload bytes, measured by sequence numbers (`orig_bytes`, `resp_bytes`).
    pub(crate) fn size(&self, peer: &End) -> u64 {
        if self.prev == State::SynSent
            && self.state == State::Reset
            && peer.state == State::Inactive
            && !self.no_data_acked()
        {
            return 0;
        }
        let last = Self::full(self.last, self.seq_wraps);
        let ack = Self::full(self.ack, self.ack_wraps);
        let mut size = last.max(ack).wrapping_sub(u64::from(self.start));
        size = size.saturating_sub(1);
        if self.fin_cnt > 0 && size != 0 {
            size -= 1;
        }
        size
    }

    fn data_pending(&self, peer: &End) -> bool {
        if self.reasm.skip {
            return false;
        }
        // `next` can stand for a position before the start (a negative number, wrapped).
        let delivered = u64::from(self.start).wrapping_add(self.reasm.next);
        let last = Self::full(self.last, self.seq_wraps);
        if last < delivered {
            return false;
        }
        if delivered != last.wrapping_sub(1) && delivered != last {
            return true;
        }
        self.state != State::Reset && peer.reasm.above_hole().next().is_some()
    }
}

/// What the latest segment means for Zeek's connection timers.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Signals {
    /// The originator's SYN started an attempt (given up 5 s later without an answer).
    pub(crate) attempt: bool,
    /// The close is complete (both sides closed, or one reset, or one never spoke): the
    /// connection is removed 5 s after its last packet.
    pub(crate) complete: bool,
    /// One side closed: the connection is checked again 6 s after its last packet.
    pub(crate) half: bool,
    /// The connection finished or was reset: its periodic check stops.
    pub(crate) done: bool,
}

/// Both endpoints of a TCP connection, indexed by role (0: originator).
#[derive(Debug, Clone, Default)]
pub(crate) struct Tcp {
    pub(crate) ends: [End; 2],
    /// Set by [`Tcp::segment`] for the segment it processed.
    pub(crate) signals: Signals,
    /// Neither side has sent a SYN without ACK as its first packet.
    partial: bool,
    first_seen: [bool; 2],
}

/// One TCP segment as the endpoint tracker needs it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Segment {
    pub(crate) flags: u16,
    pub(crate) seq: u32,
    pub(crate) ack: u32,
    pub(crate) window: u16,
    /// Payload length.
    pub(crate) len: u32,
    /// The payload was captured in full.
    pub(crate) captured: bool,
}

/// What a segment does to the connection's history.
pub(crate) trait History {
    /// Records `letter` once per side (upper case for the originator); true if it was new.
    fn once(&mut self, side: usize, letter: u8) -> bool;
    /// Adds `letter` for `side` without checking.
    fn add(&mut self, side: usize, letter: u8);
    /// The history string so far.
    fn text(&self) -> &str;
    /// Swaps the roles: the connection began with a SYN-ACK, and now productive traffic shows
    /// who the originator is. The history becomes `^h`.
    fn flip_after_synack(&mut self);
    /// The time of the latest packet should move (false once both sides have closed).
    fn touch(&mut self);
    /// A content gap of `len` bytes (`missed_bytes`).
    fn missed(&mut self, len: u64);
    /// A reassembly limit was reached (letter `X`, once).
    fn limit(&mut self);
}

impl Tcp {
    fn end_pair(&mut self, side: usize) -> Option<(&mut End, &mut End)> {
        let [a, b] = &mut self.ends;
        match side {
            0 => Some((a, b)),
            1 => Some((b, a)),
            _ => None,
        }
    }

    /// Swaps originator and responder.
    pub(crate) fn flip(&mut self) {
        self.ends.swap(0, 1);
        self.first_seen.swap(0, 1);
        self.partial = false;
    }

    /// The connection has seen a close (FIN or RST) from either side.
    pub(crate) fn closed(&self) -> bool {
        self.ends.iter().any(|e| e.did_close)
    }

    /// Whether a SYN (or a SYN-ACK of a half connection) with sequence number `seq` starts a new
    /// connection on these endpoints.
    pub(crate) fn is_reuse(&self, flags: u16, seq: u32) -> bool {
        if flags & TCP_SYN == 0 {
            return false;
        }
        let [orig, resp] = &self.ends;
        let conn_orig = if flags & TCP_ACK != 0 {
            if orig.state != State::Inactive {
                return false;
            }
            resp
        } else {
            orig
        };
        if self.closed() {
            return true;
        }
        if seq == conn_orig.start {
            return false;
        }
        // A SYN that fits a SYN-ACK seen before it (the two arrived swapped).
        !(flags & TCP_ACK == 0
            && conn_orig.state == State::SynAckSent
            && resp.state == State::Inactive
            && seq == resp.start)
    }

    /// Processes one segment sent by `side`. Returns the side that sent it after any flip.
    #[allow(clippy::too_many_lines)]
    pub(crate) fn segment(&mut self, mut side: usize, s: Segment, h: &mut impl History) -> usize {
        self.signals = Signals::default();
        let syn = s.flags & TCP_SYN != 0;
        let fin = s.flags & TCP_FIN != 0;
        let rst = s.flags & TCP_RST != 0;
        let ack = s.flags & TCP_ACK != 0;
        // Partial status: decided by each side's first packet.
        if side == 0 {
            if !self.first_seen.first().copied().unwrap_or(true) {
                self.partial = !syn || ack;
            }
        } else if !self.first_seen.get(1).copied().unwrap_or(true) && !self.partial {
            self.partial = !syn;
        }
        let mut seg_len = s.len + u32::from(syn) + u32::from(fin);
        if rst {
            seg_len -= s.len;
        }
        let one_past = s.seq.wrapping_add(seg_len);
        let Some((end, _)) = self.end_pair(side) else {
            return side;
        };
        init_endpoint(end, s.flags, s.seq, one_past);
        let (rel_seq, underflow) = end.relative(s.seq, end.last, end.seq_wraps);

        // History letters; 'A' or 'D' after a lone SYN-ACK flips the connection first.
        let bits = u8::from(syn) + u8::from(fin) + u8::from(rst);
        if bits == 0 && (s.len > 0 || ack) && h.text() == "H" {
            self.flip();
            h.flip_after_synack();
            side ^= 1;
        }
        let Some((end, peer)) = self.end_pair(side) else {
            return side;
        };
        if bits > 1 {
            h.once(side, if fin && rst { b'I' } else { b'Q' });
        } else if bits == 1 {
            if syn {
                let code = if ack { b'H' } else { b'S' };
                // Recorded again when the sequence number differs from the last SYN's.
                if !h.once(side, code) && rel_seq != end.hist_syn {
                    h.add(side, code);
                }
                end.hist_syn = rel_seq;
            }
            if fin {
                let at = rel_seq.wrapping_add(u64::from(s.len));
                if !h.once(side, b'F') && at != end.hist_fin {
                    h.add(side, b'F');
                }
                end.hist_fin = at;
            }
            if rst {
                if !h.once(side, b'R') && rel_seq != end.hist_rst {
                    h.add(side, b'R');
                }
                end.hist_rst = rel_seq;
            }
        } else if s.len > 0 {
            h.once(side, b'D');
        } else if ack {
            h.once(side, b'A');
        }
        // Zero window: not with a RST, after a RST, or once the peer has closed.
        if s.window == 0
            && !rst
            && peer.state != State::Closed
            && end.state != State::Reset
            && end.win0.hit()
        {
            h.add(side, b'W');
        }
        let both_closed = end.did_close && peer.did_close;
        if !both_closed {
            h.touch();
        }
        if fin {
            end.fin_cnt = end.fin_cnt.saturating_add(1);
            end.fin_seq = rel_seq.wrapping_add(u64::from(seg_len));
        }
        let mut rel_ack = 0;
        if ack {
            if peer.state == State::Inactive {
                rel_ack = 1;
                let base = s.ack.wrapping_sub(1);
                peer.init(base, base);
            } else {
                let (r, under) = peer.relative(s.ack, peer.ack, peer.ack_wraps);
                if !under {
                    rel_ack = r;
                    if !rst {
                        let delta = seq_delta(s.ack, peer.ack);
                        if !(s.ack == 0 && delta > TOO_LARGE_SEQ_DELTA) && delta > 0 {
                            peer.update_ack(s.ack);
                        }
                    }
                }
            }
        }
        // The furthest sequence number; a data segment that does not pass it is a retransmission.
        let delta_last = seq_delta(one_past, end.last);
        if (syn || rst) && !(-TOO_LARGE_SEQ_DELTA..=TOO_LARGE_SEQ_DELTA).contains(&delta_last) {
            // A SYN or RST far away from the stream is not trusted.
        } else if fin && end.last == end.start.wrapping_add(1) {
            // Only a SYN and this FIN seen: trust the FIN (a connection of more than 2 GB).
            end.update_last(one_past);
        } else if end.state == State::Reset {
            // Nothing after a RST is trusted.
        } else if delta_last > 0 {
            end.update_last(one_past);
        } else if s.len > 0 && end.rxmt.hit() {
            h.add(side, b'T');
        }
        let (do_close, flipped) = self.update_state(side, s, h);
        if flipped {
            side ^= 1;
        }
        let partial = self.partial;
        let mut sig = self.signals;
        let Some((end, peer)) = self.end_pair(side) else {
            return side;
        };
        if ack {
            ack_received(peer, end, rel_ack, side ^ 1, partial, h, &mut sig);
        }
        let rel_data = if syn {
            rel_seq.wrapping_add(1)
        } else {
            rel_seq
        };
        if s.len > 0 && !rst && !underflow && s.captured {
            data_sent(end, peer, rel_data, u64::from(s.len), h);
        }
        check_eof(end, peer, &mut sig);
        if do_close {
            connection_closed(end, peer, &mut sig);
        }
        self.signals = sig;
        side
    }

    /// Zeek's endpoint state machine. Returns whether the sender closed its side, and whether
    /// the roles were swapped (a SYN answering a SYN-ACK seen first).
    #[allow(clippy::too_many_lines)]
    fn update_state(&mut self, side: usize, s: Segment, h: &mut impl History) -> (bool, bool) {
        let syn = s.flags & TCP_SYN != 0;
        let fin = s.flags & TCP_FIN != 0;
        let rst = s.flags & TCP_RST != 0;
        let ack = s.flags & TCP_ACK != 0;
        let is_orig = side == 0;
        let mut do_close = false;
        let mut flipped = false;
        let mut attempt = false;
        let mut reset = false;
        let Some((end, peer)) = self.end_pair(side) else {
            return (false, false);
        };
        match end.state {
            State::Inactive => {
                if syn {
                    if is_orig {
                        attempt = true;
                        end.set_state(if ack {
                            State::SynAckSent
                        } else {
                            State::SynSent
                        });
                    } else {
                        if !ack && peer.state == State::SynAckSent && s.seq == end.start {
                            // A SYN answering a SYN-ACK seen first: the two came swapped.
                            flipped = true;
                            peer.set_state(State::Established);
                        }
                        if peer.state == State::SynSent {
                            peer.set_state(State::Established);
                        }
                        end.set_state(State::Established);
                    }
                }
                if fin {
                    end.set_state(State::Closed);
                    do_close = true;
                }
                if rst {
                    end.set_state(State::Reset);
                    do_close = true;
                }
                if end.state == State::Inactive {
                    if !is_orig
                        && s.len == 0
                        && self.ends.first().is_some_and(|o| o.state == State::SynSent)
                    {
                    } else if ack && peer_state(&self.ends, side) == State::Established {
                        if let Some((end, _)) = self.end_pair(side) {
                            end.set_state(State::Established);
                        }
                        self.partial = false;
                    } else if let Some((end, _)) = self.end_pair(side) {
                        end.set_state(State::Partial);
                    }
                }
            }
            State::SynSent | State::SynAckSent => {
                if fin {
                    end.set_state(State::Closed);
                    do_close = true;
                }
                if rst {
                    end.set_state(State::Reset);
                    reset = true;
                    do_close = true;
                }
            }
            State::Established | State::Partial => {
                if syn && end.state == State::Partial && peer.state == State::Inactive && !ack {
                    end.set_state(State::SynSent);
                }
                if fin && !rst {
                    end.set_state(State::Closed);
                    if peer.state == State::Reset && peer.prev == State::Closed {
                        peer.set_state(State::Closed);
                    }
                    do_close = true;
                }
                if rst {
                    if peer.state != State::Reset || peer.prev != State::Established {
                        reset = true;
                    }
                    end.set_state(State::Reset);
                    do_close = true;
                }
            }
            State::Closed => {
                if rst && peer.state != State::Closed {
                    end.set_state(State::Reset);
                    if !end.did_close {
                        do_close = true;
                    }
                }
            }
            State::Reset => {}
        }
        self.signals.attempt |= attempt;
        self.signals.done |= reset;
        if flipped {
            self.flip();
            h.add(0, b'^');
        }
        if let Some(f) = self
            .first_seen
            .get_mut(if flipped { side ^ 1 } else { side })
        {
            *f = true;
        }
        (do_close, flipped)
    }
}

fn peer_state(ends: &[End; 2], side: usize) -> State {
    ends.get(side ^ 1).map_or(State::Inactive, |e| e.state)
}

fn init_endpoint(end: &mut End, flags: u16, seq: u32, one_past: u32) {
    let syn = flags & TCP_SYN != 0;
    match end.state {
        State::Inactive => {
            if syn {
                end.init(seq, one_past);
            } else {
                // A partial connection: number as though a SYN had been seen.
                end.init(seq.wrapping_sub(1), seq);
            }
        }
        State::SynSent | State::SynAckSent => {
            if syn && seq != end.start {
                end.init(seq, one_past);
            }
        }
        State::Established | State::Partial => {
            if syn {
                end.init(seq, one_past);
            }
        }
        State::Reset => {
            if syn && end.prev == State::Inactive {
                end.init(seq, one_past);
            }
        }
        State::Closed => {}
    }
}

/// Both endpoints are established, or closing after having been established.
fn clean(a: &End, b: &End) -> bool {
    let ok = |e: &End| {
        e.state == State::Established || (e.state == State::Closed && e.prev == State::Established)
    };
    ok(a) && ok(b)
}

/// Reports a content gap of `len` bytes in `end`'s data (`end` is on `side`).
fn gap(end: &mut End, peer: &End, side: usize, len: u64, h: &mut impl History) {
    if clean(end, peer) {
        if end.gap.hit() {
            h.add(side, b'G');
        }
        h.missed(len);
    }
}

/// The peer acknowledged `end`'s data up to `seq`; data never seen below it is a gap.
fn ack_received(
    end: &mut End,
    peer: &End,
    mut seq: u64,
    side: usize,
    partial: bool,
    h: &mut impl History,
    sig: &mut Signals,
) {
    if end.fin_cnt > 0 && seq >= end.fin_seq {
        seq = end.fin_seq.wrapping_sub(1);
    }
    if seq <= end.reasm.trim {
        return;
    }
    if seq > end.reasm.next {
        undelivered(end, peer, seq, side, partial, h);
    }
    // Forget acknowledged ranges.
    end.reasm.forget(seq);
    end.reasm.trim = seq;
    end.reasm.deliver();
    check_eof(end, peer, sig);
}

fn undelivered(
    end: &mut End,
    peer: &End,
    up_to: u64,
    side: usize,
    partial: bool,
    h: &mut impl History,
) {
    if up_to <= 2 && partial {
        return;
    }
    if !end.reasm.skip {
        let blocks: Vec<(u64, u64)> = end
            .reasm
            .blocks
            .range(end.reasm.next..up_to)
            .map(|(&s, &e)| (s, e))
            .collect();
        for (s, e) in blocks {
            if s > end.reasm.next {
                let len = s - end.reasm.next;
                gap(end, peer, side, len, h);
            }
            end.reasm.next = end.reasm.next.max(e);
        }
        end.reasm.deliver();
        if up_to > end.reasm.next {
            let len = up_to - end.reasm.next;
            gap(end, peer, side, len, h);
        }
    }
    end.reasm.next = end.reasm.next.max(up_to);
}

/// `end` sent payload `[seq, seq + len)` (relative).
fn data_sent(end: &mut End, peer: &End, mut seq: u64, len: u64, h: &mut impl History) {
    if end.reasm.skip {
        return;
    }
    let ack = End::full(end.ack, end.ack_wraps).wrapping_sub(u64::from(end.start));
    let upper = seq + len;
    if seq < ack {
        if upper <= ack {
            return;
        }
        seq = ack;
    }
    end.reasm.insert(seq, upper);
    let limit = (end.no_data_acked() && end.reasm.above_hole_exceeds(MAX_ABOVE_HOLE_WITHOUT_ACKS))
        || end.reasm.held > EXCESSIVE_DATA_WITHOUT_ACKS
        || end.reasm.blocks.len() > MAX_REASSEMBLER_BLOCKS;
    if limit {
        end.reasm.blocks.clear();
        end.reasm.held = 0;
        end.reasm.skip = true;
        h.limit();
        return;
    }
    // Data that is never acknowledged is not held for long.
    if end.no_data_acked() && end.size(peer) > MAX_INITIAL_WINDOW {
        let next = end.reasm.next;
        end.reasm.forget(next);
        end.reasm.trim = end.reasm.trim.max(next);
    }
}

fn check_eof(end: &mut End, peer: &End, sig: &mut Signals) {
    if !end.did_eof
        && (end.fin_cnt > 0 || end.state == State::Closed || end.state == State::Reset)
        && !end.data_pending(peer)
    {
        end.did_eof = true;
        if end.close_deferred {
            connection_closed(end, peer, sig);
        }
    }
}

/// `end` closed its side (FIN or RST); held back while its data is still pending.
fn connection_closed(end: &mut End, peer: &End, sig: &mut Signals) {
    if end.data_pending(peer) {
        end.close_deferred = true;
        return;
    }
    end.close_deferred = false;
    if end.did_close {
        return;
    }
    end.did_close = true;
    if end.state == State::Reset || peer.did_close || peer.state == State::Inactive {
        sig.complete = true;
        sig.done = true;
    } else if end.prev != State::Inactive {
        sig.half = true;
    }
}

#[cfg(test)]
mod tests {
    use super::Reasm;

    #[test]
    fn ranges_are_held_once_and_forgotten() {
        let mut r = Reasm::default();
        r.insert(5, 8);
        r.insert(10, 12);
        r.insert(6, 14);
        assert_eq!((r.next, r.held), (1, 9));
        assert!(r.above_hole_exceeds(8) && !r.above_hole_exceeds(9));
        r.insert(1, 6);
        assert_eq!((r.next, r.held), (14, 13));
        assert!(!r.above_hole_exceeds(0));
        r.forget(7);
        assert_eq!((r.blocks.first_key_value(), r.held), (Some((&7, &8)), 7));
    }
}
