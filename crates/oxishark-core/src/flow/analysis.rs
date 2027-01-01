//! The TCP analysis of a segment of a conversation: what `tcp.analysis.*` says of it (`analyze`), the
//! bookkeeping around it (`segment`, `track`, `tick`), and the window scale (`verify_window_scaling`).
//! These are methods of [`Conv`], moved here whole.

use super::{
    ACK, Annotation, COMPLETE_ACK, COMPLETE_DATA, COMPLETE_FIN, COMPLETE_RST, COMPLETE_SYN,
    COMPLETE_SYNACK, Compat, Conv, Dir, FIN, Loose, MAX_UNACKED, Marks, Ns, PSH, Prefs, RST, Role,
    SYN, SegmentMarks, Ta, TaOut, TcpSeg, Unacked, flag, ge, gt, le, lt,
};

impl Conv {
    #[inline]
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub(super) fn segment(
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
    pub(super) fn tick(&mut self, ts: Ns, starts: bool) -> (Ns, Ns) {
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
