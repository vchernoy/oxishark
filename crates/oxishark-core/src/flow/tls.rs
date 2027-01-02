//! The TLS half of a conversation and DNS over TCP: what `Conv::payload` hands to TLS and to the
//! DNS reassembly (`tls`, `tls_waits`, `tls_state`, `tls_bound`, `dns`). It is a second `impl Conv`
//! (a child module sees the private items of `flow`); the methods that the table and the HTTP half
//! call are `pub(super)`.

use super::{
    Annotation, Compat, Conv, FIN, FieldPlan, HttpInput, Prefs, ReasmNote, Role, SegmentMarks,
    TcpSeg,
};

impl Conv {
    /// Whether TLS has the conversation (see `State::bound`).
    pub(super) fn tls_bound(&self) -> bool {
        self.tls.as_deref().is_some_and(|t| t.bound)
    }

    fn tls_state(&mut self, compat: Compat) -> &mut crate::tls::State {
        self.tls
            .get_or_insert_with(|| Box::new(crate::tls::State::on_port(0, compat)))
    }

    /// Whether a TLS record of this direction waits for the segment.
    pub(super) fn tls_waits(&self, seg: &TcpSeg, dir: usize, payload: Option<&[u8]>) -> bool {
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
    pub(super) fn tls(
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
    pub(super) fn dns(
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
}
