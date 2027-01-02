//! The HTTP half of a conversation: what `Conv::payload` hands to the HTTP dissector and to what it
//! reassembles (`http`, `text`, `reassemble`), the CONNECT tunnels and what is dissected inside them
//! (`open_tunnel`, `tunnelled`), the keep-alive marks (`note_joined`) and the URIs shown on the
//! responses (`show_uris`). It is a second `impl Conv` (a child module sees the private items of
//! `flow`); the methods that the table and the TLS half call are `pub(super)`.

use super::{
    Annotation, Asked, Bound, Compat, Conv, FIN, FieldPlan, Fields, HttpInput, Loose, MAX_NESTED,
    Marks, Prefs, ReasmNote, Role, SegmentMarks, TaOut, Target, TcpSeg, Tunnel, Uris, Waits, Web,
    add_tail, flag,
};

impl Conv {
    /// The request matching of tshark 4.4 and later (#64): a response shows the `http.request.uri`
    /// of the request it answers, which is the last one of the conversation that no final response
    /// has taken (a 1xx response leaves it). The messages are taken in the order of the frame, the
    /// ones the frame shows only: what a retransmission or the middle of a reassembly hides did
    /// not happen.
    pub(super) fn show_uris(&mut self, f: &Fields, ann: &mut Annotation) {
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
                    Msg::Request { target, tracked } => {
                        let this = target.clone();
                        if *tracked {
                            info = Some(this.clone());
                            *asked = Some(this);
                        } else if let Some(info) = &mut info {
                            *info = this.in_place_of(info);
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
                let fields = target.fields().map(|(name, text)| (name, text.to_owned()));
                r.http.splice(at..at, fields);
            }
        }
        if let Some(b) = ann.bound.as_deref_mut() {
            for (at, target) in on_bound.into_iter().rev() {
                let at = at.min(b.http.len());
                let fields = target.fields().map(|(name, text)| (name, text.to_owned()));
                b.http.splice(at..at, fields);
            }
        }
    }

    /// A keep-alive repeats the last byte of its direction: when that byte is part of a message
    /// of several segments, tshark leaves the probe to the reassembly and shows no `data`.
    pub(super) fn note_joined(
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
    pub(super) fn payload(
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
    pub(super) fn open_tunnel(&mut self, compat: Compat, depth: usize) {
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
    pub(super) fn has_tunnel(&self) -> bool {
        self.web.as_ref().is_some_and(|w| w.tunnel.is_some())
    }

    /// A segment inside a CONNECT tunnel: its payload is read as if it had gone to the port of
    /// the request, by a conversation of its own. Up to 4.4 tshark does not read HTTP inside HTTP,
    /// 4.6 does, tunnels inside tunnels included (observed on 4.2.2, 4.4.7 and 4.6.4).
    #[allow(clippy::too_many_lines)]
    pub(super) fn tunnelled(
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
                        by_fin: o.by_fin,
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
    pub(super) fn text(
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
}
