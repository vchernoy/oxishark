//! Follow stream in the browser: the text of `oxishark -q -z follow,tcp|udp,<mode>,<target>`.
//!
//! The page calls [`Session::follow_begin`], then [`Session::follow_skip`] and
//! [`Session::follow_step`] (memory mode) or [`Session::follow_plan`] and
//! [`Session::follow_step_bytes`] (spooled mode) until [`Session::follow_progress`] says it is
//! done, like a statistics pass. The stream's chunks are then kept, and
//! [`Session::follow_text`] prints them in any mode without another pass. The selection, the TCP
//! reassembly and the text are `oxishark_core::follow`'s, the code the CLI runs, so the whole text
//! equals the CLI's output for a whole stream. A Connections row additionally bounds the frame range.
//!
//! # Memory
//!
//! The kept chunks hold at most [`MAX_KEPT`] bytes (past that the result says it is cut short),
//! and segments waiting for a hole at most [`MAX_HELD`].

use super::notes::Stored;
use super::{Session, from_js, js_num};
use crate::push_json_str;
use oxishark_core::dissect::FieldPlan;
use oxishark_core::follow::{Chunk, Event, Mode, Proto, Segment, Target, TcpFollow, UdpFollow};
use oxishark_core::stats::Endpoint;
use std::fmt::Write as _;
use wasm_bindgen::prelude::wasm_bindgen;

/// Payload bytes kept for one followed stream.
const MAX_KEPT: usize = 32 << 20;
/// Out-of-order bytes a TCP stream may hold back.
const MAX_HELD: usize = 16 << 20;
/// Earlier UDP endpoint pairs remembered while looking for a numbered stream.
const MAX_UDP_STREAMS: usize = 100_000;

struct Kept {
    peer: u8,
    frame: u64,
    ts: (u64, u32),
    data: Vec<u8>,
}

enum Follower {
    Tcp(TcpFollow),
    Udp(Box<UdpFollow>),
}

/// A follow pass and, once it is done, the stream it found.
pub(super) struct FollowRun {
    proto: Proto,
    target: Target,
    follower: Follower,
    nodes: Option<(Endpoint, Endpoint)>,
    /// `tcp.stream` of the first segment taken.
    stream: Option<u32>,
    sequence: Sequence,
    kept: Vec<Kept>,
    kept_bytes: usize,
    cut: bool,
    /// Inclusive one-based frame bounds when following a connection row rather than the whole stream.
    frames: Option<(u32, u32)>,
    next: usize,
    total: usize,
    error: Option<String>,
}

/// `{"ok":false,"message":".."}`.
fn failure(message: &str) -> String {
    let mut out = String::from("{\"ok\":false,\"message\":");
    push_json_str(&mut out, message);
    out.push('}');
    out
}

/// `tcp,<n>`, `udp,<n>` or `<proto>,<host:port>,<host:port>`.
fn parse(spec: &str) -> Result<(Proto, Target), &'static str> {
    let mut parts = spec.split(',');
    let proto = match parts.next() {
        Some("tcp") => Proto::Tcp,
        Some("udp") => Proto::Udp,
        _ => return Err("expected tcp or udp"),
    };
    let first = parts.next().unwrap_or_default();
    let target = if let Some(last) = parts.next() {
        Target::pair(first, last)?
    } else {
        Target::Number(first.parse().map_err(|_| "follow - Invalid address.")?)
    };
    if parts.next().is_some() {
        return Err("too many parts");
    }
    Ok((proto, target))
}

/// A display filter for the followed stream: `tcp.stream == N`, or the two directions of a UDP
/// endpoint pair.
fn display_filter(
    proto: Proto,
    stream: Option<u32>,
    nodes: Option<(Endpoint, Endpoint)>,
) -> String {
    if let (Proto::Tcp, Some(n)) = (proto, stream) {
        return format!("tcp.stream == {n}");
    }
    let Some(((first, first_port), (last, last_port))) = nodes else {
        return String::new();
    };
    let ip = if first.is_v4() { "ip" } else { "ipv6" };
    let proto = proto.name();
    let side = |src: &str, sport: u16, dst: &str, dport: u16| {
        format!(
            "({ip}.src == {src} && {proto}.srcport == {sport} && {ip}.dst == {dst} && {proto}.dstport == {dport})"
        )
    };
    let (first, last) = (first.text(), last.text());
    format!(
        "{} || {}",
        side(&first, first_port, &last, last_port),
        side(&last, last_port, &first, first_port)
    )
}

// Record segments before reassembly suppresses control packets and repeated data.
// Keep no payload and spend no per-segment storage beyond the visible prefix.
#[derive(Default)]
struct Sequence {
    count: usize,
    skipped: usize,
    rows: String,
}

impl Sequence {
    fn push(
        &mut self,
        fr: &oxishark_core::Frame<'_>,
        fields: &oxishark_core::dissect::Fields,
        peer: u8,
        timed: bool,
        len: u32,
    ) {
        self.count += 1;
        if self.count > 256 {
            return;
        }
        let out = &mut self.rows;
        if !out.is_empty() {
            out.push(',');
        }
        let _ = write!(out, "[{},{peer},", fr.number);
        if timed {
            let _ = write!(out, "\"{}{:09}\"", fr.ts_sec, fr.ts_nsec);
        } else {
            out.push_str("null");
        }
        out.push(',');
        push_json_str(out, fields.get("tcp.flags").unwrap_or_default());
        let cut = fr.data.len() < fr.orig_len as usize;
        let _ = write!(out, ",{len},{cut},[");
        let mut comma = "";
        for name in [
            "tcp.analysis.duplicate_ack",
            "tcp.analysis.fast_retransmission",
            "tcp.analysis.spurious_retransmission",
            "tcp.analysis.retransmission",
            "tcp.analysis.out_of_order",
            "tcp.analysis.lost_segment",
            "tcp.analysis.ack_lost_segment",
            "http.request.method",
            "http.response.code",
        ] {
            if fields.get(name).is_some() {
                out.push_str(comma);
                push_json_str(out, name);
                comma = ",";
            }
        }
        out.push_str("]]");
    }
}

impl FollowRun {
    fn start(&self) -> usize {
        self.frames.map_or(0, |(first, _)| first as usize - 1)
    }

    /// Header filter and the page's display filter both describe the actual selection.
    fn bounded_filter(&self, filter: String) -> String {
        match self.frames {
            Some((first, last)) if !filter.is_empty() => {
                format!("{filter} && frame.number >= {first} && frame.number <= {last}")
            }
            _ => filter,
        }
    }

    fn take(&mut self, event: Event<'_>) {
        match event {
            Event::Nodes(a, b) => self.nodes = Some((a, b)),
            Event::Chunk(chunk) => {
                if self.cut {
                    return;
                }
                if self.kept_bytes + chunk.data.len() > MAX_KEPT {
                    self.cut = true;
                    return;
                }
                self.kept_bytes += chunk.data.len();
                self.kept.push(Kept {
                    peer: chunk.peer,
                    frame: chunk.frame,
                    ts: chunk.ts,
                    data: chunk.data.to_vec(),
                });
            }
        }
    }

    /// Frame `i` cannot hold the stream, by the index alone.
    fn skippable(&self, session: &Session, i: usize) -> bool {
        if self.proto != Proto::Tcp {
            return false;
        }
        let Some(meta) = session.store.metas.get(i) else {
            return false;
        };
        let note = session.store.notes.get(meta.note);
        match (self.target, note.and_then(Stored::segment)) {
            (_, None) => true,
            (Target::Number(n), Some(note)) => note.stream_number() != n,
            _ => false,
        }
    }

    fn count(&mut self, session: &Session, i: usize, fr: &oxishark_core::Frame<'_>) {
        let mut taken = Vec::new();
        match &mut self.follower {
            Follower::Tcp(follow) => {
                let Some(note) = session
                    .store
                    .metas
                    .get(i)
                    .and_then(|m| session.store.notes.get(m.note))
                    .and_then(Stored::segment)
                else {
                    return;
                };
                let fields =
                    session
                        .store
                        .dissect_record(&FieldPlan::all_but_unread([]), i, fr, false);
                let Some(seg) = Segment::of(fr, &fields, note) else {
                    if matches!(self.target, Target::Number(n) if n == note.stream_number()) {
                        self.sequence.skipped += 1;
                    }
                    return;
                };
                let wanted = match self.target {
                    Target::Number(n) => seg.stream == n,
                    pair @ Target::Pair(..) => pair.matches(seg.src, seg.dst),
                };
                if !wanted {
                    return;
                }
                if matches!(self.target, Target::Number(_)) {
                    let (a, b) = follow.nodes().unwrap_or((seg.src, seg.dst));
                    let peer = match (seg.src, seg.dst) {
                        pair if a != b && pair == (a, b) => 0,
                        pair if a != b && pair == (b, a) => 1,
                        _ => 2, // ambiguous endpoints
                    };
                    self.sequence.push(
                        fr,
                        &fields,
                        peer,
                        session.has_timestamp(i as u32),
                        seg.seglen.unwrap_or_default(),
                    );
                }
                self.stream.get_or_insert(seg.stream);
                follow.push(&seg, fr, |event| taken.push(owned(event)));
                if follow.held() > MAX_HELD {
                    self.error =
                        Some("too many out-of-order bytes in the followed TCP stream".into());
                }
            }
            Follower::Udp(follow) => {
                let mut fields =
                    session
                        .store
                        .dissect_record(&FieldPlan::all_but_unread([]), i, fr, true);
                if let Err(e) = follow.push(fr, &mut fields, |event| taken.push(owned(event))) {
                    self.error = Some(e.to_owned());
                }
            }
        }
        for event in &taken {
            self.take(event.borrowed());
        }
    }

    /// The text in `mode`: the header, the chunks of `peer` (all with `None`) and the closing bar,
    /// as JSON parts, stopping after `max` bytes of chunk text.
    fn text(&self, mode: Mode, peer: Option<u8>, max: usize) -> String {
        let mut writer = oxishark_core::follow::Writer::new(self.proto.name(), mode);
        let mut header = Vec::new();
        let _ = writer.header(
            &mut header,
            &self.bounded_filter(self.target.filter(self.proto)),
            self.nodes,
        );
        let mut footer = Vec::new();
        let _ = writer.footer(&mut footer);
        let mut out = String::from("{\"ok\":true,\"header\":");
        push_json_str(&mut out, &String::from_utf8_lossy(&header));
        out.push_str(",\"footer\":");
        push_json_str(&mut out, &String::from_utf8_lossy(&footer));
        out.push_str(",\"chunks\":[");
        let mut size = 0;
        let mut shown = 0;
        let mut buf = Vec::new();
        for kept in &self.kept {
            buf.clear();
            let chunk = Chunk {
                peer: kept.peer,
                frame: kept.frame,
                ts: kept.ts,
                data: &kept.data,
            };
            let _ = writer.chunk(&mut buf, &chunk);
            if peer.is_some_and(|p| p != kept.peer) {
                continue;
            }
            if size + buf.len() > max {
                break;
            }
            size += buf.len();
            if shown > 0 {
                out.push(',');
            }
            shown += 1;
            let _ = write!(out, "[{},{},", kept.peer, kept.frame);
            push_json_str(&mut out, &String::from_utf8_lossy(&buf));
            out.push(']');
        }
        let wanted = self
            .kept
            .iter()
            .filter(|k| peer.is_none_or(|p| p == k.peer))
            .count();
        let _ = write!(
            out,
            "],\"shown\":{shown},\"count\":{wanted},\"cut\":{},\"bytes\":{},\"proto\":\"{}\"",
            self.cut,
            self.kept_bytes,
            self.proto.name()
        );
        out.push_str(",\"filter\":");
        push_json_str(
            &mut out,
            &self.bounded_filter(display_filter(self.proto, self.stream, self.nodes)),
        );
        out.push_str(",\"stream\":");
        match self.stream {
            Some(n) => {
                let _ = write!(out, "{n}");
            }
            None => out.push_str("null"),
        }
        out.push_str(",\"nodes\":");
        match self.nodes {
            Some((a, b)) => {
                out.push('[');
                push_json_str(&mut out, &oxishark_core::follow::node(a));
                out.push(',');
                push_json_str(&mut out, &oxishark_core::follow::node(b));
                out.push(']');
            }
            None => out.push_str("null"),
        }
        out.push('}');
        out
    }

    /// The whole text in `mode`, as the CLI prints it (bytes that are not UTF-8 as U+FFFD; only
    /// raw payload bytes in ascii mode can be such, and ascii mode prints them as dots).
    fn whole(&self, mode: Mode) -> String {
        let mut writer = oxishark_core::follow::Writer::new(self.proto.name(), mode);
        let mut out = Vec::new();
        let _ = writer.header(
            &mut out,
            &self.bounded_filter(self.target.filter(self.proto)),
            self.nodes,
        );
        for kept in &self.kept {
            let chunk = Chunk {
                peer: kept.peer,
                frame: kept.frame,
                ts: kept.ts,
                data: &kept.data,
            };
            let _ = writer.chunk(&mut out, &chunk);
        }
        let _ = writer.footer(&mut out);
        String::from_utf8_lossy(&out).into_owned()
    }
}

/// An [`Event`] that owns its bytes (the follower lends them only for the call).
enum Owned {
    Nodes(Endpoint, Endpoint),
    Chunk(u8, u64, (u64, u32), Vec<u8>),
}

fn owned(event: Event<'_>) -> Owned {
    match event {
        Event::Nodes(a, b) => Owned::Nodes(a, b),
        Event::Chunk(c) => Owned::Chunk(c.peer, c.frame, c.ts, c.data.to_vec()),
    }
}

impl Owned {
    fn borrowed(&self) -> Event<'_> {
        match self {
            Self::Nodes(a, b) => Event::Nodes(*a, *b),
            Self::Chunk(peer, frame, ts, data) => Event::Chunk(Chunk {
                peer: *peer,
                frame: *frame,
                ts: *ts,
                data,
            }),
        }
    }
}

impl Session {
    fn advance_follow(&mut self, limit: usize, bytes: Option<(&[u8], u64)>) -> usize {
        let Some(mut run) = self.follow.take() else {
            return 0;
        };
        let mut done = 0;
        while done < limit && run.next < run.total && run.error.is_none() {
            if run.skippable(self, run.next) {
                run.next += 1;
                done += 1;
                continue;
            }
            let fr = match bytes {
                None => self.store.frame(run.next),
                Some((b, base)) => self.store.frame_in(run.next, b, base),
            };
            let Some(fr) = fr else {
                break;
            };
            run.count(self, run.next, &fr);
            run.next += 1;
            done += 1;
        }
        self.follow = Some(run);
        done
    }

    fn start_follow(&mut self, spec: &str, frames: Option<(u32, u32)>) -> String {
        self.follow = None;
        let (proto, target) = match parse(spec) {
            Ok(parsed) => parsed,
            Err(e) => return failure(e),
        };
        let (next, total) = match frames {
            None => (0, self.store.len()),
            Some((first, last))
                if matches!((proto, target), (Proto::Tcp, Target::Number(_)))
                    && first > 0
                    && first <= last
                    && last as usize <= self.store.len() =>
            {
                (first as usize - 1, last as usize)
            }
            Some(_) => return failure("invalid TCP connection frame range"),
        };
        let follower = match proto {
            Proto::Tcp => Follower::Tcp(TcpFollow::default()),
            Proto::Udp => Follower::Udp(Box::new(UdpFollow::new(
                target,
                MAX_UDP_STREAMS,
                oxishark_core::stats::UdpPayloads::default(),
            ))),
        };
        self.follow = Some(Box::new(FollowRun {
            proto,
            target,
            follower,
            nodes: None,
            stream: None,
            sequence: Sequence::default(),
            kept: Vec::new(),
            kept_bytes: 0,
            cut: false,
            frames,
            next,
            total,
            error: None,
        }));
        format!("{{\"ok\":true,\"total\":{}}}", total - next)
    }
}

#[wasm_bindgen]
impl Session {
    /// Starts following a stream, dropping the pass in progress. `spec` is `tcp,<tcp.stream>`,
    /// `udp,<stream number>` or `tcp|udp,<host:port>,<host:port>` (IPv6 in brackets), the CLI's
    /// `-z follow,<proto>,<mode>,<target>` without the mode. Returns `{"ok":true,"total":N}` or
    /// `{"ok":false,"message":".."}`.
    pub fn follow_begin(&mut self, spec: &str) -> String {
        self.start_follow(spec, None)
    }

    /// Follows the TCP stream named by `tcp,<tcp.stream>` only within a connection row's
    /// inclusive one-based frame range. Connection tracking can split a numbered TCP stream
    /// on timeouts, so the range also matters even when both rows have the same stream number.
    pub fn follow_connection_begin(&mut self, spec: &str, first: u32, last: u32) -> String {
        self.start_follow(spec, Some((first, last)))
    }

    /// Drops the pass and the stream it found.
    pub fn follow_cancel(&mut self) {
        self.follow = None;
    }

    /// Memory mode: takes the next `budget` frames; returns how many.
    pub fn follow_step(&mut self, budget: u32) -> u32 {
        u32::try_from(self.advance_follow(budget as usize, None)).unwrap_or(u32::MAX)
    }

    /// Before planning a spool read: passes over up to `budget` frames that the index shows are
    /// not in the stream. Returns how many.
    pub fn follow_skip(&mut self, budget: u32) -> u32 {
        let Some(mut run) = self.follow.take() else {
            return 0;
        };
        let mut skipped = 0;
        while skipped < budget && run.next < run.total && run.skippable(self, run.next) {
            run.next += 1;
            skipped += 1;
        }
        self.follow = Some(run);
        skipped
    }

    /// Spooled mode: `[offset, bytes, n]`, the run of the next frames that fits `max_bytes` of the
    /// spooled stream (one frame at least), at most `max_frames`; `[0, 0, 0]` when none are left.
    #[must_use]
    pub fn follow_plan(&self, max_bytes: u32, max_frames: u32) -> Vec<f64> {
        let Some(run) = self.follow.as_ref().filter(|r| r.error.is_none()) else {
            return vec![0.0, 0.0, 0.0];
        };
        let left = run.total.saturating_sub(run.next);
        self.plan_range(run.next, left.min(max_frames as usize), max_bytes as usize)
            .to_vec()
    }

    /// Spooled mode: takes the frames whose bytes are in `bytes` (read at `base` of the stream,
    /// as planned by [`Session::follow_plan`]); returns how many.
    pub fn follow_step_bytes(&mut self, bytes: &[u8], base: f64) -> u32 {
        let done = self.advance_follow(usize::MAX, Some((bytes, from_js(base))));
        u32::try_from(done).unwrap_or(u32::MAX)
    }

    /// `[taken, total, state]`: state 0 running, 1 done, 2 failed (see
    /// [`Session::follow_error`]), 3 none.
    #[must_use]
    pub fn follow_progress(&self) -> Vec<f64> {
        match self.follow.as_ref() {
            None => vec![0.0, 0.0, 3.0],
            Some(r) => {
                let state = if r.error.is_some() {
                    2.0
                } else if r.next >= r.total {
                    1.0
                } else {
                    0.0
                };
                let start = r.start();
                vec![
                    js_num((r.next - start) as u64),
                    js_num((r.total - start) as u64),
                    state,
                ]
            }
        }
    }

    /// Why the pass failed, or an empty text.
    #[must_use]
    pub fn follow_error(&self) -> String {
        self.follow
            .as_ref()
            .and_then(|r| r.error.clone())
            .unwrap_or_default()
    }

    /// Bounded prefix of a finished numbered TCP selection, or JSON null. Each row
    /// contains frame, sending node, timestamp (decimal ns or null), flags, TCP length,
    /// capture truncation and the names of native analysis and HTTP fields present.
    #[must_use]
    pub fn follow_sequence(&self) -> String {
        let Some(run) = self.follow.as_ref() else {
            return "null".into();
        };
        if run.next < run.total
            || run.error.is_some()
            || !matches!((run.proto, run.target), (Proto::Tcp, Target::Number(_)))
        {
            return "null".into();
        }
        let seq = &run.sequence;
        let lost = self.flows.lost();
        let incomplete = lost.tcp_conversations != 0 || lost.ip_datagrams != 0;
        format!(
            r#"{{"count":{},"skipped":{},"partial":{},"incomplete":{},"rows":[{}]}}"#,
            seq.count,
            seq.skipped,
            self.warning.is_some(),
            incomplete,
            seq.rows
        )
    }

    /// The followed stream in `mode` (`ascii`, `hex`, `raw` or `yaml`) as JSON: `header`,
    /// `chunks` (`[peer, frame, text]` of `peer` 0 or 1, every peer with -1, up to `max_bytes` of
    /// text), `footer`, `shown`, `count`, `cut` (the stream was longer than what is kept),
    /// `filter` (a display filter for its packets), `stream`, `nodes`. The header, every chunk's
    /// text and the footer together are the CLI's output for a whole stream; a connection
    /// follows only its frame range.
    #[must_use]
    pub fn follow_text(&self, mode: &str, peer: i32, max_bytes: u32) -> String {
        let Some(mode) = Mode::parse(mode) else {
            return failure("unknown mode");
        };
        match self.follow.as_ref() {
            Some(r) if r.error.is_none() && r.next >= r.total => r.text(
                mode,
                u8::try_from(peer).ok().filter(|p| *p < 2),
                max_bytes as usize,
            ),
            Some(r) => failure(r.error.as_deref().unwrap_or("the pass is not finished")),
            None => failure("no follow pass"),
        }
    }

    /// The whole text of the finished pass in `mode` (as `oxishark -q -z follow,...` prints it
    /// for a whole stream; empty while the pass runs).
    #[must_use]
    pub fn follow_download(&self, mode: &str) -> String {
        match (Mode::parse(mode), self.follow.as_ref()) {
            (Some(mode), Some(r)) if r.error.is_none() && r.next >= r.total => r.whole(mode),
            _ => String::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session(path: &str) -> Session {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(path);
        Session::new(&std::fs::read(path).unwrap()).unwrap()
    }

    fn follow(s: &mut Session, spec: &str) {
        assert!(s.follow_begin(spec).starts_with("{\"ok\":true"));
        while s.follow_progress()[2] < 0.5 {
            assert!(s.follow_step(3) > 0);
        }
        assert!(
            (s.follow_progress()[2] - 1.0).abs() < 0.1,
            "{}",
            s.follow_error()
        );
    }

    #[test]
    fn sequence_counts_past_the_prefix_without_retaining_more_rows() {
        let s = session("../../web/examples/retransmission.pcap");
        let fr = s.store.frame(0).unwrap();
        let fields = oxishark_core::dissect::Fields::default();
        let mut seq = Sequence::default();
        for _ in 0..256 {
            seq.push(&fr, &fields, 0, false, 0);
        }
        assert_eq!(seq.rows.matches("[1,0,null,").count(), 256);
        let prefix = seq.rows.clone();
        for _ in 0..1000 {
            seq.push(&fr, &fields, 1, true, 0);
        }
        assert_eq!(seq.count, 1256);
        assert_eq!(seq.rows, prefix);
    }

    #[test]
    fn retransmissions_print_once() {
        let mut s = session("../../web/examples/retransmission.pcap");
        follow(&mut s, "tcp,0");
        let text = s.follow_download("raw");
        assert!(text.starts_with("\n====="));
        assert!(text.contains("Filter: tcp.stream eq 0\nNode 0: 10.0.0.5:41300\n"));
        assert_eq!(text.lines().filter(|l| l.starts_with('\t')).count(), 7);
        let json = s.follow_text("ascii", 1, 1500);
        assert!(json.contains("\"shown\":1,\"count\":7"), "{json}");
        assert!(json.contains("\"filter\":\"tcp.stream == 0\""), "{json}");
        let sequence = s.follow_sequence();
        assert!(sequence.contains(r#""count":23,"skipped":0"#));
        assert_eq!(
            sequence.matches(r#""tcp.analysis.duplicate_ack""#).count(),
            4
        );
        // The same stream by its endpoints, in either order.
        follow(&mut s, "tcp,93.184.216.34:80,10.0.0.5:41300");
        assert_eq!(s.follow_sequence(), "null");
        assert_eq!(s.follow_download("raw"), text.replace(
            "Filter: tcp.stream eq 0",
            "Filter: ((ip.src eq 93.184.216.34 and tcp.srcport eq 80) and (ip.dst eq 10.0.0.5 and tcp.dstport eq 41300)) or ((ip.src eq 10.0.0.5 and tcp.srcport eq 41300) and (ip.dst eq 93.184.216.34 and tcp.dstport eq 80))",
        ));
    }

    #[test]
    fn follow_connection_rows_within_the_same_stream() {
        // The second OxiWatch connection on port 40001 is frame 9; both rows have
        // tcp.stream == 0. Its payload must not be inherited from frames 1–8.
        let bytes = include_bytes!("../../../../crates/oxiwatch/tests/data/conn_timers.pcap");
        let mut memory = Session::new(bytes).unwrap();
        let mut spooled = Session::spooled();
        assert!(spooled.push(bytes).is_ok());
        let mut spool = spooled.take_spool();
        assert!(spooled.finish().is_ok());
        spool.extend(spooled.take_spool());

        for (first, last) in [(1, 8), (9, 9)] {
            assert!(
                memory
                    .follow_connection_begin("tcp,0", first, last)
                    .starts_with("{\"ok\":true")
            );
            let n = f64::from(last - first + 1);
            assert_eq!(memory.follow_progress(), [0.0, n, 0.0]);
            while memory.follow_progress()[2] == 0.0 {
                assert!(memory.follow_step(2) > 0);
            }
            assert_eq!(memory.follow_progress(), [n, n, 1.0]);
            assert!(
                spooled
                    .follow_connection_begin("tcp,0", first, last)
                    .starts_with("{\"ok\":true")
            );
            while spooled.follow_progress()[2] == 0.0 {
                if spooled.follow_skip(2) == 2 || spooled.follow_progress()[2] != 0.0 {
                    continue;
                }
                let [off, n, frames] = [0, 1, 2].map(|k| spooled.follow_plan(3000, 2)[k]);
                assert!(frames >= 1.0);
                let run = &spool[from_js(off) as usize..(from_js(off) + from_js(n)) as usize];
                assert!(spooled.follow_step_bytes(run, off) >= 1);
            }
            let filter =
                format!("tcp.stream == 0 && frame.number >= {first} && frame.number <= {last}");
            let text = memory.follow_download("ascii");
            let sequence = memory.follow_sequence();
            assert_eq!(sequence, spooled.follow_sequence());
            assert!(sequence.contains(&format!(r#""count":{},"#, last - first + 1)));
            assert!(sequence.contains(&format!(r#""rows":[[{first},0,"#)));
            let json = memory.follow_text("ascii", -1, 1 << 20);
            assert!(json.contains(&format!("\"filter\":\"{filter}\"")), "{json}");
            if first == 1 {
                assert!(text.contains("\n10\naaaaaaaaaa\n"), "{text}");
                assert!(!text.contains("later"), "{text}");
            } else {
                assert!(text.contains("\n5\nlater\n"), "{text}");
                assert!(!text.contains("aaaaaaaaaa"), "{text}");
            }
            for mode in ["ascii", "hex", "raw", "yaml"] {
                assert_eq!(memory.follow_download(mode), spooled.follow_download(mode));
                assert_eq!(
                    memory.follow_text(mode, -1, 1 << 20),
                    spooled.follow_text(mode, -1, 1 << 20)
                );
            }
        }
        for (spec, first, last) in [
            ("tcp,0", 0, 9),
            ("tcp,0", 9, 8),
            ("tcp,0", 9, u32::MAX),
            ("udp,0", 1, 9),
        ] {
            assert!(
                memory
                    .follow_connection_begin(spec, first, last)
                    .contains("\"ok\":false")
            );
            assert_eq!(memory.follow_download("ascii"), "");
        }
    }

    #[test]
    fn udp_pairs_and_missing_streams() {
        let mut s = session("../../corpus/synthetic/dns_basic.pcap");
        follow(&mut s, "udp,10.0.0.1:53,10.0.0.5:53124");
        let json = s.follow_text("hex", -1, 1 << 20);
        assert!(
            json.contains("\"nodes\":[\"10.0.0.5:53124\",\"10.0.0.1:53\"]"),
            "{json}"
        );
        assert!(
            json.contains("(ip.src == 10.0.0.1 && udp.srcport == 53"),
            "{json}"
        );
        assert!(
            s.follow_download("yaml")
                .starts_with("peers:\n  - peer: 0\n    host: 10.0.0.5\n")
        );
        follow(&mut s, "tcp,9");
        assert!(
            s.follow_download("ascii")
                .contains("Node 0: :0\nNode 1: :0\n")
        );
        assert!(s.follow_begin("tcp,x").contains("\"ok\":false"));
        assert!(s.follow_begin("sctp,0").contains("\"ok\":false"));
    }
}
