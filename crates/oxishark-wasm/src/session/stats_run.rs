//! Statistics passes over the frames of a session.
//!
//! The CLI and browser use the same table, I/O and hierarchy accumulators.
//! This module walks the frames in small steps, like the filter scan. The page calls
//! [`Session::stats_begin`], then [`Session::stats_step`] (memory mode) or
//! [`Session::stats_plan`] and [`Session::stats_step_bytes`] (spooled mode) until
//! [`Session::stats_progress`] says it is done, then reads [`Session::stats_result`]. A new
//! [`Session::stats_begin`] or [`Session::stats_cancel`] drops a pass in progress.
//!
//! # Memory
//!
//! A table keeps one row per conversation or endpoint, at most [`MAX_ROWS`]: past that no new row
//! is made and the result says it is truncated. An I/O pass keeps one counter pair per interval
//! that holds a frame and stops with an error past [`MAX_ROWS`] of them (the interval is too
//! small). The hierarchy counts distinct paths and stops if the result would
//! exceed [`MAX_ROWS`] rows including the frame root.

use super::more_stats::More;
use super::problems::Problems;
use super::{Session, Store, from_js, js_num};
use crate::push_json_str;
use crate::summary::{Need, resolve};
use oxishark_core::Frame;
use oxishark_core::dissect::{Compat, FieldPlan};
use oxishark_core::hierarchy::{Hierarchy, SsdpConversations, shows_frame};
use oxishark_core::iostat::{IoSpec, IoStat};
use oxishark_core::stats::{Kind, Proto, Spec, StatClock, Table, UdpFragments};
use oxishark_filter::{ErrorKind, Filter};
use std::fmt::Write as _;
use wasm_bindgen::prelude::wasm_bindgen;

/// Most rows of a table, and most intervals of an I/O result.
pub(super) const MAX_ROWS: usize = 20_000;

enum Stat {
    Table(Table),
    Phs(Hierarchy),
    Io(IoStat),
    /// Zeek-style logs (`oxiwatch`'s `conn.log`, `dns.log`, ...), see [`super::watch`].
    Conn(Box<super::watch::Watch>),
    /// One of the "More statistics" (`dns,tree`, `icmp,srt`, `plen,tree`, ..).
    More(Box<More>),
    /// The Problems tab: frames per expert-style group.
    Problems(Box<Problems>),
}

/// A statistics pass in progress.
pub(super) struct StatRun {
    stat: Stat,
    filter: Option<Filter>,
    // The statistics filter can differ from the filter in the packet tab.
    needed: Vec<Need>,
    known: Vec<&'static str>,
    /// IPv4 fragments of unfiltered UDP and IP tables (see the CLI's `udp_fragments`).
    fragments: Option<UdpFragments>,
    ssdp: SsdpConversations,
    clock: StatClock,
    /// The next frame to count.
    next: usize,
    total: usize,
    error: Option<String>,
    /// What a counted frame is dissected for.
    plan: FieldPlan,
}

/// `{"ok":false,"message":".."}`.
fn failure(message: &str) -> String {
    let mut out = String::from("{\"ok\":false,\"message\":");
    push_json_str(&mut out, message);
    out.push('}');
    out
}

/// A parse error of the filter, in the shape of `set_filter`'s.
fn filter_failure(e: &oxishark_filter::FilterError) -> String {
    let kind = match e.kind {
        ErrorKind::Syntax => "syntax",
        ErrorKind::UnknownField => "unknown-field",
        ErrorKind::Type => "type",
        ErrorKind::Unsupported => "unsupported",
    };
    let mut out = format!(
        "{{\"ok\":false,\"kind\":\"{kind}\",\"offset\":{},\"message\":",
        e.offset
    );
    push_json_str(&mut out, &e.message);
    out.push('}');
    out
}

fn kind_name(spec: &Spec) -> (&'static str, &'static str) {
    let kind = match spec.kind {
        Kind::Conv => "conv",
        Kind::Endpoints => "endpoints",
    };
    let proto = match spec.proto {
        Proto::Eth => "eth",
        Proto::Ip => "ip",
        Proto::Ipv6 => "ipv6",
        Proto::Tcp => "tcp",
        Proto::Udp => "udp",
    };
    (kind, proto)
}

fn push_f64(out: &mut String, v: f64) {
    let _ = write!(out, "{v}");
}

fn push_hierarchy(out: &mut String, tree: &Hierarchy) {
    out.push_str("\"kind\":\"phs\",\"rows\":[");
    let compat = Compat::default();
    let mut comma = false;
    tree.visit(
        compat,
        shows_frame(compat, false),
        |level, name, frames, bytes| {
            if comma {
                out.push(',');
            }
            comma = true;
            let _ = write!(out, "[{level},");
            push_json_str(out, name);
            let _ = write!(out, ",{frames},{bytes}]");
        },
    );
    out.push(']');
}

impl StatRun {
    /// The logs of a finished Connections pass.
    pub(super) fn watch(&self) -> Option<&super::watch::Watch> {
        match &self.stat {
            Stat::Conn(w) if self.error.is_none() && self.next >= self.total => Some(w),
            _ => None,
        }
    }

    // Count one frame without reading its bytes when the index is sufficient.
    fn count_indexed(&mut self, session: &Session) -> bool {
        if !session.use_summary {
            return false;
        }
        let Some(meta) = session.store.metas.get(self.next) else {
            return false;
        };
        // The index shows a fragment as the defragmentation does; the taps keep the frame as is.
        if session
            .store
            .notes
            .get(meta.note)
            .is_some_and(super::notes::Stored::is_fragment)
        {
            return false;
        }
        let fr = Store::with_data(self.next, meta, &[]);
        let verdict = || match &self.filter {
            None => Some(true),
            Some(filter) => session.verdict_for(self.next, filter, &self.needed, &self.known),
        };
        match &mut self.stat {
            Stat::Phs(_)
                if verdict() == Some(false)
                    && session
                        .store
                        .summaries
                        .get(self.next)
                        .is_some_and(crate::summary::Summary::excludes_ssdp) => {}
            Stat::Table(table) if verdict() == Some(false) => {
                // A rejected frame still sets the origin for relative time.
                let moved = self.clock.frame(&fr, meta.has_time());
                table.frame(moved.as_ref().unwrap_or(&fr));
            }
            Stat::Io(io)
                if session
                    .store
                    .summaries
                    .get(self.next)
                    .is_some_and(super::Summary::io_tap_guaranteed) =>
            {
                let Some(pass) = verdict() else {
                    return false;
                };
                // Both matches and nonmatches advance the interval clock.
                let moved = self.clock.frame(&fr, meta.has_time());
                io.add(moved.as_ref().unwrap_or(&fr), &[pass], true);
                io.lasts(self.clock.span());
                self.check_intervals();
            }
            _ => return false,
        }
        true
    }

    fn check_intervals(&mut self) {
        if matches!(&self.stat,Stat::Io(io) if io.used_intervals()>MAX_ROWS) {
            self.error = Some(format!(
                "more than {MAX_ROWS} intervals hold a frame; choose a larger interval"
            ));
        }
    }

    /// Counts frame `i` (all its bytes in `fr`).
    fn count(&mut self, session: &Session, i: usize, fr: &Frame<'_>) {
        // The Problems tab counts what each group's filter shows in the packet list, so it
        // dissects like the packet filter does (without the statistics taps).
        let mut fields = if matches!(self.stat, Stat::Problems(_)) {
            session.store.fields_with(&self.plan, i, fr)
        } else {
            let phs = matches!(self.stat, Stat::Phs(_));
            session.store.dissect_taps(&self.plan, i, fr, true, phs)
        };
        if let Some(frag) = self.fragments.as_mut() {
            if !frag.observe(&mut fields) {
                self.error = Some("too many pending IPv4 UDP datagrams".to_owned());
                return;
            }
        }
        if matches!(self.stat, Stat::Phs(_)) && !self.ssdp.observe(&mut fields, MAX_ROWS) {
            self.error = Some("too many SSDP conversations".to_owned());
            return;
        }
        let pass = self
            .filter
            .as_ref()
            .is_none_or(|f| f.matches(fr.number, &fields));
        let timed = session
            .store
            .metas
            .get(i)
            .is_some_and(super::Meta::has_time);
        let moved = self.clock.frame(fr, timed);
        let counted = moved.as_ref().unwrap_or(fr);
        match &mut self.stat {
            Stat::Phs(tree) => {
                if pass {
                    tree.add_frame(&fields, fr.orig_len, Compat::default());
                    if tree.paths() >= MAX_ROWS {
                        self.error = Some(format!(
                            "more than {MAX_ROWS} hierarchy rows, narrow the filter"
                        ));
                    }
                }
            }
            Stat::Table(t) => {
                t.frame(counted);
                if pass {
                    t.add(counted, &fields);
                }
            }
            Stat::Io(io) => {
                io.add_fields(counted, &fields, &[pass], !fields.io_tap_skipped());
                io.lasts(self.clock.span());
                self.check_intervals();
            }
            Stat::Problems(p) => p.count(fr, &fields, pass),
            Stat::More(more) => {
                if let Err(e) = more.count((fr, counted), &fields, pass) {
                    self.error = Some(e);
                }
            }
            Stat::Conn(table) => {
                if pass {
                    let stream = session
                        .store
                        .metas
                        .get(i)
                        .and_then(|m| session.store.notes.get(m.note))
                        .and_then(super::notes::Stored::segment)
                        .map(oxishark_core::Annotation::stream_number);
                    table.frame_fields(fr, &fields, stream);
                    if table.len() > MAX_ROWS {
                        self.error = Some(format!(
                            "more than {MAX_ROWS} connections, narrow the filter"
                        ));
                    }
                }
            }
        }
    }

    fn result(&self) -> String {
        let mut out = String::from("{\"ok\":true,");
        match &self.stat {
            Stat::Phs(tree) => push_hierarchy(&mut out, tree),
            Stat::Conn(watch) => watch.push_result(&mut out),
            Stat::Problems(p) => p.push_result(&mut out),
            Stat::More(more) => {
                if let Err(e) = more.push_result(&mut out) {
                    return failure(&e);
                }
            }
            Stat::Table(t) => {
                let spec = t.spec();
                let (kind, proto) = kind_name(spec);
                let d = t.data(Compat::default());
                let _ = write!(out, "\"kind\":\"{kind}\",\"proto\":\"{proto}\",\"title\":");
                push_json_str(&mut out, &d.title);
                out.push_str(",\"columns\":[");
                for (k, c) in d.columns.iter().enumerate() {
                    if k > 0 {
                        out.push(',');
                    }
                    push_json_str(&mut out, c);
                }
                let _ = write!(out, "],\"truncated\":{},\"rows\":[", d.truncated);
                for (k, row) in d.rows.iter().enumerate() {
                    if k > 0 {
                        out.push(',');
                    }
                    out.push('[');
                    for (j, c) in row.iter().enumerate() {
                        if j > 0 {
                            out.push(',');
                        }
                        push_json_str(&mut out, &c.text);
                    }
                    out.push(']');
                }
                out.push_str("],\"keys\":[");
                for (k, row) in d.rows.iter().enumerate() {
                    if k > 0 {
                        out.push(',');
                    }
                    out.push('[');
                    for (j, c) in row.iter().enumerate() {
                        if j > 0 {
                            out.push(',');
                        }
                        match c.key {
                            Some(v) => push_f64(&mut out, v),
                            None => out.push_str("null"),
                        }
                    }
                    out.push(']');
                }
                out.push_str("],\"selectors\":[");
                for (k, s) in d.selectors.iter().enumerate() {
                    if k > 0 {
                        out.push(',');
                    }
                    push_json_str(&mut out, s);
                }
                out.push(']');
            }
            Stat::Io(io) => {
                let d = io.data(Compat::default(), MAX_ROWS as u64);
                out.push_str("\"kind\":\"io\",\"duration\":");
                push_json_str(&mut out, &d.duration);
                out.push_str(",\"interval\":");
                push_json_str(&mut out, &d.interval);
                let _ = write!(
                    out,
                    ",\"interval_us\":{},\"intervals\":{},\"truncated\":{},\"rows\":[",
                    io.spec().interval_us,
                    d.intervals,
                    d.truncated
                );
                for (k, r) in d.rows.iter().enumerate() {
                    if k > 0 {
                        out.push(',');
                    }
                    out.push('[');
                    push_json_str(&mut out, &r.start);
                    out.push(',');
                    push_json_str(&mut out, &r.end);
                    let _ = write!(
                        out,
                        ",{},{},{},{}]",
                        r.start_us, r.end_us, r.frames, r.bytes
                    );
                }
                out.push(']');
            }
        }
        out.push('}');
        out
    }
}

impl Session {
    /// Counts frames from `run.next` while they are at hand (`bytes`: spooled mode, a piece of
    /// the stream read from `base`), at most `limit`; returns how many.
    fn advance_stats(&mut self, limit: usize, bytes: Option<(&[u8], u64)>) -> usize {
        let Some(mut run) = self.stats.take() else {
            return 0;
        };
        let mut done = 0;
        while done < limit && run.next < run.total && run.error.is_none() {
            let fr = match bytes {
                None => self.store.frame(run.next),
                Some((b, base)) => self.store.frame_in(run.next, b, base),
            };
            let Some(fr) = fr else {
                break;
            };
            if !run.count_indexed(self) {
                run.count(self, run.next, &fr);
            }
            run.next += 1;
            done += 1;
        }
        self.stats = Some(run);
        done
    }
}

#[wasm_bindgen]
impl Session {
    /// Starts a statistics pass, dropping the one in progress. `spec` is `conv,<type>`,
    /// `conn,<unix seconds>[,fingerprints]` (Zeek-style connections, the page's clock for the log
    /// header, and whether `ssl.log` and `ssh.log` have their fingerprint columns),
    /// `io,phs`, `endpoints,<type>` (`eth`, `ip`, `ipv6`, `tcp`, `udp`), `io,stat,<interval>` (seconds,
    /// 0 for the whole capture) or one of the "More statistics" (see `more_stats::SPECS`;
    /// `hosts;<capture name>`), the arguments of the CLI's `-z`, or `problems` (the Problems tab,
    /// see `oxishark_filter::problems::GROUPS`); `filter` is a display filter
    /// (blank for none) that restricts the counted frames like `-z conv,tcp,<filter>` does.
    /// Returns `{"ok":true,"total":N}` or `{"ok":false,"message":".."}` (the shape of
    /// [`Session::set_filter`] when the filter is wrong).
    pub fn stats_begin(&mut self, spec: &str, filter: &str) -> String {
        self.stats = None;
        let filter = filter.trim();
        let compiled = if filter.is_empty() {
            None
        } else {
            match crate::session::parse_filter(filter) {
                Ok(f) => Some(f),
                Err(e) => return filter_failure(&e),
            }
        };
        let text = (!filter.is_empty()).then(|| filter.to_owned());
        let (stat, fragments) = if let Some(rest) = spec.strip_prefix("conn") {
            // `conn,<unix seconds>[,fingerprints]`: the page's clock for the `#open`/`#close` lines.
            let rest = rest.trim_start_matches(',');
            let (secs, more) = rest.split_once(',').unwrap_or((rest, ""));
            let secs = secs.parse::<u64>().unwrap_or(0);
            let stamp = oxiwatch::log::stamp(secs);
            (
                Stat::Conn(Box::new(super::watch::Watch::new(
                    stamp,
                    more == "fingerprints",
                ))),
                None,
            )
        } else if spec == "io,phs" {
            (Stat::Phs(Hierarchy::new(text)), None)
        } else if let Some(io) = IoSpec::parse(spec, Compat::default()) {
            let mut io = match io {
                Ok(s) => s,
                Err(e) => return failure(e.message()),
            };
            io.columns = vec![filter.to_owned()];
            (Stat::Io(IoStat::new(io)), None)
        } else if spec == "problems" {
            match Problems::new() {
                Ok(p) => (Stat::Problems(Box::new(p)), None),
                Err(e) => return failure(&e),
            }
        } else if let Some(more) = More::parse(spec, filter) {
            (Stat::More(Box::new(more)), None)
        } else if let Some(mut t) = Spec::parse(spec) {
            t.filter = text;
            // As the CLI does for unfiltered UDP and IP statistics: a fragmented datagram counts
            // on the frame that completes it.
            let frags = (filter.is_empty() && matches!(t.proto, Proto::Udp | Proto::Ip))
                .then(UdpFragments::default);
            (Stat::Table(Table::with_limit(t, MAX_ROWS)), frags)
        } else {
            return failure("unknown statistic");
        };
        // As the CLI does for `-z`: the statistics read any field but those of TLS, which only filters
        // do.
        let groups = match &stat {
            Stat::Problems(p) => p.filters(),
            _ => &[],
        };
        let plan = FieldPlan::all_but_unread(compiled.iter().chain(groups).map(super::plan_of));
        let total = self.store.len();
        let (needed, known) = compiled
            .as_ref()
            .map(|f| resolve(&f.field_names()))
            .unwrap_or_default();
        self.stats = Some(Box::new(StatRun {
            ssdp: SsdpConversations::default(),
            clock: StatClock::default(),
            needed,
            known,
            stat,
            filter: compiled,
            plan,
            fragments,
            next: 0,
            total,
            error: None,
        }));
        format!("{{\"ok\":true,\"total\":{total}}}")
    }

    /// Drops the pass in progress.
    pub fn stats_cancel(&mut self) {
        self.stats = None;
    }

    /// Memory mode: counts the next `budget` frames; returns how many it counted.
    pub fn stats_step(&mut self, budget: u32) -> u32 {
        u32::try_from(self.advance_stats(budget as usize, None)).unwrap_or(u32::MAX)
    }

    /// Before planning a spool read, consume up to `budget` consecutive
    /// frames from the index alone. Returns the number consumed.
    pub fn stats_skip(&mut self, budget: u32) -> u32 {
        let Some(mut run) = self.stats.take() else {
            return 0;
        };
        let mut skipped = 0;
        while skipped < budget
            && run.next < run.total
            && run.error.is_none()
            && run.count_indexed(self)
        {
            run.next += 1;
            skipped += 1;
        }
        self.stats = Some(run);
        skipped
    }

    /// Spooled mode: `[offset, bytes, n]`, the run of the next frames of the pass that fits
    /// `max_bytes` of the spooled stream (one frame at least), at most `max_frames` of them;
    /// `[0, 0, 0]` when none are left. Read the bytes and pass them to
    /// [`Session::stats_step_bytes`].
    #[must_use]
    pub fn stats_plan(&self, max_bytes: u32, max_frames: u32) -> Vec<f64> {
        let Some(run) = self.stats.as_ref().filter(|r| r.error.is_none()) else {
            return vec![0.0, 0.0, 0.0];
        };
        let left = run.total.saturating_sub(run.next);
        self.plan_range(run.next, left.min(max_frames as usize), max_bytes as usize)
            .to_vec()
    }

    /// Spooled mode: counts the frames whose bytes are in `bytes` (read at `base` of the stream,
    /// as planned by [`Session::stats_plan`]); returns how many.
    pub fn stats_step_bytes(&mut self, bytes: &[u8], base: f64) -> u32 {
        let done = self.advance_stats(usize::MAX, Some((bytes, from_js(base))));
        u32::try_from(done).unwrap_or(u32::MAX)
    }

    /// `[counted, total, state]` of the pass: state 0 running, 1 done, 2 failed (see
    /// [`Session::stats_error`]), 3 none.
    #[must_use]
    pub fn stats_progress(&self) -> Vec<f64> {
        match self.stats.as_ref() {
            None => vec![0.0, 0.0, 3.0],
            Some(r) => {
                let state = if r.error.is_some() {
                    2.0
                } else if r.next >= r.total {
                    1.0
                } else {
                    0.0
                };
                vec![js_num(r.next as u64), js_num(r.total as u64), state]
            }
        }
    }

    /// Why the pass failed, or an empty text.
    #[must_use]
    pub fn stats_error(&self) -> String {
        self.stats
            .as_ref()
            .and_then(|r| r.error.clone())
            .unwrap_or_default()
    }

    /// The table of a finished pass as JSON (see `web/stats.js` for the fields): the pass stays
    /// until the next [`Session::stats_begin`]. `{"ok":false,..}` while it is not done.
    #[must_use]
    pub fn stats_result(&self) -> String {
        match self.stats.as_ref() {
            Some(r) if r.error.is_none() && r.next >= r.total => r.result(),
            Some(r) => failure(r.error.as_deref().unwrap_or("the pass is not finished")),
            None => failure("no statistics pass"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn capture() -> Vec<u8> {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../corpus/synthetic/tcp_http.pcap");
        std::fs::read(path).unwrap_or_default()
    }

    /// The state of the pass (see `stats_progress`).
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    fn state(s: &Session) -> u8 {
        s.stats_progress()[2] as u8
    }

    /// Runs a pass in memory mode, in steps of `budget` frames.
    fn memory(s: &mut Session, spec: &str, filter: &str, budget: u32) -> String {
        assert!(s.stats_begin(spec, filter).starts_with("{\"ok\":true"));
        while state(s) == 0 {
            assert!(s.stats_step(budget) > 0);
        }
        s.stats_result()
    }

    #[test]
    fn filtered_ssdp_remembers_rejected_requests() {
        let mut bytes = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0];
        bytes.extend([0; 8]);
        bytes.extend([255, 255, 0, 0, 1, 0, 0, 0]);
        for body in [b"GET / HTTP/1.1\r\n\r\n".as_slice(), &[0; 20]] {
            let n = u8::try_from(body.len()).unwrap_or_default();
            bytes.extend([0; 8]);
            bytes.extend([42 + n, 0, 0, 0, 42 + n, 0, 0, 0]);
            bytes.extend([0; 12]);
            bytes.extend([
                8,
                0,
                0x45,
                0,
                0,
                28 + n,
                0,
                1,
                0,
                0,
                64,
                17,
                0,
                0,
                10,
                0,
                0,
                1,
                10,
                0,
                0,
                2,
            ]);
            bytes.extend([0xee, 0x48, 7, 0x6c, 0, 8 + n, 0, 0]);
            bytes.extend(body);
        }
        let mut whole = Session::from_bytes(&bytes).unwrap_or_else(|_| unreachable!());
        let filter = "frame.number == 2 && ssdp";
        whole.set_summary(false);
        let want = memory(&mut whole, "io,phs", filter, 1);
        assert!(want.contains("\"ssdp\",1,62"), "{want}");
        whole.set_summary(true);
        assert_eq!(memory(&mut whole, "io,phs", filter, 1), want);
        let mut spooled = Session::spooled();
        assert!(spooled.push(&bytes).is_ok());
        let mut stream = spooled.take_spool();
        assert!(spooled.finish().is_ok());
        stream.extend(spooled.take_spool());
        spooled.stats_begin("io,phs", filter);
        assert_eq!(spooled.stats_skip(2), 0);
        assert_eq!(spooled.stats_step_bytes(&stream, 0.0), 2);
        assert_eq!(spooled.stats_result(), want);
    }

    #[test]
    fn consume_definite_results_within_budget() {
        let mut s = Session::spooled();
        assert!(s.push(&capture()).is_ok());
        assert!(s.finish().is_ok());
        s.set_filter("frame.number == 1");
        s.stats_begin("conv,ip", "frame.number >= 4");
        s.set_summary(false);
        assert_eq!(s.stats_skip(10), 0);
        s.set_summary(true);
        assert_eq!(s.stats_skip(2), 2);
        assert_eq!(s.stats_skip(10), 1);
        assert_eq!(s.stats_skip(10), 0);
        s.stats_begin("io,stat,1", "frame.number >= 4");
        assert_eq!(s.stats_skip(3), 3);
        assert_eq!(s.stats_skip(1), 1);
        s.stats_begin("io,stat,1", "");
        assert_eq!(s.stats_skip(2), 2);
        s.set_summary(false);
        assert_eq!(s.stats_skip(10), 0);
        s.set_summary(true);
        s.stats_begin("conv,udp", "");
        assert_eq!(s.stats_skip(10), 0);
    }

    /// Ethernet frames of 14 bytes in a pcapng file, see [`timed_frames`].
    fn timed(times: &[Option<u64>]) -> Vec<u8> {
        let frame = [2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 5, 0];
        timed_frames(&times.iter().map(|t| (*t, &frame[..])).collect::<Vec<_>>())
    }

    /// Frames in a pcapng file: the times are microseconds after a start, `None` is a Simple
    /// Packet Block.
    fn timed_frames(frames: &[(Option<u64>, &[u8])]) -> Vec<u8> {
        let block = |kind: u32, body: &[u32]| {
            let len = body.len() as u32 * 4 + 12;
            [&[kind, len], body, &[len]].concat()
        };
        let mut words = block(0x0A0D_0D0A, &[0x1A2B_3C4D, 1, u32::MAX, u32::MAX]);
        words.extend(block(1, &[1, 0]));
        for (time, frame) in frames {
            let len = frame.len() as u32;
            let mut data = frame.to_vec();
            data.resize(frame.len().next_multiple_of(4), 0);
            let data = data
                .chunks(4)
                .map(|w| u32::from_le_bytes([w[0], w[1], w[2], w[3]]));
            let (kind, head) = match time {
                Some(us) => {
                    let us = 1_700_000_000_000_000 + us;
                    (6, vec![0, (us >> 32) as u32, us as u32, len, len])
                }
                None => (3, vec![len]),
            };
            words.extend(block(
                kind,
                &head.into_iter().chain(data).collect::<Vec<_>>(),
            ));
        }
        words.into_iter().flat_map(u32::to_le_bytes).collect()
    }

    #[test]
    fn a_frame_without_a_time_counts_at_the_start() {
        for (times, duration, intervals) in [
            (
                [Some(250_000), None, Some(1_500_000), None],
                "1.2500",
                r#"[["0","1",0,1000000,2,28],["1","Dur",1000000,1250000,2,28]]"#,
            ),
            (
                [None, Some(250_000), Some(1_500_000), None],
                "0.0000",
                r#"["0","1",0,1000000,4,56]"#,
            ),
        ] {
            let mut session =
                Session::from_bytes(&timed(&times)).unwrap_or_else(|_| unreachable!());
            for summary in [false, true] {
                session.set_summary(summary);
                let conv = memory(&mut session, "conv,eth", "", 1);
                assert!(conv.contains(&format!("\"{duration}\"]")), "{conv}");
                let io = memory(&mut session, "io,stat,1", "", 1);
                assert!(io.contains(intervals), "{io}");
            }
        }
    }

    #[test]
    fn a_response_time_is_that_of_the_file() {
        let echo = |kind: u8, sum: [u8; 2]| {
            let mut frame = vec![0; 12];
            frame.extend([8, 0, 0x45, 0, 0, 28, 0, 0, 0, 0, 64, 1, 0, 0]);
            frame.extend([
                10, 0, 0, 1, 10, 0, 0, 1, kind, 0, sum[0], sum[1], 0, 7, 0, 1,
            ]);
            frame
        };
        let frames = [echo(0, [0xff, 0xf7]), echo(8, [0xf7, 0xf7])];
        let bytes = timed_frames(&[
            (None, &frames[0]),
            (Some(250_000), &frames[1]),
            (Some(350_000), &frames[0]),
        ]);
        let mut session = Session::from_bytes(&bytes).unwrap_or_else(|_| unreachable!());
        let text = memory(&mut session, "icmp,srt", "", 1);
        assert!(text.contains("100.000   100.000   100.000"), "{text}");
    }

    #[test]
    fn io_stops_at_icmp_and_preserves_nonmatching_intervals() {
        let bytes = include_bytes!("../../../../corpus/synthetic/arp_icmp.pcap");
        let mut session = Session::from_bytes(bytes).unwrap_or_else(|_| unreachable!());
        for filter in ["", "frame.number == 2", "frame.number == 0"] {
            let spec = "io,stat,0.001";
            session.set_summary(false);
            let reference = memory(&mut session, spec, filter, 1);
            session.set_summary(true);
            session.stats_begin(spec, filter);
            // Two ARP frames, followed by ICMP. Even a definite filter rejection
            // needs a tap decision on frame 3.
            assert_eq!(session.stats_skip(10), 2);
            assert_eq!(session.stats_step(1), 1);
            while state(&session) == 0 {
                assert!(session.stats_step(1) > 0);
            }
            assert_eq!(session.stats_result(), reference);
        }
    }

    #[test]
    fn steps_do_not_change_the_result_and_spooled_equals_memory() {
        let bytes = capture();
        assert!(bytes.len() > 24);
        let mut whole = Session::from_bytes(&bytes).unwrap_or_else(|_| unreachable!());
        let mut spooled = Session::spooled();
        let mut stream = Vec::new();
        for c in bytes.chunks(4096) {
            assert!(spooled.push(c).is_ok());
            stream.extend(spooled.take_spool());
        }
        assert!(spooled.finish().is_ok());
        stream.extend(spooled.take_spool());
        for (spec, filter) in [
            ("io,phs", ""),
            ("io,phs", "frame.number == 0"),
            ("io,phs", "udp or icmp"),
            ("conv,tcp", ""),
            ("conv,ip", "tcp.port == 80"),
            ("conv,ip", "frame.number > 3"),
            (
                "endpoints,udp",
                "udp.dstport == 53 || dns.qry.name contains \"example\"",
            ),
            ("endpoints,tcp", ""),
            ("endpoints,eth", "udp"),
            ("io,stat,0.1", ""),
            ("io,stat,0", "dns"),
            ("io,stat,0.001", "frame.number == 4"),
            ("io,stat,0.001", "frame.number == 0"),
            ("io,stat,0.1", "http.request.uri contains \"example\""),
            ("conn,0", ""),
            ("conn,0", "tcp.port == 80"),
        ] {
            whole.set_summary(false);
            let want = memory(&mut whole, spec, filter, u32::MAX);
            whole.set_summary(true);
            assert!(want.starts_with("{\"ok\":true"), "{spec}: {want}");
            if filter.is_empty() && !spec.starts_with("io") {
                // The taps must see the frames: an empty table here means they were switched off.
                assert!(want.contains("\"rows\":[["), "{spec}: {want}");
            }
            assert_eq!(memory(&mut whole, spec, filter, 7), want, "{spec} in steps");
            assert!(
                spooled
                    .stats_begin(spec, filter)
                    .starts_with("{\"ok\":true")
            );
            while state(&spooled) == 0 {
                if spooled.stats_skip(11) == 11 || state(&spooled) != 0 {
                    continue;
                }
                let [off, n, frames] = [0, 1, 2].map(|k| spooled.stats_plan(3000, 50)[k]);
                assert!(frames >= 1.0);
                let run = &stream[from_js(off) as usize..(from_js(off) + from_js(n)) as usize];
                assert!(spooled.stats_step_bytes(run, off) >= 1);
            }
            assert_eq!(spooled.stats_result(), want, "{spec} spooled");
        }
    }

    /// The hierarchy shows the datagram under the frame that completes it, as `-z io,phs` does
    /// (#659): the fragments are `data`, and the UDP header and payload are the datagram's.
    #[test]
    fn hierarchy_follows_the_defragmentation() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../corpus/synthetic/ipv4_fragments.pcap");
        let Ok(bytes) = std::fs::read(path) else {
            return;
        };
        let mut s = Session::from_bytes(&bytes).unwrap_or_else(|_| unreachable!());
        assert!(s.stats_begin("io,phs", "").starts_with("{\"ok\":true"));
        while state(&s) == 0 {
            assert!(s.stats_step(5) > 0);
        }
        let got = s.stats_result();
        assert!(got.contains("3102"), "{got}");
        assert!(!got.contains("1034"), "{got}");
    }

    #[test]
    fn errors_and_cancel() {
        let mut s = Session::from_bytes(&capture()).unwrap_or_else(|_| unreachable!());
        assert!(s.stats_begin("conv,sctp", "").contains("unknown statistic"));
        assert!(s.stats_begin("io,stat,x", "").contains("\"ok\":false"));
        assert!(
            s.stats_begin("conv,tcp", "nosuch.field ==")
                .contains("\"kind\"")
        );
        assert!(s.stats_begin("conv,tcp", "").starts_with("{\"ok\":true"));
        assert!(s.stats_result().contains("not finished"));
        s.stats_cancel();
        assert_eq!(state(&s), 3);
        assert!(s.stats_result().contains("no statistics pass"));
    }
}
