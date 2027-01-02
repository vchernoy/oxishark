//! `tshark -z io,stat,<interval>[,<filter>]...`: packet and byte counts per time interval.
//!
//! Feed every frame (in file order) with [`IoStat::add_fields`], saying which columns' filters it
//! matched; [`IoStat::render`] prints tshark's table at the end. The layout follows what tshark
//! 4.2 and 4.6 print, including the places where the two disagree (see `docs/tshark-behaviour.md`,
//! "Statistics: -z io,stat"); the oracle (`tools/oracle/stats.py`) compares both byte for byte.
//!
//! # Memory
//!
//! One counter pair per column for every interval that holds a frame; empty intervals cost
//! nothing until they are printed. The frames themselves are never kept.

use crate::capture::Frame;
use crate::dissect::{Compat, Fields};
use crate::stats::Times;
mod aggregate;
mod data;
use aggregate::Aggregate;
pub use data::{IoData, IoRow};

/// Display filter for a column, without the supported aggregate prefix.
#[must_use]
pub fn column_filter(column: &str) -> &str {
    Aggregate::parse(column).map_or(column, |(_, _, filter)| filter)
}

/// Field measured by an aggregate, independent of its display filter.
#[must_use]
pub fn measured_field(column: &str) -> Option<&str> {
    Aggregate::parse(column).map(|(_, field, _)| field)
}
use std::collections::BTreeMap;
use std::fmt::Write as _;

/// Why a `-z io,stat` argument was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpecError {
    /// Not of the form `io,stat,<interval>[,<filter>]...`.
    Invalid,
    /// The interval is neither 0 nor at least a microsecond (or does not fit).
    Interval,
}

impl SpecError {
    /// tshark's message for the error.
    #[must_use]
    pub fn message(self) -> &'static str {
        match self {
            Self::Invalid => "invalid \"-z io,stat,<interval>[,<filter>][,<filter>]...\" argument",
            Self::Interval => {
                "\"-z\" interval must be >=0.000001 seconds or \"0\" for the entire capture duration."
            }
        }
    }
}

/// A parsed `-z io,stat,...` argument.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IoSpec {
    /// The interval in microseconds; 0 for the entire capture.
    pub interval_us: u64,
    /// One entry per column: the display filter, empty for "all frames".
    pub columns: Vec<String>,
    /// Decimals written after the point of a whole-number interval (`1.0`, `2.50` is not one):
    /// 4.6 labels the rows with that many.
    pub written_decimals: Option<u32>,
}

/// `strtod` as far as `-z io,stat` needs it: the whole text must be a number (leading white space,
/// a sign, decimal or hexadecimal digits, an exponent, `inf`, `nan`).
fn parse_double(text: &str) -> Option<f64> {
    let t = text.trim_start_matches([' ', '\t', '\n', '\r', '\x0b', '\x0c']);
    let (neg, body) = match t.as_bytes().first()? {
        b'-' => (true, t.get(1..)?),
        b'+' => (false, t.get(1..)?),
        _ => (false, t),
    };
    let lower = body.to_ascii_lowercase();
    let v = if let Some(hex) = lower.strip_prefix("0x") {
        parse_hex_double(hex)?
    } else if lower.chars().all(|c| c.is_ascii_alphabetic()) {
        match lower.as_str() {
            "inf" | "infinity" => f64::INFINITY,
            "nan" => f64::NAN,
            _ => return None,
        }
    } else if lower.starts_with(|c: char| c.is_ascii_digit() || c == '.') {
        lower.parse::<f64>().ok()?
    } else {
        return None;
    };
    Some(if neg { -v } else { v })
}

/// Hexadecimal digits with an optional fraction and a binary exponent (`1.8p3`).
fn parse_hex_double(hex: &str) -> Option<f64> {
    let (mant, exp) = match hex.split_once('p') {
        Some((m, e)) => (m, e.parse::<i32>().ok()?),
        None => (hex, 0),
    };
    let (int, frac) = mant.split_once('.').unwrap_or((mant, ""));
    if int.is_empty() && frac.is_empty() {
        return None;
    }
    let mut v = 0f64;
    for c in int.chars() {
        v = v * 16.0 + f64::from(c.to_digit(16)?);
    }
    let mut scale = 1.0 / 16.0;
    for c in frac.chars() {
        v += f64::from(c.to_digit(16)?) * scale;
        scale /= 16.0;
    }
    Some(v * 2f64.powi(exp))
}

/// Splits the columns. 4.6 keeps a `{a,b}` set together, 4.2 cuts at every comma.
fn split_columns(rest: &str, braces: bool) -> Vec<&str> {
    let mut out = Vec::new();
    let (mut depth, mut start) = (0u32, 0usize);
    for (i, c) in rest.char_indices() {
        match c {
            '{' if braces => depth += 1,
            '}' if braces => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                out.push(rest.get(start..i).unwrap_or_default());
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(rest.get(start..).unwrap_or_default());
    out
}

impl IoSpec {
    /// Reads `io,stat,1`, `io,stat,0.5,tcp,udp` and the like. `None` if `arg` is not an
    /// `io,stat` argument at all.
    #[must_use]
    pub fn parse(arg: &str, compat: Compat) -> Option<Result<Self, SpecError>> {
        let rest = arg.strip_prefix("io,stat")?;
        Some(Self::parse_rest(rest, compat))
    }

    fn parse_rest(rest: &str, compat: Compat) -> Result<Self, SpecError> {
        let rest = rest.strip_prefix(',').ok_or(SpecError::Invalid)?;
        let (interval, cols) = match rest.split_once(',') {
            Some((i, c)) => (i, Some(c)),
            None => (rest, None),
        };
        let iv = parse_double(interval).ok_or(SpecError::Invalid)?;
        let interval_us = if iv.is_nan() || iv <= 0.0 && iv.abs() >= 5e-7 {
            0
        } else if iv.abs() < 5e-7 && iv != 0.0 || iv.abs() * 1e6 >= 9.2e18 {
            return Err(SpecError::Interval);
        } else if iv == 0.0 {
            0
        } else {
            // round half up, as the microsecond count is derived from the text
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let us = (iv * 1e6 + 0.5).floor() as u64;
            us
        };
        let columns = match cols {
            None => vec![String::new()],
            Some(c) => {
                let parts = split_columns(
                    c,
                    !matches!(compat, Compat::V40 | Compat::V42 | Compat::V44),
                );
                if parts.last().is_some_and(|p| p.trim().is_empty()) {
                    return Err(SpecError::Invalid);
                }
                parts.into_iter().map(|p| p.trim().to_string()).collect()
            }
        };
        let t = interval.trim_start();
        let written_decimals = t
            .split_once('.')
            .filter(|(i, f)| {
                i.trim_start_matches(['+', '-'])
                    .bytes()
                    .all(|b| b.is_ascii_digit())
                    && f.is_ascii()
                    && interval_us % 1_000_000 == 0
            })
            .and_then(|(_, f)| u32::try_from(f.len()).ok())
            .map(|d| d.min(6));
        Ok(Self {
            interval_us,
            columns,
            written_decimals,
        })
    }
}

/// One statistic being computed.
#[derive(Debug, Clone)]
pub struct IoStat {
    spec: IoSpec,
    aggregates: Vec<Option<(Aggregate, String, usize)>>,
    /// Timestamp of the first frame, nanoseconds since the epoch.
    base: Option<i128>,
    /// Whole seconds since 1970 at which tshark before 4.6 starts: those of the first frame that a
    /// column counted less those of its relative time.
    second: Option<i128>,
    /// Time of the last frame relative to the first, microseconds (the duration).
    last_us: i64,
    /// The current interval of each column: the highest one a frame that its filter accepts reached.
    cur: Vec<u64>,
    /// Time of the last frame that a column counted, but one before the first frame, microseconds.
    counted_us: i64,
    /// Interval number -> (frames, bytes) per column; only intervals that hold a frame.
    buckets: BTreeMap<u64, Vec<[u64; 2]>>,
}

fn digits(n: u64) -> usize {
    n.checked_ilog10().map_or(1, |l| l as usize + 1)
}

/// `us` microseconds as a number with `p` decimals, rounded half down (`up` false) or half up.
fn round_scaled(us: u64, p: u32, up: bool) -> u64 {
    let m = 10u64.pow(6 - p);
    let (q, r) = (us / m, us % m);
    if 2 * r > m || up && 2 * r == m {
        q + 1
    } else {
        q
    }
}

/// `v` / 10^p with exactly `p` decimals.
fn fmt_scaled(v: u64, p: u32) -> String {
    if p == 0 {
        return v.to_string();
    }
    let s = 10u64.pow(p);
    format!("{}.{:0w$}", v / s, v % s, w = p as usize)
}

/// `text` centred in `w` columns, the extra space going to the left.
fn centre(text: &str, w: usize) -> String {
    let pad = w.saturating_sub(text.len());
    let left = pad.div_ceil(2);
    format!("{}{}{}", " ".repeat(left), text, " ".repeat(pad - left))
}

impl IoStat {
    /// An empty statistic.
    #[must_use]
    pub fn new(spec: IoSpec) -> Self {
        Self {
            aggregates: spec
                .columns
                .iter()
                .map(|col| {
                    Aggregate::parse(col)
                        .map(|(op, name, _)| (op, name.to_owned(), op.title().len()))
                })
                .collect(),
            cur: vec![0; spec.columns.len()],
            spec,
            base: None,
            second: None,
            last_us: 0,
            counted_us: 0,
            buckets: BTreeMap::new(),
        }
    }

    /// The statistic this computes.
    #[must_use]
    pub fn spec(&self) -> &IoSpec {
        &self.spec
    }

    /// For frame and byte tables only. Use [`Self::add_fields`] for field counts.
    /// Counts one frame (every frame of the capture, shown or not); `matches[i]` says whether
    /// column `i`'s filter accepted it. `tapped` is false for a frame tshark's tap never sees.
    pub fn add(&mut self, fr: &Frame<'_>, matches: &[bool], tapped: bool) {
        self.add_fields(fr, &Fields::default(), matches, tapped);
    }

    /// Like [`Self::add`], supplying the dissected values needed for field counts.
    pub fn add_fields(&mut self, fr: &Frame<'_>, fields: &Fields, matches: &[bool], tapped: bool) {
        let ns = i128::from(fr.ts_sec) * 1_000_000_000 + i128::from(fr.ts_nsec);
        let base = *self.base.get_or_insert(ns);
        // microseconds, half up
        let us = i64::try_from((ns - base + 500).div_euclid(1000)).unwrap_or(i64::MAX);
        if !tapped {
            return; // the frame sets the time reference, nothing else
        }
        self.last_us = self.last_us.max(us);
        // Every column has a current interval that only moves forward: a frame stamped before it (a
        // capture that is not in time order) is counted in the current one. Only the frames that
        // the filter of the column accepts move it. A frame before the first one takes the time of
        // the last frame that any column counted.
        let us = if ns < base { self.counted_us } else { us };
        if matches.contains(&true) {
            self.counted_us = us;
            let second = 1_000_000_000;
            self.second
                .get_or_insert(ns.div_euclid(second) - (ns - base) / second);
        }
        let idx = if self.spec.interval_us == 0 {
            0
        } else {
            u64::try_from(us).map_or(0, |u| u / self.spec.interval_us)
        };
        let n = self.spec.columns.len();
        for (i, (cur, agg)) in self.cur.iter_mut().zip(&mut self.aggregates).enumerate() {
            if !matches.get(i).is_some_and(|m| *m) {
                continue;
            }
            *cur = idx.max(*cur);
            let cells = self.buckets.entry(*cur).or_insert_with(|| vec![[0, 0]; n]);
            let Some(cell) = cells.get_mut(i) else {
                continue;
            };
            if let Some((op, name, width)) = agg {
                op.update(cell, fr, fields, name);
                // MIN and AVG can shrink after the column has already widened.
                *width = (*width).max(digits(op.value(*cell)));
            } else {
                cell[0] += 1;
                cell[1] += u64::from(fr.orig_len);
            }
        }
    }

    /// Says that the capture lasts at least `ns` nanoseconds, though its frames are counted earlier
    /// (see [`crate::stats::StatClock::span`]).
    pub fn lasts(&mut self, ns: i128) {
        let us = i64::try_from((ns + 500).div_euclid(1000)).unwrap_or(i64::MAX);
        self.last_us = self.last_us.max(us);
    }

    /// Whether the text report exceeds either the displayed or occupied interval-column
    /// budget. Check after each frame to bound the accumulation of occupied cells.
    /// This does not change bounded row-oriented data.
    #[must_use]
    pub fn text_limit_exceeded(&self) -> bool {
        const MAX_DISPLAY_CELLS: usize = 20_000_000;
        const MAX_OCCUPIED_CELLS: usize = 1_000_000;
        let columns = self.spec.columns.len().max(1);
        let displayed_limit = MAX_DISPLAY_CELLS / columns;
        let occupied_limit = MAX_OCCUPIED_CELLS / columns;
        let dur_us = u64::try_from(self.last_us).unwrap_or(0);
        let rows = interval_rows(dur_us, self.spec.interval_us);
        columns > MAX_OCCUPIED_CELLS
            || self.buckets.len() > occupied_limit
            || !usize::try_from(rows).is_ok_and(|n| n <= displayed_limit)
    }

    /// tshark's table as a string, for trusted small reports. Use [`Self::render_to`] for
    /// untrusted or potentially large input, after checking the occupied budget while feeding.
    #[must_use]
    pub fn render(&self, compat: Compat) -> String {
        let mut output = Vec::new();
        // Writing into a Vec cannot return an I/O error and formatting emits UTF-8.
        let _ = Layout::new(self, compat, Times::Relative).render(self, &mut output, false);
        String::from_utf8(output).unwrap_or_default()
    }

    /// Stream tshark's table to a writer, without assembling all the displayed rows.
    ///
    /// # Errors
    ///
    /// Rejects an excessive interval-column or text-byte budget before writing anything, or propagates
    /// an error from the writer. Check [`Self::text_limit_exceeded`] while feeding to bound
    /// the occupied buckets as well.
    pub fn render_to(&self, compat: Compat, out: &mut impl std::io::Write) -> std::io::Result<()> {
        self.render_times_to(compat, Times::Relative, out)
    }

    /// Like [`Self::render_to`], with the start of each interval as `times` shows it.
    ///
    /// # Errors
    ///
    /// As [`Self::render_to`].
    pub fn render_times_to(
        &self,
        compat: Compat,
        times: Times<'_>,
        out: &mut impl std::io::Write,
    ) -> std::io::Result<()> {
        if self.text_limit_exceeded() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "io,stat interval-column limit exceeded",
            ));
        }
        Layout::new(self, compat, times).render(self, out, true)
    }
}

/// The number of displayed intervals, including empty ones. The whole-capture boundary
/// rule must agree between the output budget and the layout.
fn interval_rows(dur_us: u64, iv: u64) -> u64 {
    if iv == 0 || iv >= dur_us {
        let p = if dur_us < 10_000_000 { 3 } else { 1 };
        // An explicit interval exactly as long as the capture keeps the final bucket
        // if the displayed span rounds up (ties down).
        let unit = 10u64.pow(6 - p);
        let boundary = iv == dur_us && dur_us % unit > unit / 2;
        u64::from(dur_us > 0) + u64::from(boundary)
    } else {
        dur_us.div_ceil(iv)
    }
}

/// The numbers that decide how the table is laid out.
struct Layout<'a> {
    times: Times<'a>,
    /// When the first interval starts, nanoseconds since 1970.
    base: i128,
    modern: bool,
    /// Use whole-capture precision and column widths, even for the boundary row (#305).
    whole: bool,
    /// Decimals of the interval labels.
    p: u32,
    iv_us: u64,
    dur_us: u64,
    nint: u64,
    d_round: usize,
    d_trunc: usize,
    /// Width of the interval column of the table (between the bars) and of the whole table.
    cell: usize,
    /// Width of the first and the second number of a row.
    w1: usize,
    width: usize,
}

impl<'a> Layout<'a> {
    fn new(io: &IoStat, compat: Compat, times: Times<'a>) -> Self {
        let modern = !matches!(compat, Compat::V40 | Compat::V42 | Compat::V44);
        let dur_us = u64::try_from(io.last_us).unwrap_or(0);
        let iv = io.spec.interval_us;
        let whole = iv == 0 || iv >= dur_us;
        let nint = interval_rows(dur_us, iv);
        let (p, iv_us) = if whole {
            let p = if dur_us < 10_000_000 { 3 } else { 1 };
            // The interval itself is truncated to the display precision.
            (p, dur_us)
        } else {
            let s = format!("{:06}", iv % 1_000_000);
            let p = match io.spec.written_decimals {
                // 4.4 and 4.6 keep the decimals written; 4.2.2 prints six for any interval written
                // with a dot (and crashes with SIGFPE on part of the runs, see the docs).
                Some(d) if modern || compat == Compat::V44 => d,
                Some(_) if compat.is_40_or_42() => 6,
                _ => u32::try_from(s.trim_end_matches('0').len()).unwrap_or(6),
            };
            (p, iv)
        };
        let start = if modern {
            io.base.unwrap_or(0)
        } else {
            io.second.unwrap_or(0) * 1_000_000_000
        };
        let dsc = round_scaled(dur_us, p, false);
        // The interval layout reserves at most five whole-second digits.
        let d_round = digits(dsc / 10u64.pow(p)).min(5);
        let d_trunc = digits(dur_us / 1_000_000).min(5);
        let (cell, w1);
        if whole {
            let text_len = fmt_scaled(round_scaled(dur_us, p, modern), p).len();
            cell = (2 * text_len + 6).clamp(16, 20);
            w1 = ((if modern { d_round } else { d_trunc }) + 1 + p as usize).min(7);
        } else {
            let w = d_round + if p > 0 { p as usize + 1 } else { 0 };
            cell = (2 * w + 6).max(10);
            w1 = if modern || p == 0 && d_trunc == 1 && d_round == 1 {
                (cell - 6) / 2
            } else {
                d_trunc + if p > 0 { p as usize + 1 } else { 0 }
            };
        }
        Self {
            times,
            base: start,
            modern,
            whole,
            p,
            iv_us,
            dur_us,
            nint,
            d_round,
            d_trunc,
            cell,
            w1,
            width: 0,
        }
    }

    fn widths(&self, io: &IoStat) -> Vec<(usize, usize)> {
        // Column widths follow the largest count of each column.
        let mut widths: Vec<_> = io
            .aggregates
            .iter()
            .map(|a| match a {
                Some((_, _, width)) => (*width, 0),
                None => (6, 5),
            })
            .collect();
        for cells in io.buckets.range(..self.nint).map(|(_, c)| c) {
            for ((c, (f, b)), agg) in cells.iter().zip(&mut widths).zip(&io.aggregates) {
                if agg.is_none() {
                    *f = (*f).max(digits(c[0]));
                    *b = (*b).max(digits(c[1]));
                }
            }
        }
        widths
    }

    fn render<W: std::io::Write>(
        mut self,
        io: &IoStat,
        out: &mut W,
        bounded: bool,
    ) -> std::io::Result<()> {
        let cols = &io.spec.columns;
        let widths = self.widths(io);
        let span = |(f, b): (usize, usize)| if b == 0 { f + 3 } else { f + b + 6 };
        let body: usize = widths.iter().copied().map(span).sum();
        let longest = cols
            .iter()
            .map(|f| if f.is_empty() { 16 } else { f.len() })
            .max()
            .unwrap_or(0);
        let natural = self.header_cell() + 2 + body;
        // Narrow aggregate columns expose the minimum width of the time headings.
        let floor = if self.whole {
            31 + self.d_trunc + self.p as usize
        } else {
            25 + self.d_round + if self.p == 0 { 0 } else { self.p as usize + 1 }
        };
        let need = (longest + 11).min(102).max(floor);
        // A text that is just one column too wide for the table gets two.
        self.width = if need == natural + 1 { need + 1 } else { need }.max(natural);
        let w = self.width;
        if bounded {
            self.check_text_bytes(cols)?;
        }
        let bar = |out: &mut W, text: &str, width: usize| {
            let line = format!("| {text}");
            writeln!(out, "{line:<w1$}|", w1 = width - 1)
        };
        let rule = |ch: char| format!("|{}|", ch.to_string().repeat(w - 2));
        writeln!(out)?;
        writeln!(out, "{}", "=".repeat(w))?;
        bar(out, "IO Statistics", w)?;
        bar(out, "", w)?;
        let (duration, interval) = self.texts();
        let (dw, iw) = self.time_widths();
        bar(out, &format!("Duration: {duration} secs"), dw)?;
        bar(out, &format!("Interval: {interval} secs"), iw)?;
        bar(out, "", w)?;
        for (i, f) in cols.iter().enumerate() {
            let label = self.label(i);
            let indent = " ".repeat(label.len() + 1);
            let t = if f.is_empty() { "Frames and bytes" } else { f };
            for (k, l) in wrap(t, w - 11).enumerate() {
                if k == 0 {
                    bar(out, &format!("{label} {l}"), w)?;
                } else {
                    bar(out, &format!("{indent}{l}"), w)?;
                }
            }
        }
        writeln!(out, "{}", rule('-'))?;
        // The table can be narrower than the frame drawn around it (a long filter, or a whole
        // capture whose labels are short): the lines are then filled up to the frame.
        let inner = self.header_cell();
        let natural = inner + 2 + body;
        let pad_tail = if w > natural {
            format!("{}|", " ".repeat(w - natural - 1))
        } else {
            String::new()
        };
        let mut h1 = format!("|{}", " ".repeat(inner));
        let mut h2 = self.title();
        for (i, (&(f, b), agg)) in widths.iter().zip(&io.aggregates).enumerate() {
            let _ = write!(h1, "|{:<w$}", i + 1, w = span((f, b)) - 1);
            if let Some((op, _, _)) = agg {
                let _ = write!(h2, "| {} ", centre(op.title(), f));
            } else {
                let _ = write!(h2, "| {} | {} ", centre("Frames", f), centre("Bytes", b));
            }
        }
        writeln!(out, "{h1}|{pad_tail}{h2}|{pad_tail}")?;
        if pad_tail.is_empty() {
            writeln!(out, "{}", rule('-'))?;
        } else {
            writeln!(out, "|{}|{pad_tail}", "-".repeat(natural - 2))?;
        }
        let empty = vec![[0u64; 2]; cols.len()];
        for i in 0..self.nint {
            let mut line = self.label_cell(i);
            let cells = io.buckets.get(&i).unwrap_or(&empty);
            for ((c, &(f, b)), agg) in cells.iter().zip(&widths).zip(&io.aggregates) {
                if let Some((op, _, _)) = agg {
                    let _ = write!(line, "{:>fw$} |", op.value(*c), fw = f + 1);
                    continue;
                }
                let _ = write!(
                    line,
                    "{:>fw$} |{:>bw$} |",
                    c[0],
                    c[1],
                    fw = f + 1,
                    bw = b + 1
                );
            }
            writeln!(out, "{line}{pad_tail}")?;
        }
        writeln!(out, "{}", "=".repeat(w))?;
        Ok(())
    }

    /// Check a conservative upper bound before writing even the opening newline.
    fn check_text_bytes(&self, cols: &[String]) -> std::io::Result<()> {
        let w = self.width;
        // Fixed headings, rules, and column titles. The extra space accounts for
        // long timestamps and column numbers that exceed the nominal field width.
        let fixed = w
            .saturating_add(64)
            .saturating_add(cols.len().saturating_mul(8))
            .saturating_mul(12);
        // Every filter has at least one padded line. Refuse very wide headers
        // before visiting the labels or even wrapping their text.
        let minimum = fixed.saturating_add(cols.len().saturating_mul(w.saturating_add(1)));
        if text_bytes_exceeded(minimum, self.nint, w) {
            return Err(text_size_error());
        }
        let mut header = fixed;
        for (i, f) in cols.iter().enumerate() {
            let label = self.label(i);
            let t = if f.is_empty() { "Frames and bytes" } else { f };
            for line in wrap(t, w - 11) {
                // Formatting pads by characters, not bytes. Adding all UTF-8 bytes
                // (and the label and separators) to the nominal width is safe.
                header = header.saturating_add(
                    w.saturating_add(label.len())
                        .saturating_add(line.len())
                        .saturating_add(4),
                );
                if text_bytes_exceeded(header, self.nint, w) {
                    return Err(text_size_error());
                }
            }
        }
        Ok(())
    }

    /// Label of column `i` (`Col 1:`).
    fn label(&self, i: usize) -> String {
        match (self.modern, i) {
            (false, 0) => "Col 1:".to_string(),
            (false, _) => format!("{:>5}:", i + 1),
            (true, 0) => "Col  1:".to_string(),
            (true, _) => format!("{:>6}:", i + 1),
        }
    }

    /// The title of the interval column, with the end of the line before it.
    fn title(&self) -> String {
        let width = self.header_cell() - 1;
        let title = match self.times {
            Times::Relative | Times::Epoch => "Interval",
            // tshark before 4.6 begins no line for the time of UTC and leaves its title out.
            Times::Utc(_) if !self.modern => return " ".repeat(width - 8),
            Times::Local(_) | Times::Utc(_) => "Time",
            Times::LocalDate(_) | Times::UtcDate(_) => "Date and time",
        };
        format!("\n| {title:<width$}")
    }

    /// Width of the interval column in the table header.
    fn header_cell(&self) -> usize {
        let cell = if self.whole {
            // (a tie goes down in a single interval, as in its own text)
            let up = self.modern && self.nint > 1;
            let text_len = fmt_scaled(round_scaled(self.dur_us, self.p, up), self.p).len();
            (2 * text_len + 6).min(20)
        } else {
            self.cell
        };
        // A date and a time of day, from 4.6 on with the digits of the interval and a `Z`.
        match (self.times.is_date(), self.modern) {
            (false, _) => cell,
            (true, false) => cell.max(21),
            (true, true) => 23 + self.p as usize,
        }
    }

    fn time_widths(&self) -> (usize, usize) {
        // 4.2 sizes these two lines by the digits of the truncated duration.
        let short =
            usize::from(!self.modern && self.p == 0 && !self.whole && self.d_round != self.d_trunc);
        // Older releases keep the same trailing spaces when the value
        // exceeds the five-digit allocation. Newer releases consume padding.
        let time_width = |us: u64| {
            let extra = if self.modern {
                0
            } else {
                digits(us / 1_000_000).saturating_sub(5)
            };
            self.width - short + extra
        };
        // Before 4.6 both headings retain the same trailing padding even
        // when rounding adds a digit to the duration alone (9.999999 s).
        let apart = if self.whole {
            self.nint == 2
        } else {
            self.p > 0
        };
        let carry = usize::from(!self.modern && apart && self.d_round > self.d_trunc);
        (time_width(self.dur_us), time_width(self.iv_us) - carry)
    }

    /// The text of `Duration:` and `Interval:`.
    fn texts(&self) -> (String, String) {
        let int_mode = !self.whole && self.p == 0;
        let dur = if int_mode {
            let (sec, us) = (self.dur_us / 1_000_000, self.dur_us % 1_000_000);
            if self.modern {
                format!("{sec}.{us:06}")
            } else {
                format!("{sec}.{us:>6}")
            }
        } else {
            fmt_scaled(round_scaled(self.dur_us, self.p, self.modern), self.p)
        };
        let iv = if self.whole && self.nint <= 1 {
            fmt_scaled(round_scaled(self.dur_us, self.p, false), self.p)
        } else {
            // The whole part is right-aligned to the digits of the duration's whole part.
            let t = fmt_scaled(self.iv_us / 10u64.pow(6 - self.p), self.p);
            let whole_len = t.find('.').unwrap_or(t.len());
            format!("{}{t}", " ".repeat(self.d_trunc.saturating_sub(whole_len)))
        };
        (dur, iv)
    }

    /// The two times of the label of interval `i` (`0.0` and `0.5`; the last of an interval
    /// table with whole seconds is `Dur`).
    fn label_pair(&self, i: u64) -> (String, String) {
        let p = self.p;
        let scale = |us: u64| fmt_scaled(us / 10u64.pow(6 - p), p);
        if self.whole && self.nint <= 1 {
            return (
                fmt_scaled(0, p),
                fmt_scaled(round_scaled(self.dur_us, p, false), p),
            );
        }
        let first = scale(i * self.iv_us);
        let last = i + 1 == self.nint;
        let second = if last && p == 0 {
            "Dur".to_string()
        } else if last && !self.modern {
            fmt_scaled(round_scaled(self.dur_us, p, false), p)
        } else {
            scale((i + 1) * self.iv_us)
        };
        (first, second)
    }

    /// `| 0.0 <> 0.5 |` for interval `i`.
    fn label_cell(&self, i: u64) -> String {
        let p = self.p;
        if let Some(text) = self.times.write() {
            let at = self.base + i128::from(i) * i128::from(self.iv_us) * 1000;
            return if self.modern {
                let room = self.header_cell() - 2;
                let zone = if self.times.is_utc() { "Z" } else { "" };
                format!("| {:<room$} |", text(at, p) + zone)
            } else {
                format!("| {} |", text(at, 0))
            };
        }
        let (first, second) = self.label_pair(i);
        if self.whole {
            return if self.modern {
                format!(
                    "| {first:>w$} <> {second:<w2$}|",
                    w = self.w1,
                    w2 = self.w1 + 1
                )
            } else {
                format!("| {first:>w$} <> {second} |", w = self.w1)
            };
        }
        let w1 = self.w1;
        if self.modern || p == 0 && self.d_trunc == 1 && self.d_round == 1 {
            format!("|{first:>side$} <> {second:<side$}|", side = w1 + 1)
        } else if i + 1 == self.nint && p == 0 {
            format!("| {first:>w1$} <> {second:<w2$}|", w2 = self.d_round + 1)
        } else {
            format!("| {first:>w1$} <> {second:>w1$} |")
        }
    }
}

// The interval-cell budgets are independent. The byte ceilings further bound padded
// headers and the total output of a single statistic, not the whole process.
const MAX_HEADER_BYTES: usize = 64 * 1024 * 1024;
const MAX_TEXT_BYTES: usize = 2 * 1024 * 1024 * 1024;

fn text_bytes_exceeded(header: usize, rows: u64, width: usize) -> bool {
    // Nominal row width includes all counter widths and trailing padding. A
    // timestamp pair can exceed its nominal column; 64 bytes covers two u64
    // decimal labels (with at most six fractional digits) and delimiters.
    let row = width.saturating_add(65);
    let rows = usize::try_from(rows).unwrap_or(usize::MAX);
    header > MAX_HEADER_BYTES || header.saturating_add(rows.saturating_mul(row)) > MAX_TEXT_BYTES
}

fn text_size_error() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        "io,stat text size limit exceeded (64 MiB header or 2 GiB report); choose a larger interval or fewer columns",
    )
}

/// Breaks `text` into lines of at most `max` characters, at spaces where there is one.
fn wrap(text: &str, max: usize) -> impl Iterator<Item = &str> {
    let mut rest = Some(text);
    std::iter::from_fn(move || {
        let tail = rest.take()?;
        let Some((cut, _)) = tail.char_indices().nth(max) else {
            return Some(tail);
        };
        let head = tail.get(..cut).unwrap_or(tail);
        let split = match head.rfind(' ') {
            Some(sp) if tail.get(cut..).is_some_and(|t| !t.starts_with(' ')) || sp < cut => sp + 1,
            _ => cut,
        };
        let (a, b) = tail.split_at(split);
        rest = Some(b);
        Some(a)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every column has its own current interval, and a frame before the first one takes the time
    /// of the last counted one.
    #[test]
    fn a_frame_out_of_time_order_counts_in_the_current_interval_of_its_column() {
        type Case = (&'static [(i64, usize)], [&'static [u64]; 2]);
        let cases: [Case; 5] = [
            (&[(0, 0), (30, 1), (10, 0)], [&[1, 1, 0], &[0, 0, 0]]),
            (&[(0, 0), (35, 1), (15, 0)], [&[1, 1, 0, 0], &[0, 0, 0, 1]]),
            (
                &[(0, 0), (35, 1), (15, 1), (-10, 0)],
                [&[1, 1, 0, 0], &[0, 0, 0, 2]],
            ),
            (
                &[(0, 0), (35, 1), (15, 2), (-10, 0)],
                [&[1, 0, 0, 1], &[0, 0, 0, 1]],
            ),
            (
                &[(0, 0), (-10, 0), (25, 1), (-10, 0), (15, 0)],
                [&[2, 0, 2], &[0, 0, 1]],
            ),
        ];
        for (frames, want) in cases {
            let spec = IoSpec::parse("io,stat,1,ip,udp", Compat::V46)
                .and_then(Result::ok)
                .unwrap_or_else(|| unreachable!());
            let mut io = IoStat::new(spec);
            for (number, (tenths, column)) in (1..).zip(frames) {
                let frame = Frame {
                    number,
                    ts_sec: u64::try_from(100 + tenths.div_euclid(10)).unwrap(),
                    ts_nsec: u32::try_from(tenths.rem_euclid(10)).unwrap() * 100_000_000,
                    orig_len: 42,
                    linktype: 1,
                    data: &[],
                };
                io.add(&frame, &[*column == 0, *column == 1], true);
            }
            for (column, want) in want.into_iter().enumerate() {
                let rows = 0..u64::try_from(want.len()).unwrap();
                let got: Vec<_> = rows
                    .map(|row| io.buckets.get(&row).map_or(0, |cells| cells[column][0]))
                    .collect();
                assert_eq!(got, want, "{frames:?} column {column}");
            }
        }
    }

    /// Two sparse frames can imply arbitrarily many empty intervals.
    #[test]
    fn text_budget_counts_empty_rows_and_columns() {
        for (spec, seconds, exhausted) in [
            ("io,stat,1", 20_000_000, false),
            ("io,stat,1", 20_000_001, true),
            ("io,stat,1", 1_000_000_000, true),
            ("io,stat,1,udp,ip", 10_000_000, false),
            ("io,stat,1,udp,ip", 10_000_001, true),
            ("io,stat,0", 1_000_000_000, false),
        ] {
            let spec = IoSpec::parse(spec, Compat::V46)
                .and_then(Result::ok)
                .unwrap_or_else(|| unreachable!());
            let mut io = IoStat::new(spec);
            for (number, ts_sec) in [(1, 0), (2, seconds)] {
                io.add(
                    &Frame {
                        number,
                        ts_sec,
                        ts_nsec: 0,
                        orig_len: 42,
                        linktype: 1,
                        data: &[],
                    },
                    &[true, true],
                    true,
                );
            }
            assert_eq!(io.text_limit_exceeded(), exhausted);
            assert!(io.used_intervals() <= 2);
            // No unbounded rendering: structured data still returns a bounded prefix.
            assert!(io.data(Compat::V46, 2).rows.len() <= 2);
            if exhausted {
                let mut bytes = Vec::new();
                let err = io.render_to(Compat::V46, &mut bytes).unwrap_err();
                assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
                assert_eq!(bytes, [] as [u8; 0]);
            }
        }
    }

    #[test]
    fn text_budget_counts_occupied_boundary_bucket() {
        // One million occupied cells are allowed, but a final frame at the exact
        // interval boundary occupies another bucket without adding a displayed row.
        let columns = 1_000;
        let mut io = IoStat::new(IoSpec {
            interval_us: 1,
            columns: vec!["udp".to_owned(); columns],
            written_decimals: Some(6),
        });
        let matches = vec![true; columns];
        for microsecond in 0_u32..=1_000 {
            io.add(
                &Frame {
                    number: u64::from(microsecond) + 1,
                    ts_sec: 0,
                    ts_nsec: microsecond * 1_000,
                    orig_len: 42,
                    linktype: 1,
                    data: &[],
                },
                &matches,
                true,
            );
            assert_eq!(io.text_limit_exceeded(), microsecond == 1_000);
        }
        assert_eq!(interval_rows(1_000, 1), 1_000);
        assert_eq!(io.used_intervals(), 1_001);
    }

    #[test]
    fn streamed_text_matches_string_and_propagates_writer_error() {
        struct ShortWriter(Vec<u8>);

        impl std::io::Write for ShortWriter {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                let len = bytes.len().min(3);
                self.0.extend_from_slice(&bytes[..len]);
                Ok(len)
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        struct ClosedWriter;

        impl std::io::Write for ClosedWriter {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        for compat in [Compat::V42, Compat::V46] {
            for spec in [
                "io,stat,0",
                "io,stat,1",
                "io,stat,0.25,udp,COUNT(frame.len)udp",
            ] {
                let spec = IoSpec::parse(spec, compat)
                    .and_then(Result::ok)
                    .unwrap_or_else(|| unreachable!());
                let mut io = IoStat::new(spec);
                for (number, ts_sec) in [(1, 0), (2, 2)] {
                    io.add(
                        &Frame {
                            number,
                            ts_sec,
                            ts_nsec: 0,
                            orig_len: 42,
                            linktype: 1,
                            data: &[],
                        },
                        &[true, true],
                        true,
                    );
                }
                let mut actual = ShortWriter(Vec::new());
                io.render_to(compat, &mut actual).unwrap();
                assert_eq!(actual.0.as_slice(), io.render(compat).as_bytes());
                let err = io.render_to(compat, &mut ClosedWriter).unwrap_err();
                assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
            }
        }
    }

    #[test]
    fn interval_row_count_preserves_whole_capture_boundary() {
        for (dur, iv, rows) in [
            (0, 0, 0),
            (0, 1, 0),
            (1, 0, 1),
            (1_000_500, 1_000_500, 1),
            (1_000_501, 1_000_501, 2),
            (10_050_000, 10_050_000, 1),
            (10_050_001, 10_050_001, 2),
            (2_000_000, 1_000_000, 2),
            (2_000_001, 1_000_000, 3),
        ] {
            assert_eq!(interval_rows(dur, iv), rows);
        }
    }

    #[test]
    fn text_byte_budget_boundaries_saturate() {
        assert!(!text_bytes_exceeded(MAX_HEADER_BYTES, 0, 0));
        assert!(text_bytes_exceeded(MAX_HEADER_BYTES + 1, 0, 0));
        let rows = u64::try_from(MAX_TEXT_BYTES / 128).unwrap();
        assert!(!text_bytes_exceeded(0, rows, 63));
        assert!(text_bytes_exceeded(0, rows + 1, 63));
        assert!(text_bytes_exceeded(0, u64::MAX, usize::MAX));
        // The largest existing sparse oracle query still fits the total bound.
        assert!(!text_bytes_exceeded(4096, 14_845_377, 43));
    }

    #[test]
    fn wide_header_refused_before_output() {
        let io = IoStat::new(IoSpec {
            interval_us: 0,
            columns: vec!["udp".to_owned(); 10_000],
            written_decimals: None,
        });
        assert!(!io.text_limit_exceeded());
        for compat in [Compat::V42, Compat::V46] {
            let mut output = Vec::new();
            let err = io.render_to(compat, &mut output).unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
            assert!(err.to_string().contains("text size limit"));
            assert_eq!(output, [] as [u8; 0]);
        }
    }

    #[test]
    fn unicode_filter_wrapping_and_streamed_header() {
        assert_eq!(wrap("é 界x", 2).collect::<Vec<_>>(), ["é ", "界x"]);
        assert_eq!(wrap("", 2).collect::<Vec<_>>(), [""]);
        let io = IoStat::new(IoSpec {
            interval_us: 0,
            columns: vec!["é 界x ".repeat(40), "ip".to_owned()],
            written_decimals: None,
        });
        for compat in [Compat::V42, Compat::V46] {
            let mut output = Vec::new();
            io.render_to(compat, &mut output).unwrap();
            assert_eq!(output.as_slice(), io.render(compat).as_bytes());
            assert!(String::from_utf8_lossy(&output).contains("é 界x"));
        }
    }

    #[test]
    fn spec_parsing() {
        let c = Compat::V46;
        let s = IoSpec::parse("io,stat,0.5,tcp,,udp", c)
            .unwrap_or_else(|| unreachable!())
            .unwrap_or_else(|_| unreachable!());
        assert_eq!(s.interval_us, 500_000);
        assert_eq!(s.columns, ["tcp", "", "udp"]);
        assert!(IoSpec::parse("conv,tcp", c).is_none());
        assert_eq!(IoSpec::parse("io,stat", c), Some(Err(SpecError::Invalid)));
        assert_eq!(
            IoSpec::parse("io,stat,1,", c),
            Some(Err(SpecError::Invalid))
        );
        assert_eq!(IoSpec::parse("io,stat,x", c), Some(Err(SpecError::Invalid)));
        assert_eq!(
            IoSpec::parse("io,stat,0.0000001", c),
            Some(Err(SpecError::Interval))
        );
        let s = IoSpec::parse("io,stat,0", c)
            .unwrap_or_else(|| unreachable!())
            .unwrap_or_else(|_| unreachable!());
        assert_eq!((s.interval_us, s.columns.len()), (0, 1));
    }

    #[test]
    fn written_decimals_of_a_whole_interval() {
        // (spec, decimals kept on 4.4 and 4.6): the characters after the dot, at most six.
        for (text, d) in [
            ("1.0", Some(1)),
            ("1.", Some(0)),
            ("2.0e0", Some(3)),
            ("2.00E+0", Some(5)),
            ("0.9999999", Some(6)),
            ("1.0000000", Some(6)),
            ("1", None),
            ("1.5", None),
            ("1e0", None),
        ] {
            let s = IoSpec::parse(&format!("io,stat,{text}"), Compat::V46)
                .unwrap_or_else(|| unreachable!())
                .unwrap_or_else(|_| unreachable!());
            assert_eq!(s.written_decimals, d, "{text}");
        }
    }

    #[test]
    fn braces_keep_a_set_together_in_46() {
        let s = IoSpec::parse("io,stat,1,frame.len in {1,2}", Compat::V46)
            .unwrap_or_else(|| unreachable!())
            .unwrap_or_else(|_| unreachable!());
        assert_eq!(s.columns, ["frame.len in {1,2}"]);
    }

    #[test]
    fn rounding() {
        assert_eq!(round_scaled(9_500_000, 0, false), 9);
        assert_eq!(round_scaled(9_500_000, 0, true), 10);
        assert_eq!(round_scaled(9_500_001, 0, false), 10);
        assert_eq!(fmt_scaled(1500, 3), "1.500");
        assert_eq!(centre("Bytes", 8), "  Bytes ");
    }
}
