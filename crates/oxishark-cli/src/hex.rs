//! Plain text dump of the original frame data source.
use std::io::Write as _;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ascii {
    #[default]
    Plain,
    Delimited,
    Hidden,
}

pub(crate) fn packet(out: &mut Vec<u8>, data: &[u8], ascii: Ascii, separator: &str) {
    let significant = usize::BITS - data.len().saturating_sub(1).leading_zeros();
    let width = usize::try_from(significant.div_ceil(4)).unwrap_or(4).max(4);
    for (line, bytes) in data.chunks(16).enumerate() {
        let _ = write!(out, "{:0width$x} ", line * 16);
        for b in bytes {
            let _ = write!(out, " {b:02x}");
        }
        out.resize(out.len() + (16 - bytes.len()) * 3 + 3, b' ');
        if ascii != Ascii::Hidden {
            if ascii == Ascii::Delimited {
                out.push(b'|');
            }
            out.extend(
                bytes
                    .iter()
                    .map(|&b| if matches!(b, b' '..=b'~') { b } else { b'.' }),
            );
            if ascii == Ascii::Delimited {
                out.push(b'|');
            }
        }
        out.push(b'\n');
    }
    out.extend_from_slice(separator.as_bytes());
    out.push(b'\n');
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Time {
    #[default]
    Relative,
    Epoch,
    Delta,
    DisplayedDelta,
    Utc,
    UtcDate,
    UtcOrdinal,
    Local,
    LocalDate,
    LocalOrdinal,
}

#[derive(Default)]
pub(crate) struct Clock {
    zone: Option<tz::TimeZone>,
    first: Option<i128>,
    previous: Option<i128>,
    displayed: Option<i128>,
    current: Option<i128>,
    digits: u32,
    /// The time in the line of the packet list, here for its room.
    stamp: Vec<u8>,
}

/// The zone of `TZ`, or of the system without it.
pub(crate) fn local_zone() -> Result<tz::TimeZone, tz::Error> {
    match std::env::var("TZ") {
        #[cfg(windows)]
        Ok(zone) if zone.is_empty() => Ok(of_windows()),
        // (tshark 4.2.2 calls it `Universal`: the name is too long for this crate.)
        Ok(zone) if zone.is_empty() => tz::TimeZone::from_posix_tz("UTC0"),
        // A `TZ` that names nothing is not an error for the C library: the time is UTC, and the
        // letters at its start are the name of the zone.
        Ok(zone) => Ok(tz::TimeZone::from_posix_tz(&zone)
            .or_else(|_| summer_time(&zone))
            .unwrap_or_else(|_| unnamed(&zone))),
        // A small container has no zone file; the C library takes UTC there.
        Err(_) if cfg!(unix) && !std::path::Path::new("/etc/localtime").exists() => Ok(named_utc()),
        #[cfg(windows)]
        Err(_) => Ok(of_windows()),
        #[cfg(not(windows))]
        Err(_) => tz::TimeZone::local(),
    }
}

/// The zone that Windows is set to, which an empty `TZ` means there too.
#[cfg(windows)]
fn of_windows() -> tz::TimeZone {
    crate::windows_zone::read().unwrap_or_else(named_utc)
}

/// The zone of a `TZ` like `EST5EDT`, with a summer time and not its dates, when no file has that
/// name: the C library takes the dates of the United States.
fn summer_time(text: &str) -> Result<tz::TimeZone, tz::Error> {
    let text = text.strip_prefix(':').unwrap_or(text);
    tz::TimeZone::from_posix_tz(&format!("{text},M3.2.0,M11.1.0"))
}

/// The zone that the C library makes of a `TZ` that names no zone: its name is the letters at the
/// start (three to seven, else none or `UTC`) and its offset is the number after them, when there is one,
/// else zero. What follows is left out, as are rules for summer time.
fn unnamed(text: &str) -> tz::TimeZone {
    let text = text.strip_prefix(':').unwrap_or(text);
    if text.is_empty() {
        return named_utc();
    }
    let name: String = text.chars().take_while(char::is_ascii_alphabetic).collect();
    if name.len() < 3 {
        return nameless();
    }
    if name.len() > 7 {
        return named_utc();
    }
    let offset: String = text[name.len()..]
        .chars()
        .enumerate()
        .take_while(|&(at, c)| {
            c.is_ascii_digit() || c == ':' || (at == 0 && matches!(c, '+' | '-'))
        })
        .map(|(_, c)| c)
        .collect();
    let offset = if offset.chars().any(|c| c.is_ascii_digit()) {
        offset
    } else {
        "0".to_owned()
    };
    tz::TimeZone::from_posix_tz(&format!("{name}{offset}")).unwrap_or_else(|_| named_utc())
}

/// UTC with the name `UTC`.
fn named_utc() -> tz::TimeZone {
    tz::TimeZone::from_posix_tz("UTC0").unwrap_or_else(|_| tz::TimeZone::utc())
}

/// UTC that has no name.
fn nameless() -> tz::TimeZone {
    tz::LocalTimeType::new(0, false, None)
        .ok()
        .and_then(|kind| tz::TimeZone::new(Vec::new(), vec![kind], Vec::new(), None).ok())
        .unwrap_or_else(tz::TimeZone::utc)
}

impl Clock {
    pub(crate) fn new(mode: Option<Time>) -> Result<Self, tz::Error> {
        let mut clock = Self::default();
        if mode.is_some_and(Time::is_local) {
            clock.zone = Some(local_zone()?);
        }
        Ok(clock)
    }

    // Called before display filtering. Only write() and shown() advance displayed.
    pub(crate) fn observe(
        &mut self,
        frame: &oxishark_core::Frame<'_>,
        precision: Option<u32>,
        mode: Time,
    ) {
        let Some(digits) = precision else {
            self.previous = None;
            self.current = None;
            return;
        };
        self.digits = digits;
        let now = i128::from(frame.ts_sec) * 1_000_000_000 + i128::from(frame.ts_nsec);
        let base = match mode {
            Time::Relative => Some(*self.first.get_or_insert(now)),
            Time::Epoch
            | Time::Utc
            | Time::UtcDate
            | Time::UtcOrdinal
            | Time::Local
            | Time::LocalDate
            | Time::LocalOrdinal => Some(0),
            Time::Delta => self.previous,
            Time::DisplayedDelta => self.displayed,
        };
        self.previous = Some(now);
        self.current = base.map(|then| now - then);
    }

    /// The packet is shown, which the output tells only when it has a time.
    pub(crate) fn shown(&mut self) {
        self.displayed = self.previous;
    }

    /// [`Self::summary_time`] before it is known whether the packet is shown.
    pub(crate) fn column_time(
        &mut self,
        opts: &crate::args::Options,
        compat: oxishark_core::Compat,
    ) -> &str {
        let displayed = self.displayed;
        self.summary_time(opts, compat);
        self.displayed = displayed;
        std::str::from_utf8(&self.stamp).unwrap_or_default()
    }

    pub(crate) fn summary_time(
        &mut self,
        opts: &crate::args::Options,
        compat: oxishark_core::Compat,
    ) -> &str {
        let modern = crate::reports::family(compat) == "4.6";
        let time = opts.time_format.unwrap_or_default();
        let hms = opts.hms == Some(true)
            && matches!(time, Time::Relative | Time::Delta | Time::DisplayedDelta);
        // Before 4.6 the first timed packet has a zero gap.
        if !modern && self.previous.is_some() && self.current.is_none() {
            self.current = Some(0);
        }
        let mut bytes = std::mem::take(&mut self.stamp);
        bytes.clear();
        self.write(&mut bytes, time, hms, modern);
        bytes.pop();
        self.stamp = bytes;
        std::str::from_utf8(&self.stamp).unwrap_or_default()
    }

    pub(crate) fn packet(
        &mut self,
        out: &mut Vec<u8>,
        data: &[u8],
        mode: Ascii,
        opts: &crate::args::Options,
    ) {
        if opts.hex_time {
            let time = opts.time_format.unwrap_or_default();
            let hms = opts.hms == Some(true) && matches!(time, Time::Delta | Time::DisplayedDelta);
            self.write(out, time, hms, true);
        }
        packet(
            out,
            data,
            mode,
            opts.packet_separator.as_deref().unwrap_or_default(),
        );
    }

    fn write(&mut self, out: &mut Vec<u8>, mode: Time, hms: bool, modern: bool) {
        self.shown();
        if let Some(delta) = self.current {
            if delta < 0 {
                out.push(b'-');
                if hms {
                    out.push(b' ');
                }
            }
            let magnitude = delta.unsigned_abs();
            let seconds = magnitude / 1_000_000_000;
            let fraction = magnitude % 1_000_000_000;
            let utc_date = matches!(mode, Time::UtcDate | Time::UtcOrdinal);
            if hms {
                write_hms(out, seconds);
            } else if utc_date || mode == Time::Utc || self.zone.is_some() {
                let seconds = u64::try_from(seconds).unwrap_or_default();
                write_clock(out, seconds, mode, self.zone.as_ref());
            } else if let Ok(seconds) = u64::try_from(seconds) {
                crate::output::put_number(out, seconds, 1, b'0');
            } else {
                let _ = write!(out, "{seconds}");
            }
            if modern && self.digits >= 7 && mode == Time::Utc {
                // TShark 4.6.10 prints only seven digits for time-only UTC.
                let _ = write!(out, ".{:07}Z", fraction / 100);
            } else if self.digits > 0 {
                // (below a second, so nothing is lost)
                let value =
                    u64::try_from(fraction).unwrap_or_default() / 10u64.pow(9 - self.digits);
                out.push(b'.');
                crate::output::put_number(out, value, self.digits as usize, b'0');
            }
            if hms {
                out.push(b's');
            } else if modern && utc_date && (mode == Time::UtcDate || self.digits > 0) {
                out.push(b'Z');
            }
        }
        out.push(b'\n');
    }
}

/// The date, when the mode has one, and the time of day of so many seconds since 1970.
fn write_clock(out: &mut Vec<u8>, seconds: u64, mode: Time, zone: Option<&tz::TimeZone>) {
    let offset = zone
        .and_then(|zone| zone.find_local_time_type(i64::try_from(seconds).ok()?).ok())
        .map_or(0, tz::LocalTimeType::ut_offset);
    let ordinal = matches!(mode, Time::UtcOrdinal | Time::LocalOrdinal);
    if ordinal || matches!(mode, Time::UtcDate | Time::LocalDate) {
        let day = crate::calendar::date(seconds, offset, ordinal);
        let _ = write!(out, "{day} ");
    }
    let local = (i128::from(seconds) + i128::from(offset)).rem_euclid(86400);
    let _ = write!(
        out,
        "{:02}:{:02}:{:02}",
        local / 3600,
        local / 60 % 60,
        local % 60
    );
}

impl Time {
    /// The time depends on the zone of the machine.
    pub(crate) fn is_local(self) -> bool {
        matches!(self, Self::Local | Self::LocalDate | Self::LocalOrdinal)
    }

    /// A time in the tables of the statistics, in nanoseconds since 1970, with so many digits after
    /// the second.
    pub(crate) fn in_table(self, (at, digits): (i128, u32), zone: Option<&tz::TimeZone>) -> String {
        let mut out = Vec::new();
        let second = 1_000_000_000;
        let seconds = u64::try_from(at.div_euclid(second)).unwrap_or_default();
        write_clock(&mut out, seconds, self, zone);
        let fraction = u64::try_from(at.rem_euclid(second)).unwrap_or_default();
        if digits > 0 {
            let value = fraction / 10u64.pow(9 - digits.min(9));
            let _ = write!(out, ".{value:0w$}", w = digits as usize);
        }
        String::from_utf8(out).unwrap_or_default()
    }

    /// How a table shows its times, which `text` writes.
    pub(crate) fn of_table(
        self,
        text: &dyn Fn(i128, u32) -> String,
    ) -> oxishark_core::stats::Times<'_> {
        use oxishark_core::stats::Times;
        match self {
            Self::Relative | Self::Delta | Self::DisplayedDelta => Times::Relative,
            Self::Epoch => Times::Epoch,
            Self::Local => Times::Local(text),
            Self::Utc => Times::Utc(text),
            Self::LocalDate | Self::LocalOrdinal => Times::LocalDate(text),
            Self::UtcDate | Self::UtcOrdinal => Times::UtcDate(text),
        }
    }
}

// In the 4.6.10 output the hours and seconds components use signed
// 32-bit seconds. Minutes and the choice of components use the magnitude.
fn write_hms(out: &mut Vec<u8>, seconds: u128) {
    let signed = i32::from_ne_bytes(u32::try_from(seconds).unwrap_or_default().to_ne_bytes());
    let minutes = seconds / 60 % 60;
    if seconds >= 3600 {
        let _ = write!(out, "{}h {minutes:2}m ", signed / 3600);
    } else if seconds >= 60 {
        let _ = write!(out, "{minutes}m ");
    }
    let width = if seconds >= 60 { 2 } else { 1 };
    let _ = write!(out, "{:width$}", signed % 60);
}
