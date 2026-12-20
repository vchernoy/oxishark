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
}

#[derive(Default)]
pub(crate) struct Clock {
    first: Option<i128>,
    previous: Option<i128>,
    displayed: Option<i128>,
    current: Option<i128>,
}

impl Clock {
    // Called before display filtering. Only write() advances displayed.
    pub(crate) fn observe(&mut self, frame: &oxishark_core::Frame<'_>, mode: Time) {
        let now = i128::from(frame.ts_sec) * 1_000_000_000 + i128::from(frame.ts_nsec);
        let base = match mode {
            Time::Relative => Some(*self.first.get_or_insert(now)),
            Time::Epoch | Time::Utc | Time::UtcDate | Time::UtcOrdinal => Some(0),
            Time::Delta => self.previous,
            Time::DisplayedDelta => self.displayed,
        };
        self.previous = Some(now);
        self.current = base.map(|then| now - then);
    }

    pub(crate) fn packet(
        &mut self,
        out: &mut Vec<u8>,
        data: &[u8],
        mode: Ascii,
        opts: &crate::args::Options,
        nanos: bool,
    ) {
        if opts.hex_time {
            self.write(out, nanos, opts.time_format.unwrap_or_default());
        }
        packet(
            out,
            data,
            mode,
            opts.packet_separator.as_deref().unwrap_or_default(),
        );
    }

    fn write(&mut self, out: &mut Vec<u8>, nanos: bool, mode: Time) {
        self.displayed = self.previous;
        if let Some(delta) = self.current {
            if delta < 0 {
                out.push(b'-');
            }
            let magnitude = delta.unsigned_abs();
            let seconds = magnitude / 1_000_000_000;
            let fraction = magnitude % 1_000_000_000;
            let dated = matches!(mode, Time::UtcDate | Time::UtcOrdinal);
            if dated || mode == Time::Utc {
                // Absolute seconds originate in the unsigned capture timestamp.
                if dated {
                    let day = crate::calendar::date(
                        u64::try_from(seconds).unwrap_or_default(),
                        0,
                        mode == Time::UtcOrdinal,
                    );
                    let _ = write!(out, "{day} ");
                }
                let _ = write!(
                    out,
                    "{:02}:{:02}:{:02}",
                    seconds / 3600 % 24,
                    seconds / 60 % 60,
                    seconds % 60
                );
            } else {
                let _ = write!(out, "{seconds}");
            }
            if nanos && mode == Time::Utc {
                // TShark 4.6.10 prints only seven digits for time-only UTC.
                let _ = write!(out, ".{:07}Z", fraction / 100);
            } else if nanos {
                let _ = write!(out, ".{fraction:09}");
            } else {
                let _ = write!(out, ".{:06}", fraction / 1000);
            }
            if dated {
                out.push(b'Z');
            }
        }
        out.push(b'\n');
    }
}
