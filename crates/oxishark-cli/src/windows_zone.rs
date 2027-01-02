//! The time zone of a Windows machine, which has no zone files (#1551).
//!
//! The registry has the offset of the zone and the two moments of this year at which the clocks
//! change. tshark 4.6.10 takes them for the packets of every year (observed on Windows Server
//! 2022), and so does this.

/// What the registry says of one half of the year.
pub(crate) struct Half<'a> {
    /// Minutes that UTC is ahead of the time of the zone.
    pub(crate) bias: i32,
    /// When it begins: eight numbers of two bytes, which are the year, the month, the week of
    /// the month (5 is the last one), the hour, minute, second and millisecond, and the day of
    /// the week. A month of 0 means that the clocks never change.
    pub(crate) start: &'a [u8],
}

/// The zone as a text for `TZ`.
///
/// The names in it are the offsets, such as `-0500`: the names of Windows are too long for the
/// form (`Eastern Standard Time`).
pub(crate) fn rule(standard: &Half<'_>, daylight: &Half<'_>) -> String {
    let always = zone(standard.bias);
    match (moment(daylight.start), moment(standard.start)) {
        (Some(from), Some(to)) => format!("{always}{},{from},{to}", zone(daylight.bias)),
        _ if standard.bias == 0 => "UTC0".to_owned(),
        _ => always,
    }
}

/// Name and offset: `<-0330>3:30`.
fn zone(bias: i32) -> String {
    let (hours, minutes) = (bias.abs() / 60, bias.abs() % 60);
    let (name, offset) = if bias > 0 { ('-', "") } else { ('+', "-") };
    format!("<{name}{hours:02}{minutes:02}>{offset}{hours}:{minutes:02}")
}

/// A day and time of every year: `M3.2.0/2:00:00`.
fn moment(start: &[u8]) -> Option<String> {
    let numbers: Vec<u16> = start
        .chunks_exact(2)
        .map(|pair| pair.iter().rev().fold(0, |sum, &b| sum << 8 | u16::from(b)))
        .collect();
    // (with a year it happens only once)
    let &[
        0,
        month @ 1..=12,
        week @ 1..=5,
        hour,
        minute,
        second,
        milli,
        day,
    ] = &numbers[..]
    else {
        return None;
    };
    // The end of a day is a millisecond before midnight, which the form can write as 24 hours.
    let second =
        (u32::from(hour) * 60 + u32::from(minute)) * 60 + u32::from(second) + u32::from(milli > 0);
    let (hour, minute, second) = (second / 3600, second / 60 % 60, second % 60);
    Some(format!(
        "M{month}.{week}.{day}/{hour}:{minute:02}:{second:02}"
    ))
}

/// The zone that Windows is set to.
#[cfg(windows)]
pub(crate) fn read() -> Option<tz::TimeZone> {
    let key = windows_registry::LOCAL_MACHINE
        .open(r"SYSTEM\CurrentControlSet\Control\TimeZoneInformation")
        .ok()?;
    // (a negative number is stored in two's complement)
    let bias = |name: &str| {
        key.get_u32(name)
            .map_or(0, |number| i32::from_ne_bytes(number.to_ne_bytes()))
    };
    let start = |name: &str| {
        key.get_value(name)
            .map(|value| value.to_vec())
            .unwrap_or_default()
    };
    let (standard, daylight) = (start("StandardStart"), start("DaylightStart"));
    let half = |bias, start| Half { bias, start };
    let text = rule(
        &half(bias("Bias").saturating_add(bias("StandardBias")), &standard),
        &half(bias("Bias").saturating_add(bias("DaylightBias")), &daylight),
    );
    tz::TimeZone::from_posix_tz(&text).ok()
}

#[cfg(test)]
mod tests {
    use super::{Half, rule};

    /// The bytes of a `REG_BINARY` in hexadecimal.
    fn bytes(hex: &str) -> Vec<u8> {
        (0..hex.len() / 2)
            .map(|at| u8::from_str_radix(&hex[at * 2..at * 2 + 2], 16).unwrap())
            .collect()
    }

    fn text(standard: (i32, &str), daylight: (i32, &str)) -> String {
        let (from, to) = (bytes(daylight.1), bytes(standard.1));
        let text = rule(
            &Half {
                bias: standard.0,
                start: &to,
            },
            &Half {
                bias: daylight.0,
                start: &from,
            },
        );
        assert!(tz::TimeZone::from_posix_tz(&text).is_ok(), "{text}");
        text
    }

    const NEVER: &str = "00000000000000000000000000000000";

    /// The values are those of Windows Server 2022.
    #[test]
    fn zones_of_the_registry() {
        for (standard, daylight, want) in [
            // Eastern Standard Time
            (
                (300, "00000B00010002000000000000000000"),
                (240, "00000300020002000000000000000000"),
                "<-0500>5:00<-0400>4:00,M3.2.0/2:00:00,M11.1.0/2:00:00",
            ),
            // W. Europe Standard Time
            (
                (-60, "00000A00050003000000000000000000"),
                (-120, "00000300050002000000000000000000"),
                "<+0100>-1:00<+0200>-2:00,M3.5.0/2:00:00,M10.5.0/3:00:00",
            ),
            ((-330, NEVER), (-330, NEVER), "<+0530>-5:30"),
            ((0, NEVER), (0, NEVER), "UTC0"),
            ((210, NEVER), (150, NEVER), "<-0330>3:30"),
        ] {
            assert_eq!(text(standard, daylight), want);
        }
    }

    #[test]
    fn the_end_of_a_day_is_midnight() {
        let (from, to) = (
            "0000090001001700 3B003B00E7030600".replace(' ', ""),
            "0000040001001700 3B003B00E7030600".replace(' ', ""),
        );
        assert_eq!(
            text((240, &to), (180, &from)),
            "<-0400>4:00<-0300>3:00,M9.1.6/24:00:00,M4.1.6/24:00:00"
        );
    }

    #[test]
    fn a_moment_that_is_none_leaves_the_standard_time() {
        for start in [
            "",
            "00000300",
            "E9070300020002000000000000000000",
            "00000D00020002000000000000000000",
            "00000300060002000000000000000000",
        ] {
            assert_eq!(text((300, start), (240, start)), "<-0500>5:00", "{start}");
        }
    }
}
