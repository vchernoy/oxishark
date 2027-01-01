//! Options that shape the output: `-E`, `-t`, `--hexdump`, `--compress`, `--export-objects` and the
//! flush options.

use super::{CliError, Command, Occurrence, Options, Quote, bad, unsupported};
use oxishark_core::Compat;

/// `-E name=value`, tshark's rules: only the first character of the value counts (so `header=yes`
/// is `header=y`), names and letters are case sensitive, `/t` and `/s` are escapes.
pub(super) fn parse_e(opts: &mut Options, s: &str) -> Result<(), CliError> {
    let Some((name, value)) = s.split_once('=') else {
        return Err(bad(format!(
            "\"{s}\" is not a valid field output option=value pair."
        )));
    };
    let v = value.as_bytes();
    let first = v.first().copied();
    // The message names the option, not the whole pair.
    let invalid_name = || {
        bad(format!(
            "\"{name}\" is not a valid field output option=value pair."
        ))
    };
    match name {
        "header" | "bom" => {
            let on = match first {
                Some(b'y') => true,
                Some(b'n') => false,
                _ => return Err(invalid_name()),
            };
            if name == "header" {
                opts.header = on;
            } else {
                opts.bom = on;
            }
        }
        "separator" => {
            opts.separator = match (first, v.get(1)) {
                (None, _) => return Err(invalid_name()),
                (Some(b'/'), Some(b't')) => b'\t',
                (Some(b'/'), Some(b's')) => b' ',
                (Some(b'/'), _) => b'\\',
                (Some(c), _) => c,
            };
        }
        "aggregator" => {
            opts.aggregator = match (first, v.get(1)) {
                (None, _) => return Err(invalid_name()),
                (Some(b'/'), Some(b's')) => b' ',
                (Some(b'/'), _) => b'\\',
                (Some(c), _) => c,
            };
        }
        "occurrence" => {
            opts.occurrence = match first {
                Some(b'f') => Occurrence::First,
                Some(b'l') => Occurrence::Last,
                Some(b'a') => Occurrence::All,
                _ => return Err(invalid_name()),
            };
        }
        "quote" => {
            opts.quote = match first {
                Some(b'd') => Quote::Double,
                Some(b's') => Quote::Single,
                Some(b'n') => Quote::None,
                _ => return Err(invalid_name()),
            };
        }
        _ => return Err(invalid_name()),
    }
    Ok(())
}

pub(super) fn set_time(opts: &mut Options, arg: &str, compat: Compat) -> Result<(), CliError> {
    // A mode and a precision can be supplied independently on successive -t flags.
    let Some((mode, suffix)) = arg.split_once('.') else {
        opts.time_format = Some(parse_time(arg)?);
        return Ok(());
    };
    if compat == Compat::V40 {
        return Err(bad(format!("Invalid time stamp type \"{arg}\"")));
    }
    opts.time_format = Some(if mode.is_empty() {
        opts.time_format.unwrap_or_default()
    } else {
        parse_time(mode)?
    });
    opts.time_precision = if suffix.is_empty() {
        None
    } else {
        let digits = suffix.trim_start_matches(|c: char| c.is_ascii_whitespace());
        Some(digits.parse::<u32>().ok().filter(|n| *n <= 9 && !digits.starts_with('+'))
            .ok_or_else(|| bad(format!("Invalid .N time stamp precision \"{suffix}\"; N must be a value between 0 and 9 or absent")))?)
    };
    Ok(())
}

pub(super) fn parse_time(arg: &str) -> Result<crate::hex::Time, CliError> {
    use crate::hex::Time;
    Ok(match arg {
        "e" => Time::Epoch,
        "r" => Time::Relative,
        "d" => Time::Delta,
        "dd" => Time::DisplayedDelta,
        "a" => Time::Local,
        "ad" => Time::LocalDate,
        "adoy" => Time::LocalOrdinal,
        "u" => Time::Utc,
        "ud" => Time::UtcDate,
        "udoy" => Time::UtcOrdinal,
        _ => {
            return Err(unsupported(
                "supported -t modes are e, r, d, dd, a, ad, adoy, u, ud and udoy",
            ));
        }
    })
}

pub(super) fn set_hex(opts: &mut Options, value: &str, compat: Compat) -> Result<(), CliError> {
    use crate::hex::Ascii;
    let mode = opts.hex.get_or_insert_default();
    match value {
        "frames" | "all" => {}
        "time" | "notime" if crate::reports::family(compat) == "4.6" => {
            opts.hex_time = value == "time";
        }
        "ascii" => *mode = Ascii::Plain,
        "delimit" => *mode = Ascii::Delimited,
        "noascii" => *mode = Ascii::Hidden,
        _ => {
            return Err(bad(format!(
                "\"{value}\" is an invalid value for --hexdump <hexoption>\nFor valid <hexoption> values enter: oxishark --hexdump help"
            )));
        }
    }
    Ok(())
}

pub(super) fn compression(value: &str, compat: Compat) -> Result<crate::save::Codec, CliError> {
    use crate::save::Codec;
    if compat.is_40_or_42() {
        // Older offline readers accept the option but always write plain bytes.
        return match value {
            "none" | "gzip" => Ok(Codec::Plain),
            _ => Err(bad("parameter of --compress-type can be 'none' or 'gzip'")),
        };
    }
    match value {
        "none" => Ok(Codec::Plain),
        "gzip" => Ok(Codec::Gzip),
        "lz4" => Ok(Codec::Lz4),
        "zstd" => Err(bad("Output files can't be written as zstd compressed")),
        _ => Err(bad(format!(
            "\"{value}\" isn't a valid output compression mode"
        ))),
    }
}

pub(super) fn output_codec(opts: &mut Options, compat: Compat) -> Result<(), CliError> {
    if let Some(path) = &opts.destination {
        if opts.compression.is_none() && !compat.is_40_or_42() {
            // TShark uses exact lowercase suffixes, including the leading dot.
            let mode = match path.rsplit_once('.') {
                Some((_, "gz")) => "gzip",
                Some((_, "lz4")) => "lz4",
                Some((_, "zst")) => "zstd",
                _ => "none",
            };
            opts.compression = Some(compression(mode, compat)?);
        }
    } else if opts.compression.is_some() {
        return Err(unsupported("--compress requires -w"));
    }
    Ok(())
}

/// `--export-objects <type>,<dir>` (the directory is everything after the first comma).
pub(super) fn export_objects(value: &str, opts: &mut Options) -> Result<(), CliError> {
    let usage = || {
        let mut text = String::from(
            "\"--export-objects\" are specified as: <protocol>,<destdir>\n\
             The available export object types for the \"--export-objects\" option are:",
        );
        for name in crate::objects::TYPES {
            text.push_str("\n     ");
            text.push_str(name);
        }
        bad(text)
    };
    let (kind, dir) = value.split_once(',').ok_or_else(usage)?;
    if !crate::objects::TYPES.contains(&kind) {
        return Err(usage());
    }
    if kind != "http" {
        return Err(unsupported(format!(
            "--export-objects {kind} is not supported yet (only http)"
        )));
    }
    if opts.export_objects.is_some() {
        return Err(bad(format!(
            "\"--export-objects\" already specified protocol '{kind}'"
        )));
    }
    opts.export_objects = Some(crate::objects::Spec {
        dir: dir.to_owned(),
    });
    Ok(())
}

/// `--flush-lines N` and `--flush-interval T`, with the value inline or as the next argument.
pub(super) fn flush_option<'a>(
    long: &str,
    it: &mut impl Iterator<Item = &'a String>,
    opts: &mut Options,
) -> Result<Option<Command>, CliError> {
    let (name, inline) = long
        .split_once('=')
        .map_or((long, None), |(n, v)| (n, Some(v)));
    if ![
        "flush-lines",
        "flush-interval",
        "stats-interval",
        "stats-file",
    ]
    .contains(&name)
    {
        return Err(bad(format!("unrecognized option: {long}")));
    }
    let value = inline
        .or_else(|| it.next().map(String::as_str))
        .ok_or_else(|| bad(format!("option requires an argument: {name}")))?;
    match name {
        "flush-lines" => opts.flush_lines = Some(flush_lines(value)?),
        "flush-interval" => opts.flush_interval = Some(interval(value, name)?),
        "stats-interval" => opts.stats_interval = Some(interval(value, name)?),
        _ if value.is_empty() => return Err(bad("--stats-file requires a file name")),
        // Standard output is not implemented; do not create a file called "-" (#862).
        _ if value == "-" => {
            return Err(unsupported(
                "--stats-file - (standard output) is not supported yet",
            ));
        }
        _ => opts.stats_file = Some(value.into()),
    }
    Ok(None)
}

/// `--flush-lines N`: a positive number of lines.
pub(super) fn flush_lines(s: &str) -> Result<u64, CliError> {
    s.parse::<u64>().ok().filter(|&n| n > 0).ok_or_else(|| {
        bad(format!(
            "--flush-lines requires a positive number, not \"{s}\""
        ))
    })
}

/// `--flush-interval T`, `--stats-interval T`: seconds (`0.2`, `1`) or milliseconds (`200ms`),
/// greater than zero.
pub(super) fn interval(s: &str, option: &str) -> Result<std::time::Duration, CliError> {
    let (number, scale) = s
        .strip_suffix("ms")
        .map_or_else(|| (s.strip_suffix('s').unwrap_or(s), 1.0), |n| (n, 0.001));
    number
        .parse::<f64>()
        .ok()
        .map(|v| v * scale)
        .filter(|v| v.is_finite() && *v > 0.0 && *v <= 86_400.0)
        .map(std::time::Duration::from_secs_f64)
        .ok_or_else(|| {
            bad(format!(
                "--{option} requires a time such as 0.2, 1s or 200ms, not \"{s}\""
            ))
        })
}
