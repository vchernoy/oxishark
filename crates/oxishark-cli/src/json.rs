//! Streaming JSON and Elasticsearch bulk output for explicit field lists.
use crate::args::Occurrence;
use crate::args::Options;
use crate::output::Selector;
use oxishark_core::{Compat, Fields, Frame};
use std::io::Write as _;

#[cfg(test)]
fn date(seconds: u64, offset: i32) -> String {
    crate::calendar::date(seconds, offset, false)
}

/// `1970-01-01` as `calendar::date` writes it, without building a string for each packet.
struct Day(i128, i128, i128);

impl Day {
    fn new(seconds: u64, offset: i32) -> Self {
        let (y, m, d, _) = crate::calendar::parts(seconds, offset);
        Self(y, m, d)
    }
}

impl std::fmt::Display for Day {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:04}-{:02}-{:02}", self.0, self.1, self.2)
    }
}

/// The offset from UTC of the date of the index: the fixed `--index-offset`, else that of the zone
/// of the machine at the time of the packet, as tshark takes the date of the packet in local time.
fn index_offset(fixed: Option<i32>, seconds: u64) -> i32 {
    static ZONE: std::sync::OnceLock<Option<tz::TimeZone>> = std::sync::OnceLock::new();
    if let Some(offset) = fixed {
        return offset;
    }
    ZONE.get_or_init(|| crate::hex::local_zone().ok())
        .as_ref()
        .and_then(|zone| zone.find_local_time_type(i64::try_from(seconds).ok()?).ok())
        .map_or(0, tz::LocalTimeType::ut_offset)
}

/// One field of the layers object: its name and the array of its values. `false` when there is
/// none, as then nothing is written. `any`: a field came before.
fn field(
    out: &mut Vec<u8>,
    ek: bool,
    name: &str,
    items: &mut dyn Iterator<Item = &str>,
    any: bool,
) -> bool {
    let Some(first) = items.next() else {
        return false;
    };
    if any {
        out.push(b',');
    }
    if ek {
        if name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_')
        {
            out.push(b'"');
            out.extend(name.bytes().map(|b| if b == b'.' { b'_' } else { b }));
            out.push(b'"');
        } else {
            string(out, &name.replace('.', "_"));
        }
        out.extend(b":[");
    } else {
        out.extend(b"\n        ");
        string(out, name);
        out.extend(b": [");
    }
    for (i, value) in std::iter::once(first).chain(items).enumerate() {
        if i > 0 {
            out.push(b',');
        }
        if !ek {
            out.extend(b"\n          ");
        }
        string(out, value);
    }
    if !ek {
        out.extend(b"\n        ");
    }
    out.push(b']');
    true
}

pub(crate) fn string(out: &mut Vec<u8>, text: &str) {
    out.push(b'"');
    let mut previous = 0;
    for b in text.bytes() {
        match b {
            // Every release writes `</` as `<\/` (so a page can embed the output).
            b'/' if previous == b'<' => out.extend(br"\/"),
            b'"' | b'\\' => out.extend([b'\\', b]),
            b'\n' => out.extend(br"\n"),
            b'\r' => out.extend(br"\r"),
            b'\t' => out.extend(br"\t"),
            8 => out.extend(br"\b"),
            12 => out.extend(br"\f"),
            0..=31 => {
                let _ = write!(out, "\\u{b:04x}");
            }
            _ => out.push(b),
        }
        previous = b;
    }
    out.push(b'"');
}

/// Timestamp presence on the preceding input and output records. An
/// untimed record still counts for JSON separators.
#[derive(Clone, Copy, Default)]
pub(crate) struct History {
    pub captured: bool,
    pub displayed: Option<bool>,
}

impl History {
    pub(crate) fn observe<'a>(
        &mut self,
        info: oxishark_core::capture::RecordInfo<'a>,
    ) -> Position<'a> {
        let previous = *self;
        self.captured = info.precision.is_some();
        Position { previous, info }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Position<'a> {
    pub previous: History,
    pub info: oxishark_core::capture::RecordInfo<'a>,
}

impl Position<'_> {
    fn raw_supported(self) -> bool {
        use oxishark_core::capture::RecordFormat;
        self.info.options.is_some()
            && matches!(
                self.info.format,
                RecordFormat::Pcap | RecordFormat::Snoop | RecordFormat::Pcapng { .. }
            )
    }
}

/// Append one matching packet. Only JSON uses inter-packet commas.
pub(crate) fn packet(
    out: &mut Vec<u8>,
    fr: &Frame<'_>,
    fields: &Fields,
    opts: &Options,
    compat: Compat,
    selectors: &[Selector<'_>],
    position: Position<'_>,
) -> Result<(), std::process::ExitCode> {
    let ek = opts.format.as_deref() == Some("ek");
    let typed = matches!(compat, Compat::V40 | Compat::V42 | Compat::V44);
    let day = Day::new(fr.ts_sec, index_offset(opts.index_offset, fr.ts_sec));
    if ek {
        let _ = write!(out, r#"{{"index":{{"_index":"packets-{day}""#);
        if typed {
            out.extend(br#","_type":"doc""#);
        }
        out.extend(b"}}\n");
        let millis = u128::from(fr.ts_sec) * 1000 + u128::from(fr.ts_nsec / 1_000_000);
        // The seconds digit remains present even during the first second.
        let _ = write!(out, r#"{{"timestamp":"{millis:04}","layers":{{"#);
    } else {
        out.push(if position.previous.displayed.is_some() {
            b','
        } else {
            b'['
        });
        let _ = write!(out, "\n  {{\n    \"_index\": \"packets-{day}\",\n");
        if typed {
            out.extend(b"    \"_type\": \"doc\",\n");
        }
        out.extend(b"    \"_score\": null,\n    \"_source\": {\n      \"layers\": {");
    }
    if opts.format.as_deref() == Some("jsonraw") {
        if !position.raw_supported() || !crate::raw::supported_link(fr.linktype) {
            eprintln!(
                "oxishark: unsupported jsonraw capture record at frame {}",
                fr.number
            );
            return Err(std::process::ExitCode::from(2));
        }
        if crate::raw::layers(
            out,
            fr,
            fields,
            crate::reports::family(compat),
            position,
            opts.unique_keys,
        )
        .is_none()
        {
            eprintln!(
                "oxishark: unsupported raw layer layout at frame {}",
                fr.number
            );
            return Err(std::process::ExitCode::from(2));
        }
        out.extend(b"\n      }\n    }\n  }");
        return Ok(());
    }
    let mut any = false;
    for entry in selectors {
        let Some((name, spec)) = entry else {
            continue;
        };
        if spec.direct_json {
            // The stored values, as they are: no copy of them.
            let mut values = oxishark_core::table::output_values(fields, spec.name);
            let (first, last);
            let items: &mut dyn Iterator<Item = &str> = match opts.occurrence {
                Occurrence::All => &mut values,
                Occurrence::First => {
                    first = values.next();
                    &mut first.into_iter()
                }
                Occurrence::Last => {
                    last = values.last();
                    &mut last.into_iter()
                }
            };
            any |= field(out, ek, name, items, any);
            continue;
        }
        let Some((_, values)) = crate::output::selected_one(fr, fields, entry, opts) else {
            continue;
        };
        let items = crate::output::occurrences(&values, opts.occurrence);
        any |= field(out, ek, name, &mut items.iter().map(String::as_str), any);
    }
    if ek {
        out.extend(b"}}\n");
    } else {
        if any {
            out.extend(b"\n      ");
        }
        out.extend(b"}\n    }\n  }");
    }
    Ok(())
}

#[test]
fn dates_and_escaping() {
    assert_eq!(date(0, 0), "1970-01-01");
    assert_eq!(date(951_782_400, 0), "2000-02-29");
    assert_eq!(date(4_107_542_400, 0), "2100-03-01");
    for (seconds, offset) in [
        (0, 0),
        (0, -1),
        (951_782_400, 3600),
        (4_107_542_400, -86_400),
    ] {
        assert_eq!(
            Day::new(seconds, offset).to_string(),
            date(seconds, offset),
            "{seconds} {offset}"
        );
    }
    let mut out = vec![];
    string(&mut out, "a\"\\\n\t\u{1}é");
    assert_eq!(out, r#""a\"\\\n\t\u0001é""#.as_bytes());
    out.clear();
    string(&mut out, "a</b/c<<//z");
    assert_eq!(out, br#""a<\/b/c<<\//z""#);
}
