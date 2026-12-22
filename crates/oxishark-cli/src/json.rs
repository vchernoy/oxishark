//! Streaming JSON and Elasticsearch bulk output for explicit field lists.
use crate::args::Options;
use crate::output::{Selector, selected};
use oxishark_core::{Compat, Fields, Frame};
use std::io::Write as _;

fn date(seconds: u64, offset: i32) -> String {
    crate::calendar::date(seconds, offset, false)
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
    let day = date(fr.ts_sec, opts.index_offset.unwrap_or_default());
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
    for (name, values) in selected(fr, fields, selectors, &opts.hosts).flatten() {
        if values.is_empty() {
            continue;
        }
        if any {
            out.push(b',');
        }
        any = true;
        if ek {
            string(out, &name.replace('.', "_"));
            out.extend(b":[");
        } else {
            out.extend(b"\n        ");
            string(out, name);
            out.extend(b": [");
        }
        let items = crate::output::occurrences(&values, opts.occurrence);
        for (i, value) in items.iter().enumerate() {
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
    let mut out = vec![];
    string(&mut out, "a\"\\\n\t\u{1}é");
    assert_eq!(out, r#""a\"\\\n\t\u0001é""#.as_bytes());
    out.clear();
    string(&mut out, "a</b/c<<//z");
    assert_eq!(out, br#""a<\/b/c<<\//z""#);
}
