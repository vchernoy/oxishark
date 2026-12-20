//! Streaming JSON and Elasticsearch bulk output for explicit field lists.
use crate::args::{Occurrence, Options};
use crate::output::{Selector, selected};
use oxishark_core::{Compat, Fields, Frame};
use std::io::Write as _;

// Gregorian calendar with March as month zero. The epoch is 719468 days
// after March 1 of year zero. Leap days fall at the end of each year.
fn date(seconds: u64, offset: i32) -> String {
    // Widen before shifting. Just west of UTC the first day may be 1969-12-31.
    let local = i128::from(seconds) + i128::from(offset);
    let days = local.div_euclid(86_400) + 719_468;
    let cycle = days / 146_097;
    let day = days % 146_097;
    let year = (day - day / 1460 + day / 36524 - day / 146_096) / 365;
    let ordinal = day - (365 * year + year / 4 - year / 100);
    let month = (5 * ordinal + 2) / 153;
    let d = ordinal - (153 * month + 2) / 5 + 1;
    let y = 400 * cycle + year + i128::from(month >= 10);
    let m = (month + 2) % 12 + 1;
    format!("{y:04}-{m:02}-{d:02}")
}

pub(crate) fn string(out: &mut Vec<u8>, text: &str) {
    out.push(b'"');
    for b in text.bytes() {
        match b {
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
    }
    out.push(b'"');
}

/// Append one matching packet. Only JSON uses inter-packet commas.
pub(crate) fn packet(
    out: &mut Vec<u8>,
    fr: &Frame<'_>,
    fields: &Fields,
    opts: &Options,
    compat: Compat,
    selectors: &[Selector<'_>],
    printed: bool,
) -> Result<(), std::process::ExitCode> {
    let ek = opts.format.as_deref() == Some("ek");
    let typed = matches!(compat, Compat::V42 | Compat::V44);
    let day = date(fr.ts_sec, opts.index_offset.unwrap_or_default());
    if ek {
        let _ = write!(out, r#"{{"index":{{"_index":"packets-{day}""#);
        if typed {
            out.extend(br#","_type":"doc""#);
        }
        out.extend(b"}}\n");
        let millis = u128::from(fr.ts_sec) * 1000 + u128::from(fr.ts_nsec / 1_000_000);
        let _ = write!(out, r#"{{"timestamp":"{millis}","layers":{{"#);
    } else {
        out.push(if printed { b',' } else { b'[' });
        let _ = write!(out, "\n  {{\n    \"_index\": \"packets-{day}\",\n");
        if typed {
            out.extend(b"    \"_type\": \"doc\",\n");
        }
        out.extend(b"    \"_score\": null,\n    \"_source\": {\n      \"layers\": {");
    }
    if opts.format.as_deref() == Some("jsonraw") {
        if crate::raw::layers(out, fr, fields, crate::reports::family(compat), printed).is_none() {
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
    for (name, values) in selected(fr, fields, selectors).flatten() {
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
        let items = match opts.occurrence {
            Occurrence::First => values.first_chunk::<1>().map_or(&[][..], |v| v.as_slice()),
            Occurrence::Last => values.last_chunk::<1>().map_or(&[][..], |v| v.as_slice()),
            Occurrence::All => &values,
        };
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
}
