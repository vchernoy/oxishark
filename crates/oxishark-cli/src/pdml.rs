//! Selected-field PDML. Dates are rendered in UTC, independent of the host locale.
use crate::args::Options;
use crate::output::{Selector, occurrences, selected};
use oxishark_core::{Fields, Frame};
use std::io::Write as _;
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) fn attribute(out: &mut Vec<u8>, text: &str) {
    for ch in text.chars() {
        match ch {
            '&' => out.extend(b"&amp;"),
            '<' => out.extend(b"&lt;"),
            '>' => out.extend(b"&gt;"),
            '"' => out.extend(b"&quot;"),
            '\t' => out.extend(b"&#9;"),
            '\n' => out.extend(b"&#10;"),
            '\r' => out.extend(b"&#13;"),
            '\0'..='\u{1f}' | '\u{fffe}' | '\u{ffff}' => out.extend("�".as_bytes()),
            _ => out.extend(ch.encode_utf8(&mut [0; 4]).as_bytes()),
        }
    }
}

fn stamp(seconds: u64, nanos: u32) -> String {
    let (year, month, day, _) = crate::calendar::parts(seconds, 0);
    let months = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let name = months
        .get(usize::try_from(month - 1).unwrap_or_default())
        .copied()
        .unwrap_or_default();
    format!(
        "{name} {day:2}, {year:04} {:02}:{:02}:{:02}.{nanos:09} UTC",
        seconds / 3600 % 24,
        seconds / 60 % 60,
        seconds % 60
    )
}

pub(crate) fn start(out: &mut Vec<u8>, path: &str) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let _ = write!(
        out,
        r#"<?xml version="1.0" encoding="utf-8"?>
<pdml version="0" creator="oxishark/{}" time="{}" capture_file=""#,
        env!("CARGO_PKG_VERSION"),
        stamp(now.as_secs(), now.subsec_nanos())
    );
    attribute(out, path);
    out.extend(b"\">\n");
}

pub(crate) fn packet(
    out: &mut Vec<u8>,
    fr: &Frame<'_>,
    fields: &Fields,
    o: &Options,
    selectors: &[Selector<'_>],
) {
    let size = fr.data.len();
    let _ = writeln!(
        out,
        r#"<packet>
  <proto name="geninfo" pos="0" showname="General information" size="{size}">"#
    );
    for (key, label, value) in [
        ("num", "Number", fr.number),
        ("len", "Frame Length", u64::from(fr.orig_len)),
        ("caplen", "Captured Length", size as u64),
    ] {
        let _ = writeln!(
            out,
            r#"    <field name="{key}" pos="0" show="{value}" showname="{label}" value="{value:x}" size="{size}"/>"#
        );
    }
    let _ = writeln!(
        out,
        r#"    <field name="timestamp" pos="0" show="{}" showname="Captured Time" value="{}.{:09}" size="{size}"/>
  </proto>"#,
        stamp(fr.ts_sec, fr.ts_nsec),
        fr.ts_sec,
        fr.ts_nsec
    );
    for (name, values) in selected(fr, fields, selectors, &o.hosts).flatten() {
        for value in occurrences(&values, o.occurrence) {
            out.extend(b"  <field name=\"");
            attribute(out, name);
            out.extend(b"\" value=\"");
            attribute(out, value);
            out.extend(b"\"/>\n");
        }
    }
    out.extend(b"</packet>\n\n\n");
}

#[test]
fn xml_attribute() {
    let mut buf = Vec::new();
    attribute(&mut buf, "α\t\n\r<&>\"\0");
    assert_eq!(buf, "α&#9;&#10;&#13;&lt;&amp;&gt;&quot;�".as_bytes());
}
