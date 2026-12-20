//! `-T fields` rendering, byte-compatible with tshark 4.2.2 (and 4.6.x with `Compat::V46`).

use crate::args::{Occurrence, Options, Quote, field_spec};
use oxishark_core::table::field_values;
use oxishark_core::{Compat, Frame, dissect_as};

/// Renders the `-T fields` output for `frames` (already limited by `-c`).
#[must_use]
pub(crate) fn render_fields(frames: &[Frame], o: &Options, compat: Compat) -> Vec<u8> {
    let mut out = Vec::new();
    if o.bom {
        out.extend_from_slice(&[0xef, 0xbb, 0xbf]);
    }
    if o.header {
        join_into(
            &mut out,
            o.fields.iter().map(|f| f.as_bytes().to_vec()),
            o.separator,
        );
        out.push(b'\n');
    }
    for fr in frames {
        let dissected = dissect_as(fr, compat);
        let cells = o.fields.iter().enumerate().map(|(i, name)| {
            // tshark 4.2.2 fills a repeated `-e` only in its last position; earlier ones are blank.
            if o.fields
                .get(i + 1..)
                .is_some_and(|rest| rest.contains(name))
            {
                return Vec::new();
            }
            let Some(spec) = field_spec(name, compat) else {
                return Vec::new();
            };
            let values = if spec.name.is_empty() {
                Vec::new()
            } else {
                field_values(fr, &dissected, spec.name)
            };
            match spec.nth {
                Some(n) => cell(
                    &n.checked_sub(1)
                        .and_then(|i| values.get(i).cloned())
                        .into_iter()
                        .collect::<Vec<_>>(),
                    o,
                    compat,
                ),
                None => cell(&values, o, compat),
            }
        });
        join_into(&mut out, cells, o.separator);
        out.push(b'\n');
    }
    out
}

/// 4.6 escapes the text of a cell: a backslash is doubled, the quote character is doubled inside
/// quotes, and without quotes the separator gets a backslash in front of it.
fn escape(body: &[u8], o: &Options) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len());
    for &c in body {
        match c {
            b'\\' => out.extend_from_slice(b"\\\\"),
            b'"' if o.quote == Quote::Double => out.extend_from_slice(b"\"\""),
            b'\'' if o.quote == Quote::Single => out.extend_from_slice(b"''"),
            _ if o.quote == Quote::None && c == o.separator => out.extend_from_slice(&[b'\\', c]),
            _ => out.push(c),
        }
    }
    out
}

fn join_into(out: &mut Vec<u8>, cells: impl Iterator<Item = Vec<u8>>, sep: u8) {
    for (i, c) in cells.enumerate() {
        if i > 0 {
            out.push(sep);
        }
        out.extend_from_slice(&c);
    }
}

/// One output cell: the chosen occurrence(s), quoted as a whole; nothing at all if absent.
fn cell(values: &[String], o: &Options, compat: Compat) -> Vec<u8> {
    let joined = match o.occurrence {
        Occurrence::First => values.first().map(|v| v.as_bytes().to_vec()),
        Occurrence::Last => values.last().map(|v| v.as_bytes().to_vec()),
        Occurrence::All if values.is_empty() => None,
        Occurrence::All => {
            let mut b = Vec::new();
            join_into(
                &mut b,
                values.iter().map(|v| v.as_bytes().to_vec()),
                o.aggregator,
            );
            Some(b)
        }
    };
    let Some(mut body) = joined else {
        return Vec::new();
    };
    if compat == Compat::V46 {
        body = escape(&body, o);
    }
    let q = match o.quote {
        Quote::None => return body,
        Quote::Double => b'"',
        Quote::Single => b'\'',
    };
    body.insert(0, q);
    body.push(q);
    body
}
