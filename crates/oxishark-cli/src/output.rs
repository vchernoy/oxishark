//! `-T fields` rendering, byte-compatible with tshark 4.2.2.

use crate::args::{Occurrence, Options, Quote};
use oxishark_core::table::field_values;
use oxishark_core::{Frame, dissect};

/// Renders the `-T fields` output for `frames` (already limited by `-c`).
#[must_use]
pub(crate) fn render_fields<'a>(frames: impl Iterator<Item = &'a Frame>, o: &Options) -> Vec<u8> {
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
        let dissected = dissect(fr);
        let cells = o.fields.iter().enumerate().map(|(i, name)| {
            // tshark 4.2.2 fills a repeated `-e` only in its last position; earlier ones are blank.
            if o.fields
                .get(i + 1..)
                .is_some_and(|rest| rest.contains(name))
            {
                return Vec::new();
            }
            cell(&field_values(fr, &dissected, name), o)
        });
        join_into(&mut out, cells, o.separator);
        out.push(b'\n');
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
fn cell(values: &[String], o: &Options) -> Vec<u8> {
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
    let q = match o.quote {
        Quote::None => return body,
        Quote::Double => b'"',
        Quote::Single => b'\'',
    };
    body.insert(0, q);
    body.push(q);
    body
}
