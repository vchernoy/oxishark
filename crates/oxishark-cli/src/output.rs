//! `-T fields` rendering, byte-compatible with tshark 4.2.2 (and 4.6.x with `Compat::V46`).

use crate::args::{FieldSpec, Occurrence, Options, Quote, field_spec};
use oxishark_core::table::{field_layer_values, field_values};
use oxishark_core::{Compat, Fields, Frame};

/// Appends the `-T fields` preamble (BOM, header row) to `out`.
pub(crate) fn push_preamble(out: &mut Vec<u8>, o: &Options) {
    if o.bom {
        out.extend_from_slice(&[0xef, 0xbb, 0xbf]);
    }
    if o.header {
        join_into(
            out,
            o.fields.iter().map(|f| f.as_bytes().to_vec()),
            o.separator,
        );
        out.push(b'\n');
    }
}

/// Appends the `-T fields` row of one frame to `out`.
pub(crate) fn push_row(
    out: &mut Vec<u8>,
    fr: &Frame<'_>,
    dissected: &Fields,
    o: &Options,
    compat: Compat,
    selectors: &[Selector<'_>],
) {
    let cells = selected(fr, dissected, selectors)
        .map(|item| item.map_or_else(Vec::new, |(_, values)| cell(&values, o, compat)));
    join_into(out, cells, o.separator);
    out.push(b'\n');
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
    if !compat.legacy_cli() {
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

/// Keep the original spelling for JSON keys. Only the last occurrence of
/// each identical raw selector emits a value, even for layer selectors.
pub(crate) type Selector<'a> = Option<(&'a str, FieldSpec<'a>)>;

pub(crate) fn resolve(o: &Options, compat: Compat) -> Vec<Selector<'_>> {
    let mut seen = std::collections::HashSet::new();
    let mut plan: Vec<_> = o
        .fields
        .iter()
        .rev()
        .map(|raw| {
            let name = raw.as_str();
            if !seen.insert(name) {
                return None;
            }
            Some((name, field_spec(name, compat)?))
        })
        .collect();
    plan.reverse();
    plan
}

/// Preserve blank columns for duplicate selectors in TSV, omit them in JSON.
pub(crate) fn selected<'a>(
    fr: &'a Frame<'_>,
    dissected: &'a Fields,
    selectors: &'a [Selector<'a>],
) -> impl Iterator<Item = Option<(&'a str, Vec<String>)>> + 'a {
    selectors.iter().map(move |entry| {
        let (name, spec) = entry.as_ref()?;
        let values = match spec.nth {
            _ if spec.name.is_empty() => Vec::new(),
            Some(n) => field_layer_values(fr, dissected, spec.name, n),
            None => field_values(fr, dissected, spec.name),
        };
        Some((*name, values))
    })
}
