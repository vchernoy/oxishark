//! What the packet list notes of a body (`note_body`).

use super::{Coding, Fields, Need, Step};

/// Notes for the packet list what the body adds, or that it is still to come.
pub(super) fn note_body(
    d: &[u8],
    body: usize,
    (coding, desegment, ignored): (Coding, bool, bool),
    step: &Step,
    f: &mut Fields,
) {
    if !f.has_lines() {
        return;
    }
    let chunked = coding == Coding::Chunked && !ignored;
    let (end, whole) = match *step {
        Step::Incomplete(Need::Chunks) => (None, false),
        Step::Rest { response: true, .. } if desegment => (None, false),
        Step::Done(end) if desegment && end > d.len() => (None, false),
        Step::Done(end) => (Some(end.min(d.len())), end <= d.len()),
        Step::Rest { .. } => (Some(d.len()), true),
        _ => return,
    };
    let Some(end) = end else {
        f.7.open_body = u32::try_from(body).unwrap_or(0);
        f.7.chunked = chunked;
        return;
    };
    let raw = d.get(body..end).unwrap_or_default();
    f.7.chunked = chunked;
    let kind = f.7.body_kind(d);
    crate::info::body::add(kind.notes(raw, whole), f);
    if ignored && !raw.is_empty() {
        f.note_line("(http.odd)", String::new);
    }
}
