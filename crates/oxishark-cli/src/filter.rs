//! `-Y` display filter integration: compile once, then keep the frames that pass.
//!
//! Kept apart from reading and output so those can change without touching it. Only the
//! reference evaluator exists so far, so `--reference` / `--no-optimize` (`Options::reference`)
//! select the one path there is; when an optimized path appears, this module is where the switch
//! lives.

use crate::args::Options;
use oxishark_core::{Compat, Frame, dissect_as};
use oxishark_filter::{ErrorKind, Filter};
use std::process::ExitCode;

/// Parses the `-Y` expression, if any. On failure prints tshark-style text and returns the
/// exit code: 4 for an invalid filter (tshark's code), 2 for valid syntax not supported yet.
pub(crate) fn compile(o: &Options) -> Result<Option<Filter>, ExitCode> {
    let Some(src) = o.display_filter.as_deref() else {
        return Ok(None);
    };
    match Filter::parse(src) {
        Ok(f) => Ok(Some(f)),
        Err(e) => {
            if e.kind == ErrorKind::Unsupported {
                eprintln!("oxishark: \"{src}\" is not supported yet: {e}");
                Err(ExitCode::from(2))
            } else {
                eprintln!("oxishark: {e}\n    {src}");
                Err(ExitCode::from(4))
            }
        }
    }
}

/// The frames that pass `filter` (all of them without one), in order.
pub(crate) fn passing<'a>(
    frames: &'a [Frame],
    filter: Option<&'a Filter>,
    compat: Compat,
) -> impl Iterator<Item = &'a Frame> {
    frames.iter().filter(move |fr| {
        filter.is_none_or(|f| f.matches_reference(fr.number, &dissect_as(fr, compat)))
    })
}
