//! `-Y` display filter integration: compile once, then keep the frames that pass.
//!
//! Kept apart from reading and output so those can change without touching it. Only the
//! reference evaluator exists so far, so `--reference` / `--no-optimize` (`Options::reference`)
//! select the one path there is; when an optimized path appears, this module is where the switch
//! lives.

use crate::args::Options;
use oxishark_core::{Fields, Frame};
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

/// True if `fr` passes `filter` (every frame does without one).
pub(crate) fn passes(fr: &Frame<'_>, filter: Option<&Filter>, fields: &Fields) -> bool {
    filter.is_none_or(|f| f.matches_reference(fr.number, fields))
}

/// Parses the filter of a `-z` statistic. tshark reports a bad one as a failure to register the tap
/// and exits with 1.
pub(crate) fn compile_stat(spec: &oxishark_core::stats::Spec) -> Result<Option<Filter>, ExitCode> {
    let Some(src) = spec.filter.as_deref() else {
        return Ok(None);
    };
    match Filter::parse(src) {
        Ok(f) => Ok(Some(f)),
        Err(e) => {
            eprintln!(
                "oxishark: Couldn't register the statistics tap: Filter \"{src}\" is invalid - {e}"
            );
            Err(ExitCode::from(1))
        }
    }
}

/// Like [`compile_stat`] for the text of one `io,stat` column; an empty text accepts every frame.
pub(crate) fn compile_stat_text(src: &str) -> Result<Option<Filter>, ExitCode> {
    if src.is_empty() {
        return Ok(None);
    }
    match Filter::parse(src) {
        Ok(f) => Ok(Some(f)),
        Err(e) => {
            eprintln!("oxishark: Couldn't register io,stat tap: Filter \"{src}\" is invalid - {e}");
            Err(ExitCode::from(1))
        }
    }
}
