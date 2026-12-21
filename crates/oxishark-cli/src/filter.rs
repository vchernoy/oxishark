//! `-Y` display filter integration: compile once, then keep the frames that pass.
//!
//! Kept apart from reading and output so those can change without touching it. Frames are
//! evaluated by the optimized evaluator (`Filter::matches`, issue #35) unless `--reference` /
//! `--no-optimize` (`Options::reference`) select the plain reference tree walk; this module is
//! where that switch lives. The two give the same answer on every frame (differential tests).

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

/// True if `fr` passes `filter` (every frame does without one), by the reference evaluator when
/// `--reference` is set and by the optimized one otherwise.
pub(crate) fn passes(
    fr: &Frame<'_>,
    filter: Option<&Filter>,
    fields: &Fields,
    o: &Options,
) -> bool {
    filter.is_none_or(|f| {
        if o.reference {
            f.matches_reference(fr.number, fields)
        } else {
            f.matches(fr.number, fields)
        }
    })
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

/// Like [`compile_stat`] for a tree or one `io,stat` column; an empty text accepts every frame.
pub(crate) fn compile_stat_text(src: &str) -> Result<Option<Filter>, ExitCode> {
    if src.is_empty() {
        return Ok(None);
    }
    match Filter::parse(src) {
        Ok(f) => Ok(Some(f)),
        Err(e) => {
            eprintln!(
                "oxishark: Couldn't register statistics tap: Filter \"{src}\" is invalid - {e}"
            );
            Err(ExitCode::from(1))
        }
    }
}

/// A field name inside a quoted string does not select the field.
pub(crate) fn compile_io(column: &str) -> Result<Option<Filter>, ExitCode> {
    use oxishark_core::iostat::{column_filter, measured_field};
    let filter = compile_stat_text(column_filter(column))?;
    if let Some(name) = measured_field(column) {
        if !filter.as_ref().is_some_and(|f| f.references_field(name)) {
            eprintln!("oxishark: io,stat filter must reference {name}");
            return Err(ExitCode::from(2));
        }
    }
    Ok(filter)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn aggregate_requires_a_field_operand() {
        assert!(compile_io("MIN(frame.number)ip && frame.number").is_ok());
        assert!(compile_io(r#"COUNT(ip.len)dns.qry.name == "ip.len""#).is_err());
    }
}
