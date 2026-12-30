//! `-Y` display filter integration: compile once, then keep the frames that pass.
//!
//! Kept apart from reading and output so those can change without touching it. Frames are
//! evaluated by the optimized evaluator (`Filter::matches`, issue #35) unless `--reference` /
//! `--no-optimize` (`Options::reference`) select the plain reference tree walk; this module is
//! where that switch lives. The two give the same answer on every frame (differential tests).

use crate::args::Options;
use oxishark_core::dissect::FieldPlan;
use oxishark_core::{Compat, Fields, Flows, Frame};
use oxishark_filter::{ErrorKind, Filter};
use std::process::ExitCode;

/// Parses the `-Y` expression, if any. On failure prints tshark-style text and returns the
/// exit code: 4 for an invalid filter (tshark's code), 2 for valid syntax not supported yet.
pub(crate) fn compile(text: Option<&str>) -> Result<Option<Filter>, ExitCode> {
    let Some(src) = text else {
        return Ok(None);
    };
    match Filter::parse_with_record(src, crate::compat()) {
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

fn plan_of(needs: &oxishark_filter::partial::Needs) -> FieldPlan {
    FieldPlan::with_protocols(
        needs.fields.iter().copied(),
        needs.protocols.iter().copied(),
    )
}

/// The plan that keeps the fields and protocols the filter reads.
pub(crate) fn plan(filter: &Filter) -> FieldPlan {
    plan_of(&filter.needs())
}

/// How `-Y` frames are dissected when only the fields the filter reads are needed to decide
/// (issue #35, lazy dissection): a first dissection that keeps just those, and a second, of the
/// frames that pass, with what the output needs.
pub(crate) struct Lazy<'f> {
    filter: &'f Filter,
    /// Keeps the fields and protocols the filter reads.
    probe: FieldPlan,
    /// What the output needs of a frame that passes.
    plan: FieldPlan,
    /// Whether the filter or the output can depend on the conversation table.
    flows: bool,
    /// Whether anything is printed or saved (else no frame needs a verdict).
    printed: bool,
    /// Whether the output needs the fields of a passing frame.
    redo: bool,
}

impl<'f> Lazy<'f> {
    /// Frames are dissected in full, with the reference tree walk, under `--reference` and when
    /// statistics taps are on (they watch every frame's complete dissection).
    pub(crate) fn applies(o: &Options, taps: bool) -> bool {
        !o.reference && !taps
    }

    /// `plan` is what the output keeps of a passing frame; `output_flows` is whether the output
    /// depends on the conversation table; `printed` whether any frame is output at all and
    /// `redo` whether the output reads fields.
    pub(crate) fn new(
        filter: &'f Filter,
        plan: FieldPlan,
        output_flows: bool,
        printed: bool,
        redo: bool,
    ) -> Self {
        let needs = filter.needs();
        Self {
            filter,
            probe: plan_of(&needs),
            plan,
            flows: needs.flows || output_flows,
            printed,
            redo,
        }
    }

    /// What the conversation table has to render: its notes go to both dissections.
    pub(crate) fn flow_plan(&self) -> FieldPlan {
        if self.redo {
            self.probe.union(&self.plan)
        } else {
            self.probe.clone()
        }
    }

    /// Dissects `fr` into `dissected` for the output if it passes the filter, and returns whether
    /// it did. A frame that does not pass is only dissected as far as the filter needs.
    pub(crate) fn dissect(
        &self,
        fr: &Frame<'_>,
        info: &oxishark_core::capture::RecordInfo<'_>,
        o: &Options,
        compat: Compat,
        dissected: &mut Fields,
        flows: &mut Flows,
    ) -> bool {
        self.probe.extract_record(
            fr,
            compat,
            dissected,
            false,
            o.decoding.udp_ports.clone(),
            Some(info),
        );
        let note = if self.flows {
            flows.annotate(fr, dissected)
        } else {
            flows.defrag(fr, dissected)
        };
        if let Some(note) = &note {
            note.apply(dissected);
        }
        if !self.printed || !self.filter.matches(fr.number, dissected) {
            return false;
        }
        if self.redo {
            self.plan.extract_record(
                fr,
                compat,
                dissected,
                false,
                o.decoding.udp_ports.clone(),
                Some(info),
            );
            if let Some(note) = &note {
                note.apply(dissected);
            }
        }
        true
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
    match Filter::parse_with_options(src, crate::compat()) {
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
    match Filter::parse_with_options(src, crate::compat()) {
        Ok(f) => Ok(Some(f)),
        Err(e) => {
            eprintln!(
                "oxishark: Couldn't register statistics tap: Filter \"{src}\" is invalid - {e}"
            );
            Err(ExitCode::from(1))
        }
    }
}

/// Like [`compile_stat_text`] for the filter of `io,phs`.
pub(crate) fn compile_phs(src: &str) -> Result<Option<Filter>, ExitCode> {
    if src.is_empty() {
        return Ok(None);
    }
    match Filter::parse_with_options(src, crate::compat()) {
        Ok(f) => Ok(Some(f)),
        Err(e) => {
            eprintln!("oxishark: Couldn't register io,phs tap: Filter \"{src}\" is invalid - {e}");
            Err(ExitCode::from(1))
        }
    }
}

/// A field name inside a quoted string does not select the field.
pub(crate) fn compile_io(column: &str) -> Result<Option<Filter>, ExitCode> {
    use oxishark_core::iostat::{column_filter, measured_field};
    let filter = compile_stat_text(column_filter(column))?;
    if let Some(name) = measured_field(column) {
        if name != "ip.len" && !filter.as_ref().is_some_and(|f| f.references_field(name)) {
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
    fn tap_packet_options_do_not_enable_display_history() {
        assert!(compile_stat_text("frame.packet_id == 0").is_ok());
        assert!(compile_stat_text("frame.time_delta_displayed > 0").is_err());
    }

    #[test]
    fn aggregate_requires_a_field_operand() {
        assert!(compile_io("MIN(frame.number)ip && frame.number").is_ok());
        assert!(compile_io(r#"COUNT(ip.ttl)dns.qry.name == "ip.ttl""#).is_err());
        let quoted = compile_io(r#"COUNT(ip.len)dns.qry.name == "ip.len""#)
            .expect("valid filter")
            .expect("nonempty");
        assert!(!quoted.references_field("ip.len"));
    }
}
