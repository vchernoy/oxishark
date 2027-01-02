//! The row of one shown frame: the fields that only the output needs, then the text of the row in
//! the selected format.

use super::setup::RowPlan;
use crate::args::Options;
use crate::{columns, hex, json, output, pdml, text};
use oxishark_core::{Compat, Fields, Frame};
use std::process::ExitCode;

/// What the row formatting reads and changes besides the frame: the options (those of the run, and
/// the ones that names learned on the way), the plan of the output and the state of the formats.
pub(crate) struct RowEnv<'a> {
    pub o: &'a Options,
    pub resolved: Option<&'a Options>,
    pub compat: Compat,
    pub plan: &'a RowPlan,
    pub selectors: &'a [output::Selector<'a>],
    pub format: Option<&'a str>,
    /// The output is the packet list, or its columns among other fields.
    pub lines: bool,
    pub summary: bool,
    /// The packet fields were added to the fields before filtering.
    pub packet_metadata: bool,
}

/// Adds the output-only fields to `dissected` and writes the row of the frame into `row`, which
/// the caller has to write. `Ok(Some(exact))` for a line of the packet list or its columns (`exact`:
/// tshark words it the same), `Ok(None)` for anything else; `Err` is the exit status of a failure that
/// ends the run. `notes`: what the frames before this one add to its line.
///
/// Every shown packet passes here from the one caller: a call of its own costs each of them 125
/// instructions (#1456).
#[allow(clippy::inline_always)]
#[inline(always)]
pub(crate) fn render(
    env: &RowEnv<'_>,
    row: &mut Vec<u8>,
    rows: &mut output::Rows<'_>,
    clock: &mut hex::Clock,
    (fr, info, dissected): (
        &Frame<'_>,
        &oxishark_core::capture::RecordInfo<'_>,
        &mut Fields,
    ),
    (notes, pos): (oxishark_core::info::Context, json::Position<'_>),
) -> Result<Option<bool>, ExitCode> {
    let RowEnv {
        o,
        compat,
        plan,
        selectors,
        format,
        lines,
        summary,
        ..
    } = *env;
    if !plan.protocols.is_empty() {
        dissected.append_ip_labels();
        output::add_protocols(
            fr,
            info,
            dissected,
            compat,
            &plan.protocols,
            plan.services,
            o.mac_names,
        );
    }
    if plan.packet_columns && !env.packet_metadata {
        info.add_packet_fields(dissected);
    }
    if plan.comments && !output::add_comments(dissected, info.comments, plan.split_lines) {
        eprintln!("oxishark: too many packet comment values");
        return Err(ExitCode::from(2));
    }
    let o = env.resolved.unwrap_or(o);
    row.clear();
    let mut line = None;
    let mut marks = false;
    if lines {
        let stamp = clock.summary_time(o, compat);
        let listed = text::Row::new(fr, dissected, (notes, o.mac_names));
        let unsure =
            plan.layers && (notes.claimed || listed.line.guessed || dissected.protocols_unsure());
        line = Some((listed.line.exact || !plan.judged) && !unsure);
        marks = unsure || (plan.layers && !listed.line.exact);
        if summary {
            text::packet(row, &listed, stamp, format.unwrap_or_default());
        } else {
            let values = columns::values(listed, stamp, text::MARK);
            columns::add(dissected, values, compat);
        }
    }
    if marks {
        columns::mark_protocols(dissected);
    }
    if summary {
        if let Some(mode) = o.hex {
            row.push(b'\n');
            clock.packet(row, fr.data, mode, o);
        }
    } else if let Some(mode) = o.hex {
        clock.packet(row, fr.data, mode, o);
    } else if format == Some("pdml") {
        let time = crate::time_fields::captured(fr, plan.zone.as_ref());
        pdml::packet(row, (fr, &time), dissected, o, selectors);
    } else if format == Some("fields") {
        rows.push(row, fr, dissected, o, compat);
    } else {
        json::packet(row, fr, dissected, o, compat, selectors, pos)?;
    }
    Ok(line)
}
